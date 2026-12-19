"""Authorized cybersecurity workflows and read-only Web3/digital-asset tools."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, StrictInt, StrictStr

from .platform_common import (
    PublicError,
    canonical_json,
    constant_time_equal,
    redact,
    register_tool,
    sha256_bytes,
)
from .platform_config import CyberScope, PlatformConfig, RpcEndpoint

Target = Annotated[str, Field(min_length=1, max_length=253)]
Ticket = Annotated[str, Field(min_length=8, max_length=256)]
HexData = Annotated[str, Field(max_length=20_000)]
_SAFE_RPC_LIMIT = 1_048_576
_IPV4 = re.compile(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
_DOMAIN = re.compile(r"(?i)\b(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}\b")
_URL = re.compile(r"(?i)\bhttps?://[^\s<>'\"]+")
_HASH = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})(?![0-9a-f])")
_ABI_TYPE = re.compile(
    r"^(?:u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?|address|bool|string|bytes(?:[1-9]|[12][0-9]|3[0-2])?)(?:\[[0-9]*\])*$"
)


def _authorize(scope: CyberScope, ticket: str) -> None:
    if not scope.active:
        raise PublicError("active testing is disabled for this scope")
    if not constant_time_equal(ticket, scope.authorization_ticket()):
        raise PublicError("authorization ticket does not match the scope")


def _resolved_addresses(scope: CyberScope, target: str) -> list[str]:
    if not config_target_matches(scope, target):
        raise PublicError("target is outside the authorized scope")
    try:
        infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PublicError("target name resolution failed") from exc
    addresses = sorted({info[4][0] for info in infos})
    if not addresses or len(addresses) > 32:
        raise PublicError("target resolved to an invalid number of addresses")
    literal_networks = []
    for allowed in scope.targets:
        try:
            literal_networks.append(ipaddress.ip_network(allowed, strict=False))
        except ValueError:
            pass
    if literal_networks and target not in scope.targets:
        for address in addresses:
            parsed = ipaddress.ip_address(address)
            if not any(parsed in network for network in literal_networks):
                raise PublicError("DNS result escapes the authorized network scope")
    return addresses


def config_target_matches(scope: CyberScope, target: str) -> bool:
    return PlatformConfig.target_matches(scope, target)


def _port(scope: CyberScope, port: int) -> None:
    if port not in scope.ports:
        raise PublicError("port is outside the authorized scope")


def _rpc(
    endpoint: RpcEndpoint,
    method: str,
    params: list[Any],
    *,
    timeout: int = 15,
) -> Any:
    if method not in endpoint.methods:
        raise PublicError("JSON-RPC method is not enabled for this endpoint")
    body = canonical_json({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    if len(body) > 65_536:
        raise PublicError("JSON-RPC request exceeds the bounded size")
    import os

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "harmos-mcp/0.4",
    }
    for header, environment_name in endpoint.headers_from_env.items():
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", header) or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*", environment_name
        ):
            raise PublicError("invalid RPC header environment mapping")
        value = os.getenv(environment_name)
        if not value:
            raise PublicError("required RPC header environment value is unavailable")
        headers[header] = value
    parsed = urlsplit(endpoint.url)
    if parsed.username or parsed.password:
        raise PublicError("RPC credentials must use environment header mappings, not URL userinfo")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    connection_class = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    connection = connection_class(parsed.hostname, port, timeout=timeout)
    path = parsed.path or "/"
    try:
        connection.request("POST", path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read(_SAFE_RPC_LIMIT + 1)
        if response.status != 200:
            raise PublicError(f"RPC endpoint returned HTTP {response.status}")
    except (OSError, http.client.HTTPException) as exc:
        raise PublicError("RPC endpoint request failed") from exc
    finally:
        connection.close()
    if len(data) > _SAFE_RPC_LIMIT:
        raise PublicError("RPC response exceeds the one-megabyte limit")
    try:
        payload = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PublicError("RPC endpoint returned invalid JSON") from exc
    if payload.get("id") != 1 or payload.get("jsonrpc") != "2.0":
        raise PublicError("RPC response envelope does not match the request")
    if payload.get("error") is not None:
        return {"success": False, "rpc_error": redact(payload["error"])}
    if "result" not in payload:
        raise PublicError("RPC response has no result")
    return {"success": True, "result": redact(payload["result"])}


def _address(address: str) -> str:
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        raise PublicError("expected a 20-byte 0x-prefixed account or contract address")
    from Cryptodome.Hash import keccak

    lowercase = address[2:].lower()
    digest = keccak.new(digest_bits=256, data=lowercase.encode("ascii")).hexdigest()
    checksum = "".join(
        character.upper() if character in "abcdef" and int(digest[index], 16) >= 8 else character
        for index, character in enumerate(lowercase)
    )
    return "0x" + checksum


def _hex_bytes(value: str) -> bytes:
    if not re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", value):
        raise PublicError("expected even-length 0x-prefixed hexadecimal data")
    return bytes.fromhex(value[2:])


def _parse_abi_value(type_name: str, value: Any) -> Any:
    array_match = re.match(r"^(.*)\[([0-9]*)\]$", type_name)
    if array_match:
        if not isinstance(value, list):
            raise PublicError("ABI array value must be a JSON array")
        base, length_text = array_match.groups()
        if length_text and len(value) != int(length_text):
            raise PublicError("ABI fixed array length mismatch")
        return [_parse_abi_value(base, item) for item in value]
    if type_name.startswith(("uint", "int")):
        if type(value) is int:
            return value
        if type(value) is str and re.fullmatch(r"-?[0-9]+", value):
            return int(value)
        raise PublicError("ABI integer values must be integers or decimal strings")
    if type_name == "address":
        if type(value) is not str:
            raise PublicError("ABI address must be a string")
        _address(value)
        return value.lower()
    if type_name == "bool":
        if type(value) is not bool:
            raise PublicError("ABI bool must be JSON true or false")
        return value
    if type_name == "string":
        if type(value) is not str:
            raise PublicError("ABI string must be a string")
        return value
    if type_name.startswith("bytes"):
        if type(value) is not str:
            raise PublicError("ABI bytes must be hexadecimal text")
        data = _hex_bytes(value)
        if type_name != "bytes" and len(data) != int(type_name[5:]):
            raise PublicError("ABI fixed-bytes length mismatch")
        return data
    raise PublicError("unsupported ABI type")


def _json_abi_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return "0x" + value.hex()
    if isinstance(value, tuple):
        return [_json_abi_value(item) for item in value]
    if isinstance(value, list):
        return [_json_abi_value(item) for item in value]
    return value


def register_cyber_web3_tools(mcp: Any, metrics: Any, config: PlatformConfig) -> None:
    """Register explicitly scoped active tools and keyless Web3 read tools."""

    def cyber(name: str, risk: str = "read_only", mission_safe: bool = True) -> Any:
        return register_tool(
            mcp,
            metrics,
            name=name,
            domain="cybersecurity",
            risk=risk,  # type: ignore[arg-type]
            mission_safe=mission_safe,
        )

    def web3(name: str, risk: str = "deterministic_compute", mission_safe: bool = True) -> Any:
        return register_tool(
            mcp,
            metrics,
            name=name,
            domain="web3_blockchain",
            risk=risk,  # type: ignore[arg-type]
            mission_safe=mission_safe,
        )

    @cyber("cyber_capabilities")
    def cyber_capabilities() -> dict[str, Any]:
        """Report passive, active, blue-team, white-box, and purple-team capabilities."""
        return {
            "workflows": [
                "red_team_scoped",
                "white_team_source_and_config",
                "blue_team_logs_and_controls",
                "purple_team_coverage",
            ],
            "active_tools_require": [
                "enabled_scope",
                "target_and_port_allowlist",
                "authorization_ticket",
            ],
            "exploitation": False,
            "credential_dumping": False,
            "persistence": False,
            "private_key_access": False,
            "configured_scopes": sorted(config.cyber_scopes),
        }

    @cyber("cyber_scope_list")
    def cyber_scope_list() -> dict[str, Any]:
        """List scope targets and authorization references without returning tickets."""
        return {
            "scopes": [
                {
                    "name": name,
                    "enabled": scope.enabled,
                    "active": scope.active,
                    "targets": scope.targets,
                    "ports": scope.ports,
                    "authorization_reference": scope.authorization_reference,
                    "ticket_returned": False,
                }
                for name, scope in sorted(config.cyber_scopes.items())
            ]
        }

    @cyber("cyber_target_validate")
    def cyber_target_validate(
        scope_name: StrictStr, target: Target, port: StrictInt
    ) -> dict[str, Any]:
        """Check literal target and port policy without creating network traffic."""
        scope = config.scope(scope_name)
        target_ok = config_target_matches(scope, target)
        return {
            "authorized_by_policy": target_ok and port in scope.ports,
            "target_in_scope": target_ok,
            "port_in_scope": port in scope.ports,
            "active_scope": scope.active,
            "network_traffic_created": False,
        }

    @cyber("cyber_tcp_connect_scan", risk="authorized_active_probe", mission_safe=False)
    def cyber_tcp_connect_scan(
        scope_name: StrictStr,
        target: Target,
        ports: Annotated[list[StrictInt], Field(min_length=1, max_length=128)],
        authorization_ticket: Ticket,
        timeout_ms: Annotated[int, Field(strict=True, ge=50, le=5000)] = 500,
    ) -> dict[str, Any]:
        """Perform bounded TCP connect probes only inside a matching authorized scope."""
        scope = config.scope(scope_name)
        _authorize(scope, authorization_ticket)
        addresses = _resolved_addresses(scope, target)
        unique_ports = sorted(set(ports))
        for port in unique_ports:
            if not 1 <= port <= 65535:
                raise PublicError("invalid TCP port")
            _port(scope, port)

        def probe(port: int) -> dict[str, Any]:
            try:
                with socket.create_connection((target, port), timeout=timeout_ms / 1000):
                    return {"port": port, "state": "open"}
            except TimeoutError:
                return {"port": port, "state": "timeout"}
            except ConnectionRefusedError:
                return {"port": port, "state": "closed"}
            except OSError as exc:
                return {
                    "port": port,
                    "state": "error",
                    "error_type": type(exc).__name__,
                }

        with ThreadPoolExecutor(max_workers=min(16, len(unique_ports))) as executor:
            results = list(executor.map(probe, unique_ports))
        return {
            "scope": scope_name,
            "target": target,
            "resolved_addresses": addresses,
            "results": results,
            "open_ports": [item["port"] for item in results if item["state"] == "open"],
            "authorization_reference": scope.authorization_reference,
        }

    @cyber(
        "cyber_http_security_headers",
        risk="authorized_active_probe",
        mission_safe=False,
    )
    def cyber_http_security_headers(
        scope_name: StrictStr,
        url: Annotated[str, Field(min_length=8, max_length=2048)],
        authorization_ticket: Ticket,
    ) -> dict[str, Any]:
        """Fetch bounded headers without redirects and assess common browser security controls."""
        scope = config.scope(scope_name)
        _authorize(scope, authorization_ticket)
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            raise PublicError("URL must be HTTP(S) without userinfo")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        _port(scope, port)
        addresses = _resolved_addresses(scope, parsed.hostname)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection_class = (
            http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        )
        connection = connection_class(parsed.hostname, port, timeout=10)
        try:
            connection.request(
                "HEAD",
                path,
                headers={"User-Agent": "harmos-mcp-scope-audit/0.4", "Accept": "*/*"},
            )
            response = connection.getresponse()
            response.read(65_536)
            raw_headers = {key.lower(): value for key, value in response.getheaders()}
            status = response.status
        except (OSError, http.client.HTTPException) as exc:
            raise PublicError("scoped HTTP request failed") from exc
        finally:
            connection.close()
        allowed = {
            "content-type",
            "content-length",
            "server",
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "permissions-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
            "cache-control",
            "location",
        }
        headers = {key: value for key, value in raw_headers.items() if key in allowed}
        required = [
            "content-security-policy",
            "x-content-type-options",
            "referrer-policy",
        ]
        if parsed.scheme == "https":
            required.append("strict-transport-security")
        return {
            "status": status,
            "resolved_addresses": addresses,
            "headers": headers,
            "missing_recommended_headers": [name for name in required if name not in raw_headers],
            "redirect_not_followed": True,
            "cookies_returned": False,
        }

    @cyber("cyber_tls_certificate", risk="authorized_active_probe", mission_safe=False)
    def cyber_tls_certificate(
        scope_name: StrictStr,
        target: Target,
        authorization_ticket: Ticket,
        port: StrictInt = 443,
    ) -> dict[str, Any]:
        """Inspect a verified TLS endpoint certificate and negotiated protocol inside scope."""
        scope = config.scope(scope_name)
        _authorize(scope, authorization_ticket)
        _port(scope, port)
        addresses = _resolved_addresses(scope, target)
        context = ssl.create_default_context()
        try:
            with (
                socket.create_connection((target, port), timeout=10) as raw,
                context.wrap_socket(raw, server_hostname=target) as connection,
            ):
                certificate = connection.getpeercert()
                protocol = connection.version()
                cipher = connection.cipher()
        except (OSError, ssl.SSLError) as exc:
            raise PublicError("verified TLS inspection failed") from exc
        return {
            "target": target,
            "resolved_addresses": addresses,
            "subject": certificate.get("subject"),
            "issuer": certificate.get("issuer"),
            "not_before": certificate.get("notBefore"),
            "not_after": certificate.get("notAfter"),
            "subject_alt_names": certificate.get("subjectAltName"),
            "protocol": protocol,
            "cipher": cipher,
            "certificate_chain_verified": True,
        }

    @cyber("cyber_log_find_iocs")
    def cyber_log_find_iocs(
        text: Annotated[str, Field(min_length=1, max_length=1_048_576)],
        max_per_type: Annotated[int, Field(strict=True, ge=1, le=1000)] = 100,
    ) -> dict[str, Any]:
        """Extract bounded IOC candidates from supplied logs; no reputation claim is made."""
        ipv4 = []
        for candidate in _IPV4.findall(text):
            try:
                ipaddress.IPv4Address(candidate)
            except ipaddress.AddressValueError:
                continue
            if candidate not in ipv4:
                ipv4.append(candidate)
        domains = sorted(set(_DOMAIN.findall(text)))[:max_per_type]
        hashes = sorted(set(_HASH.findall(text)))[:max_per_type]
        urls = []
        for candidate in _URL.findall(text):
            candidate = candidate.rstrip(".,);]}")
            parsed = urlsplit(candidate)
            if not parsed.hostname or parsed.username or parsed.password:
                continue
            host = parsed.hostname.replace(".", "[.]")
            defanged = f"{parsed.scheme}://{host}{parsed.path}"
            if defanged not in urls:
                urls.append(defanged)
        return {
            "ipv4": ipv4[:max_per_type],
            "domains": [item.replace(".", "[.]") for item in domains],
            "urls_defanged": urls[:max_per_type],
            "hashes": hashes,
            "reputation_checked": False,
            "queries_or_credentials_returned": False,
        }

    @cyber("cyber_purple_coverage")
    def cyber_purple_coverage(
        techniques: Annotated[list[StrictStr], Field(min_length=1, max_length=1000)],
        executed: list[StrictStr],
        detected: list[StrictStr],
    ) -> dict[str, Any]:
        """Measure authorized purple-team execution and detection coverage by technique ID."""
        planned = set(techniques)
        executed_set, detected_set = set(executed), set(detected)
        if not executed_set <= planned or not detected_set <= planned:
            raise PublicError("executed and detected techniques must be subsets of techniques")
        if any(not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", item) for item in planned):
            raise PublicError("invalid technique identifier")
        count = len(planned)
        return {
            "planned": count,
            "executed": len(executed_set),
            "detected": len(detected_set),
            "execution_coverage": len(executed_set) / count,
            "detection_coverage_of_executed": len(detected_set & executed_set) / len(executed_set)
            if executed_set
            else 0.0,
            "not_executed": sorted(planned - executed_set),
            "executed_not_detected": sorted(executed_set - detected_set),
        }

    @web3("web3_capabilities")
    def web3_capabilities() -> dict[str, Any]:
        """Report keyless Web3, digital-asset, ABI, and read-only RPC capabilities."""
        return {
            "evm_address_checksum": True,
            "wei_unit_conversion": True,
            "abi_encode_decode": True,
            "contract_read": True,
            "transaction_simulation_eth_call": True,
            "rpc_endpoints": sorted(config.rpc_endpoints),
            "private_keys_accepted": False,
            "seed_phrases_accepted": False,
            "signing": False,
            "transaction_broadcast": False,
            "live_trading": False,
        }

    @web3("web3_address_validate")
    def web3_address_validate(
        address: Annotated[str, Field(min_length=42, max_length=42)],
    ) -> dict[str, Any]:
        """Validate an EVM address and compute its EIP-55 checksum using Keccak-256."""
        checksum = _address(address)
        mixed_case = not (address[2:].islower() or address[2:].isupper())
        return {
            "address_valid": True,
            "eip55_address": checksum,
            "checksum_valid": address == checksum,
            "input_case": "mixed" if mixed_case else "uniform",
            "hash": "keccak_256_not_nist_sha3_256",
        }

    @web3("web3_units_convert")
    def web3_units_convert(
        value: Annotated[str, Field(min_length=1, max_length=128)],
        from_unit: Literal["wei", "gwei", "ether"],
        to_unit: Literal["wei", "gwei", "ether"],
    ) -> dict[str, Any]:
        """Convert exact Ethereum denominations without binary floating point."""
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
            raise PublicError("asset amount must be a nonnegative decimal string")
        factors = {"wei": Decimal(1), "gwei": Decimal(10**9), "ether": Decimal(10**18)}
        converted = Decimal(value) * factors[from_unit] / factors[to_unit]
        if to_unit == "wei" and converted != converted.to_integral_value():
            raise PublicError("fractional wei is not representable")
        rendered = format(converted.normalize(), "f")
        return {"value": rendered, "unit": to_unit, "exact": True}

    @web3("web3_hex_quantity")
    def web3_hex_quantity(
        value: Annotated[str, Field(min_length=1, max_length=1024)],
        direction: Literal["encode", "decode"] = "decode",
    ) -> dict[str, Any]:
        """Encode decimal to canonical JSON-RPC quantity or decode quantity to decimal."""
        if direction == "encode":
            if not re.fullmatch(r"[0-9]+", value):
                raise PublicError("quantity encoding requires a nonnegative decimal integer")
            return {"quantity": hex(int(value)), "canonical": True}
        if not re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", value):
            raise PublicError("noncanonical JSON-RPC quantity")
        return {"decimal": str(int(value, 16)), "canonical": True}

    @web3("web3_abi_encode_call")
    def web3_abi_encode_call(
        function_name: Annotated[str, Field(min_length=1, max_length=128)],
        argument_types: Annotated[list[StrictStr], Field(max_length=16)],
        values: Annotated[list[Any], Field(max_length=16)],
    ) -> dict[str, Any]:
        """Encode an EVM call with eth-abi and a Keccak-256 four-byte selector."""
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", function_name):
            raise PublicError("invalid Solidity function name")
        if len(argument_types) != len(values) or any(
            not _ABI_TYPE.fullmatch(item) for item in argument_types
        ):
            raise PublicError("unsupported ABI type or argument-count mismatch")
        from Cryptodome.Hash import keccak
        from eth_abi import encode

        signature = f"{function_name}({','.join(argument_types)})"
        parsed = [
            _parse_abi_value(kind, value)
            for kind, value in zip(argument_types, values, strict=False)
        ]
        selector = keccak.new(digest_bits=256, data=signature.encode()).digest()[:4]
        encoded = encode(argument_types, parsed)
        return {
            "signature": signature,
            "selector": "0x" + selector.hex(),
            "data": "0x" + (selector + encoded).hex(),
            "library": "eth-abi",
        }

    @web3("web3_abi_decode")
    def web3_abi_decode(
        output_types: Annotated[list[StrictStr], Field(min_length=1, max_length=16)],
        data: HexData,
    ) -> dict[str, Any]:
        """Decode bounded EVM return data with the established eth-abi library."""
        if any(not _ABI_TYPE.fullmatch(item) for item in output_types):
            raise PublicError("unsupported ABI output type")
        from eth_abi import decode

        decoded = decode(output_types, _hex_bytes(data))
        return {"values": _json_abi_value(decoded), "library": "eth-abi"}

    @web3("web3_rpc_read", risk="network_read")
    def web3_rpc_read(
        endpoint_name: StrictStr,
        method: Annotated[str, Field(min_length=1, max_length=128)],
        params: Annotated[list[Any], Field(max_length=16)] | None = None,
    ) -> dict[str, Any]:
        """Call an allowlisted read-only JSON-RPC method on a configured endpoint."""
        endpoint = config.endpoint(endpoint_name)
        response = _rpc(endpoint, method, params or [])
        return {
            "endpoint": endpoint_name,
            "method": method,
            **response,
            "write_broadcast": False,
        }

    @web3("web3_chain_status", risk="network_read")
    def web3_chain_status(endpoint_name: StrictStr) -> dict[str, Any]:
        """Read chain ID, latest block, gas price, and syncing state without signing."""
        endpoint = config.endpoint(endpoint_name)
        chain = _rpc(endpoint, "eth_chainId", [])
        block = _rpc(endpoint, "eth_blockNumber", [])
        gas = _rpc(endpoint, "eth_gasPrice", [])
        syncing = _rpc(endpoint, "eth_syncing", [])
        if (
            endpoint.chain_id is not None
            and chain.get("success")
            and int(chain["result"], 16) != endpoint.chain_id
        ):
            raise PublicError("RPC chain ID does not match the configured endpoint identity")
        return {
            "endpoint": endpoint_name,
            "chain_id": chain,
            "latest_block": block,
            "gas_price": gas,
            "syncing": syncing,
            "read_only": True,
        }

    @web3("web3_contract_read", risk="network_read")
    def web3_contract_read(
        endpoint_name: StrictStr,
        contract: Annotated[str, Field(min_length=42, max_length=42)],
        function_name: Annotated[str, Field(min_length=1, max_length=128)],
        argument_types: Annotated[list[StrictStr], Field(max_length=16)],
        values: Annotated[list[Any], Field(max_length=16)],
        output_types: Annotated[list[StrictStr], Field(max_length=16)] | None = None,
        block: StrictStr = "latest",
    ) -> dict[str, Any]:
        """Execute a read-only eth_call and optionally decode its return values."""
        if block != "latest" and not re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", block):
            raise PublicError("block must be latest or a canonical quantity")
        from Cryptodome.Hash import keccak
        from eth_abi import encode

        if len(argument_types) != len(values) or any(
            not _ABI_TYPE.fullmatch(item) for item in argument_types
        ):
            raise PublicError("unsupported ABI type or argument-count mismatch")
        signature = f"{function_name}({','.join(argument_types)})"
        parsed = [
            _parse_abi_value(kind, value)
            for kind, value in zip(argument_types, values, strict=False)
        ]
        data = (
            "0x"
            + (
                keccak.new(digest_bits=256, data=signature.encode()).digest()[:4]
                + encode(argument_types, parsed)
            ).hex()
        )
        endpoint = config.endpoint(endpoint_name)
        response = _rpc(endpoint, "eth_call", [{"to": _address(contract), "data": data}, block])
        decoded = None
        if response.get("success") and output_types:
            if any(not _ABI_TYPE.fullmatch(item) for item in output_types):
                raise PublicError("unsupported ABI output type")
            from eth_abi import decode

            decoded = _json_abi_value(decode(output_types, _hex_bytes(response["result"])))
        return {
            "endpoint": endpoint_name,
            "signature": signature,
            "response": response,
            "decoded": decoded,
            "transaction_broadcast": False,
        }

    @web3("web3_transaction_simulate", risk="network_read")
    def web3_transaction_simulate(
        endpoint_name: StrictStr,
        to: Annotated[str, Field(min_length=42, max_length=42)],
        data: HexData = "0x",
        value_wei: Annotated[str, Field(min_length=1, max_length=78)] = "0",
        from_address: Annotated[str, Field(min_length=0, max_length=42)] = "",
    ) -> dict[str, Any]:
        """Simulate a call with eth_call; no key, signature, broadcast, or trade occurs."""
        if not re.fullmatch(r"[0-9]+", value_wei):
            raise PublicError("value_wei must be a nonnegative decimal integer")
        call = {"to": _address(to), "data": data, "value": hex(int(value_wei))}
        _hex_bytes(data)
        if from_address:
            call["from"] = _address(from_address)
        response = _rpc(config.endpoint(endpoint_name), "eth_call", [call, "latest"])
        return {
            "endpoint": endpoint_name,
            "response": response,
            "signed": False,
            "broadcast": False,
            "state_changed": False,
            "simulation_not_execution_guarantee": True,
        }

    @web3("web3_contract_static_scan")
    def web3_contract_static_scan(
        source: Annotated[str, Field(min_length=1, max_length=1_048_576)],
    ) -> dict[str, Any]:
        """Flag selected Solidity review points; this is not a complete security audit."""
        patterns = {
            "tx_origin_authorization": (
                r"\btx\.origin\b",
                "Replace tx.origin authorization with msg.sender checks.",
            ),
            "selfdestruct": (
                r"\bselfdestruct\b",
                "Review funds and contract-lifecycle impact.",
            ),
            "delegatecall": (
                r"\bdelegatecall\b",
                "Review storage layout, target trust, and reentrancy.",
            ),
            "low_level_call": (
                r"\.(?:call|staticcall)\s*\{",
                "Check return value, reentrancy, and gas semantics.",
            ),
            "inline_assembly": (
                r"\bassembly\s*\{",
                "Require focused memory and storage review.",
            ),
            "block_timestamp": (
                r"\bblock\.timestamp\b",
                "Do not use miner-influenced time as randomness.",
            ),
        }
        findings = []
        for line_number, line in enumerate(source.splitlines(), 1):
            for kind, (pattern, recommendation) in patterns.items():
                if re.search(pattern, line):
                    findings.append(
                        {
                            "line": line_number,
                            "kind": kind,
                            "recommendation": recommendation,
                        }
                    )
        return {
            "findings": findings,
            "finding_count": len(findings),
            "source_sha256": sha256_bytes(source.encode()),
            "static_analysis_only": True,
            "clean_result_does_not_imply_security": True,
        }
