"""Deterministic medicine, life-science, finance, and economics tools."""

from __future__ import annotations

import math
import re
from decimal import Decimal, InvalidOperation, localcontext
from itertools import pairwise
from typing import Annotated, Any, Literal

from pydantic import Field, StrictBool, StrictStr

from .platform_common import PublicError, register_tool

DecimalInput = Annotated[str, Field(min_length=1, max_length=128)]
Sequence = Annotated[str, Field(min_length=1, max_length=1_048_576)]
_MEDICAL_NOTICE = "calculation_support_only_not_diagnosis_or_treatment_authority"
_FINANCE_NOTICE = "analysis_simulation_only_not_investment_advice_or_trade_authority"
_CODONS = {
    "TTT": "F",
    "TTC": "F",
    "TTA": "L",
    "TTG": "L",
    "TCT": "S",
    "TCC": "S",
    "TCA": "S",
    "TCG": "S",
    "TAT": "Y",
    "TAC": "Y",
    "TAA": "*",
    "TAG": "*",
    "TGT": "C",
    "TGC": "C",
    "TGA": "*",
    "TGG": "W",
    "CTT": "L",
    "CTC": "L",
    "CTA": "L",
    "CTG": "L",
    "CCT": "P",
    "CCC": "P",
    "CCA": "P",
    "CCG": "P",
    "CAT": "H",
    "CAC": "H",
    "CAA": "Q",
    "CAG": "Q",
    "CGT": "R",
    "CGC": "R",
    "CGA": "R",
    "CGG": "R",
    "ATT": "I",
    "ATC": "I",
    "ATA": "I",
    "ATG": "M",
    "ACT": "T",
    "ACC": "T",
    "ACA": "T",
    "ACG": "T",
    "AAT": "N",
    "AAC": "N",
    "AAA": "K",
    "AAG": "K",
    "AGT": "S",
    "AGC": "S",
    "AGA": "R",
    "AGG": "R",
    "GTT": "V",
    "GTC": "V",
    "GTA": "V",
    "GTG": "V",
    "GCT": "A",
    "GCC": "A",
    "GCA": "A",
    "GCG": "A",
    "GAT": "D",
    "GAC": "D",
    "GAA": "E",
    "GAG": "E",
    "GGT": "G",
    "GGC": "G",
    "GGA": "G",
    "GGG": "G",
}
_UNIT_TABLE = {
    "kg": ("mass", Decimal(1000)),
    "g": ("mass", Decimal(1)),
    "mg": ("mass", Decimal("0.001")),
    "mcg": ("mass", Decimal("0.000001")),
    "l": ("volume", Decimal(1)),
    "ml": ("volume", Decimal("0.001")),
    "mg_dl": ("concentration_mass", Decimal(1)),
    "g_l": ("concentration_mass", Decimal(100)),
    "g_dl": ("concentration_mass", Decimal(1000)),
    "c": ("temperature", Decimal(1)),
    "f": ("temperature_fahrenheit", Decimal(1)),
    # Molar mass-concentration dimension. Conversion rule:
    #   value_in_target = value * source_factor / target_factor
    # where each unit's factor is its size expressed in the dimension base.
    # Base for mg/dL-class units: 1 mg/dL. Base for mmol/L-class: 1 mmol/L.
    # Glucose C6H12O6 molar mass 180.156 g/mol:
    #   1 mmol/L = 180.156 mg/L = 18.0156 mg/dL  -> mmol_l factor 18.0156
    #   1 mg/dL  = 1/18.0156 mmol/L              -> mg_dl_glucose factor 1
    "mmol_l": ("concentration_molar_glucose", Decimal("18.0156")),
    "mg_dl_glucose": ("concentration_molar_glucose", Decimal(1)),
    # Creatinine molar mass 113.12 g/mol:
    #   1 mmol/L = 11.312 mg/dL;  1 mg/dL = 1/11.312 mmol/L
    "mmol_l_creatinine": ("concentration_molar_creatinine", Decimal("11.312")),
    "mg_dl_creatinine": ("concentration_molar_creatinine", Decimal(1)),
    # Total bilirubin molar mass 584.66 g/mol:
    #   1 mmol/L = 58.466 mg/dL;  1 mg/dL = 1/58.466 mmol/L
    #   1 umol/L = 0.058466 mg/dL (clinical mg/dL <-> umol/L factor 17.104)
    "mmol_l_bilirubin": ("concentration_molar_bilirubin", Decimal("58.466")),
    "mg_dl_bilirubin": ("concentration_molar_bilirubin", Decimal(1)),
    "umol_l_bilirubin": ("concentration_molar_bilirubin", Decimal("0.058466")),
}


def _decimal(value: str, *, positive: bool = False, nonnegative: bool = False) -> Decimal:
    if not re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,6})?", value):
        raise PublicError("expected a bounded decimal string")
    try:
        result = Decimal(value)
    except InvalidOperation as exc:
        raise PublicError("invalid decimal") from exc
    if not result.is_finite():
        raise PublicError("decimal must be finite")
    if positive and result <= 0:
        raise PublicError("value must be positive")
    if nonnegative and result < 0:
        raise PublicError("value must be nonnegative")
    return result


def _text(value: Decimal) -> str:
    with localcontext() as context:
        context.prec = 50
        normalized = value.normalize(context=context)
        rendered = format(normalized, "f")
        if "." in rendered:
            rendered = rendered.rstrip("0").rstrip(".")
        return rendered or "0"


def _medical(result: dict[str, Any], formula: str, limitations: list[str]) -> dict[str, Any]:
    return {
        **result,
        "formula": formula,
        "limitations": limitations,
        "status": _MEDICAL_NOTICE,
        "qualified_human_review_required": True,
        "patient_specific_evidence_required": True,
    }


def _clean_sequence(value: str) -> str:
    return re.sub(r"\s+", "", value).upper()


def register_science_finance_tools(mcp: Any, metrics: Any) -> None:
    """Register bounded deterministic science and finance computations."""

    def tool(name: str, domain: str) -> Any:
        return register_tool(mcp, metrics, name=name, domain=domain, risk="deterministic_compute")

    @tool("medicine_capabilities", "medicine")
    def medicine_capabilities() -> dict[str, Any]:
        """Report medical calculators and mandatory evidence/review boundaries."""
        return {
            "calculators": [
                "bmi",
                "bsa_mosteller",
                "cockcroft_gault",
                "anion_gap",
                "corrected_calcium",
            ],
            "unit_conversion": True,
            "diagnosis": False,
            "prescribing": False,
            "clinical_decision_authority": False,
            "qualified_human_signoff_required": True,
            "patient_impacting_conclusions_require_evidence_and_uncertainty": True,
        }

    @tool("medicine_unit_convert", "medicine")
    def medicine_unit_convert(
        value: DecimalInput, from_unit: StrictStr, to_unit: StrictStr
    ) -> dict[str, Any]:
        """Convert explicitly supported medical units without ambiguous unit guessing.

        Molar conversions are analyte-specific: bare mmol_l is glucose.
        Use the suffixed units (mmol_l_creatinine, mg_dl_creatinine,
        mmol_l_bilirubin, mg_dl_bilirubin, umol_l_bilirubin) for other
        analytes; mixing analytes across dimensions is rejected.
        """
        source, target = from_unit.lower(), to_unit.lower()
        if source not in _UNIT_TABLE or target not in _UNIT_TABLE:
            raise PublicError(
                "unsupported unit; no implicit molecular-weight conversion is performed"
            )
        amount = _decimal(value)
        if source == "c" and target == "f":
            converted = amount * Decimal(9) / Decimal(5) + Decimal(32)
        elif source == "f" and target == "c":
            converted = (amount - Decimal(32)) * Decimal(5) / Decimal(9)
        else:
            source_dimension, source_factor = _UNIT_TABLE[source]
            target_dimension, target_factor = _UNIT_TABLE[target]
            if source_dimension != target_dimension:
                raise PublicError("units belong to different dimensions")
            converted = amount * source_factor / target_factor
        result: dict[str, Any] = {
            "value": _text(converted),
            "unit": to_unit,
            "exact_decimal": True,
        }
        if source_dimension.startswith("concentration_molar"):
            analyte = {
                "concentration_molar_glucose": "glucose",
                "concentration_molar_creatinine": "creatinine",
                "concentration_molar_bilirubin": "bilirubin",
            }[source_dimension]
            result["analyte"] = analyte
            result["molar_basis"] = (
                "mg_per_mmol equals molar mass in g/mol; "
                "mg/dL = mmol/L * (molar mass / 10)"
            )
        return result

    @tool("medicine_bmi", "medicine")
    def medicine_bmi(weight_kg: DecimalInput, height_m: DecimalInput) -> dict[str, Any]:
        """Calculate body-mass index; interpretation requires clinical context."""
        weight = _decimal(weight_kg, positive=True)
        height = _decimal(height_m, positive=True)
        if height > 3 or weight > 1_000:
            raise PublicError("implausible calculator bounds; verify the supplied units")
        bmi = weight / (height * height)
        return _medical(
            {"bmi_kg_m2": _text(bmi)},
            "weight_kg / height_m^2",
            ["BMI does not directly measure body composition or individual health."],
        )

    @tool("medicine_bsa_mosteller", "medicine")
    def medicine_bsa_mosteller(height_cm: DecimalInput, weight_kg: DecimalInput) -> dict[str, Any]:
        """Calculate body-surface area using the Mosteller equation."""
        height = _decimal(height_cm, positive=True)
        weight = _decimal(weight_kg, positive=True)
        if height > 300 or weight > 1_000:
            raise PublicError("implausible calculator bounds; verify the supplied units")
        with localcontext() as context:
            context.prec = 40
            bsa = (height * weight / Decimal(3600)).sqrt()
        return _medical(
            {"bsa_m2": _text(bsa)},
            "sqrt(height_cm * weight_kg / 3600)",
            ["Dosing decisions require an applicable protocol and qualified review."],
        )

    @tool("medicine_creatinine_clearance", "medicine")
    def medicine_creatinine_clearance(
        age_years: Annotated[int, Field(strict=True, ge=1, le=120)],
        weight_kg: DecimalInput,
        serum_creatinine_mg_dl: DecimalInput,
        female: StrictBool,
    ) -> dict[str, Any]:
        """Calculate Cockcroft-Gault creatinine clearance with explicit non-eGFR semantics."""
        weight = _decimal(weight_kg, positive=True)
        creatinine = _decimal(serum_creatinine_mg_dl, positive=True)
        if weight > 1_000 or creatinine > 100:
            raise PublicError("implausible calculator bounds; verify the supplied units")
        result = Decimal(140 - age_years) * weight / (Decimal(72) * creatinine)
        if female:
            result *= Decimal("0.85")
        return _medical(
            {
                "creatinine_clearance_ml_min": _text(result),
                "sex_factor_applied": "0.85" if female else "none",
            },
            "(140-age)*weight/(72*serum_creatinine), times 0.85 if female",
            [
                "This is Cockcroft-Gault CrCl, not eGFR.",
                "Weight choice, renal function stability, age, body habitus, "
                "and assay context matter.",
            ],
        )

    @tool("medicine_anion_gap", "medicine")
    def medicine_anion_gap(
        sodium_mmol_l: DecimalInput,
        chloride_mmol_l: DecimalInput,
        bicarbonate_mmol_l: DecimalInput,
        potassium_mmol_l: DecimalInput | None = None,
    ) -> dict[str, Any]:
        """Calculate anion gap with or without potassium, keeping conventions explicit."""
        sodium = _decimal(sodium_mmol_l, nonnegative=True)
        chloride = _decimal(chloride_mmol_l, nonnegative=True)
        bicarbonate = _decimal(bicarbonate_mmol_l, nonnegative=True)
        potassium = _decimal(potassium_mmol_l, nonnegative=True) if potassium_mmol_l else Decimal(0)
        gap = sodium - chloride - bicarbonate - potassium
        return _medical(
            {
                "anion_gap_mmol_l": _text(gap),
                "potassium_included": potassium_mmol_l is not None,
            },
            "Na - Cl - HCO3 - K(if supplied)",
            [
                "Reference ranges and albumin correction depend on the laboratory "
                "and clinical context."
            ],
        )

    @tool("medicine_corrected_calcium", "medicine")
    def medicine_corrected_calcium(
        total_calcium_mg_dl: DecimalInput,
        albumin_g_dl: DecimalInput,
    ) -> dict[str, Any]:
        """Calculate conventional albumin-corrected calcium in mg/dL."""
        calcium = _decimal(total_calcium_mg_dl, nonnegative=True)
        albumin = _decimal(albumin_g_dl, nonnegative=True)
        if albumin > 10 or calcium > 30:
            raise PublicError("implausible calculator bounds; verify the supplied units")
        corrected = calcium + Decimal("0.8") * (Decimal(4) - albumin)
        return _medical(
            {"corrected_calcium_mg_dl": _text(corrected)},
            "total_calcium + 0.8 * (4.0 - albumin_g_dL)",
            [
                "Correction can be unreliable in critical illness, renal disease, "
                "and abnormal protein states."
            ],
        )

    @tool("life_dna_validate", "life_sciences")
    def life_dna_validate(sequence: Sequence, allow_ambiguous: StrictBool = True) -> dict[str, Any]:
        """Validate a DNA sequence and report invalid symbols without transforming it."""
        cleaned = _clean_sequence(sequence)
        alphabet = set("ACGTRYSWKMBDHVN" if allow_ambiguous else "ACGT")
        invalid = sorted(set(cleaned) - alphabet)
        return {
            "valid": not invalid,
            "length": len(cleaned),
            "invalid_symbols": invalid,
            "iupac_ambiguous_allowed": allow_ambiguous,
        }

    @tool("life_dna_transform", "life_sciences")
    def life_dna_transform(
        sequence: Sequence,
        operation: Literal["reverse", "complement", "reverse_complement", "rna"],
    ) -> dict[str, Any]:
        """Apply an exact DNA/RNA sequence transformation with IUPAC support."""
        cleaned = _clean_sequence(sequence)
        complement = str.maketrans("ACGTRYSWKMBDHVN", "TGCAYRSWMKVHDBN")
        if operation == "reverse":
            output = cleaned[::-1]
        elif operation == "complement":
            output = cleaned.translate(complement)
        elif operation == "reverse_complement":
            output = cleaned.translate(complement)[::-1]
        else:
            output = cleaned.replace("T", "U")
        invalid = sorted(set(cleaned) - set("ACGTRYSWKMBDHVN"))
        if invalid:
            raise PublicError("sequence contains symbols outside the supported IUPAC DNA alphabet")
        return {"operation": operation, "sequence": output, "length": len(output)}

    @tool("life_dna_translate", "life_sciences")
    def life_dna_translate(
        sequence: Sequence,
        frame: Annotated[int, Field(strict=True, ge=1, le=3)] = 1,
        stop_at_first_stop: StrictBool = False,
    ) -> dict[str, Any]:
        """Translate DNA with the standard genetic code; ambiguous codons become X."""
        cleaned = _clean_sequence(sequence)[frame - 1 :]
        if any(symbol not in "ACGTRYSWKMBDHVN" for symbol in cleaned):
            raise PublicError("sequence contains symbols outside the supported IUPAC DNA alphabet")
        amino_acids = []
        stopped = False
        for offset in range(0, len(cleaned) - 2, 3):
            codon = cleaned[offset : offset + 3]
            amino_acid = _CODONS.get(codon, "X")
            amino_acids.append(amino_acid)
            if amino_acid == "*" and stop_at_first_stop:
                stopped = True
                break
        return {
            "frame": frame,
            "amino_acids": "".join(amino_acids),
            "codons_read": len(amino_acids),
            "stopped_at_first_stop": stopped,
            "untranslated_trailing_bases": len(cleaned) % 3 if not stopped else 0,
            "genetic_code": "standard_nuclear_code_1",
        }

    @tool("life_sequence_stats", "life_sciences")
    def life_sequence_stats(sequence: Sequence) -> dict[str, Any]:
        """Calculate nucleotide counts, GC fraction, ambiguity, and SHA-256 lineage."""
        import hashlib

        cleaned = _clean_sequence(sequence)
        counts = {symbol: cleaned.count(symbol) for symbol in sorted(set(cleaned))}
        canonical = sum(counts.get(symbol, 0) for symbol in "ACGT")
        gc = counts.get("G", 0) + counts.get("C", 0)
        return {
            "length": len(cleaned),
            "counts": counts,
            "gc_fraction_of_acgt": _text(Decimal(gc) / Decimal(canonical)) if canonical else None,
            "ambiguous_symbols": len(cleaned) - canonical,
            "sha256": hashlib.sha256(cleaned.encode("ascii", errors="strict")).hexdigest(),
        }

    @tool("life_fasta_parse", "life_sciences")
    def life_fasta_parse(
        text: Annotated[str, Field(min_length=1, max_length=1_048_576)],
        max_records: Annotated[int, Field(strict=True, ge=1, le=1000)] = 100,
    ) -> dict[str, Any]:
        """Parse bounded FASTA text into identifiers, descriptions, and sequences."""
        records = []
        current = None
        for line in text.splitlines():
            if line.startswith(">"):
                if current is not None:
                    records.append(current)
                if len(records) >= max_records:
                    raise PublicError("FASTA record limit exceeded")
                description = line[1:].strip()
                if not description:
                    raise PublicError("FASTA header has no identifier")
                identifier = description.split()[0]
                current = {
                    "identifier": identifier,
                    "description": description,
                    "sequence_parts": [],
                }
            elif current is None:
                if line.strip():
                    raise PublicError("FASTA sequence data precedes the first header")
            else:
                current["sequence_parts"].append(line.strip())
        if current is not None:
            records.append(current)
        output = []
        identifiers = set()
        for record in records:
            sequence = "".join(record.pop("sequence_parts"))
            if not sequence or record["identifier"] in identifiers:
                raise PublicError("FASTA records require nonempty sequences and unique identifiers")
            identifiers.add(record["identifier"])
            output.append({**record, "sequence": sequence, "length": len(sequence)})
        return {"records": output, "count": len(output)}

    @tool("finance_capabilities", "finance")
    def finance_capabilities() -> dict[str, Any]:
        """Report finance/economics simulation boundaries and absent execution authority."""
        return {
            "time_value_of_money": True,
            "npv_irr_amortization": True,
            "portfolio_statistics": True,
            "historical_risk_statistics": True,
            "economics": [
                "inflation_adjustment",
                "exact_real_growth",
                "midpoint_elasticity",
            ],
            "live_market_data": False,
            "payments": False,
            "live_trading": False,
            "custody": False,
            "status": _FINANCE_NOTICE,
        }

    @tool("finance_compound", "finance")
    def finance_compound(
        principal: DecimalInput,
        rate_per_period: DecimalInput,
        periods: Annotated[int, Field(strict=True, ge=0, le=100000)],
        payment_per_period: DecimalInput = "0",
    ) -> dict[str, Any]:
        """Compound a principal and end-of-period level payments exactly with Decimal."""
        balance = _decimal(principal)
        rate = _decimal(rate_per_period)
        payment = _decimal(payment_per_period)
        if rate <= -1:
            raise PublicError("rate_per_period must exceed -1")
        for _ in range(periods):
            balance = balance * (1 + rate) + payment
        contributions = _decimal(principal) + payment * periods
        return {
            "future_value": _text(balance),
            "total_contributions": _text(contributions),
            "growth": _text(balance - contributions),
            "payment_timing": "end_of_period",
            "status": _FINANCE_NOTICE,
        }

    @tool("finance_npv", "finance")
    def finance_npv(
        rate_per_period: DecimalInput,
        cashflows: Annotated[list[StrictStr], Field(min_length=1, max_length=1200)],
    ) -> dict[str, Any]:
        """Calculate NPV with cashflow[0] at time zero."""
        rate = _decimal(rate_per_period)
        if rate <= -1:
            raise PublicError("rate_per_period must exceed -1")
        flows = [_decimal(value) for value in cashflows]
        value = sum(flow / (1 + rate) ** period for period, flow in enumerate(flows))
        return {
            "npv": _text(value),
            "cashflow_count": len(flows),
            "convention": "cashflow_zero_at_time_zero",
        }

    @tool("finance_irr", "finance")
    def finance_irr(
        cashflows: Annotated[list[StrictStr], Field(min_length=2, max_length=1200)],
        lower_rate: DecimalInput = "-0.999999",
        upper_rate: DecimalInput = "10",
    ) -> dict[str, Any]:
        """Bracket and bisect one IRR; multiple-root projects require separate analysis."""
        flows = [_decimal(value) for value in cashflows]
        low, high = _decimal(lower_rate), _decimal(upper_rate)
        if low <= -1 or high <= low:
            raise PublicError("IRR bracket requires -1 < lower_rate < upper_rate")

        def npv(rate: Decimal) -> Decimal:
            return sum(flow / (1 + rate) ** period for period, flow in enumerate(flows))

        low_value, high_value = npv(low), npv(high)
        expansions = 0
        while low_value * high_value > 0 and expansions < 20:
            high = high * 2 + 1
            high_value = npv(high)
            expansions += 1
        if low_value * high_value > 0:
            return {
                "found": False,
                "reason": "no_sign_changing_bracket_found",
                "multiple_irr_warning": True,
            }
        tolerance = Decimal("1e-24")
        for _ in range(256):
            middle = (low + high) / 2
            middle_value = npv(middle)
            if abs(middle_value) <= tolerance or high - low <= tolerance:
                return {
                    "found": True,
                    "irr_per_period": _text(middle),
                    "npv_residual": _text(middle_value),
                    "bracket_expansions": expansions,
                    "multiple_irr_warning": True,
                    "status": _FINANCE_NOTICE,
                }
            if low_value * middle_value <= 0:
                high, high_value = middle, middle_value
            else:
                low, low_value = middle, middle_value
        raise PublicError("IRR did not converge within 256 iterations")

    @tool("finance_amortize", "finance")
    def finance_amortize(
        principal: DecimalInput,
        annual_rate: DecimalInput,
        payment_count: Annotated[int, Field(strict=True, ge=1, le=1200)],
        extra_payment: DecimalInput = "0",
    ) -> dict[str, Any]:
        """Generate a fixed-payment monthly amortization schedule."""
        balance = _decimal(principal, positive=True)
        annual = _decimal(annual_rate, nonnegative=True)
        extra = _decimal(extra_payment, nonnegative=True)
        monthly = annual / 12
        if monthly == 0:
            payment = balance / payment_count
        else:
            factor = (1 + monthly) ** payment_count
            payment = balance * monthly * factor / (factor - 1)
        payment += extra
        rows = []
        total_interest = Decimal(0)
        for period in range(1, payment_count + 1):
            interest = balance * monthly
            if period < payment_count and payment <= interest:
                raise PublicError("payment does not amortize the principal")
            principal_paid = min(balance, payment - interest)
            balance -= principal_paid
            total_interest += interest
            rows.append(
                {
                    "period": period,
                    "payment": _text(payment if balance else principal_paid + interest),
                    "principal": _text(principal_paid),
                    "interest": _text(interest),
                    "balance": _text(balance),
                }
            )
        return {
            "scheduled_payment": _text(payment),
            "schedule": rows,
            "total_interest": _text(total_interest),
            "ending_balance": _text(balance),
            "frequency": "monthly",
        }

    @tool("finance_returns", "finance")
    def finance_returns(
        prices: Annotated[list[StrictStr], Field(min_length=2, max_length=10000)],
        kind: Literal["simple", "log"] = "simple",
    ) -> dict[str, Any]:
        """Calculate consecutive simple or continuously compounded returns."""
        values = [_decimal(value, positive=True) for value in prices]
        output = []
        for previous, current in pairwise(values):
            if kind == "simple":
                result = current / previous - 1
            else:
                with localcontext() as context:
                    context.prec = 40
                    result = (current / previous).ln()
            output.append(_text(result))
        return {"returns": output, "kind": kind, "count": len(output)}

    @tool("finance_portfolio_stats", "finance")
    def finance_portfolio_stats(
        weights: Annotated[list[StrictStr], Field(min_length=1, max_length=256)],
        expected_returns: Annotated[list[StrictStr], Field(min_length=1, max_length=256)],
        covariance: Annotated[list[list[StrictStr]], Field(min_length=1, max_length=256)],
    ) -> dict[str, Any]:
        """Compute portfolio expected return and variance from supplied estimates."""
        size = len(weights)
        if len(expected_returns) != size or len(covariance) != size:
            raise PublicError("portfolio dimensions differ")
        if any(len(row) != size for row in covariance):
            raise PublicError("covariance matrix must be square")
        weight = [_decimal(value) for value in weights]
        returns = [_decimal(value) for value in expected_returns]
        matrix = [[_decimal(value) for value in row] for row in covariance]
        if sum(weight) != 1:
            raise PublicError("weights must sum exactly to one")
        for row in range(size):
            for column in range(row):
                if matrix[row][column] != matrix[column][row]:
                    raise PublicError("covariance matrix must be symmetric")
        expected = sum(w * r for w, r in zip(weight, returns, strict=False))
        variance = sum(
            weight[row] * matrix[row][column] * weight[column]
            for row in range(size)
            for column in range(size)
        )
        if variance < 0:
            raise PublicError("supplied matrix produces negative portfolio variance")
        with localcontext() as context:
            context.prec = 40
            volatility = variance.sqrt()
        return {
            "expected_return_per_period": _text(expected),
            "variance": _text(variance),
            "volatility_per_period": _text(volatility),
            "covariance_positive_semidefinite_proof": False,
            "inputs_are_estimates_not_live_market_data": True,
        }

    @tool("finance_historical_var", "finance")
    def finance_historical_var(
        returns: Annotated[list[StrictStr], Field(min_length=2, max_length=100000)],
        confidence: DecimalInput = "0.95",
    ) -> dict[str, Any]:
        """Calculate nonparametric historical VaR and tail mean from supplied returns."""
        level = _decimal(confidence)
        if not Decimal("0.5") < level < 1:
            raise PublicError("confidence must be between 0.5 and 1")
        values = sorted(_decimal(value) for value in returns)
        tail_count = max(1, math.ceil((1 - level) * len(values)))
        tail = values[:tail_count]
        quantile = values[tail_count - 1]
        var = max(Decimal(0), -quantile)
        expected_shortfall = max(Decimal(0), -sum(tail) / tail_count)
        return {
            "value_at_risk_return_units": _text(var),
            "expected_shortfall_return_units": _text(expected_shortfall),
            "return_quantile": _text(quantile),
            "tail_observations": tail_count,
            "method": "historical_lower_tail_nearest_observation",
            "not_a_loss_probability_guarantee": True,
        }

    @tool("econ_inflation_adjust", "economics")
    def econ_inflation_adjust(
        amount: DecimalInput, annual_inflation: DecimalInput, years: DecimalInput
    ) -> dict[str, Any]:
        """Convert nominal amount to real purchasing power under constant inflation."""
        value = _decimal(amount)
        inflation = _decimal(annual_inflation)
        duration = _decimal(years, nonnegative=True)
        if inflation <= -1:
            raise PublicError("annual inflation must exceed -1")
        real = value / (1 + inflation) ** duration
        return {"real_amount_base_year": _text(real), "nominal_amount": _text(value)}

    @tool("econ_real_growth", "economics")
    def econ_real_growth(nominal_growth: DecimalInput, inflation: DecimalInput) -> dict[str, Any]:
        """Calculate exact real growth rather than subtracting inflation approximately."""
        nominal, prices = _decimal(nominal_growth), _decimal(inflation)
        if nominal <= -1 or prices <= -1:
            raise PublicError("growth and inflation rates must exceed -1")
        real = (1 + nominal) / (1 + prices) - 1
        return {"exact_real_growth": _text(real), "approximation_used": False}

    @tool("econ_midpoint_elasticity", "economics")
    def econ_midpoint_elasticity(
        price_start: DecimalInput,
        quantity_start: DecimalInput,
        price_end: DecimalInput,
        quantity_end: DecimalInput,
    ) -> dict[str, Any]:
        """Calculate midpoint own-price elasticity of demand."""
        p1, p2 = (
            _decimal(price_start, nonnegative=True),
            _decimal(price_end, nonnegative=True),
        )
        q1, q2 = (
            _decimal(quantity_start, nonnegative=True),
            _decimal(quantity_end, nonnegative=True),
        )
        if p1 == p2 or q1 + q2 == 0:
            raise PublicError("elasticity is undefined for these midpoint values")
        elasticity = ((q2 - q1) / ((q1 + q2) / 2)) / ((p2 - p1) / ((p1 + p2) / 2))
        return {
            "price_elasticity_of_demand": _text(elasticity),
            "method": "midpoint_arc_elasticity",
        }
