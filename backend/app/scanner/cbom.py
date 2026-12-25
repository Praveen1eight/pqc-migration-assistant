"""
CycloneDX 1.6 Cryptography Bill of Materials (CBOM) generator.

Generates standard-compliant CycloneDX 1.6 CBOM documents mapping detected
cryptographic findings into `cryptographic-asset` components with code evidence
occurrences and cryptographic asset properties.

Specification compliance:
- bomFormat: CycloneDX
- specVersion: 1.6
- Component type: cryptographic-asset
- Crypto properties: assetType ("algorithm" | "protocol")
- Evidence: occurrences (location, line, symbol, bom-ref)
- Dependencies: application root dependsOn all cryptographic-asset components
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from app.scanner.version import SCANNER_VERSION


# Allowed enums for CycloneDX 1.6 cryptoFunctions in algorithmProperties
# Schema: bom-1.6.schema.json -> cryptoProperties.algorithmProperties.cryptoFunctions
_OPERATION_TO_CRYPTO_FUNCTIONS: dict[str, list[str]] = {
    "keygen": ["keygen"],
    "sign": ["sign"],
    "verify": ["verify"],
    "key-exchange": ["keyderive"],
    "encrypt": ["encrypt"],
    "decrypt": ["decrypt"],
    "hash": ["digest"],
}

# Allowed enums for CycloneDX 1.6 primitive in algorithmProperties
# Schema: bom-1.6.schema.json -> cryptoProperties.algorithmProperties.primitive
# ("drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash",
#  "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown")
def _determine_primitive(operation: str, algorithm: str) -> str | None:
    if operation == "key-load" or algorithm.strip().lower().startswith("unknown"):
        return "unknown"
    algo_upper = algorithm.upper()
    if algo_upper in ("HS256", "HS384", "HS512") or "HMAC" in algo_upper:
        return "mac"
    if operation == "hash":
        return "hash"
    if operation in ("sign", "verify"):
        return "signature"
    if operation == "key-exchange":
        return "key-agree"

    if any(k in algo_upper for k in ("AES", "DES", "3DES", "BLOWFISH", "RC2", "ARIA", "CAMELLIA")):
        return "block-cipher"
    if any(k in algo_upper for k in ("CHACHA", "RC4", "SALSA")):
        return "stream-cipher"
    if any(k in algo_upper for k in ("RSA", "ELGAMAL")):
        return "pke"

    return None


def _get_val(obj: Any, key: str, default: Any = None) -> Any:
    """Safely get an attribute or dictionary key."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def generate_cbom(
    *,
    project_id: str,
    project_name: str,
    scan_id: str,
    scanner_version: str = SCANNER_VERSION,
    findings: list[Any],
) -> dict[str, Any]:
    """
    Build a standard CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON dictionary.

    Args:
        project_id: Unique identifier for the parent project.
        project_name: Human-readable name of the project.
        scan_id: Unique identifier for the scan run.
        scanner_version: Scanner engine version string.
        findings: Iterable of Finding records (ORM models, Pydantic objects, or dicts).

    Returns:
        Dictionary conforming to CycloneDX 1.6 CBOM specification.
    """
    project_bom_ref = f"project-{project_id}"
    components: list[dict[str, Any]] = []

    for f in findings:
        finding_id = str(_get_val(f, "id", uuid4()))
        algorithm = str(_get_val(f, "algorithm", "unknown"))
        operation = str(_get_val(f, "operation", ""))
        file_path = str(_get_val(f, "file_path", ""))
        line_number = int(_get_val(f, "line_number", 1))
        api_or_library = str(_get_val(f, "api_or_library", ""))
        risk_class = str(_get_val(f, "risk_class", ""))
        confidence = str(_get_val(f, "confidence", ""))
        language = str(_get_val(f, "language", ""))
        explanation = str(_get_val(f, "explanation", ""))
        remediation = str(_get_val(f, "remediation", ""))
        parameters = _get_val(f, "parameters", None) or {}

        comp_ref = f"crypto-asset-{finding_id}"
        occ_ref = f"occurrence-{finding_id}"

        # CycloneDX 1.6 occurrence evidence
        occurrence: dict[str, Any] = {
            "bom-ref": occ_ref,
            "location": file_path,
            "line": line_number,
            "symbol": api_or_library,
        }

        # Determine crypto properties based on operation type
        if operation == "tls-config":
            crypto_properties: dict[str, Any] = {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "version": algorithm,
                },
            }
        else:
            algo_properties: dict[str, Any] = {}
            crypto_functions = _OPERATION_TO_CRYPTO_FUNCTIONS.get(operation)
            if crypto_functions:
                algo_properties["cryptoFunctions"] = crypto_functions
            primitive = _determine_primitive(operation, algorithm)
            if primitive:
                algo_properties["primitive"] = primitive

            # Map parameters into official CycloneDX algorithmProperties
            if isinstance(parameters, dict):
                if "curve" in parameters and parameters["curve"]:
                    algo_properties["curve"] = str(parameters["curve"])
                key_size = parameters.get("key_size") or parameters.get("key_size_bits")
                if key_size:
                    algo_properties["parameterSetIdentifier"] = str(key_size)
                if "mode" in parameters and parameters["mode"]:
                    algo_properties["mode"] = str(parameters["mode"]).lower()

            crypto_properties = {
                "assetType": "algorithm",
                "algorithmProperties": algo_properties,
            }

        properties: list[dict[str, str]] = [
            {"name": "pqc:risk_class", "value": risk_class},
            {"name": "pqc:confidence", "value": confidence},
            {"name": "pqc:operation", "value": operation},
            {"name": "pqc:language", "value": language},
        ]
        if remediation:
            properties.append({"name": "pqc:remediation", "value": remediation})
        if explanation:
            properties.append({"name": "pqc:explanation", "value": explanation})

        if isinstance(parameters, dict):
            for param_key, param_val in sorted(parameters.items()):
                properties.append({"name": f"pqc:parameter:{param_key}", "value": str(param_val)})

        component: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": comp_ref,
            "name": algorithm,
            "cryptoProperties": crypto_properties,
            "evidence": {
                "occurrences": [occurrence],
            },
            "properties": properties,
        }
        components.append(component)

    # Root dependencies mapping project to its cryptographic assets
    dependencies = [
        {
            "ref": project_bom_ref,
            "dependsOn": [c["bom-ref"] for c in components],
        }
    ]

    cbom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqc-migration-assistant",
                        "version": scanner_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": project_bom_ref,
                "name": project_name,
            },
            "properties": [
                {"name": "pqc:scan_id", "value": str(scan_id)},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }

    return cbom
