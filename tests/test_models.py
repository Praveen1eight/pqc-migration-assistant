from __future__ import annotations

from datetime import timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.models import (
    Confidence,
    FIPSStandard,
    Finding,
    FindingCreate,
    MigrationPlan,
    Operation,
    Patch,
    PatchStatus,
    Project,
    ProjectCreate,
    ProjectUpdate,
    Recommendation,
    RiskClass,
    Scan,
    ScanStatus,
    SupportedLanguage,
)


def test_risk_class_no_safe_or_secure_labels():
    """Verify that 'safe' or 'secure' are never used as RiskClass enum values or names."""
    for member in RiskClass:
        assert "safe" not in member.name.lower()
        assert "safe" not in member.value.lower()
        assert "secure" not in member.name.lower()
        assert "secure" not in member.value.lower()

    # Exact expected set
    expected = {
        "quantum_vulnerable",
        "classical_weak",
        "quantum_reduced_margin",
        "no_known_quantum_risk",
        "unknown",
    }
    assert {m.value for m in RiskClass} == expected


def test_finding_creation_and_defaults():
    scan_id = uuid4()
    finding = Finding(
        scan_id=scan_id,
        file_path="src/crypto.py",
        line_number=42,
        language="python",
        algorithm="RSA",
        api_or_library="cryptography.hazmat.primitives.asymmetric.rsa",
        operation=Operation.KEYGEN,
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        explanation="RSA key generation is vulnerable to Shor's algorithm.",
        evidence="rsa.generate_private_key(public_exponent=65537, key_size=2048)",
        remediation="Migrate to FIPS 204 ML-DSA or FIPS 203 ML-KEM depending on use case.",
        confidence=Confidence.CONFIRMED,
    )

    assert finding.id is not None
    assert finding.scan_id == scan_id
    assert finding.line_number == 42
    assert finding.risk_class == RiskClass.QUANTUM_VULNERABLE
    assert finding.operation == Operation.KEYGEN
    assert finding.confidence == Confidence.CONFIRMED
    assert finding.created_at is not None
    assert finding.created_at.tzinfo == timezone.utc


def test_operation_key_load_and_table_mapping():
    """Verify Operation.KEY_LOAD enum value, Finding model instantiation, and FindingTable compatibility."""
    from app.db.tables import FindingTable

    assert Operation.KEY_LOAD == "key-load"
    assert "key-load" in [op.value for op in Operation]

    scan_id = uuid4()
    finding = Finding(
        scan_id=scan_id,
        file_path="src/loaders.py",
        line_number=15,
        language="python",
        algorithm="unknown (loaded key)",
        api_or_library="cryptography",
        operation=Operation.KEY_LOAD,
        risk_class=RiskClass.UNKNOWN,
        explanation="The key type (RSA, EC, Ed25519...) depends on the key file; inspect it. The algorithm cannot be determined statically.",
        evidence="k = serialization.load_pem_private_key(data, password=None)",
        remediation="Inspect loaded key file to determine key type.",
        confidence=Confidence.POTENTIAL,
    )
    assert finding.operation == Operation.KEY_LOAD
    assert finding.risk_class == RiskClass.UNKNOWN
    assert finding.confidence == Confidence.POTENTIAL

    # Verify FindingTable mapping
    table_row = FindingTable(
        scan_id=finding.scan_id,
        file_path=finding.file_path,
        line_number=finding.line_number,
        language=finding.language,
        algorithm=finding.algorithm,
        api_or_library=finding.api_or_library,
        operation=finding.operation.value,
        risk_class=finding.risk_class.value,
        explanation=finding.explanation,
        evidence=finding.evidence,
        remediation=finding.remediation,
        confidence=finding.confidence.value,
        parameters=finding.parameters,
    )
    assert table_row.operation == "key-load"
    assert table_row.algorithm == "unknown (loaded key)"
    assert table_row.risk_class == "unknown"


def test_finding_supported_languages():
    expected_languages = {"python", "java", "javascript", "typescript"}
    assert {lang.value for lang in SupportedLanguage} == expected_languages

    # Valid supported language
    finding = Finding(
        scan_id=uuid4(),
        file_path="App.java",
        line_number=10,
        language=SupportedLanguage.JAVA,
        algorithm="RSA",
        api_or_library="java.security.KeyPairGenerator",
        operation=Operation.KEYGEN,
        risk_class=RiskClass.QUANTUM_VULNERABLE,
        explanation="RSA in Java",
        evidence="KeyPairGenerator.getInstance(\"RSA\")",
        remediation="Use ML-DSA or ML-KEM",
    )
    assert finding.language == SupportedLanguage.JAVA

    # Invalid / unsupported language must fail
    with pytest.raises(ValidationError):
        Finding(
            scan_id=uuid4(),
            file_path="main.rs",
            line_number=1,
            language="rust",  # Unsupported
            algorithm="RSA",
            api_or_library="ring",
            operation=Operation.KEYGEN,
            risk_class=RiskClass.QUANTUM_VULNERABLE,
            explanation="Rust RSA",
            evidence="generate()",
            remediation="migrate",
        )


def test_finding_evidence_non_empty():
    with pytest.raises(ValidationError):
        Finding(
            scan_id=uuid4(),
            file_path="src/crypto.py",
            line_number=1,
            language=SupportedLanguage.PYTHON,
            algorithm="RSA",
            api_or_library="cryptography",
            operation=Operation.KEYGEN,
            risk_class=RiskClass.QUANTUM_VULNERABLE,
            explanation="test",
            evidence="",  # Empty evidence must be rejected
            remediation="test",
        )


def test_finding_line_number_validation():
    with pytest.raises(ValidationError):
        Finding(
            scan_id=uuid4(),
            file_path="src/crypto.py",
            line_number=0,  # line_number must be >= 1
            language="python",
            algorithm="RSA",
            api_or_library="hazmat",
            operation=Operation.KEYGEN,
            risk_class=RiskClass.QUANTUM_VULNERABLE,
            explanation="test",
            evidence="test",
            remediation="test",
        )


def test_finding_invalid_risk_class():
    with pytest.raises(ValidationError):
        Finding(
            scan_id=uuid4(),
            file_path="src/crypto.py",
            line_number=1,
            language="python",
            algorithm="AES",
            api_or_library="hazmat",
            operation=Operation.ENCRYPT,
            risk_class="safe",  # Forbidden label
            explanation="test",
            evidence="test",
            remediation="test",
        )


def test_project_model_and_validation():
    create_dto = ProjectCreate(name="Payment Service", description="Core payment gateway")
    project = Project(**create_dto.model_dump())

    assert project.id is not None
    assert project.name == "Payment Service"
    assert project.description == "Core payment gateway"
    assert project.created_at is not None
    assert project.updated_at is not None

    # Empty name should fail validation
    with pytest.raises(ValidationError):
        ProjectCreate(name="")


def test_project_update():
    update_dto = ProjectUpdate(description="Updated description")
    assert update_dto.name is None
    assert update_dto.description == "Updated description"


def test_scan_model():
    project_id = uuid4()
    scan = Scan(
        project_id=project_id,
        source_path="/sandbox/repo",
        scanner_version="0.1.0",
        languages=["python", "typescript"],
    )

    assert scan.id is not None
    assert scan.project_id == project_id
    assert scan.status == ScanStatus.PENDING
    assert scan.languages == ["python", "typescript"]
    assert scan.findings == []
    assert scan.started_at is None
    assert scan.completed_at is None


def test_recommendation_model_and_rule_10():
    finding_id = uuid4()
    rec = Recommendation(
        finding_id=finding_id,
        pqc_algorithm="ML-KEM-768",
        fips_standard=FIPSStandard.ML_KEM,
        rationale="Replaces ECDH key establishment with NIST FIPS 203 post-quantum KEM.",
        hybrid=True,
        hybrid_reason="Required for backward compatibility with legacy clients.",
        library="liboqs-python",
    )

    assert rec.id is not None
    assert rec.finding_id == finding_id
    assert rec.fips_standard == FIPSStandard.ML_KEM
    assert rec.hybrid is True
    # Rule 10: library_verified must default to False unless explicitly confirmed
    assert rec.library_verified is False


def test_patch_model():
    finding_id = uuid4()
    patch = Patch(
        finding_id=finding_id,
        diff="--- old.py\n+++ new.py\n@@ -1,2 +1,2 @@\n-rsa.generate()\n+ml_kem.generate()",
        notes="Draft migration patch",
    )

    assert patch.id is not None
    assert patch.finding_id == finding_id
    assert patch.status == PatchStatus.PENDING
    assert patch.approved_by is None
    assert patch.approved_at is None


def test_migration_plan_aggregation():
    project_id = uuid4()
    finding_id = uuid4()

    rec = Recommendation(
        finding_id=finding_id,
        pqc_algorithm="ML-DSA-65",
        fips_standard=FIPSStandard.ML_DSA,
        rationale="Replaces RSA signing with NIST FIPS 204.",
        library="liboqs",
    )
    patch = Patch(
        finding_id=finding_id,
        diff="--- a\n+++ b",
    )

    plan = MigrationPlan(
        project_id=project_id,
        title="Payment Service PQC Migration",
        recommendations=[rec],
        patches=[patch],
    )

    assert plan.id is not None
    assert plan.project_id == project_id
    assert len(plan.recommendations) == 1
    assert len(plan.patches) == 1
    assert plan.status == "draft"
