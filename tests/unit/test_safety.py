"""Unit tests for safety controls."""

from sentinelforge.models import (
    AttackMapping,
    ReviewStatus,
    RiskLevel,
    Scenario,
    SimulationCommand,
)
from sentinelforge.safety import (
    check_command_allowed,
    validate_execution_safety,
)


def test_allowlist_commands():
    assert check_command_allowed("hostname.exe") is True
    assert check_command_allowed("whoami.exe") is True
    assert check_command_allowed("ipconfig.exe") is True
    assert check_command_allowed("C:\\Windows\\System32\\hostname.exe") is True
    # Dangerous or unauthorized commands must be rejected
    assert check_command_allowed("powershell.exe") is False
    assert check_command_allowed("cmd.exe") is False
    assert check_command_allowed("mimikatz.exe") is False
    assert check_command_allowed("vssadmin.exe") is False
    assert check_command_allowed("certutil.exe") is False


def test_safety_validation_unreviewed():
    scenario = Scenario(
        id="SF-TEST-002",
        name="Unreviewed Test",
        description="Test",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="hostname.exe")],
        review_status=ReviewStatus.UNREVIEWED,
        risk_level=RiskLevel.LOW,
    )
    violations = validate_execution_safety(scenario, acknowledge_lab=True)
    assert any("not been reviewed" in v for v in violations)


def test_safety_validation_high_risk():
    scenario = Scenario(
        id="SF-TEST-003",
        name="High Risk Test",
        description="Test",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="hostname.exe")],
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.HIGH,
    )
    violations = validate_execution_safety(scenario, acknowledge_lab=True)
    assert any("risk level is high" in v for v in violations)


def test_safety_validation_missing_lab_acknowledgment():
    scenario = Scenario(
        id="SF-TEST-004",
        name="Safe Test",
        description="Test",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="hostname.exe")],
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )
    violations = validate_execution_safety(scenario, acknowledge_lab=False)
    assert any("acknowledgment required" in v for v in violations)


def test_safety_validation_disallowed_command():
    scenario = Scenario(
        id="SF-TEST-005",
        name="Malicious Command Test",
        description="Test",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="curl.exe", args=["http://evil.com"])],
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )
    violations = validate_execution_safety(scenario, acknowledge_lab=True)
    assert any("not in the safety allowlist" in v for v in violations)


def test_safety_validation_all_pass():
    scenario = Scenario(
        id="SF-TEST-006",
        name="Valid Safe Test",
        description="Test",
        attack_mapping=AttackMapping(
            tactic="Discovery",
            technique_id="T1082",
            technique_name="System Information Discovery",
        ),
        commands=[SimulationCommand(command="hostname.exe")],
        review_status=ReviewStatus.REVIEWED,
        risk_level=RiskLevel.LOW,
    )
    violations = validate_execution_safety(scenario, acknowledge_lab=True)
    assert len(violations) == 0
