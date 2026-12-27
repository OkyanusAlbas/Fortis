from core.enrich import enrich
from core.triage import apply_floor


def run(alert, severity, escalate="none"):
    draft = {"severity": severity, "escalate_to": escalate}
    apply_floor(draft, alert, enrich(alert, {}))
    return draft


def test_disabled_logging_is_critical_and_escalated():
    draft = run("CloudTrail StopLogging called by user dev-temp", "Medium")
    assert (draft["severity"], draft["model_severity"]) == ("Critical", "Medium")
    assert draft["escalate_to"] == "L2 analyst"


def test_successful_brute_force_is_at_least_high():
    assert run("25 failed logins, then a successful login", "Medium")["severity"] == "High"


def test_failed_attempts_alone_are_not_raised():
    assert run("25 failed logins, no success", "Medium")["severity"] == "Medium"


def test_rules_never_lower_severity():
    assert run("Slow laptop", "Critical", "SOC lead")["severity"] == "Critical"
