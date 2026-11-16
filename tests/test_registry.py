"""Check rule lookup and preserve import errors from real modules."""
import pytest

from nwsec import rules

EXPECTED = {
    "SIGNIN-01": ("nwsec.rules.signin_01", "Many failed staff sign-ins from one address"),
    "SIGNIN-02": ("nwsec.rules.signin_02", "Many failed sign-ins on one staff account"),
    "SIGNIN-03": ("nwsec.rules.signin_03", "A sign-in that works from an address that failed on many accounts"),
    "WEB-01": ("nwsec.rules.web_01", "Many \"page not found\" answers from the shop to one address"),
}


@pytest.mark.parametrize("rule_id", EXPECTED)
def test_entry(rule_id):
    entry = rules.info(rule_id)
    assert entry.rule_id == rule_id
    assert (entry.module, entry.title) == EXPECTED[rule_id]


def test_ordered_statuses():
    assert list(rules.RULES) == list(EXPECTED)
    for rule_id in EXPECTED:
        try:
            rules.load(rule_id)
        except rules.PlannedRule:
            assert rules.status(rule_id) == "planned"
        else:
            assert rules.status(rule_id) == "active"


def test_unknown_rule():
    with pytest.raises(rules.UnknownRule, match="^unknown rule: NONE$"):
        rules.info("NONE")


def test_temporary_planned_rule(monkeypatch):
    entry = rules.RuleInfo("TEMP", "nwsec.rules.temporary_planned", "Temporary rule")
    monkeypatch.setitem(rules.RULES, "TEMP", entry)
    assert rules.status("TEMP") == "planned"
    with pytest.raises(rules.PlannedRule, match="^TEMP is planned and has no rule yet$"):
        rules.load("TEMP")


def test_broken_rule_dependency(tmp_path, monkeypatch):
    module = tmp_path / "broken_rule.py"
    module.write_text("import missing_rule_dependency\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    entry = rules.RuleInfo("BROKEN", "broken_rule", "Broken rule")
    monkeypatch.setitem(rules.RULES, "BROKEN", entry)
    with pytest.raises(ModuleNotFoundError) as caught:
        rules.load("BROKEN")
    assert caught.value.name == "missing_rule_dependency"
