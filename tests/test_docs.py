"""Check the team's detection and policy documents."""
from pathlib import Path

import pytest

from nwsec.rules import PlannedRule, load

DOCS = Path("docs")
PAGES = {
    "SIGNIN-01": (
        "SIGNIN-01 counts failed staff sign-ins by the address they come from, across all accounts. Twenty or more within any 10 minutes raise one alert for that address. An address gets at most one alert an hour.",
        "One address trying a few passwords on each of many accounts stays under SIGNIN-02's count on every account. Counted by address, it stands out.",
        "Active", 20, 10, "address",
    ),
    "SIGNIN-02": (
        "SIGNIN-02 counts failed sign-ins on one staff account, from any addresses. Ten or more within any 10 minutes raise one alert for that account. An account gets at most one alert an hour.",
        "Many tries on one account, from one place or many. Often a pharmacist back from leave; sometimes not.",
        "Active", 10, 10, "account",
    ),
}


def page(rule_id):
    return (DOCS / "detections" / f"{rule_id}.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("rule_id", PAGES)
def test_sentences(rule_id):
    text = page(rule_id)
    assert PAGES[rule_id][0] in text and PAGES[rule_id][1] in text
    assert "## Why" in text and "## When it fires" in text


@pytest.mark.parametrize("rule_id", PAGES)
def test_owner_status(rule_id):
    assert f"Owner: Omar Hegazy. Status: {PAGES[rule_id][2]}." in page(rule_id)


@pytest.mark.parametrize("rule_id", PAGES)
def test_settings(rule_id):
    _, _, _, threshold, minutes, group = PAGES[rule_id]
    quiet = 60
    try:
        module = load(rule_id)
    except PlannedRule:
        assert rule_id == "SIGNIN-03"
    else:
        threshold = module.THRESHOLD
        minutes = module.WINDOW_MINUTES
        quiet = module.QUIET_MINUTES
        group = "account" if module.ALERT_KEY == "account" else "address"
    content = page(rule_id)
    assert f"| Threshold | {threshold} " in content
    assert f"| Window | {minutes} minutes |" in content
    assert quiet == 60 and f"| Limit | 1 alert per {group} per hour |" in content


def test_decision_headers():
    expected = (
        ("0001-rules-read-files-only.md", "2025-03-02", "Tarek Nassar"),
    )
    for name, date, owner in expected:
        text = (DOCS / "decisions" / name).read_text(encoding="utf-8")
        assert f"Date: {date}\nStatus: Accepted\nDecided by: {owner}\n" in text
