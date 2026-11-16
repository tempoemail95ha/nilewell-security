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
    "SIGNIN-03": (
        "SIGNIN-03 raises one alert when a staff sign-in works from an address that failed on five or more different accounts in the 30 minutes before. The alert names the address and the account that signed in. An address gets at most one alert an hour.",
        "If one of many tries works, someone may be inside a staff account. That cannot wait for the morning review.",
        "Planned (SEC-45)", 5, 30, "address",
    ),
    "WEB-01": (
        "WEB-01 counts \"page not found\" answers from the shop to one address. Thirty or more within any 5 minutes raise one alert for that address. An address gets at most one alert an hour.",
        "Usually a broken link or an old app version, sometimes someone mapping the shop's pages. Either way the shop team should know.",
        "Active", 30, 5, "address",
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


def test_privacy_sentences():
    content = (DOCS / "policies/privacy-in-logs.md").read_text(encoding="utf-8")
    for sentence in (
        "Logs may hold staff account codes, addresses, times, pages asked and answers.",
        "Logs never hold a customer's name, phone number, email address, medicine, prescription or photo.",
        "Shop pages name products by code, never by name, so a log never shows what a customer bought.",
        "Staff sign-in logs are kept for 180 days and shop logs for 30 days.",
        "The logs in `data/` are invented copies for testing. No real person is in them.",
        "Any password, key or token in a sample file is fake and is marked FAKE.",
    ):
        assert sentence in content


def test_glossary():
    text = (DOCS / "handbook/glossary.md").read_text(encoding="utf-8").lower()
    for term in ("alert", "detection rule", "false alarm (noise)", "on call", "password spraying",
                 "replay", "runbook", "sliding window", "soc", "threshold", "triage"):
        assert f"| {term} |" in text
    assert "trying a few passwords on each of many accounts" in text
    assert "security operations centre" in text


def test_contributing():
    text = Path("CONTRIBUTING.md").read_text(encoding="utf-8")
    for required in (
        "fix/", "feat/", "docs/", "under 72 characters", "in brackets", "one change",
        "tests and Ruff", "tests/", ".github/", "data/", "docs/detections/", "conftest.py",
        "pytest setting", "learner_tests/", "test_mine_*.py", "no skip markers", "squash merge",
        "**issue**", "**suggestion**", "**question**", "**nit**", "**praise**",
        "The author answers every comment.",
        "Never add code that attacks, scans or signs in to any system.",
        "No real password, key or token in code, tests, chat or tickets.",
    ):
        assert required.lower() in text.lower()


def test_template_headings():
    text = Path(".github/pull_request_template.md").read_text(encoding="utf-8")
    assert [line for line in text.splitlines() if line.startswith("## ")] == [
        "## What changed", "## Why", "## How I checked it", "## AI tools used", "## Checklist"]
    assert "Ticket:" in text and "None, or which tool and for what" in text


def test_decision_headers():
    expected = (
        ("0001-rules-read-files-only.md", "2025-03-02", "Tarek Nassar"),
        ("0002-shared-window-helper.md", "2026-09-09", "Omar Hegazy and Dina Khalil"),
    )
    for name, date, owner in expected:
        text = (DOCS / "decisions" / name).read_text(encoding="utf-8")
        assert f"Date: {date}\nStatus: Accepted\nDecided by: {owner}\n" in text


def test_runbook_list():
    text = (DOCS / "runbooks/README.md").read_text(encoding="utf-8")
    assert "(on-call.md)" in text and "(web-01.md)" in text
    assert "Sign-in alerts: being written (SEC-44)" in text
