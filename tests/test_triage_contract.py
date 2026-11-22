"""Check the summary against the entire sign-in log."""
from pathlib import Path

import pytest

from nwsec import triage
from nwsec.alerts import Alert
from nwsec.cli import main
from nwsec.logs import read_signin_events
from tests.helpers import signin, utc

STARTER_NAMES = frozenset({"AlertSummary", "_utc", "dataclass", "datetime", "format_summary"})
if {name for name in vars(triage) if not name.startswith("__")} == STARTER_NAMES:
    pytest.skip("triage.summarise is not written yet", allow_module_level=True)

ADDRESS = "203.0.113.242"
OTHER = "198.51.100.1"
ALERT = Alert("SIGNIN-01", utc("01:16:30"), ADDRESS, 7)
LOGS = Path("data/logs")


def test_whole_log():
    events = [signin("00:00:00", "nsr.asst1", ADDRESS),
              signin("01:15:00", "hel.pharm2", ADDRESS),
              signin("03:00:00", "hel.pharm2", ADDRESS)]
    summary = triage.summarise(events, ALERT)
    assert (summary.failures, summary.first_failure, summary.last_failure) == (
        3, utc("00:00:00"), utc("03:00:00"))


def test_exclude_other_addresses():
    events = [signin("01:15:00", "hel.pharm2", ADDRESS),
              signin("01:16:00", "maa.pharm1", OTHER)]
    summary = triage.summarise(events, ALERT)
    assert (summary.failures, summary.accounts, summary.branches) == (1, 1, 1)


def test_include_new_success_account():
    events = [signin("01:15:00", "hel.pharm2", ADDRESS),
              signin("01:16:00", "nsr.asst1", ADDRESS, "success")]
    summary = triage.summarise(events, ALERT)
    assert summary.successes == ((utc("01:16:00"), "nsr.asst1"),)
    assert (summary.accounts, summary.branches) == (2, 2)


def test_exclude_own_branch_success():
    events = [signin("01:15:00", "hel.pharm2", ADDRESS),
              signin("07:58:12", "hel.pharm2", OTHER, "success")]
    assert triage.summarise(events, ALERT).successes == ()


def test_success_order():
    events = [signin("01:15:00", "hel.pharm2", ADDRESS),
              signin("01:16:00", "nsr.asst1", ADDRESS, "success"),
              signin("01:17:00", "hel.pharm2", ADDRESS, "success")]
    assert triage.summarise(events, ALERT).successes == (
        (utc("01:16:00"), "nsr.asst1"), (utc("01:17:00"), "hel.pharm2"))


def test_branches_from_codes():
    events = [signin("01:15:00", "hel.pharm2", ADDRESS),
              signin("01:15:30", "hel.asst1", ADDRESS),
              signin("01:16:00", "nsr.asst1", ADDRESS)]
    summary = triage.summarise(events, ALERT)
    assert (summary.accounts, summary.branches) == (3, 2)


def test_alert_identity():
    alert = Alert("SIGNIN-03", utc("02:15:00"), ADDRESS, 5)
    summary = triage.summarise([], alert)
    assert (summary.rule, summary.alert_time, summary.source_ip) == (alert.rule, alert.time, alert.key)


def test_input_unchanged():
    events = [signin("01:15:00", "hel.pharm2", ADDRESS)]
    before = events.copy()
    triage.summarise(events, ALERT)
    assert events == before


def test_summary_type():
    summary = triage.summarise([], ALERT)
    assert isinstance(summary, triage.AlertSummary)
    assert (summary.failures, summary.first_failure, summary.last_failure) == (0, None, None)


def test_refuse_signin_02(capsys):
    assert main(["triage", str(LOGS / "staff-signin-2026-11-03.jsonl"), "--rule", "SIGNIN-02"]) == 2
    assert capsys.readouterr() == ("", "error: triage covers sign-in rules that alert on an address\n")


def test_refuse_web_01(capsys):
    assert main(["triage", str(LOGS / "shop-web-2026-11-07.log"), "--rule", "WEB-01"]) == 2
    assert capsys.readouterr() == ("", "error: triage covers sign-in rules that alert on an address\n")


def test_quiet_header_only(capsys):
    path = LOGS / "staff-signin-2026-11-03.jsonl"
    assert main(["triage", str(path), "--rule", "SIGNIN-01"]) == 0
    assert capsys.readouterr() == (f"SIGNIN-01 on {path.name}: 194 events, 0 alerts\n", "")


def test_last_night_fields():
    path = LOGS / "staff-signin-2026-11-22.jsonl"
    alert = Alert("SIGNIN-01", utc("2026-11-22T01:16:20Z"), "203.0.113.77", 20)
    result = triage.summarise(read_signin_events(path), alert)
    assert result == triage.AlertSummary(
        alert.rule, alert.time, alert.key, 80, utc("2026-11-22T01:12:04Z"),
        utc("2026-11-22T01:29:50Z"), 40, 31, (),
    )


def test_last_night_command(capsys):
    path = LOGS / "staff-signin-2026-11-22.jsonl"
    assert main(["triage", str(path), "--rule", "SIGNIN-01"]) == 0
    assert capsys.readouterr() == (
        "SIGNIN-01 on staff-signin-2026-11-22.jsonl: 283 events, 1 alert\n"
        "\n"
        "SIGNIN-01 alert at 2026-11-22T01:16:20Z for 203.0.113.77\n"
        "  failed sign-ins: 80, from 2026-11-22T01:12:04Z to 2026-11-22T01:29:50Z\n"
        "  accounts: 40, at 31 branches\n"
        "  sign-ins that worked from this address: none\n",
        "",
    )
