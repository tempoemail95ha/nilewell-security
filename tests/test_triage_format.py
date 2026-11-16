"""Check the alert summary as printed for the team."""
from dataclasses import replace

from nwsec.triage import AlertSummary, format_summary
from tests.helpers import utc

SUMMARY = AlertSummary("SIGNIN-01", utc("01:16:30"), "203.0.113.242", 2,
                       utc("01:11:25"), utc("01:16:30"), 2, 2, ())


def test_no_successes():
    assert format_summary(SUMMARY).splitlines() == [
        "SIGNIN-01 alert at 2025-03-01T01:16:30Z for 203.0.113.242",
        "  failed sign-ins: 2, from 2025-03-01T01:11:25Z to 2025-03-01T01:16:30Z",
        "  accounts: 2, at 2 branches",
        "  sign-ins that worked from this address: none",
    ]


def test_one_success():
    one = replace(SUMMARY, successes=((utc("02:30:00"), "nsr.pharm1"),))
    assert format_summary(one).splitlines()[-2:] == [
        "  sign-ins that worked from this address: 1", "    2025-03-01T02:30:00Z  nsr.pharm1"]


def test_six_successes():
    successes = tuple((utc(f"02:30:0{i}"), f"nsr.pharm{i+1}") for i in reversed(range(6)))
    lines = format_summary(replace(SUMMARY, successes=successes)).splitlines()
    assert lines[3] == "  sign-ins that worked from this address: 6"
    assert lines[4:9] == [f"    2025-03-01T02:30:0{i}Z  nsr.pharm{i+1}" for i in range(5)]
    assert lines[-1] == "    and 1 more"


def test_no_failures():
    empty = replace(SUMMARY, failures=0, first_failure=None, last_failure=None)
    assert format_summary(empty).splitlines()[1] == "  failed sign-ins: 0"


def test_one_branch():
    one = replace(SUMMARY, branches=1)
    assert format_summary(one).splitlines()[2] == "  accounts: 2, at 1 branch"


def test_utc_z():
    lines = format_summary(SUMMARY).splitlines()
    assert lines[0].split()[-3].endswith("Z")
    assert "2025-03-01T01:11:25Z" in lines[1]
