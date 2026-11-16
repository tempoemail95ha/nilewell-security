"""Check sign-ins that work after failures on different accounts."""
import importlib.util
import json
from datetime import timedelta
from pathlib import Path

import pytest

from nwsec.alerts import Alert
from nwsec.cli import main
from nwsec.logs import read_signin_events
from nwsec.rules import load
from tests.helpers import ACCOUNTS, signin, utc

if importlib.util.find_spec("nwsec.rules.signin_03") is None:
    pytest.skip("SIGNIN-03 is planned (docs/detections/SIGNIN-03.md)", allow_module_level=True)

RULE = load("SIGNIN-03")
ADDRESS = "203.0.113.70"
OTHER = "203.0.113.71"
LOGS = Path("data/logs")
EXPECTED = json.loads(Path("tests/fixtures/sample_logs.json").read_bytes())


def failures(start="01:00:00", *, count=5, repeated=False, address=ADDRESS):
    return [
        signin((utc(start)+timedelta(seconds=i)).isoformat(),
               ACCOUNTS[0 if repeated else i], address)
        for i in range(count)
    ]


def success(time="01:10:00", *, address=ADDRESS, index=5):
    return signin(time, ACCOUNTS[index], address, "success")


def test_five_then_sixth_account():
    event = success()
    assert RULE.detect(failures() + [event]) == [
        Alert("SIGNIN-03", event.time, ADDRESS, 5, f"signed in: {event.account}")]


def test_four_accounts():
    assert RULE.detect(failures(count=4) + [success()]) == []


def test_one_account_six_tries():
    assert RULE.detect(failures(count=6, repeated=True) + [success()]) == []


def test_other_source():
    assert RULE.detect(failures() + [success(address=OTHER)]) == []


def test_success_on_failed_account():
    event = success(index=0)
    alert, = RULE.detect(failures() + [event])
    assert alert.note == f"signed in: {event.account}"


def test_exactly_thirty_minutes():
    assert RULE.detect(failures() + [success("01:30:00")]) == []


def test_twenty_nine_fifty_nine():
    alert, = RULE.detect(failures() + [success("01:29:59")])
    assert alert.count == 5


def test_future_failures():
    assert RULE.detect([success("00:59:59"), *failures()]) == []
    event = success()
    fifth_failure = signin("01:10:00", ACCOUNTS[4], ADDRESS)
    assert RULE.detect([*failures(count=4), event, fifth_failure]) == [
        Alert("SIGNIN-03", event.time, ADDRESS, 5, f"signed in: {event.account}")]


def test_three_successes_one_hour():
    events = failures() + [success(), success("01:11:00"), success("01:12:00")]
    events += failures("01:20:00", address=OTHER) + [success("01:30:00", address=OTHER)]
    assert [(a.time, a.key) for a in RULE.detect(events)] == [
        (utc("01:10:00"), ADDRESS), (utc("01:30:00"), OTHER)]


def test_second_alert_after_hour():
    events = failures() + [success()] + failures("02:00:00") + [success("02:10:00")]
    assert [a.time for a in RULE.detect(events)] == [utc("01:10:00"), utc("02:10:00")]


def test_constants():
    assert (RULE.RULE_ID, RULE.LOG_KIND, RULE.ALERT_KEY) == ("SIGNIN-03", "signin", "source_ip")
    assert RULE.TITLE == "A sign-in that works from an address that failed on many accounts"
    assert (RULE.THRESHOLD, RULE.WINDOW_MINUTES, RULE.QUIET_MINUTES) == (5, 30, 60)


@pytest.mark.parametrize("filename", [name for name in EXPECTED if name.endswith(".jsonl")])
def test_replay(filename):
    alerts = RULE.detect(read_signin_events(LOGS / filename))
    expected = [Alert("SIGNIN-03", utc(time), key, count, note)
                for time, key, count, note in EXPECTED[filename]["alerts"]["SIGNIN-03"]]
    assert alerts == expected


def test_shift_change_command(capsys):
    path = LOGS / "staff-signin-2026-11-01.jsonl"
    assert main(["replay", str(path), "--rule", "SIGNIN-03"]) == 0
    assert capsys.readouterr() == (
        "SIGNIN-03 on staff-signin-2026-11-01.jsonl: 242 events, 1 alert\n"
        "2026-11-01T06:07:20Z  SIGNIN-03  198.51.100.2  count=5  signed in: nsr.asst6\n",
        "",
    )
