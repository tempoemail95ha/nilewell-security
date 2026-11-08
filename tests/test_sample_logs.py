"""Replay the sample logs and verify their shared facts."""
import json
from dataclasses import replace
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest

from nwsec.branches import all_accounts, load_branches
from nwsec.logs import branch_code, log_kind, read_events
from nwsec.rules import load
from tests.helpers import utc

LOGS = Path("data/logs")
EXPECTED = json.loads(Path("tests/fixtures/sample_logs.json").read_text(encoding="utf-8"))
REPLAYS = [
    (filename, rule_id)
    for filename, entry in EXPECTED.items()
    for rule_id in entry["alerts"]
    if rule_id != "SIGNIN-03"
]
SHOP_RANGES = tuple(map(IPv4Network, ("192.0.2.0/24", "203.0.113.0/24")))


@pytest.mark.parametrize("filename,rule_id", REPLAYS, ids=["-".join(pair) for pair in REPLAYS])
def test_replay(filename, rule_id):
    events = read_events(LOGS / filename)
    actual = [(a.time, a.key, a.count, a.note) for a in load(rule_id).detect(events)]
    expected = [(utc(t), key, count, note)
                for t, key, count, note in EXPECTED[filename]["alerts"][rule_id]]
    assert actual == expected


@pytest.mark.parametrize("filename", EXPECTED)
def test_counts(filename):
    events = read_events(LOGS / filename)
    entry = EXPECTED[filename]
    assert len(events) == entry["lines"]
    if log_kind(filename) == "signin":
        assert sum(e.outcome == "failure" for e in events) == entry["failures"]
        assert sum(e.outcome == "success" for e in events) == entry["successes"]


def _assert_overnight(events, exception_addresses):
    assert all(
        branch_code(e.account) in ("hel", "nsr", "smo")
        or (e.outcome == "failure" and e.source_ip in exception_addresses)
        for e in events if not 4 <= e.time.hour < 22
    ), "sign-in recorded while its branch was closed"


@pytest.mark.parametrize("filename", EXPECTED)
def test_invariants(filename):
    events = read_events(LOGS / filename)
    assert [e.time for e in events] == sorted(e.time for e in events)
    if log_kind(filename) == "web":
        assert events[0].time == utc("2026-11-07T00:00:00Z")
        assert events[-1].time == utc("2026-11-07T23:59:59Z")
        assert all(any(IPv4Address(e.source_ip) in net for net in SHOP_RANGES) for e in events)
        assert all(e.status in (200, 302, 304, 404) for e in events)
        assert all(e.method == ("POST" if e.path == "/checkout" else "GET") for e in events)
        return

    branches = load_branches()
    accounts = all_accounts(branches)
    date = utc(f"{Path(filename).stem[-10:]}T00:00:00Z")
    assert all(date-timedelta(hours=2) <= e.time < date+timedelta(hours=10) for e in events)
    assert all(e.account in accounts for e in events)
    successes = [e for e in events if e.outcome == "success"]
    assert len({e.account for e in successes}) == len(successes)
    assert all(e.source_ip == branches[branch_code(e.account)].address for e in successes)
    outside = {e.source_ip for e in events if e.source_ip != branches[branch_code(e.account)].address}
    expected_outside = set(EXPECTED[filename]["outside"])
    assert outside == expected_outside
    overnight_exceptions = set(EXPECTED[filename]["overnight_exceptions"])
    _assert_overnight(events, overnight_exceptions)
    if filename == "staff-signin-2026-11-05.jsonl":
        phone, = expected_outside
        original, = (e for e in events if e.account == "zet.asst3" and e.outcome == "failure")
        moved = events.copy()
        moved[events.index(original)] = replace(
            original, time=utc("2026-11-05T02:05:00Z"), source_ip=phone,
        )
        with pytest.raises(AssertionError, match="sign-in recorded while its branch was closed"):
            _assert_overnight(moved, overnight_exceptions)


def test_branches_csv():
    branches = load_branches()
    assert len(branches) == 42 and len(all_accounts(branches)) == 358
    assert [b.address for b in branches.values()] == [f"198.51.100.{i}" for i in range(1, 43)]
    assert (branches["nsr"].pharmacists, branches["nsr"].assistants) == (6, 8)


def test_fixture_covers_files():
    assert {path.name for path in LOGS.iterdir()} == EXPECTED.keys()
