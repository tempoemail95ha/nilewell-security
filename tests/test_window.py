"""Check sliding counts and the inclusive quiet-period end."""
from operator import attrgetter

import pytest

from nwsec.window import Crossing, sliding_counts
from tests.helpers import signin, utc

ACCOUNT = "hel.pharm2"
ADDRESS = "198.51.100.1"


def run(*times, key=attrgetter("account"), **kwargs):
    events = [signin(time, ACCOUNT, ADDRESS) for time in times]
    return sliding_counts(events, key=key, **({"minutes": 10, "threshold": 2} | kwargs))


def test_at_threshold():
    assert run("01:00:00", "01:00:10") == [Crossing(ACCOUNT, utc("01:00:10"), 2)]


def test_below_threshold():
    assert run("01:00:00") == []


def test_count_above_threshold():
    assert [c.count for c in run("01:00:00", "01:00:01", "01:00:02", quiet_minutes=0)] == [2, 3]


def test_exact_edge():
    assert run("01:00:00", "01:10:00") == []


def test_older_edge():
    assert run("01:00:00", "01:10:01") == []


def test_inside_edge():
    assert len(run("01:00:00", "01:09:59")) == 1


def test_prune_all():
    assert run("01:00:00", "01:00:01", "01:11:00", threshold=3) == []


def test_equal_times():
    assert run("01:00:00", "01:00:00")[0].count == 2


def test_quiet_suppresses():
    assert len(run("01:00:00", "01:00:01", "01:00:02")) == 1


def test_before_quiet_end():
    assert len(run("01:00:00", "01:00:01", "01:59:59", "02:00:00")) == 1


def test_at_quiet_end():
    assert len(run("01:00:00", "01:00:01", "01:59:59", "02:00:01")) == 2


def test_after_quiet_end():
    assert len(run("01:00:00", "01:00:01", "02:00:01", "02:00:02")) == 2


def test_threshold_still_required():
    assert len(run("01:00:00", "01:00:01", "02:00:02")) == 1


def test_separate_keys():
    events = [signin("01:00:00", ACCOUNT, ADDRESS), signin("01:00:01", "nsr.asst1", ADDRESS)]
    assert sliding_counts(events, key=attrgetter("account"), minutes=10, threshold=2) == []


def test_key_callable():
    assert run("01:00:00", "01:00:01", key=attrgetter("source_ip"))[0].key == ADDRESS


def test_bad_minutes():
    with pytest.raises(ValueError):
        run(minutes=0)


def test_bad_threshold():
    with pytest.raises(ValueError):
        run(threshold=0)


def test_unsorted():
    with pytest.raises(ValueError, match="events are not in time order"):
        run("01:00:01", "01:00:00")


def test_empty():
    assert run() == []


def test_crossing_order():
    times = ["01:00:00", "01:00:05", "02:00:00", "02:00:05"]
    assert [c.time for c in run(*times)] == [utc(times[1]), utc(times[3])]
