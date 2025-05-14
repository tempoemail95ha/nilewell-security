"""Check that SIGNIN-01 groups by address across accounts."""
from datetime import timedelta

from nwsec import rules
from nwsec.rules import signin_01 as rule
from tests.helpers import ACCOUNTS, signin, utc


def burst(start, address, count, step, *, account=None, outcome="failure"):
    return [
        signin((utc(start) + timedelta(seconds=step*i)).isoformat(),
               account or ACCOUNTS[i], address, outcome)
        for i in range(count)
    ]


def one_alert(events, address, time):
    alert, = rule.detect(events)
    assert (alert.rule, alert.time, alert.key, alert.count) == ("SIGNIN-01", utc(time), address, 20)


def test_one_address_across_many_accounts():
    one_alert(burst("02:00:00", "203.0.113.50", 30, 16), "203.0.113.50", "02:05:04")


def test_twenty_failures_alert():
    one_alert(burst("03:00:00", "203.0.113.60", 20, 15), "203.0.113.60", "03:04:45")


def test_burst_across_a_clock_boundary():
    one_alert(burst("01:05:30", "203.0.113.61", 20, 26), "203.0.113.61", "01:13:44")


def test_one_alert_per_address_per_hour():
    one_alert(burst("04:00:00", "203.0.113.62", 45, 20), "203.0.113.62", "04:06:20")


def test_many_addresses_on_one_account_is_not_signin_01():
    events = [
        signin((utc("04:00:00") + timedelta(seconds=12*i)).isoformat(),
               "zam.pharm1", f"203.0.113.{101+i}")
        for i in range(25)
    ]
    assert rule.detect(events) == []


def test_constants_and_registry():
    assert (rule.RULE_ID, rule.LOG_KIND, rule.ALERT_KEY) == ("SIGNIN-01", "signin", "source_ip")
    assert rule.TITLE == "Many failed staff sign-ins from one address"
    assert (rule.THRESHOLD, rule.WINDOW_MINUTES, rule.QUIET_MINUTES) == (20, 10, 60)
    if hasattr(rules, "info"):
        assert rules.info("SIGNIN-01").title == rule.TITLE


def test_nineteen_quiet():
    assert rule.detect(burst("04:00:00", "203.0.113.64", 19, 1)) == []


def test_successes_ignored():
    assert rule.detect(burst("04:00:00", "203.0.113.64", 30, 1, outcome="success")) == []


def test_empty():
    assert rule.detect([]) == []


def test_two_addresses_ten_each():
    events = burst("04:00:00", "203.0.113.64", 10, 1)
    events += burst("04:00:10", "203.0.113.65", 20, 1)[10:]
    assert rule.detect(events) == []


def test_twenty_over_eleven_minutes():
    assert rule.detect(burst("04:00:00", "203.0.113.64", 20, 35)) == []


def test_left_edge_excluded():
    events = burst("04:09:42", "203.0.113.64", 20, 1)
    events[0] = signin("04:00:01", ACCOUNTS[0], "203.0.113.64")
    assert rule.detect(events) == []


def test_one_address_one_account():
    alert, = rule.detect(burst("04:00:00", "203.0.113.64", 20, 1, account="zam.pharm1"))
    assert (alert.rule, alert.time, alert.count) == ("SIGNIN-01", utc("04:00:19"), 20)


def test_input_unchanged():
    events = burst("04:00:00", "203.0.113.64", 19, 1)
    original = events.copy()
    rule.detect(events)
    assert events == original


def test_returns_list():
    assert isinstance(rule.detect([]), list)


def test_module_docstring_names_address():
    assert "address" in rule.__doc__
