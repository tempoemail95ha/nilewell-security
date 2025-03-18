"""Check the per-account failure rule."""
from datetime import timedelta

from nwsec.rules import signin_02 as rule
from tests.helpers import ACCOUNTS, signin, utc

ACCOUNT = "zam.pharm1"
ADDRESS = "203.0.113.63"


def batch(count, start="05:00:00", step=1, *, account=ACCOUNT, varied=False, outcome="failure"):
    return [
        signin((utc(start)+timedelta(seconds=i*step)).isoformat(), account,
               f"203.0.113.{100+i}" if varied else ADDRESS, outcome)
        for i in range(count)
    ]


def test_constants():
    assert (rule.RULE_ID, rule.LOG_KIND, rule.ALERT_KEY) == ("SIGNIN-02", "signin", "account")
    assert (rule.THRESHOLD, rule.WINDOW_MINUTES, rule.QUIET_MINUTES) == (10, 10, 60)


def test_threshold():
    alert, = rule.detect(batch(10))
    assert alert.count == 10


def test_one_below():
    assert rule.detect(batch(9)) == []


def test_one_account_many_addresses():
    alert, = rule.detect(batch(10, varied=True))
    assert alert.key == ACCOUNT


def test_separate_accounts():
    assert rule.detect(batch(5) + batch(5, "05:01:00", account="hel.pharm2")) == []


def test_successes_ignored():
    assert rule.detect(batch(20, outcome="success")) == []


def test_empty():
    assert rule.detect([]) == []


def test_expired():
    assert rule.detect(batch(9) + batch(1, "05:11:00")) == []


def test_left_edge():
    assert rule.detect(batch(1) + batch(9, "05:09:52")) == []


def test_just_inside():
    assert len(rule.detect(batch(1) + batch(9, "05:09:51"))) == 1


def test_hourly_suppression():
    assert len(rule.detect(batch(10) + batch(10, "05:50:00"))) == 1


def test_next_hour():
    alerts = rule.detect(batch(10) + batch(10, "06:00:00"))
    assert [a.time for a in alerts] == [utc("05:00:09"), utc("06:00:09")]


def test_alert_fields():
    alert, = rule.detect(batch(10))
    assert (alert.rule, alert.time, alert.key, alert.count, alert.note) == (
        "SIGNIN-02", utc("05:00:09"), ACCOUNT, 10, "")


def test_forgotten_password():
    events = batch(11, "07:02:10", 30, account="glm.pharm3", varied=True)
    alert, = rule.detect(events)
    assert alert.time == utc("07:06:40")
    spray = [signin("07:02:10", account, ADDRESS) for account in ACCOUNTS[:25]]
    assert rule.detect(spray) == []
