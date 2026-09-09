"""Check the per-address shop response rule."""
from datetime import timedelta

from nwsec.rules import web_01 as rule
from tests.helpers import utc, web

ADDRESS = "203.0.113.202"


def batch(count, start="14:02:00", step=1, *, address=ADDRESS, varied=False, status=404):
    return [
        web((utc(start)+timedelta(seconds=i*step)).isoformat(), address,
            f"/p/{10000+i}" if varied else "/img/shop.png", status)
        for i in range(count)
    ]


def test_constants():
    assert (rule.RULE_ID, rule.LOG_KIND, rule.ALERT_KEY) == ("WEB-01", "web", "source_ip")
    assert (rule.THRESHOLD, rule.WINDOW_MINUTES, rule.QUIET_MINUTES) == (30, 5, 60)


def test_threshold():
    alert, = rule.detect(batch(30))
    assert alert.count == 30


def test_one_below():
    assert rule.detect(batch(29)) == []


def test_one_address_many_paths():
    alert, = rule.detect(batch(30, varied=True))
    assert alert.key == ADDRESS


def test_split_addresses():
    assert rule.detect(batch(15) + batch(15, "14:03:00", address="203.0.113.201")) == []


def test_non404_ignored():
    assert rule.detect(batch(40, status=200)) == []


def test_empty():
    assert rule.detect([]) == []


def test_expired():
    assert rule.detect(batch(29) + batch(1, "14:08:00")) == []


def test_left_edge():
    assert rule.detect(batch(1) + batch(29, "14:06:32")) == []


def test_just_inside():
    assert len(rule.detect(batch(1) + batch(29, "14:06:31"))) == 1


def test_hourly_suppression():
    assert len(rule.detect(batch(30) + batch(30, "14:50:00"))) == 1


def test_next_hour():
    alerts = rule.detect(batch(30) + batch(30, "15:02:00"))
    assert [a.time for a in alerts] == [utc("14:02:29"), utc("15:02:29")]


def test_old_app_near_miss():
    events = [
        web((utc("14:02:00")+timedelta(seconds=10*i)).isoformat(), "192.0.2.44",
            "/img/banner-ramadan-2026.png")
        for i in range(29)
    ]
    assert rule.detect(events) == []


def test_alert_fields():
    alert, = rule.detect(batch(30))
    assert (alert.rule, alert.time, alert.key, alert.count, alert.note) == (
        "WEB-01", utc("14:02:29"), ADDRESS, 30, "")
