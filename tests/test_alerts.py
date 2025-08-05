"""Check the plain-text alert line."""
from dataclasses import FrozenInstanceError

import pytest

from nwsec.alerts import Alert, format_alert
from tests.helpers import utc


def test_empty_note():
    alert = Alert("SIGNIN-01", utc("01:04:05"), "203.0.113.241", 8)
    assert format_alert(alert) == "2025-03-01T01:04:05Z  SIGNIN-01  203.0.113.241  count=8"


def test_with_note():
    alert = Alert("SIGNIN-03", utc("06:07:20"), "198.51.100.2", 5, "signed in: nsr.asst6")
    assert format_alert(alert).endswith("count=5  signed in: nsr.asst6")


def test_utc_padding():
    alert = Alert("SIGNIN-01", utc("2025-01-02T03:04:05Z"), "203.0.113.241", 8)
    assert format_alert(alert).startswith("2025-01-02T03:04:05Z  ")


def test_frozen_fields():
    alert = Alert("SIGNIN-01", utc("01:04:05"), "203.0.113.241", 8)
    with pytest.raises(FrozenInstanceError):
        alert.count = 21
