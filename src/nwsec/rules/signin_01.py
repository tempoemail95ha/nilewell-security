"""Detect many failed staff sign-ins from one address."""
from nwsec.alerts import Alert
from nwsec.window import sliding_counts

RULE_ID = "SIGNIN-01"
TITLE = "Many failed staff sign-ins from one address"
LOG_KIND = "signin"
ALERT_KEY = "source_ip"
THRESHOLD = 20
WINDOW_MINUTES = 10
QUIET_MINUTES = 60


def detect(events):
    """Return SIGNIN-01 alerts for sign-in events in time order."""
    failures = [e for e in events if e.outcome == "failure"]
    crossings = sliding_counts(
        failures,
        key=lambda e: e.source_ip,
        minutes=WINDOW_MINUTES,
        threshold=THRESHOLD,
        quiet_minutes=QUIET_MINUTES,
    )
    return [Alert(RULE_ID, c.time, c.key, c.count) for c in crossings]
