"""Detect many failed sign-ins on one staff account."""
from nwsec.alerts import Alert
from nwsec.logs import SigninEvent
from nwsec.window import sliding_counts

RULE_ID = "SIGNIN-02"
TITLE = "Many failed sign-ins on one staff account"
LOG_KIND = "signin"
ALERT_KEY = "account"
THRESHOLD = 10
WINDOW_MINUTES = 10
QUIET_MINUTES = 60


def detect(events: list[SigninEvent]) -> list[Alert]:
    """Return SIGNIN-02 alerts for sign-in events in time order."""
    failures = [e for e in events if e.outcome == "failure"]
    crossings = sliding_counts(
        failures,
        key=lambda e: e.account,
        minutes=WINDOW_MINUTES,
        threshold=THRESHOLD,
        quiet_minutes=QUIET_MINUTES,
    )
    return [Alert(RULE_ID, c.time, c.key, c.count) for c in crossings]
