"""Detect many failed sign-ins on one staff account."""
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from nwsec.logs import SigninEvent


@dataclass(frozen=True)
class Alert:
    """One result from a detection rule."""

    rule: str
    time: datetime
    key: str
    count: int
    note: str = ""

RULE_ID = "SIGNIN-02"
TITLE = "Many failed sign-ins on one staff account"
LOG_KIND = "signin"
ALERT_KEY = "account"
THRESHOLD = 10
WINDOW_MINUTES = 10
QUIET_MINUTES = 60


def detect(events: list[SigninEvent]) -> list[Alert]:
    """Return SIGNIN-02 alerts for sign-in events in time order."""
    times = defaultdict(deque)
    last_alert = {}
    alerts = []
    for event in events:
        if event.outcome != "failure":
            continue
        key = event.account
        recent = times[key]
        edge = event.time - timedelta(minutes=WINDOW_MINUTES)
        while recent and recent[0] <= edge:
            recent.popleft()
        recent.append(event.time)
        if len(recent) >= THRESHOLD and (
            key not in last_alert or event.time >= last_alert[key] + timedelta(minutes=QUIET_MINUTES)
        ):
            alerts.append(Alert(RULE_ID, event.time, key, len(recent)))
            last_alert[key] = event.time
    return alerts
