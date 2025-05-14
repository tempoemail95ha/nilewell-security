"""Detect many failed staff sign-ins from one address."""
from collections import defaultdict, deque
from datetime import timedelta

from nwsec.logs import SigninEvent
from nwsec.rules.signin_02 import Alert

RULE_ID = "SIGNIN-01"
TITLE = "Many failed staff sign-ins from one address"
LOG_KIND = "signin"
ALERT_KEY = "source_ip"
THRESHOLD = 20
WINDOW_MINUTES = 10
QUIET_MINUTES = 60


def detect(events: list[SigninEvent]) -> list[Alert]:
    """Return SIGNIN-01 alerts for sign-in events in time order."""
    times = defaultdict(deque)
    last_alert = {}
    alerts = []
    for event in events:
        if event.outcome != "failure":
            continue
        key = event.source_ip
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
