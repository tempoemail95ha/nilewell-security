"""Detect many missing shop pages from one address."""
from nwsec.alerts import Alert
from nwsec.logs import WebEvent
from nwsec.window import sliding_counts

RULE_ID = "WEB-01"
TITLE = "Many \"page not found\" answers from the shop to one address"
LOG_KIND = "web"
ALERT_KEY = "source_ip"
THRESHOLD = 30
WINDOW_MINUTES = 5
QUIET_MINUTES = 60


def detect(events: list[WebEvent]) -> list[Alert]:
    """Return WEB-01 alerts for shop events in time order."""
    missing = [e for e in events if e.status == 404]
    crossings = sliding_counts(
        missing,
        key=lambda e: e.source_ip,
        minutes=WINDOW_MINUTES,
        threshold=THRESHOLD,
        quiet_minutes=QUIET_MINUTES,
    )
    return [Alert(RULE_ID, c.time, c.key, c.count) for c in crossings]
