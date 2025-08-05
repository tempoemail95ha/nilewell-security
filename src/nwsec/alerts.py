"""Alert values and their display format."""
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Alert:
    """One result from a detection rule."""

    rule: str
    time: datetime
    key: str
    count: int
    note: str = ""


def format_alert(alert: Alert) -> str:
    """Format an alert on one line."""
    line = f"{alert.time:%Y-%m-%dT%H:%M:%SZ}  {alert.rule}  {alert.key}  count={alert.count}"
    return f"{line}  {alert.note}" if alert.note else line
