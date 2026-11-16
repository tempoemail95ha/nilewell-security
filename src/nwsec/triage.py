"""Summaries of sign-in alerts for the morning review."""
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class AlertSummary:
    """The matching sign-ins and failures for an address."""

    rule: str
    alert_time: datetime
    source_ip: str
    failures: int
    first_failure: datetime | None
    last_failure: datetime | None
    accounts: int
    branches: int
    successes: tuple[tuple[datetime, str], ...]


def _utc(time: datetime) -> str:
    return f"{time:%Y-%m-%dT%H:%M:%SZ}"


def format_summary(summary: AlertSummary) -> str:
    """Format the summary for the morning review."""
    lines = [f"{summary.rule} alert at {_utc(summary.alert_time)} for {summary.source_ip}"]
    failures = f"  failed sign-ins: {summary.failures}"
    if summary.first_failure is not None and summary.last_failure is not None:
        failures += f", from {_utc(summary.first_failure)} to {_utc(summary.last_failure)}"
    lines.append(failures)
    unit = "branch" if summary.branches == 1 else "branches"
    lines.append(f"  accounts: {summary.accounts}, at {summary.branches} {unit}")
    count = len(summary.successes)
    label = "  sign-ins that worked from this address:"
    lines.append(f"{label} {count if count else 'none'}")
    lines.extend(f"    {_utc(time)}  {account}" for time, account in sorted(summary.successes, key=lambda pair: pair[0])[:5])
    if count > 5:
        lines.append(f"    and {count - 5} more")
    return "\n".join(lines)
