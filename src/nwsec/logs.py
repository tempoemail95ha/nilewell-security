"""Read staff sign-ins from a file."""
import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TypeVar

_FIELDS = ("time", "account", "source_ip", "outcome")
_SIGNIN_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
_ACCOUNT = re.compile(r"^[a-z]{3}\.(pharm|asst)[1-9][0-9]?$")


@dataclass(frozen=True)
class SigninEvent:
    """One result from the staff sign-in log."""

    time: datetime
    account: str
    source_ip: str
    outcome: str


class LogFormatError(ValueError):
    """The first line in a file that could not be read."""

    def __init__(self, path: str | Path, line_no: int, reason: str) -> None:
        self.path = path
        self.line_no = line_no
        self.reason = reason
        super().__init__(f"{path}:{line_no}: {reason}")


def _checked_address(address: object) -> str:
    if not isinstance(address, str):
        raise ValueError("bad address")
    try:
        ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("bad address") from None
    return address


def parse_signin_line(line: str) -> SigninEvent:
    """Read a sign-in line and reject fields outside the log format."""
    try:
        record = json.loads(line)
    except ValueError:
        raise ValueError("not a JSON object") from None
    if not isinstance(record, dict):
        raise ValueError("not a JSON object")
    for field in _FIELDS:
        if field not in record:
            raise ValueError(f"missing field: {field}")
    for field in record:
        if field not in _FIELDS:
            raise ValueError(f"unexpected field: {field}")

    time, account, address, outcome = (record[field] for field in _FIELDS)
    if not isinstance(time, str) or not _SIGNIN_TIME.fullmatch(time):
        raise ValueError("bad time")
    try:
        parsed_time = datetime.fromisoformat(time)
    except ValueError:
        raise ValueError("bad time") from None
    if not isinstance(account, str) or not _ACCOUNT.fullmatch(account):
        raise ValueError("bad account")
    address = _checked_address(address)
    if outcome not in ("success", "failure"):
        raise ValueError("bad outcome")
    return SigninEvent(parsed_time, account, address, outcome)


Event = TypeVar("Event", bound=SigninEvent)


def _read(path: str | Path, parse: Callable[[str], Event]) -> list[Event]:
    events: list[Event] = []
    with Path(path).open("rb") as source:
        # Split the bytes before decoding so a later bad line cannot hide an earlier one.
        lines = (line for chunk in source for line in chunk.splitlines())
        for line_no, raw_line in enumerate(lines, 1):
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError as error:
                raise LogFormatError(path, line_no, "invalid UTF-8") from error
            if not line.strip():
                continue
            try:
                event = parse(line)
            except ValueError as error:
                raise LogFormatError(path, line_no, str(error)) from error
            if events and event.time < events[-1].time:
                raise LogFormatError(path, line_no, "not in time order")
            events.append(event)
    return events


def read_signin_events(path: str | Path) -> list[SigninEvent]:
    """Read staff sign-ins in time order."""
    return _read(path, parse_signin_line)


def log_kind(path: str | Path) -> str:
    """Identify the kind of log by its file name."""
    name = Path(path).name
    if name.startswith("staff-signin-") and name.endswith(".jsonl"):
        return "signin"
    raise ValueError(f"unknown log file: {name}")


def read_events(path: str | Path) -> list[SigninEvent]:
    """Read a supported log file."""
    log_kind(path)
    return read_signin_events(path)


def branch_code(account: str) -> str:
    """Read the branch prefix of an account code."""
    return account.split(".", 1)[0]
