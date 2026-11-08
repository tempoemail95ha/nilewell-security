"""Small time-ordered fixtures for the detection rules."""
from datetime import datetime

from nwsec.branches import all_accounts, load_branches
from nwsec.logs import SigninEvent, WebEvent

ACCOUNTS = tuple(sorted(all_accounts(load_branches())))


def utc(time: str) -> datetime:
    """Read a clock time on 1 March 2025 or a full UTC timestamp."""
    return datetime.fromisoformat(f"2025-03-01T{time}Z" if len(time) == 8 else time)


def signin(time: str, account: str, source_ip: str, outcome: str = "failure") -> SigninEvent:
    """Build a sign-in fixture."""
    return SigninEvent(utc(time), account, source_ip, outcome)



def web(time: str, source_ip: str, path: str, status: int = 404) -> WebEvent:
    """Build a shop response fixture."""
    return WebEvent(utc(time), source_ip, "GET", path, status, 153, "NilewellApp/4.2 (Android)")
