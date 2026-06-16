"""Small time-ordered fixtures for the detection rules."""
from datetime import datetime

from nwsec.logs import SigninEvent, WebEvent

ACCOUNTS = tuple(sorted(
    f"{branch}.{role}{i}"
    for branch in ("abb", "agz", "agm", "ahr", "ams", "bas", "dok", "dtn",
                   "fai", "gdc", "glm", "hel", "maa", "moh", "nsr", "smo", "zam")
    for role, count in (("asst", 5), ("pharm", 3))
    for i in range(1, count + 1)
))


def utc(time: str) -> datetime:
    """Read a clock time on 1 March 2025 or a full UTC timestamp."""
    return datetime.fromisoformat(f"2025-03-01T{time}Z" if len(time) == 8 else time)


def signin(time: str, account: str, source_ip: str, outcome: str = "failure") -> SigninEvent:
    """Build a sign-in fixture."""
    return SigninEvent(utc(time), account, source_ip, outcome)



def web(time: str, source_ip: str, path: str, status: int = 404) -> WebEvent:
    """Build a shop response fixture."""
    return WebEvent(utc(time), source_ip, "GET", path, status, 153, "NilewellApp/4.2 (Android)")
