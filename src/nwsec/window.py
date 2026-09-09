"""Count events in a moving time window."""
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol, TypeVar


@dataclass(frozen=True)
class Crossing:
    """The count for a key when a window raises an alert."""

    key: str
    time: datetime
    count: int


class Timed(Protocol):
    """An event with a timestamp."""

    @property
    def time(self) -> datetime:
        """Return the event time."""
        ...


Event = TypeVar("Event", bound=Timed)
Key = TypeVar("Key")


def sliding_counts(
    events: Iterable[Event],
    *,
    key: Callable[[Event], Key],
    minutes: int,
    threshold: int,
    quiet_minutes: int = 60,
) -> list[Crossing]:
    """Count recent events by key and space out crossings for each key."""
    if minutes < 1 or threshold < 1:
        raise ValueError("minutes and threshold must be at least 1")
    window = timedelta(minutes=minutes)
    quiet = timedelta(minutes=quiet_minutes)
    times: dict[Key, deque[datetime]] = defaultdict(deque)
    last: dict[Key, datetime] = {}
    crossings = []
    previous = None
    for event in events:
        time = event.time
        if previous is not None and time < previous:
            raise ValueError("events are not in time order")
        previous = time
        group = key(event)
        recent = times[group]
        while recent and recent[0] <= time - window:
            recent.popleft()
        recent.append(time)
        count = len(recent)
        if count >= threshold and (group not in last or time >= last[group] + quiet):
            crossings.append(Crossing(group, time, count))
            last[group] = time
    return crossings
