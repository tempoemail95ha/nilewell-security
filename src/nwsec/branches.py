"""Read the branch roster and expand its account codes."""
import csv
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Branch:
    """A branch with its shared address and staff counts."""

    code: str
    name: str
    city: str
    address: str
    pharmacists: int
    assistants: int


def load_branches(path: str | Path | None = None) -> dict[str, Branch]:
    """Read the branch roster, using this checkout's roster by default."""
    source = Path(path) if path is not None else Path(__file__).resolve().parents[2] / "data" / "branches.csv"
    with source.open(encoding="utf-8", newline="") as stream:
        return {
            row["code"]: Branch(row["code"], row["name"], row["city"], row["address"],
                                int(row["pharmacists"]), int(row["assistants"]))
            for row in csv.DictReader(stream)
        }


def all_accounts(branches: dict[str, Branch]) -> set[str]:
    """List the staff account codes from the roster."""
    return {
        f"{branch.code}.{role}{number}"
        for branch in branches.values()
        for role, count in (("pharm", branch.pharmacists), ("asst", branch.assistants))
        for number in range(1, count + 1)
    }
