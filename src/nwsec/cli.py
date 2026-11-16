"""Read command arguments and print replay results."""
import argparse
import sys
from collections import Counter
from ipaddress import IPv4Address
from pathlib import Path

from nwsec import __version__, triage
from nwsec.alerts import format_alert
from nwsec.logs import LogFormatError, branch_code, log_kind, read_events, read_signin_events
from nwsec.rules import RULES, PlannedRule, UnknownRule, load, status


class CommandError(ValueError):
    """The requested command cannot run."""


class Parser(argparse.ArgumentParser):
    """Return command errors through main."""

    def error(self, message: str) -> None:
        raise CommandError(message)


def _parser() -> argparse.ArgumentParser:
    parser = Parser(prog="nwsec")
    parser.add_argument("--version", action="store_true")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("rules")
    replay = commands.add_parser("replay")
    replay.add_argument("log")
    replay.add_argument("--rule", required=True)
    summary = commands.add_parser("triage")
    summary.add_argument("log")
    summary.add_argument("--rule", required=True)
    top = commands.add_parser("top")
    top.add_argument("log")
    top.add_argument("--failed", action="store_true")
    top.add_argument("--by", required=True)
    top.add_argument("--limit", type=int, default=10)
    return parser


def _top(path: Path, failed: bool, field: str, limit: int) -> None:
    if log_kind(path) != "signin":
        raise CommandError("top reads signin logs")
    if field not in ("account", "source_ip", "branch"):
        raise CommandError(f"unknown field: {field}")
    if limit < 1:
        raise CommandError("--limit must be at least 1")
    events = read_signin_events(path)
    counts = Counter(
        branch_code(event.account) if field == "branch" else getattr(event, field)
        for event in events if not failed or event.outcome == "failure"
    )
    label = "Failed sign-ins" if failed else "Sign-ins"
    print(f"{label} in {path.name} by {field} (top {limit})")
    sort_value = IPv4Address if field == "source_ip" else str
    for value, count in sorted(counts.items(), key=lambda row: (-row[1], sort_value(row[0])))[:limit]:
        print(f"{count:>5}  {value}")


def _replay(path: Path, rule_id: str, *, summary: bool = False) -> None:
    summarise = getattr(triage, "summarise", None)
    if summary and summarise is None:
        raise CommandError("triage is not available yet")
    rule = load(rule_id)
    if summary and (rule.LOG_KIND != "signin" or rule.ALERT_KEY != "source_ip"):
        raise CommandError("triage covers sign-in rules that alert on an address")
    kind = log_kind(path)
    if kind != rule.LOG_KIND:
        raise CommandError(f"{rule_id} reads {rule.LOG_KIND} logs")
    events = read_events(path)
    alerts = rule.detect(events)
    label = "alert" if len(alerts) == 1 else "alerts"
    print(f"{rule_id} on {path.name}: {len(events)} events, {len(alerts)} {label}")
    for alert in alerts:
        if summary:
            print()
            print(triage.format_summary(summarise(events, alert)))
        else:
            print(format_alert(alert))


def main(argv: list[str] | None = None) -> int:
    """Run one local command and return its exit code."""
    try:
        args = _parser().parse_args(argv)
        if args.version:
            print(f"nwsec {__version__}")
        elif args.command == "rules":
            for rule in RULES.values():
                print(f"{rule.rule_id:<11}{status(rule.rule_id):<9}{rule.title}")
        elif args.command in ("replay", "top", "triage"):
            if args.command == "triage" and not hasattr(triage, "summarise"):
                raise CommandError("triage is not available yet")
            path = Path(args.log)
            if not path.is_file():
                raise CommandError(f"no such file: {args.log}")
            if args.command == "top":
                _top(path, args.failed, args.by, args.limit)
            else:
                _replay(path, args.rule, summary=args.command == "triage")
        else:
            raise CommandError("choose a command")
    except LogFormatError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except (ValueError, UnknownRule, PlannedRule) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0
