"""Check command output, errors and exit codes."""
import json
from pathlib import Path

from nwsec import rules, triage
from nwsec.cli import main

LOGS = Path("data/logs")
QUIET = LOGS / "staff-signin-2026-11-03.jsonl"
FORGOTTEN = LOGS / "staff-signin-2026-11-05.jsonl"
SHOP = LOGS / "shop-web-2026-11-07.log"
LAST_NIGHT = LOGS / "staff-signin-2026-11-22.jsonl"


def command(capsys, *args, stdout="", stderr="", exit_code=0):
    assert main(list(map(str, args))) == exit_code
    streams = capsys.readouterr()
    assert streams.out == stdout
    assert streams.err == stderr


def signin_file(tmp_path, name="staff-signin-test.jsonl", *, rows=None):
    path = tmp_path / name
    base = dict(time="2025-08-04T04:00:00Z", source_ip="198.51.100.4", outcome="failure")
    if rows is None:
        rows = [{"account": "zam.pharm1"}]
    path.write_text("".join(json.dumps(base | row) + "\n" for row in rows), encoding="utf-8")
    return path


def counts_file(tmp_path):
    return signin_file(tmp_path, rows=[
        dict(account="zam.pharm1"), dict(account="zam.pharm1"),
        dict(account="nsr.asst1", source_ip="198.51.100.10"),
        dict(account="nsr.asst2", source_ip="198.51.100.2"),
        dict(account="nsr.asst2", source_ip="198.51.100.2", outcome="success"),
    ])


def test_version(capsys):
    command(capsys, "--version", stdout="nwsec 2.2.0\n")


def test_rules(capsys):
    expected = "".join(
        f"{rule_id:<11}{rules.status(rule_id):<9}{entry.title}\n"
        for rule_id, entry in rules.RULES.items()
    )
    command(capsys, "rules", stdout=expected)


def test_replay_quiet(capsys):
    command(capsys, "replay", QUIET, "--rule", "SIGNIN-01",
            stdout="SIGNIN-01 on staff-signin-2026-11-03.jsonl: 194 events, 0 alerts\n")


def test_replay_forgotten(capsys):
    command(capsys, "replay", FORGOTTEN, "--rule", "SIGNIN-02",
            stdout="SIGNIN-02 on staff-signin-2026-11-05.jsonl: 203 events, 1 alert\n"
                   "2026-11-05T07:06:40Z  SIGNIN-02  glm.pharm3  count=10\n")


def test_top_accounts(capsys):
    command(capsys, "top", LAST_NIGHT, "--failed", "--by", "account",
            stdout="Failed sign-ins in staff-signin-2026-11-22.jsonl by account (top 10)\n"
                   "    2  abb.pharm1\n"
                   "    2  agz.pharm2\n"
                   "    2  ams.asst2\n"
                   "    2  dok.asst2\n"
                   "    2  dok.pharm1\n"
                   "    2  dtn.asst1\n"
                   "    2  dtn.pharm1\n"
                   "    2  fai.asst1\n"
                   "    2  gdc.pharm1\n"
                   "    2  glm.asst3\n")


def test_top_addresses(capsys, tmp_path):
    command(capsys, "top", LAST_NIGHT, "--failed", "--by", "source_ip",
            stdout="Failed sign-ins in staff-signin-2026-11-22.jsonl by source_ip (top 10)\n"
                   "   80  203.0.113.77\n"
                   "    2  198.51.100.2\n"
                   "    1  198.51.100.3\n"
                   "    1  198.51.100.6\n"
                   "    1  198.51.100.19\n"
                   "    1  198.51.100.26\n"
                   "    1  198.51.100.35\n")
    path = counts_file(tmp_path)
    command(capsys, "top", path, "--failed", "--by", "source_ip",
            stdout=f"Failed sign-ins in {path.name} by source_ip (top 10)\n"
                   "    2  198.51.100.4\n    1  198.51.100.2\n    1  198.51.100.10\n")


def test_top_limit(capsys, tmp_path):
    path = counts_file(tmp_path)
    command(capsys, "top", path, "--failed", "--by", "account", "--limit", "1",
            stdout=f"Failed sign-ins in {path.name} by account (top 1)\n    2  zam.pharm1\n")


def test_top_branch_all(capsys, tmp_path):
    path = counts_file(tmp_path)
    command(capsys, "top", path, "--by", "branch",
            stdout=f"Sign-ins in {path.name} by branch (top 10)\n    3  nsr\n    2  zam\n")


def test_unknown_rule(capsys, tmp_path):
    command(capsys, "replay", signin_file(tmp_path), "--rule", "NONE",
            stderr="error: unknown rule: NONE\n", exit_code=2)


def test_planned_rule(capsys, tmp_path, monkeypatch):
    entry = rules.RuleInfo("TEMP", "nwsec.rules.temporary_planned", "Temporary rule")
    monkeypatch.setitem(rules.RULES, "TEMP", entry)
    command(capsys, "replay", signin_file(tmp_path), "--rule", "TEMP",
            stderr="error: TEMP is planned and has no rule yet\n", exit_code=2)


def test_missing_file(capsys, tmp_path):
    path = tmp_path / "staff-signin-missing.jsonl"
    command(capsys, "replay", path, "--rule", "SIGNIN-01",
            stderr=f"error: no such file: {path}\n", exit_code=2)


def test_bad_signin_line(capsys, tmp_path):
    path = tmp_path / "staff-signin-bad.jsonl"
    path.write_text("{}\n", encoding="utf-8")
    command(capsys, "replay", path, "--rule", "SIGNIN-01",
            stderr=f"error: {path}:1: missing field: time\n", exit_code=1)


def test_top_rejects_field(capsys, tmp_path):
    command(capsys, "top", signin_file(tmp_path), "--by", "unknown",
            stderr="error: unknown field: unknown\n", exit_code=2)


def test_unknown_log_filename(capsys, tmp_path):
    path = signin_file(tmp_path, "other.jsonl")
    command(capsys, "replay", path, "--rule", "SIGNIN-01",
            stderr="error: unknown log file: other.jsonl\n", exit_code=2)


def test_bad_web_line(capsys, tmp_path):
    path = tmp_path / "shop-web-bad.log"
    path.write_text("wrong\n", encoding="utf-8")
    command(capsys, "replay", path, "--rule", "WEB-01",
            stderr=f"error: {path}:1: not a web log line\n", exit_code=1)


def test_wrong_log_kind(capsys):
    command(capsys, "replay", SHOP, "--rule", "SIGNIN-01",
            stderr="error: SIGNIN-01 reads signin logs\n", exit_code=2)


def test_top_rejects_web(capsys):
    command(capsys, "top", SHOP, "--by", "source_ip",
            stderr="error: top reads signin logs\n", exit_code=2)


def test_replay_shop(capsys):
    command(capsys, "replay", SHOP, "--rule", "WEB-01",
            stdout="WEB-01 on shop-web-2026-11-07.log: 2400 events, 1 alert\n"
                   "2026-11-07T09:42:27Z  WEB-01  203.0.113.140  count=30\n")


def test_triage_availability(capsys):
    if hasattr(triage, "summarise"):
        command(capsys, "triage", QUIET, "--rule", "SIGNIN-01",
                stdout="SIGNIN-01 on staff-signin-2026-11-03.jsonl: 194 events, 0 alerts\n")
    else:
        command(capsys, "triage", QUIET, "--rule", "SIGNIN-01",
                stderr="error: triage is not available yet\n", exit_code=2)


def test_replay_last_night(capsys):
    command(capsys, "replay", LAST_NIGHT, "--rule", "SIGNIN-01",
            stdout="SIGNIN-01 on staff-signin-2026-11-22.jsonl: 283 events, 1 alert\n"
                   "2026-11-22T01:16:20Z  SIGNIN-01  203.0.113.77  count=20\n")
