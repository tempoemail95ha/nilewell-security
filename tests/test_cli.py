"""Check command output, errors and exit codes."""
import json

from nwsec import __version__, rules
from nwsec.cli import main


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
    command(capsys, "--version", stdout=f"nwsec {__version__}\n")


def test_rules(capsys):
    expected = "".join(
        f"{rule_id:<11}{rules.status(rule_id):<9}{entry.title}\n"
        for rule_id, entry in rules.RULES.items()
    )
    command(capsys, "rules", stdout=expected)


def test_replay_quiet(capsys, tmp_path):
    path = signin_file(tmp_path)
    command(capsys, "replay", path, "--rule", "SIGNIN-01",
            stdout=f"SIGNIN-01 on {path.name}: 1 events, 0 alerts\n")


def test_replay_forgotten(capsys, tmp_path):
    path = signin_file(tmp_path, rows=[{"account": "zam.pharm1"}] * 11)
    command(capsys, "replay", path, "--rule", "SIGNIN-02",
            stdout=f"SIGNIN-02 on {path.name}: 11 events, 1 alert\n"
                   "2025-08-04T04:00:00Z  SIGNIN-02  zam.pharm1  count=10\n")


def test_top_accounts(capsys, tmp_path):
    path = counts_file(tmp_path)
    command(capsys, "top", path, "--failed", "--by", "account",
            stdout=f"Failed sign-ins in {path.name} by account (top 10)\n"
                   "    2  zam.pharm1\n    1  nsr.asst1\n    1  nsr.asst2\n")


def test_top_addresses(capsys, tmp_path):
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
