"""Read valid events and explain the first malformed line."""
import json

import pytest

from nwsec.logs import (
    LogFormatError,
    branch_code,
    log_kind,
    parse_signin_line,
    read_events,
    read_signin_events,
)
from tests.helpers import signin

RECORD = dict(time="2025-03-01T13:25:08Z", account="abb.asst3",
              source_ip="203.0.113.200", outcome="success")
LINE = json.dumps(RECORD)


def invalid(field, value, reason):
    with pytest.raises(ValueError, match=f"^{reason}$"):
        parse_signin_line(json.dumps(RECORD | {field: value}))


def test_signin_valid():
    assert parse_signin_line(LINE) == signin("2025-03-01T13:25:08Z", "abb.asst3", "203.0.113.200", "success")


def test_signin_non_object():
    for line in ("[]", "not JSON"):
        with pytest.raises(ValueError, match="^not a JSON object$"):
            parse_signin_line(line)


def test_signin_missing():
    record = RECORD.copy()
    del record["time"]
    with pytest.raises(ValueError, match="^missing field: time$"):
        parse_signin_line(json.dumps(record))


def test_signin_extra():
    invalid("name", "Example", "unexpected field: name")


def test_signin_bad_time():
    for value in ("2025-03-01T13:25:08+00:00", "2025-02-30T13:25:08Z", None):
        invalid("time", value, "bad time")


def test_signin_bad_account():
    invalid("account", "abb.asst0", "bad account")


def test_signin_bad_address():
    invalid("source_ip", "not an address", "bad address")


def test_signin_bad_outcome():
    invalid("outcome", "unknown", "bad outcome")


def test_blank_lines(tmp_path):
    path = tmp_path / "staff-signin-example.jsonl"
    path.write_text(f"\n{LINE}\n \n{LINE}\n", encoding="utf-8")
    assert read_events(path) == [parse_signin_line(LINE)] * 2


def test_crlf(tmp_path):
    path = tmp_path / "staff-signin-example.jsonl"
    path.write_bytes((LINE + "\r\n" + LINE + "\r\n").encode("utf-8"))
    assert len(read_signin_events(path)) == 2


def test_physical_line_numbers(tmp_path):
    path = tmp_path / "staff-signin-example.jsonl"
    path.write_text(f"\n{LINE}\n[]\n", encoding="utf-8")
    with pytest.raises(LogFormatError) as caught:
        read_signin_events(path)
    assert caught.value.line_no == 3
    assert str(caught.value) == f"{path}:3: not a JSON object"


def test_first_error(tmp_path):
    path = tmp_path / "staff-signin-example.jsonl"
    path.write_bytes(b"[]\n\xff\n")
    with pytest.raises(LogFormatError, match=":1: not a JSON object"):
        read_signin_events(path)
    path.write_bytes(LINE.encode("utf-8") + b"\r\n\xff\r\n")
    with pytest.raises(LogFormatError, match=":2: invalid UTF-8") as caught:
        read_signin_events(path)
    assert caught.value.line_no == 2


def test_time_order(tmp_path):
    path = tmp_path / "staff-signin-example.jsonl"
    path.write_text(LINE + "\n" + LINE.replace("13:25:08", "13:25:07"), encoding="utf-8")
    with pytest.raises(LogFormatError, match=":2: not in time order"):
        read_signin_events(path)


def test_equal_times(tmp_path):
    path = tmp_path / "staff-signin-example.jsonl"
    path.write_text(f"{LINE}\n{LINE}\n", encoding="utf-8")
    assert len(read_signin_events(path)) == 2


def test_known_kinds():
    assert log_kind("data/logs/staff-signin-example.jsonl") == "signin"


def test_unknown_kind():
    with pytest.raises(ValueError, match=r"^unknown log file: unknown\.log$"):
        log_kind("data/logs/unknown.log")


def test_branch_code():
    assert branch_code("abb.asst3") == "abb"
