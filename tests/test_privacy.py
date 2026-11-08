"""Check that the sample data contains only its approved fields and files."""
import json
import re
from pathlib import Path
from socket import socket

DATA = Path("data")
LOGS = DATA / "logs"


def signins():
    return [json.loads(line) for path in LOGS.glob("*.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines()]


def log_text():
    return "\n".join(path.read_text(encoding="utf-8") for path in sorted(LOGS.iterdir()))


def test_four_keys():
    assert all(list(event) == ["time", "account", "source_ip", "outcome"] for event in signins())


def test_no_query():
    assert "?" not in log_text()


def test_no_at_sign():
    assert "@" not in log_text()


def test_no_eleven_digits():
    assert not re.search(r"\d{11}", log_text())


def test_account_pattern():
    assert all(re.fullmatch(r"[a-z]{3}\.(pharm|asst)[1-9][0-9]?", event["account"])
               for event in signins())


def test_expected_data_tree():
    fixture = Path("tests/fixtures/sample_logs.json")
    expected = {"branches.csv"} | {f"logs/{name}" for name in json.loads(fixture.read_bytes())}
    assert {path.relative_to(DATA).as_posix() for path in DATA.rglob("*") if path.is_file()} == expected


def collection_connection_error():
    # This call cannot reach the network, even if the guard is missing.
    try:
        socket.connect(None, object())
    except (RuntimeError, TypeError) as error:
        return error
    return None


COLLECTION_CONNECTION_ERROR = collection_connection_error()


def test_log_privacy_guards():
    assert not re.search(r"password|token|key=", log_text(), re.IGNORECASE)
    assert isinstance(COLLECTION_CONNECTION_ERROR, RuntimeError)
    assert str(COLLECTION_CONNECTION_ERROR) == "tests may not use the network"
