"""Keep repository tests offline."""
import socket

import pytest


def pytest_configure(config: pytest.Config) -> None:
    """Deny network calls before collection and restore them after teardown."""
    monkeypatch = pytest.MonkeyPatch()
    config.add_cleanup(monkeypatch.undo)

    def deny(*args: object, **kwargs: object) -> None:
        raise RuntimeError("tests may not use the network")

    for name in ("connect", "connect_ex", "sendto", "sendmsg"):
        if hasattr(socket.socket, name):
            monkeypatch.setattr(socket.socket, name, deny)
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getnameinfo"):
        monkeypatch.setattr(socket, name, deny)
