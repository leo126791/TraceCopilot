"""Block real network access in every test except those marked @pytest.mark.live.

Unit and integration tests must use fixtures (`responses` for HTTP, FakeLLMClient for models).
A test that silently hits the network is flaky in CI and may leak real addresses to third parties.
"""

import socket

import pytest


@pytest.fixture(autouse=True)
def _block_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker("live"):
        return

    def _blocked(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError(
            "Real network access is blocked in tests. Use fixtures (responses / FakeLLMClient) "
            "or mark the test @pytest.mark.live and run it manually."
        )

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)
