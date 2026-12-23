"""Protect registry validation and bearer authentication at the HTTP boundary."""

import hashlib
import json
import re
from pathlib import Path

import pytest

from pramana.gateway import clients
from pramana.gateway.clients import (
    ApiClient,
    ApiClients,
    ClientConfigError,
    key_digest,
    new_key,
)

_KEY = "prm_" + "a" * 43
_OTHER = "prm_" + "b" * 43
_ROTATED = "prm_" + "c" * 43
_ENTRY = {
    "name": "shop",
    "audience": "https://shop.example",
    "key_sha256": [key_digest(_KEY)],
}


def test_key_generation() -> None:
    key = new_key()
    assert re.fullmatch(r"prm_[A-Za-z0-9_-]{43}", key)
    assert key != new_key()
    assert key_digest(key) == hashlib.sha256(key.encode()).hexdigest()


def test_empty_registry() -> None:
    registry = ApiClients()
    assert len(registry) == 0
    assert registry.authenticate(f"Bearer {_KEY}") is None


def test_rotation_and_client_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "clients.json"
    path.write_text(
        json.dumps(
            {
                "clients": [
                    {
                        "name": "a" * 128,
                        "audience": "é" * 512,
                        "key_sha256": [key_digest(_KEY), key_digest(_ROTATED)],
                    },
                    {
                        "name": "other",
                        "audience": "other.example",
                        "key_sha256": [key_digest(_OTHER)],
                    },
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    registry = ApiClients.load(str(path))
    compare = clients.hmac.compare_digest
    compared = []

    def record(left: str, right: str) -> bool:
        compared.append(right)
        return compare(left, right)

    monkeypatch.setattr(clients.hmac, "compare_digest", record)
    assert len(registry) == 2
    for key in (_KEY, _ROTATED, _OTHER, new_key()):
        compared.clear()
        expected = {
            _KEY: ApiClient("a" * 128, "é" * 512),
            _ROTATED: ApiClient("a" * 128, "é" * 512),
            _OTHER: ApiClient("other", "other.example"),
        }
        assert registry.authenticate(f"bEaReR {key}") == expected.get(key)
        assert compared == [key_digest(_KEY), key_digest(_ROTATED), key_digest(_OTHER)]
        assert key_digest(key) not in repr(registry)


def test_invalid_headers(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "clients.json"
    path.write_text(json.dumps({"clients": [_ENTRY]}), encoding="utf-8")
    registry = ApiClients.load(path)
    for header in (
        None,
        "",
        _KEY,
        f"Basic {_KEY}",
        f" Bearer {_KEY}",
        f"Bearer  {_KEY}",
        f"Bearer\t{_KEY}",
        f"Bearer {_KEY} ",
        f"Bearer {_KEY}\n",
        f"Bearer\u00a0{_KEY}",
        f"Bearer {_KEY[:-1]}é",
        "Bearer \ud800",
        f"Bearer {_KEY[:-1]}",
        f"Bearer {_KEY}" + "a" * 100_000,
    ):
        assert registry.authenticate(header) is None
    assert not caplog.records


def test_invalid_registry(tmp_path: Path) -> None:
    path = tmp_path / "clients.json"
    with pytest.raises(ClientConfigError):
        ApiClients.load(path)
    for raw in (
        b"\xff",
        b"{",
        b'{"clients": [], "clients": []}',
        b'{"clients": [{"name": "a", "name": "b"}]}',
    ):
        path.write_bytes(raw)
        with pytest.raises(ClientConfigError):
            ApiClients.load(path)

    for data in (
        [],
        {},
        {"clients": [], "extra": 1},
        {"clients": {}},
        {"clients": []},
        {"clients": [None]},
        {"clients": [{"name": "shop"}]},
        {"clients": [{**_ENTRY, "extra": _KEY}]},
        {"clients": [_ENTRY, {**_ENTRY, "key_sha256": [key_digest(_OTHER)]}]},
        {"clients": [_ENTRY, {**_ENTRY, "name": "other"}]},
        *(
            {"clients": [{**_ENTRY, field: value}]}
            for field, invalid in (
                ("name", (None, "", " \t", "n" * 129)),
                ("audience", (1, "", "\u00a0", "a" * 513)),
                (
                    "key_sha256",
                    (
                        1,
                        [],
                        [None],
                        [_KEY],
                        ["a" * 63],
                        ["a" * 65],
                        ["A" * 64],
                        ["g" * 64],
                        ["a" * 64 + "\n"],
                        [key_digest(_KEY)] * 2,
                    ),
                ),
            )
            for value in invalid
        ),
    ):
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(ClientConfigError) as error:
            ApiClients.load(path)
        assert _KEY not in str(error.value)
        assert key_digest(_KEY) not in str(error.value)
