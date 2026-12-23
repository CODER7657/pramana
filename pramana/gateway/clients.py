"""Load client identities and verify bearer keys using stored digests."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

_BEARER = re.compile(r"(?i:Bearer) (prm_[A-Za-z0-9_-]{43})", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}")


class ClientConfigError(Exception):
    """The client registry could not be loaded or validated."""


@dataclass(frozen=True, slots=True)
class ApiClient:
    name: str
    audience: str


def new_key() -> str:
    return "prm_" + secrets.token_urlsafe(32)


def key_digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _client_field(value: object, field: str, limit: int, context: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ClientConfigError(
            f"{context} {field} must be nonblank text (max {limit} characters)"
        )
    return value


def validate_client(
    name: object, audience: object, *, context: str = "Client"
) -> ApiClient:
    return ApiClient(
        _client_field(name, "name", 128, context),
        _client_field(audience, "audience", 512, context),
    )


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ClientConfigError("Clients file contains a duplicate JSON field")
    return fields


class ApiClients:
    def __init__(self) -> None:
        self._by_digest: dict[str, ApiClient] = {}
        self._count = 0

    @classmethod
    def load(cls, path: Path | str) -> ApiClients:
        try:
            data = json.loads(
                Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_fields
            )
        except (OSError, ValueError, RecursionError):
            raise ClientConfigError(
                "Expected a readable UTF-8 JSON file"
            ) from None

        if not isinstance(data, dict) or data.keys() != {"clients"}:
            raise ClientConfigError("Clients file must contain only the clients field")
        entries = data["clients"]
        if not isinstance(entries, list) or not entries:
            raise ClientConfigError("clients must be a nonempty list")

        registry = cls()
        names: set[str] = set()
        for index, entry in enumerate(entries, start=1):
            context = f"Client entry {index}"
            if not isinstance(entry, dict) or entry.keys() != {
                "name",
                "audience",
                "key_sha256",
            }:
                raise ClientConfigError(
                    f"{context} has missing or unknown fields"
                )
            client = validate_client(entry["name"], entry["audience"], context=context)
            if client.name in names:
                raise ClientConfigError(f"{context} repeats a client name")
            names.add(client.name)
            digests = entry["key_sha256"]
            if not isinstance(digests, list) or not digests:
                raise ClientConfigError(f"{context} key_sha256 must be a nonempty list")
            for digest in digests:
                if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
                    raise ClientConfigError(
                        f"{context} key_sha256 needs 64 lowercase hex digits"
                    )
                if digest in registry._by_digest:
                    raise ClientConfigError(f"{context} repeats a key_sha256 digest")
                registry._by_digest[digest] = client

        registry._count = len(names)
        return registry

    def authenticate(self, authorization: str | None) -> ApiClient | None:
        if authorization is None:
            return None
        match = _BEARER.fullmatch(authorization)
        if match is None:
            return None
        digest = key_digest(match[1])
        client = None
        for stored, candidate in self._by_digest.items():
            if hmac.compare_digest(digest, stored):
                client = candidate
        return client

    def __len__(self) -> int:
        return self._count
