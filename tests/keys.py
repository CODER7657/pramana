"""API keys for tests, made and loaded the way a deployment does it."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from pramana.gateway.clients import ApiClients, key_digest, new_key


def registry(**audiences: str) -> tuple[ApiClients, dict[str, dict[str, str]]]:
    """One client per name, and the header each of them sends."""
    keys = {name: new_key() for name in audiences}
    entries = [
        {"name": n, "audience": a, "key_sha256": [key_digest(keys[n])]}
        for n, a in audiences.items()
    ]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "clients.json"
        path.write_text(json.dumps({"clients": entries}), encoding="utf-8")
        clients = ApiClients.load(path)
    return clients, {n: {"authorization": f"Bearer {k}"} for n, k in keys.items()}
