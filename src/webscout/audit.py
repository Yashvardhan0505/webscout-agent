"""Append-only audit log: a JSON line for every request the tool makes."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone


class AuditLog:
    def __init__(self, path: str) -> None:
        self.path = path
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)

    def record(self, **fields) -> dict:
        record = {"ts": datetime.now(timezone.utc).isoformat()}
        record.update(fields)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return record
