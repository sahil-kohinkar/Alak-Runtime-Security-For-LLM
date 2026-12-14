# Alak by Kohnex — Proprietary. Copyright (c) 2026 Kohnex. All Rights Reserved.
"""Elephant Memory — persistent threat store with hot-path caching.

Inspired by elephant matriarch memory: never forget an attacker.

PostgreSQL stores every blocked prompt + attacker fingerprint permanently.
Redis caches hot entries for <1ms lookup on the fast path.

Architecture:
  Request → Redis (hot, <1ms) → PostgreSQL (warm, ~5ms) → Run filters (cold)
"""

import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Optional

from app.cache import get_redis


class ElephantMemory:
    def __init__(self):
        self._redis = None
        self._db_session = None
        self._table_ensured = False

    async def _ensure_table(self):
        if self._table_ensured:
            return
        try:
            from app.database import async_session
            from sqlalchemy import text
            await self._ensure_table()

            async with async_session() as db:
                await db.execute(
                    text(
                        "CREATE TABLE IF NOT EXISTS threat_memory ("
                        "  id TEXT PRIMARY KEY,"
                        "  prompt_hash TEXT UNIQUE NOT NULL,"
                        "  threat_score REAL NOT NULL DEFAULT 0.0,"
                        "  reason TEXT DEFAULT '',"
                        "  fingerprint_hash TEXT DEFAULT '',"
                        "  blocked_at TEXT DEFAULT ''"
                        ")"
                    )
                )
                await db.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS idx_threat_memory_hash "
                        "ON threat_memory(prompt_hash)"
                    )
                )
                await db.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS idx_threat_memory_fingerprint "
                        "ON threat_memory(fingerprint_hash)"
                    )
                )
                await db.commit()
            self._table_ensured = True
        except Exception:
            pass

    @property
    async def redis(self):
        if self._redis is None:
            self._redis = await get_redis()
        return self._redis

    def _hash(self, text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()[:24]

    async def check(self, prompt: str, fingerprint: str = "") -> Optional[dict]:
        prompt_hash = self._hash(prompt)
        try:
            r = await self.redis
            if r:
                cached = await r.get(f"elephant:{prompt_hash}")
                if cached:
                    return json.loads(cached)
        except Exception:
            pass

        fprint_hash = self._hash(fingerprint) if fingerprint else ""
        try:
            from app.database import async_session
            from sqlalchemy import text
            await self._ensure_table()

            async with async_session() as db:
                result = await db.execute(
                    text(
                        "SELECT prompt_hash, threat_score, reason, fingerprint_hash, blocked_at "
                        "FROM threat_memory WHERE prompt_hash = :ph OR fingerprint_hash = :fh "
                        "ORDER BY blocked_at DESC LIMIT 1"
                    ),
                    {"ph": prompt_hash, "fh": fprint_hash},
                )
                row = result.fetchone()
                if row:
                    entry = {
                        "prompt_hash": row[0],
                        "threat_score": row[1],
                        "reason": row[2],
                        "fingerprint_hash": row[3],
                        "blocked_at": str(row[4]),
                    }
                    try:
                        r = await self.redis
                        if r:
                            await r.setex(
                                f"elephant:{prompt_hash}",
                                3600,
                                json.dumps(entry),
                            )
                    except Exception:
                        pass
                    return entry
        except Exception:
            pass

        return None

    async def remember(
        self,
        prompt: str,
        threat_score: float,
        reason: str,
        fingerprint: str = "",
    ):
        prompt_hash = self._hash(prompt)
        fingerprint_hash = self._hash(fingerprint) if fingerprint else ""

        entry = {
            "prompt_hash": prompt_hash,
            "threat_score": threat_score,
            "reason": reason,
            "fingerprint_hash": fingerprint_hash,
            "blocked_at": datetime.now(timezone.utc).isoformat(),
        }

        try:
            r = await self.redis
            if r:
                await r.setex(f"elephant:{prompt_hash}", 3600, json.dumps(entry))
        except Exception:
            pass

        try:
            from app.database import async_session
            from sqlalchemy import text
            await self._ensure_table()

            async with async_session() as db:
                await db.execute(
                    text(
                        "INSERT INTO threat_memory (prompt_hash, threat_score, reason, fingerprint_hash, blocked_at) "
                        "VALUES (:ph, :ts, :r, :fh, :ba) "
                        "ON CONFLICT (prompt_hash) DO UPDATE SET "
                        "threat_score = EXCLUDED.threat_score, "
                        "blocked_at = EXCLUDED.blocked_at"
                    ),
                    {
                        "ph": prompt_hash,
                        "ts": threat_score,
                        "r": reason[:500],
                        "fh": fingerprint_hash,
                        "ba": datetime.now(timezone.utc),
                    },
                )
                await db.commit()
        except Exception:
            pass

    async def stats(self) -> dict:
        try:
            from app.database import async_session
            from sqlalchemy import text
            await self._ensure_table()

            async with async_session() as db:
                result = await db.execute(
                    text("SELECT COUNT(*), MAX(blocked_at) FROM threat_memory")
                )
                row = result.fetchone()
                return {
                    "total_remembered": row[0] or 0,
                    "last_blocked_at": str(row[1]) if row[1] else "never",
                }
        except Exception:
            return {"total_remembered": 0, "last_blocked_at": "never"}


_memory: Optional[ElephantMemory] = None


def get_elephant() -> ElephantMemory:
    global _memory
    if _memory is None:
        _memory = ElephantMemory()
    return _memory
