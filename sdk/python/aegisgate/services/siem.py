# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2025-2026 AegisGate Security. All rights reserved.
"""SIEM service for the AegisGate Python SDK.

Created 2026-11-30 (P2 fix): services/__init__.py imported a nonexistent
aegisgate.services.siem, breaking 'import aegisgate' entirely. Mirrors the
Go SDK's SIEMService (GET /api/v1/siem/status — the endpoint tier-gated to
Professional+ in P0 batch B1).
"""

from typing import Any, Dict

from aegisgate.connection import SyncConnection, AsyncConnection


class SIEMService:
    """Synchronous SIEM integration service."""

    def __init__(self, connection: SyncConnection):
        self._conn = connection

    def get_status(self) -> Dict[str, Any]:
        """GET /api/v1/siem/status — SIEM integration status."""
        return self._conn.get("/api/v1/siem/status")


class AsyncSIEMService:
    """Asynchronous SIEM integration service."""

    def __init__(self, connection: AsyncConnection):
        self._conn = connection

    async def get_status(self) -> Dict[str, Any]:
        """GET /api/v1/siem/status — SIEM integration status."""
        return await self._conn.get("/api/v1/siem/status")
