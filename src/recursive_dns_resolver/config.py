"""Runtime configuration for recursive DNS resolver."""

from __future__ import annotations

import os

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()


class ResolverConfig(BaseModel):
    """UDP listener, recursion depth limit, query timeout, and TTL defaults."""

    listen_host: str = "127.0.0.1"
    listen_port: int = Field(default=5354, ge=0, le=65535)
    timeout_seconds: float = Field(default=2.0, gt=0.0)
    max_depth: int = Field(default=16, ge=2, le=32)
    negative_ttl: int = Field(default=60, ge=1)

    @classmethod
    def from_env(cls) -> ResolverConfig:
        """Load resolver settings from environment variables."""
        return cls(
            listen_host=os.getenv("RDNS_LISTEN_HOST", "127.0.0.1"),
            listen_port=int(os.getenv("RDNS_LISTEN_PORT", "5354")),
            timeout_seconds=float(os.getenv("RDNS_TIMEOUT", "2.0")),
            max_depth=int(os.getenv("RDNS_MAX_DEPTH", "16")),
            negative_ttl=int(os.getenv("RDNS_NEGATIVE_TTL", "60")),
        )
