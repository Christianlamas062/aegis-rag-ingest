"""Declarative ingestion policy schema and YAML loader for `aegis-rag-ingest`."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
import yaml

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "ingest_policy.yaml"


class IngestPolicy(BaseModel):
    """Strict Pydantic v2 configuration governing SSRF boundaries, limits, chunking, and HITL."""

    model_config = ConfigDict(extra="forbid")

    allowed_domains: list[str] = Field(default_factory=list)
    blocked_domains: list[str] = Field(
        default_factory=lambda: [
            "localhost",
            "localhost.localdomain",
            "metadata.google.internal",
            "metadata.internal",
            "instance-data",
        ]
    )
    max_redirects: int = Field(default=3, ge=0, le=10)
    max_response_bytes: int = Field(default=2_097_152, ge=128, le=50_000_000)
    connect_timeout_sec: float = Field(default=5.0, gt=0.0, le=60.0)
    read_timeout_sec: float = Field(default=10.0, gt=0.0, le=120.0)
    chunk_size_chars: int = Field(default=1200, ge=64, le=32_000)
    chunk_overlap_chars: int = Field(default=150, ge=0, le=16_000)
    quarantine_risk_threshold: int = Field(default=60, ge=1, le=100)
    semantic_gate_enabled: bool = False
    semantic_gate_timeout_seconds: float = Field(default=3.0, gt=0.0, le=60.0)
    semantic_gate_score_threshold: float | None = Field(default=None, ge=0.0, le=1.0)
    vault_taint_url: str | None = None
    vault_node_id: str = Field(default="node-rag-local", min_length=1, max_length=64)
    fail_closed_on_taint_error: bool = True

    @field_validator("allowed_domains", "blocked_domains", mode="before")
    @classmethod
    def _normalize_domains(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("Domain list must be a list of strings")
        normalized: list[str] = []
        for item in value:
            cleaned = str(item).strip().rstrip(".").lower()
            if cleaned:
                normalized.append(cleaned)
        return normalized

    @model_validator(mode="after")
    def _check_chunk_bounds(self) -> IngestPolicy:
        if self.chunk_overlap_chars >= self.chunk_size_chars:
            raise ValueError("chunk_overlap_chars must be strictly less than chunk_size_chars")
        return self

    def is_domain_allowed(self, hostname: str) -> tuple[bool, str]:
        """Evaluate hostname against blocked_domains first, then strict allowlist if populated."""
        host = hostname.strip().rstrip(".").lower()
        if not host:
            return False, "EMPTY_HOSTNAME"

        for blocked in self.blocked_domains:
            if host == blocked or host.endswith(f".{blocked}"):
                return False, f"BLOCKED_DOMAIN:{blocked}"

        if self.allowed_domains:
            for allowed in self.allowed_domains:
                if host == allowed or host.endswith(f".{allowed}"):
                    return True, f"ALLOWLIST_MATCH:{allowed}"
            return False, f"DOMAIN_NOT_ALLOWLISTED:{host}"

        return True, "PUBLIC_DOMAIN_ALLOWED"


def load_ingest_policy(path: str | Path | None = None) -> IngestPolicy:
    """Load and strictly validate `ingest_policy.yaml` from disk."""
    target = Path(path) if path is not None else DEFAULT_POLICY_PATH
    if not target.is_file():
        raise FileNotFoundError(f"Ingest policy file not found: {target}")
    raw_data = yaml.safe_load(target.read_text(encoding="utf-8"))
    if raw_data is None:
        raw_data = {}
    if not isinstance(raw_data, dict):
        raise ValueError(f"Invalid YAML root mapping in policy file: {target}")
    return IngestPolicy.model_validate(raw_data)
