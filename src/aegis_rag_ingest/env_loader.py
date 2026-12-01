"""Local credential & path auto-loader for `aegis-rag-ingest` MCP/CLI processes (stdlib-only)."""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
PROJECTS_ROOT = PACKAGE_ROOT.parent
DEFAULT_ENV_PATH = PROJECTS_ROOT / "aegis-control-plane" / ".env"
DEFAULT_VAULT_LEDGER_PATH = PROJECTS_ROOT / "aegis-tenant-vault" / "data" / "tenant_vault_ledger.db"


def load_local_env(dotenv_path: Path | None = None) -> dict[str, str]:
    """Populate missing env vars from `aegis-control-plane/.env` without overwriting existing ones."""
    explicit_env_file = (os.getenv("AEGIS_ENV_FILE") or "").strip()
    if dotenv_path is None and os.getenv("PYTEST_CURRENT_TEST") and not explicit_env_file:
        return {}

    target = dotenv_path or (Path(explicit_env_file) if explicit_env_file else DEFAULT_ENV_PATH)
    if not target.is_file():
        return {}

    loaded: dict[str, str] = {}
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key:
            os.environ.setdefault(key, val)
            loaded[key] = os.environ[key]
    return loaded


def resolve_rag_paths() -> tuple[Path, Path, Path]:
    """Resolve `(policy_path, db_path, vault_ledger_path)` independently of current working dir."""
    policy_raw = (os.getenv("AEGIS_RAG_POLICY_PATH") or "").strip()
    db_raw = (os.getenv("AEGIS_RAG_DB_PATH") or "").strip()
    vault_db_raw = (os.getenv("AEGIS_VAULT_LEDGER_PATH") or "").strip()

    policy_path = Path(policy_raw) if policy_raw else (PACKAGE_ROOT / "config" / "ingest_policy.yaml")
    db_path = Path(db_raw) if db_raw else (PACKAGE_ROOT / "data" / "rag_ingest_ledger.db")
    vault_ledger_path = Path(vault_db_raw) if vault_db_raw else DEFAULT_VAULT_LEDGER_PATH
    return policy_path, db_path, vault_ledger_path
