"""Runtime configuration loaded from the environment (see .env.example)."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

DATA_DIR = Path(os.getenv("SENTINEL_DATA_DIR", str(BASE_DIR / "data"))).resolve()
DB_PATH = DATA_DIR / "sentinel.db"
AUDIT_LOG_PATH = DATA_DIR / "audit.jsonl"
REPORTS_DIR = DATA_DIR / "reports"
WEB_DIR = BASE_DIR / "web"

HOST = os.getenv("SENTINEL_HOST", "127.0.0.1")
PORT = int(os.getenv("SENTINEL_PORT", "8000"))

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "").strip()
OLLAMA_TIMEOUT = float(os.getenv("OLLAMA_TIMEOUT", "45"))

NVD_ONLINE = os.getenv("SENTINEL_NVD_ONLINE", "false").lower() in {"1", "true", "yes"}
NVD_API_KEY = os.getenv("NVD_API_KEY", "").strip()

DEFAULT_USER_AGENT = os.getenv(
    "SENTINEL_USER_AGENT",
    "SentinelAI/3.0 (authorized security assessment; non-destructive)",
)

MAX_STORED_PAGES = 40


def ensure_dirs() -> None:
    for directory in (DATA_DIR, REPORTS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
