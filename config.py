import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# Database Paths
SQLITE_DB_PATH = DATA_DIR / "incidents.db"
CHROMADB_DIR = DATA_DIR / "chroma_db"
AUDIT_LOG_PATH = DATA_DIR / "audit_trail.jsonl"

# HMAC Cryptographic Secret Key for Audit Logs
HMAC_SECRET_KEY = os.getenv("AUDIT_HMAC_SECRET", "super-secret-incident-response-audit-key-2026")

# Risk Tiers
class RiskTier:
    LOW = "LOW"        # Auto-executed
    MEDIUM = "MEDIUM"  # Auto-executed with notify
    HIGH = "HIGH"      # Requires explicit human approval

# Default LLM Model
DEFAULT_LLM_MODEL = os.getenv("LLM_MODEL", "gemini-2.5-flash")
