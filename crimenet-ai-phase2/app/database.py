"""SQLite connection management, schema initialization, and health checks."""

from collections.abc import Iterator
from pathlib import Path
import sqlite3
from typing import Any

from app.config import get_settings

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS stations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    city TEXT NOT NULL,
    lat REAL NOT NULL,
    lng REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('citizen', 'investigator', 'authorities')),
    username TEXT UNIQUE,
    mobile TEXT UNIQUE,
    password_hash TEXT,
    name TEXT NOT NULL,
    station_id TEXT REFERENCES stations(id),
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS otp_challenges (
    id TEXT PRIMARY KEY,
    mobile TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    verified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS complaints (
    id TEXT PRIMARY KEY,
    citizen_user_id TEXT REFERENCES users(id),
    mobile_masked TEXT NOT NULL,
    text TEXT NOT NULL,
    city TEXT NOT NULL,
    crime_types_json TEXT NOT NULL,
    primary_type TEXT NOT NULL,
    priority TEXT NOT NULL CHECK (priority IN ('Low', 'Medium', 'High')),
    station_id TEXT NOT NULL REFERENCES stations(id),
    investigator_id TEXT REFERENCES users(id),
    status TEXT NOT NULL CHECK (status IN ('Filed', 'Assigned', 'Investigating', 'Closed')),
    incident_at INTEGER NOT NULL,
    filed_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    complaint_id TEXT NOT NULL REFERENCES complaints(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('Filed', 'Assigned', 'Investigating', 'Closed')),
    note TEXT NOT NULL,
    actor_id TEXT REFERENCES users(id),
    ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    complaint_id TEXT NOT NULL REFERENCES complaints(id) ON DELETE CASCADE,
    original_filename TEXT,
    stored_filename TEXT,
    mime_type TEXT,
    file_type TEXT,
    size_bytes INTEGER,
    sha256_hash TEXT,
    exif_json TEXT,
    note TEXT,
    check_note TEXT,
    verified INTEGER NOT NULL DEFAULT 0,
    verified_at INTEGER,
    uploaded_by TEXT REFERENCES users(id),
    ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    event TEXT NOT NULL,
    from_party TEXT,
    to_party TEXT,
    purpose TEXT,
    actor_id TEXT REFERENCES users(id),
    ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    id TEXT PRIMARY KEY,
    investigator_id TEXT NOT NULL REFERENCES users(id),
    case_id TEXT REFERENCES complaints(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    text TEXT NOT NULL,
    priority TEXT NOT NULL CHECK (priority IN ('Low', 'Medium', 'High')),
    tags_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_tasks (
    id TEXT PRIMARY KEY,
    complaint_id TEXT NOT NULL REFERENCES complaints(id) ON DELETE CASCADE,
    investigator_id TEXT NOT NULL REFERENCES users(id),
    text TEXT NOT NULL,
    done INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    done_at INTEGER
);

CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT REFERENCES complaints(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    label TEXT NOT NULL,
    normalized_key TEXT NOT NULL,
    record_refs_json TEXT NOT NULL,
    degree INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS entity_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT REFERENCES complaints(id) ON DELETE CASCADE,
    source_key TEXT NOT NULL,
    target_key TEXT NOT NULL,
    weight INTEGER NOT NULL DEFAULT 1,
    record_refs_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    complaint_id TEXT REFERENCES complaints(id) ON DELETE CASCADE,
    message TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    target_id TEXT,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS geocode_cache (
    place_key TEXT PRIMARY KEY,
    lat REAL,
    lng REAL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_complaints_citizen ON complaints(citizen_user_id);
CREATE INDEX IF NOT EXISTS idx_complaints_investigator ON complaints(investigator_id);
CREATE INDEX IF NOT EXISTS idx_complaints_station ON complaints(station_id);
CREATE INDEX IF NOT EXISTS idx_status_history_complaint ON status_history(complaint_id);
CREATE INDEX IF NOT EXISTS idx_evidence_complaint ON evidence(complaint_id);
CREATE INDEX IF NOT EXISTS idx_custody_evidence ON evidence_custody(evidence_id);
CREATE INDEX IF NOT EXISTS idx_notes_investigator ON investigation_notes(investigator_id);
CREATE INDEX IF NOT EXISTS idx_tasks_complaint ON investigation_tasks(complaint_id);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id);
"""

SEED_STATIONS: tuple[tuple[str, str, str, float, float], ...] = (
    ("ST-MUM-01", "Mumbai Central Police Station", "Mumbai", 19.0760, 72.8777),
    ("ST-PUN-01", "Pune City Police Station", "Pune", 18.5204, 73.8567),
    ("ST-DEL-01", "Delhi Central Police Station", "Delhi", 28.6139, 77.2090),
    ("ST-BLR-01", "Bengaluru City Police Station", "Bengaluru", 12.9716, 77.5946),
    ("ST-CHE-01", "Chennai City Police Station", "Chennai", 13.0827, 80.2707),
    ("ST-HYD-01", "Hyderabad City Police Station", "Hyderabad", 17.3850, 78.4867),
    ("ST-NAS-01", "Nashik Police Station", "Nashik", 19.9975, 73.7898),
    ("ST-VIZ-01", "Visakhapatnam Police Station", "Visakhapatnam", 17.6868, 83.2185),
    ("ST-GEN-01", "Central Complaint Cell", "Unspecified", 21.0000, 79.0000),
)


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys and WAL enabled."""
    target = db_path or get_settings().resolved_db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def get_db() -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection per request and close it afterward."""
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> list[str]:
    """Create database tables, indexes, and idempotent station seed data."""
    settings = get_settings()
    settings.resolved_upload_dir().mkdir(parents=True, exist_ok=True)
    conn = get_connection(db_path)
    try:
        with conn:
            conn.executescript(SCHEMA_SQL)
            conn.executemany(
                "INSERT OR IGNORE INTO stations (id, name, city, lat, lng) VALUES (?, ?, ?, ?, ?)",
                SEED_STATIONS,
            )
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        return [row["name"] for row in rows]
    finally:
        conn.close()


def check_db_health(db_path: Path | None = None) -> dict[str, Any]:
    """Verify SQLite connectivity and return diagnostic metadata."""
    target = db_path or get_settings().resolved_db_path()
    conn = get_connection(target)
    try:
        conn.execute("SELECT 1").fetchone()
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        table_count = conn.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchone()[0]
        station_count = conn.execute("SELECT COUNT(*) FROM stations").fetchone()[0]
        return {
            "status": "ok",
            "engine": "sqlite",
            "db_path": str(target),
            "journal_mode": journal_mode,
            "table_count": table_count,
            "station_count": station_count,
        }
    finally:
        conn.close()
