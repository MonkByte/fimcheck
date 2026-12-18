"""
Schema overview
---------------
meta    - key/value store (root path, schema version, created_at)
files   - current baseline snapshot (one row per monitored file)
scans   - one record per fimcheck scan run
events  - append-only hash-chained audit log

Design principles
-----------------
- Paths are stored *relative* to the monitored root so the folder can move.
- The events table is never UPDATEd or DELETEd; only appended.
- WAL mode for better concurrent read performance.
- All queries use parameterised SQL (file names are attacker-controlled).
"""


import os
import sqlite3
from datetime import datetime, timezone

from pyfiles.models import FileRecord

## constants

DB_DIR      = ".files_fimcheck"
DB_FILENAME = "fimcheck_db.db"
SCHEMA_VERSION = "1"

_SCHEMA = """
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    file_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    path      TEXT    NOT NULL UNIQUE,
    filename  TEXT    NOT NULL,
    size      INTEGER NOT NULL,
    hash      TEXT,
    mtime_ns  INTEGER NOT NULL,
    ctime_ns  INTEGER NOT NULL,
    dev       INTEGER NOT NULL,
    inode     INTEGER NOT NULL,
    file_type TEXT    NOT NULL,
    status    TEXT    NOT NULL DEFAULT 'ok',
    last_seen TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT,
    mode          TEXT    NOT NULL,
    files_seen    INTEGER,
    changes_found INTEGER
);

CREATE TABLE IF NOT EXISTS events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER,
    event_type TEXT    NOT NULL,
    confidence INTEGER,
    old_path   TEXT,
    new_path   TEXT,
    old_hash   TEXT,
    new_hash   TEXT,
    timestamp  TEXT    NOT NULL,
    prev_hash  TEXT    NOT NULL,
    entry_hash TEXT    NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE INDEX IF NOT EXISTS idx_files_hash  ON files(hash);
CREATE INDEX IF NOT EXISTS idx_files_inode ON files(dev, inode);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_path ON events(old_path, new_path);
"""


## helpers

def _db_dir(root: str) -> str:
    return os.path.join(root, DB_DIR)


def _db_path(root: str) -> str:
    return os.path.join(_db_dir(root), DB_FILENAME)


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


## connection management

def init_db(root: str) -> sqlite3.Connection:
    # create the .files_fimcheck directory, initialise the schema, and return a connection.
    # safe to call more than once — uses CREATE TABLE IF NOT EXISTS throughout.
    os.makedirs(_db_dir(root), exist_ok=True)
    conn = sqlite3.connect(_db_path(root))
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    # Seed meta table (ignored if keys already exist)
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)",
            ("schema_version", SCHEMA_VERSION),
        )
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)",
            ("root", os.path.abspath(root)),
        )
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)",
            ("created_at", _utcnow()),
        )
    return conn


def open_db(root: str) -> sqlite3.Connection:
    # open an existing FIM database.
    # raises FileNotFoundError if the database has not been initialised yet.
    path = _db_path(root)
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"No FIM database found at '{path}'. Run 'fimcheck init <dir>' first."
        )
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def find_db_root(start: str = ".") -> str | None:
    # walk up the directory tree from *start* looking for a .files_fimcheck/fimcheck_db.db.
    # returns the directory that owns the database, or None if not found.
    # this mirrors how git finds its .git directory(If not then effort was in that way).
    current = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(current, DB_DIR, DB_FILENAME)):
            return current
        parent = os.path.dirname(current)
        if parent == current:  # reached filesystem root
            return None
        current = parent


## snapshot operations (files table)

def save_snapshot(conn: sqlite3.Connection, records: list[FileRecord]) -> None:
    # replace the entire baseline with *records* in a single transaction.
    now = _utcnow()
    with conn:
        conn.execute("DELETE FROM files")
        conn.executemany(
            """
            INSERT INTO files
                (path, filename, size, hash, mtime_ns, ctime_ns, dev, inode,
                 file_type, status, last_seen)
            VALUES
                (:path, :filename, :size, :hash, :mtime_ns, :ctime_ns, :dev,
                 :inode, :file_type, :status, :last_seen)
            """,
            [
                {
                    "path":      r.path,
                    "filename":  r.filename,
                    "size":      r.size,
                    "hash":      r.hash,
                    "mtime_ns":  r.mtime_ns,
                    "ctime_ns":  r.ctime_ns,
                    "dev":       r.dev,
                    "inode":     r.inode,
                    "file_type": r.file_type,
                    "status":    "unreadable" if r.file_type == "unreadable" else "ok",
                    "last_seen": now,
                }
                for r in records
            ],
        )


def load_snapshot(conn: sqlite3.Connection) -> list[FileRecord]:
    # return all rows from the files table as FileRecord objects.
    rows = conn.execute("SELECT * FROM files").fetchall()
    return [
        FileRecord(
            path=row["path"],
            filename=row["filename"],
            size=row["size"],
            mtime_ns=row["mtime_ns"],
            ctime_ns=row["ctime_ns"],
            dev=row["dev"],
            inode=row["inode"],
            file_type=row["file_type"],
            hash=row["hash"],
        )
        for row in rows
    ]


## scan tracking

def start_scan(conn: sqlite3.Connection, mode: str) -> int:
    # insert a scan record and return its scan_id.
    cur = conn.execute(
        "INSERT INTO scans (started_at, mode) VALUES (?, ?)",
        (_utcnow(), mode),
    )
    conn.commit()
    return cur.lastrowid  # type: ignore[return-value]


def finish_scan(
    conn: sqlite3.Connection,
    scan_id:        int,
    files_seen:     int,
    changes_found:  int,
) -> None:
    # marks the scan as finished with its summary stats.
    conn.execute(
        "UPDATE scans SET finished_at=?, files_seen=?, changes_found=? WHERE scan_id=?",
        (_utcnow(), files_seen, changes_found, scan_id),
    )
    conn.commit()


## meta helpers

def get_meta(conn: sqlite3.Connection, key: str) -> str | None:
    # retrieve a value from the meta table, or None if the key is absent.
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None
