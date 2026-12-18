# Every event appended to the events table includes:
#   prev_hash   - the entry_hash of the immediately preceding row
#                 (or GENESIS_HASH for the first row)
#   entry_hash  - SHA-256 of a canonical JSON serialisation of this row's
#                 fields combined with prev_hash

# Editing, deleting, inserting or reordering any row breaks the chain.
# verify_chain() detects the first broken link and reports its seq number.

import hashlib
import json
import sqlite3
from datetime import datetime, timezone

from pyfiles.models import Change

GENESIS_HASH = "0" * 64  # fixed starting point for the chain


## internal helpers

def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(
    event_type: str,
    scan_id: int | None,
    confidence: int | None,
    old_path: str | None,
    new_path: str | None,
    old_hash: str | None,
    new_hash: str | None,
    timestamp: str,
    prev_hash: str,
) -> bytes:
    # produce a canonical, deterministic byte representation for hashing.
    # sort_keys=True and no extra whitespace ensure identical output across the platforms
    doc = {
        "confidence": confidence,
        "event_type": event_type,
        "new_hash":   new_hash,
        "new_path":   new_path,
        "old_hash":   old_hash,
        "old_path":   old_path,
        "prev_hash":  prev_hash,
        "scan_id":    scan_id,
        "timestamp":  timestamp,
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _compute_entry_hash(
    prev_hash: str,
    event_type: str,
    scan_id: int | None,
    confidence: int | None,
    old_path: str | None,
    new_path: str | None,
    old_hash: str | None,
    new_hash: str | None,
    timestamp: str,
) -> str:
    data = _canonical(
        event_type, scan_id, confidence,
        old_path, new_path, old_hash, new_hash,
        timestamp, prev_hash,
    )
    return hashlib.sha256(data).hexdigest()


def _get_tail_hash(conn: sqlite3.Connection) -> str:
    # Return the entry_hash of the last row, or GENESIS_HASH if the log is empty.
    row = conn.execute(
        "SELECT entry_hash FROM events ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    return row["entry_hash"] if row else GENESIS_HASH


## public API

def append_event(conn: sqlite3.Connection,change: Change,scan_id: int | None = None,) -> None:

    # Append a single Change to the hash-chained audit log.
    # this does not commit - the caller is responsible for wrapping multiple
    # append_event calls in a single transaction for atomicity.

    timestamp = _utcnow()
    prev_hash  = _get_tail_hash(conn)
    entry_hash = _compute_entry_hash(
        prev_hash  = prev_hash,
        event_type = change.event_type.value,
        scan_id    = scan_id,
        confidence = change.confidence,
        old_path   = change.old_path,
        new_path   = change.new_path,
        old_hash   = change.old_hash,
        new_hash   = change.new_hash,
        timestamp  = timestamp,
    )
    conn.execute(
        """
        INSERT INTO events
            (scan_id, event_type, confidence, old_path, new_path,
             old_hash, new_hash, timestamp, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan_id,
            change.event_type.value,
            change.confidence,
            change.old_path,
            change.new_path,
            change.old_hash,
            change.new_hash,
            timestamp,
            prev_hash,
            entry_hash,
        ),
    )


def append_events(conn: sqlite3.Connection,changes: list[Change],scan_id: int | None = None,) -> None:
    # Append multiple Changes atomically in a single transaction.
    with conn:
        for change in changes:
            append_event(conn, change, scan_id)


def verify_chain(conn: sqlite3.Connection) -> tuple[bool, int | None, str]:
    # Verify the integrity of the entire hash chain.
    # Returns:
    #     (ok, first_bad_seq, message)
    #     ok            - True if the chain is intact
    #     first_bad_seq - seq of the first broken link, or None if intact
    #     message       - human-readable
    rows = conn.execute(
        """
        SELECT seq, event_type, scan_id, confidence, old_path, new_path,
               old_hash, new_hash, timestamp, prev_hash, entry_hash
        FROM events
        ORDER BY seq ASC
        """
    ).fetchall()

    if not rows:
        return True, None, "Audit log is empty — nothing to verify."

    expected_prev = GENESIS_HASH

    for row in rows:
        # 1. Check the stored prev_hash links correctly to the previous entry
        if row["prev_hash"] != expected_prev:
            return False, row["seq"], (
                f"Chain break at seq={row['seq']}: "
                f"prev_hash does not match the previous entry_hash. "
                f"The log has been tampered with."
            )

        # 2. Recompute entry_hash and compare
        expected_entry = _compute_entry_hash(
            prev_hash  = row["prev_hash"],
            event_type = row["event_type"],
            scan_id    = row["scan_id"],
            confidence = row["confidence"],
            old_path   = row["old_path"],
            new_path   = row["new_path"],
            old_hash   = row["old_hash"],
            new_hash   = row["new_hash"],
            timestamp  = row["timestamp"],
        )
        if row["entry_hash"] != expected_entry:
            return False, row["seq"], (
                f"Chain break at seq={row['seq']}: "
                f"entry_hash has been modified. "
                f"The log has been tampered with."
            )

        expected_prev = row["entry_hash"]

    return True, None, f"Chain intact. {len(rows)} event(s) verified."
