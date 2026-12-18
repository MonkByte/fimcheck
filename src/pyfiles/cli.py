"""Command-line interface for the File Integrity Monitoring System
The FIMCHECK Project
Commands
--------
  fimcheck init <dir>                           - Initialise database and take baseline
  fimcheck scan [--fast | --full]               - Detect changes and log events
  fimcheck status                               - Show current diff (read-only, no logging)
  fimcheck accept                               - Accept current state as new baseline
  fimcheck log [--type --since --path --limit]  - Query event history
  fimcheck verify-log                           - Verify the hash-chain integrity

Exit codes
----------
  0 - clean (no changes for scan/status; success for others)
  1 - changes found (scan / status only)
  2 - error
"""

import argparse
import os
import sys
import time

from pyfiles.audit import append_events, verify_chain
from pyfiles.comparator import compare, finalise_changes
from pyfiles.db import (
    find_db_root,
    finish_scan,
    get_meta,
    init_db,
    load_snapshot,
    open_db,
    save_snapshot,
    start_scan,
)
from pyfiles.ignore import IgnoreRules
from pyfiles.models import Change, EventType
from pyfiles.renames import detect_renames
from pyfiles.report import print_summary
from pyfiles.scanner import scan as do_scan

## helpers

def _require_root() -> str:
    # return the monitored root, or exit(2) with a message.
    root = find_db_root()
    if root is None:
        print(
            "Error: No FIMS database found in this directory or any parent.\n"
            "Run 'fimcheck init <dir>' to initialise one.",
            file=sys.stderr,
        )
        sys.exit(2)
    return root


def _build_ignore_fn(root: str):
    # combine .fimcheck_ignore rules with the built-in .files_fimcheck exclusion.
    rules = IgnoreRules.from_root(root)

    def ignore_fn(rel_path: str) -> bool:
        # always exclude the database directory itself
        if rel_path == ".files_fimcheck" or rel_path.startswith(".files_fimcheck" + os.sep):
            return True
        return rules(rel_path)

    return ignore_fn


## command handlers

def cmd_init(args: argparse.Namespace) -> int:
    target = os.path.abspath(args.directory)

    if not os.path.isdir(target):
        print(f"Error: '{target}' is not a directory.", file=sys.stderr)
        return 2

    db_path = os.path.join(target, ".files_fimcheck", "fimcheck_db.db")
    if os.path.exists(db_path):
        print(f"Error: FIMS database already exists at '{db_path}'.", file=sys.stderr)
        print("Remove the '.files_fimcheck' directory to reinitialise.", file=sys.stderr)
        return 2

    print(f"Initialising FIMS database in '{target}' …")
    conn = init_db(target)

    ignore_fn = _build_ignore_fn(target)
    print("Scanning for baseline …")
    records = do_scan(target, ignore_fn=ignore_fn)
    save_snapshot(conn, records)
    conn.close()

    print(f"Done. {len(records)} file(s) recorded in baseline.")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    root = _require_root()
    conn = open_db(root)

    fast = getattr(args, "fast", False)
    full = getattr(args, "full", False)
    mode = "full" if full else ("fast" if fast else "hybrid")
    colour = not getattr(args, "no_color", False)

    scan_id = start_scan(conn, mode)
    baseline = load_snapshot(conn)
    baseline_map = {r.path: r for r in baseline}
    ignore_fn = _build_ignore_fn(root)

    if mode == "fast":
        current = do_scan(root, ignore_fn=ignore_fn, hash_files=False)
    elif mode == "full":
        current = do_scan(root, ignore_fn=ignore_fn, hash_files=True, baseline_map=None)
    else:  # hybrid
        current = do_scan(root, ignore_fn=ignore_fn, hash_files=True, baseline_map=baseline_map)

    scan_time_ns = time.time_ns()
    changes, disappeared, appeared = compare(baseline, current, scan_time_ns)
    renames, remaining_d, remaining_a = detect_renames(disappeared, appeared)
    all_changes = finalise_changes(changes + renames, remaining_d, remaining_a)

    if all_changes:
        append_events(conn, all_changes, scan_id)

    finish_scan(conn, scan_id, len(current), len(all_changes))
    conn.close()

    print_summary(all_changes, colour=colour)
    return 1 if all_changes else 0


def cmd_status(args: argparse.Namespace) -> int:
    # show current differences against the baseline (read-only — no events logged).
    root = _require_root()
    conn = open_db(root)
    colour = not getattr(args, "no_color", False)

    baseline = load_snapshot(conn)
    baseline_map = {r.path: r for r in baseline}
    ignore_fn = _build_ignore_fn(root)

    # always use hybrid mode for status (accurate but skips unchanged files)
    current = do_scan(root, ignore_fn=ignore_fn, hash_files=True, baseline_map=baseline_map)
    conn.close()

    scan_time_ns = time.time_ns()
    changes, disappeared, appeared = compare(baseline, current, scan_time_ns)
    renames, remaining_d, remaining_a = detect_renames(disappeared, appeared)
    all_changes = finalise_changes(changes + renames, remaining_d, remaining_a)

    print_summary(all_changes, colour=colour)
    return 1 if all_changes else 0


def cmd_accept(args: argparse.Namespace) -> int:
    # scan, log ACCEPTED events for every open change, and update the baseline.
    root = _require_root()
    conn = open_db(root)
    ignore_fn = _build_ignore_fn(root)

    print("Scanning current state …")
    baseline = load_snapshot(conn)
    baseline_map = {r.path: r for r in baseline}
    current = do_scan(root, ignore_fn=ignore_fn, hash_files=True, baseline_map=baseline_map)

    scan_time_ns = time.time_ns()
    changes, disappeared, appeared = compare(baseline, current, scan_time_ns)
    renames, remaining_d, remaining_a = detect_renames(disappeared, appeared)
    all_changes = finalise_changes(changes + renames, remaining_d, remaining_a)

    # wrap each detected change as an ACCEPTED audit event
    accepted_events = [
        Change(
            event_type=EventType.ACCEPTED,
            old_path=c.old_path,
            new_path=c.new_path,
            old_hash=c.old_hash,
            new_hash=c.new_hash,
        )
        for c in all_changes
    ]

    with conn:
        if accepted_events:
            append_events(conn, accepted_events)
        save_snapshot(conn, current)

    conn.close()

    print(f"Baseline updated. {len(current)} file(s) recorded.")
    if accepted_events:
        print(f"{len(accepted_events)} change(s) accepted into baseline.")
    else:
        print("No changes to accept — baseline was already up to date.")
    return 0


def cmd_log(args: argparse.Namespace) -> int:
    root = _require_root()
    conn = open_db(root)

    conditions: list[str] = []
    params: list = []

    if getattr(args, "type", None):
        conditions.append("event_type = ?")
        params.append(args.type)

    if getattr(args, "since", None):
        conditions.append("timestamp >= ?")
        params.append(args.since)

    if getattr(args, "path", None):
        conditions.append("(old_path LIKE ? OR new_path LIKE ?)")
        pattern = f"%{args.path}%"
        params.extend([pattern, pattern])

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    limit = getattr(args, "limit", 50) or 50
    rows = conn.execute(
        f"SELECT * FROM events {where} ORDER BY seq DESC LIMIT ?",
        [*params, limit],
    ).fetchall()
    conn.close()

    if not rows:
        print("No events found.")
        return 0

    for row in rows:
        ts    = row["timestamp"]
        et    = row["event_type"]
        old_p = row["old_path"] or "—"
        new_p = row["new_path"] or "—"
        conf  = f" [tier {row['confidence']}]" if row["confidence"] else ""
        print(f"  [{ts}]  {et:<20}{conf}  {old_p}  →  {new_p}")

    print(f"\n{len(rows)} event(s) shown.")
    return 0


def cmd_verify_log(args: argparse.Namespace) -> int:
    root = _require_root()
    conn = open_db(root)
    ok, bad_seq, message = verify_chain(conn)
    conn.close()
    print(message)
    return 0 if ok else 1


def cmd_help(args: argparse.Namespace) -> int:
    # print a full, nicely formatted help reference.
    _c = {
        "bold":   "\033[1m",
        "cyan":   "\033[36m",
        "green":  "\033[32m",
        "yellow": "\033[33m",
        "dim":    "\033[2m",
        "reset":  "\033[0m",
    }

    def _h(text: str) -> str:
        """Bold + cyan heading."""
        return f"{_c['bold']}{_c['cyan']}{text}{_c['reset']}"

    def _cmd(name: str) -> str:
        """Green command name."""
        return f"{_c['green']}{name}{_c['reset']}"

    def _opt(text: str) -> str:
        """Yellow option."""
        return f"{_c['yellow']}{text}{_c['reset']}"

    def _dim(text: str) -> str:
        return f"{_c['dim']}{text}{_c['reset']}"

    no_colour = getattr(args, "no_color", False)
    if no_colour:
        _h = _cmd = _opt = _dim = lambda t: t  # type: ignore[assignment]

    output = f"""
{_h("FIMS — File Integrity Monitoring System")}
{_dim("Detect unauthorised changes to files using SHA-256 hashes and a hash-chained audit log.")}

{_h("USAGE")}
  python -m fimcheck <command> [options]

{_h("COMMANDS")}

  {_cmd("init")} <directory>
      Initialise a FIMS database inside <directory>/.files_fimcheck/ and record the
      current filesystem state as the trusted baseline.

      Example:
        python -m fimcheck init /srv/config

  {_cmd("scan")} [{_opt("--fast")} | {_opt("--full")}] [{_opt("--no-color")}]
      Compare the filesystem against the baseline and print all changes.
      Detected changes are appended to the hash-chained audit log.

      Scan modes:
        (default)   Hybrid — hash only files whose metadata changed.
                    Fast for large directories; catches almost all tampering.
        {_opt("--fast")}      Metadata only (size, mtime, ctime). No file reading.
                    Fastest, but misses edits that restore original metadata.
        {_opt("--full")}      Hash every file unconditionally.
                    Slowest, most thorough.

      Exit codes:  0 = clean,  1 = changes found,  2 = error

  {_cmd("status")} [{_opt("--no-color")}]
      Show the current diff against the baseline.
      Read-only — does NOT write to the audit log.
      Useful for a quick check before deciding to accept.

  {_cmd("accept")}
      Scan the current filesystem, log an ACCEPTED event for every open
      change, then update the baseline to the current state.
      After accept, 'fimcheck status' will report clean.

  {_cmd("log")} [{_opt("--type")} TYPE] [{_opt("--since")} TIMESTAMP] [{_opt("--path")} SUBSTRING] [{_opt("--limit")} N]
      Search and display the event history.

      Options:
        {_opt("--type")}    Filter by event type.
                  Values: created | deleted | modified | renamed |
                          renamed_modified | accepted
        {_opt("--since")}   Only show events after this ISO 8601 timestamp.
                  Example: --since 2024-06-01
        {_opt("--path")}    Only show events whose old_path or new_path
                  contains this substring.
        {_opt("--limit")}   Maximum number of rows to display (default: 50).

      Example:
        python -m fimcheck log --type modified --since 2024-01-01 --limit 20

  {_cmd("verify-log")}
      Walk the entire audit log and verify the SHA-256 hash chain.
      Reports the first broken link (seq number) if tampering is detected.

      Exit codes:  0 = chain intact,  1 = tampered,  2 = error

  {_cmd("help")} [{_opt("--no-color")}]
      Show this help message.

{_h("RENAME DETECTION (CONFIDENCE TIERS)")}
  After same-path changes are classified, leftover disappeared/appeared
  files are matched in tier order — each matched pair is consumed before
  the next tier runs.

  Tier 1  Same device + inode + hash        → CERTAIN rename
  Tier 2  Same hash, one candidate each     → rename
  Tier 3  Same hash, multiple candidates    → rename (paired by similarity)
  Tier 4  Same inode, different hash        → probable rename + modify

{_h("EXCLUSIONS (.fimcheck_ignore)")}
  Place a .fimcheck_ignore file in the monitored root. Syntax is gitignore-style:
    *.pyc          - ignore all .pyc files
    __pycache__    - ignore any directory named __pycache__
    logs/debug.log - ignore a specific path relative to root
  The .files_fimcheck/ database directory is always excluded automatically.

{_h("AUDIT LOG (HASH CHAIN)")}
  Each event stores:
    entry_hash = SHA-256(prev_hash + canonical_json(event_fields))
  Editing, deleting, inserting or reordering any row breaks the chain.
  Run 'fimcheck verify-log' to check integrity.

{_h("DATABASE LOCATION")}
  The database lives in <monitored-root>/.files_fimcheck/fimcheck_db.db
  FIMS searches for it by walking up the directory tree from the current
  working directory (similar to how git finds .git/).

{_h("EXIT CODES")}
  0  Clean / success
  1  Changes found (scan / status) or chain broken (verify-log)
  2  Error (bad arguments, database not found, etc.)
"""
    print(output)
    return 0


# parser

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fimcheck",
        description="File Integrity Monitoring System — detect unauthorised file changes.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # init
    p_init = sub.add_parser("init", help="Initialise FIMS and take the first baseline.")
    p_init.add_argument("directory", help="Directory to monitor.")

    # scan
    p_scan = sub.add_parser(
        "scan",
        help="Compare the filesystem against the baseline and log changes.",
    )
    grp = p_scan.add_mutually_exclusive_group()
    grp.add_argument("--fast", action="store_true", help="Metadata-only scan (no hashing).")
    grp.add_argument("--full", action="store_true", help="Hash every file regardless of metadata.")
    p_scan.add_argument("--no-color", action="store_true", help="Disable ANSI colour output.")

    # status
    p_status = sub.add_parser(
        "status",
        help="Show current differences against the baseline (read-only; does not log events).",
    )
    p_status.add_argument("--no-color", action="store_true")

    # accept
    sub.add_parser("accept", help="Accept the current filesystem state as the new baseline.")

    # log
    p_log = sub.add_parser("log", help="Search and filter the event history.")
    p_log.add_argument("--type",  help="Filter by event type (created, deleted, modified, …).")
    p_log.add_argument("--since", help="ISO 8601 lower-bound timestamp (e.g. 2024-06-01).")
    p_log.add_argument("--path",  help="Filter by path substring.")
    p_log.add_argument("--limit", type=int, default=50, help="Max rows to display (default 50).")

    # verify-log
    sub.add_parser("verify-log", help="Verify the hash-chain integrity of the audit log.")

    # help
    p_help = sub.add_parser("help", help="Show detailed help for all commands.")
    p_help.add_argument("--no-color", action="store_true", help="Disable ANSI colour output.")

    return parser


# entry point

def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "init":       cmd_init,
        "scan":       cmd_scan,
        "status":     cmd_status,
        "accept":     cmd_accept,
        "log":        cmd_log,
        "verify-log": cmd_verify_log,
        "help":       cmd_help,
    }

    if args.command is None:
        cmd_help(args)
        sys.exit(0)

    fn = dispatch.get(args.command)
    if fn is None:
        parser.print_help()
        sys.exit(2)

    sys.exit(fn(args))


if __name__ == "__main__":
    main()
