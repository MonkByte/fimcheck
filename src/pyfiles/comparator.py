"""
Workflow
--------
1. compare(baseline, current) -> (changes, disappeared, appeared)
   - changes     : confirmed MODIFIED events (same path, different content)
   - disappeared : baseline records with no matching path in current
   - appeared    : current records with no matching path in baseline

2. Pass disappeared + appeared to renames.detect_renames() to pair them up.

3. Call finalise_changes(changes, renames, remaining_disappeared, remaining_appeared)
   to convert leftover unmatched records into DELETED / CREATED events.
"""

from pyfiles.models import FileRecord, Change, EventType


def compare(baseline: list[FileRecord],current: list[FileRecord],scan_time_ns: int | None = None,) -> tuple[list[Change], list[FileRecord], list[FileRecord]]:
    """Compare *baseline* against *current* snapshots.

    Args:
        baseline:     Records loaded from the stored snapshot.
        current:      Records just collected from the filesystem.
        scan_time_ns: Nanosecond timestamp of when the scan started.
                      Reserved for future racy-clean detection; unused now.

    Returns:
        A 3-tuple:
          changes     - list of MODIFIED Change objects (same-path differences)
          disappeared - FileRecord items present in baseline but absent in current
          appeared    - FileRecord items present in current but absent in baseline
    """
    baseline_map: dict[str, FileRecord] = {r.path: r for r in baseline}
    current_map:  dict[str, FileRecord] = {r.path: r for r in current}

    baseline_paths = set(baseline_map)
    current_paths  = set(current_map)

    changes: list[Change]      = []
    disappeared: list[FileRecord] = []
    appeared:   list[FileRecord]  = []

    # files no longer present -> candidates for deletion or rename source
    for path in baseline_paths - current_paths:
        disappeared.append(baseline_map[path])

    # files not previously seen -> candidates for creation or rename destination
    for path in current_paths - baseline_paths:
        appeared.append(current_map[path])

    # same path on both sides -> check for modification
    for path in baseline_paths & current_paths:
        base = baseline_map[path]
        cur  = current_map[path]
        if _is_modified(base, cur):
            changes.append(Change(
                event_type=EventType.MODIFIED,
                old_path=path,
                new_path=path,
                old_hash=base.hash,
                new_hash=cur.hash,
            ))

    return changes, disappeared, appeared


def _is_modified(base: FileRecord, cur: FileRecord) -> bool:
    """Return True if the file at the same path appears to have changed.
    Decision hierarchy:
    1. If both snapshots carry a hash -> compare hashes (authoritative).
    2. Otherwise fall back to metadata (size, mtime_ns, ctime_ns).
    """
    if base.hash is not None and cur.hash is not None:
        return base.hash != cur.hash

    # metadata-only comparison (fast mode or unreadable files)
    if base.size != cur.size:
        return True
    if base.mtime_ns != cur.mtime_ns:
        return True
    if base.ctime_ns != cur.ctime_ns:
        # ctime changed but mtime didn't — suspicious (chmod, chown, xattr, …)
        return True
    return False


def finalise_changes(changes: list[Change],disappeared: list[FileRecord],appeared: list[FileRecord],) -> list[Change]:
    """Combine the MODIFIED list with leftover unmatched disappeared/appeared.
    Call this *after* renames.detect_renames() has consumed the rename pairs
    so that what remains are genuine deletions and creations.
    """
    result = list(changes)

    for rec in disappeared:
        result.append(Change(
            event_type=EventType.DELETED,
            old_path=rec.path,
            new_path=None,
            old_hash=rec.hash,
            new_hash=None,
        ))

    for rec in appeared:
        result.append(Change(
            event_type=EventType.CREATED,
            old_path=None,
            new_path=rec.path,
            old_hash=None,
            new_hash=rec.hash,
        ))

    return result
