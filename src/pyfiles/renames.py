# Tier 1 - Same device + inode + hash             -> CERTAIN rename
# Tier 2 - Same hash, exactly one candidate each  -> rename
# Tier 3 - Same hash, multiple candidates         -> pair by name/dir similarity
# Tier 4 - Same inode, different hash             -> probable rename + modify (low confidence)

import os
from pyfiles.models import FileRecord, Change, EventType


# ------------------------------------------------------------------
# Public entry point
# ------------------------------------------------------------------

def detect_renames(disappeared: list[FileRecord],appeared: list[FileRecord],) -> tuple[list[Change], list[FileRecord], list[FileRecord]]:
    """Run all four tiers in order, consuming matched pairs as we go.

    Returns:
        renames     - list of Change objects (RENAMED or RENAMED_MODIFIED)
        remaining_d - disappeared records that were not matched
        remaining_a - appeared records that were not matched
    """
    renames: list[Change] = []
    pool_d = list(disappeared)
    pool_a = list(appeared)

    for tier_fn in (_tier1, _tier2, _tier3, _tier4):
        pool_d, pool_a, tier_changes = tier_fn(pool_d, pool_a)
        renames.extend(tier_changes)

    return renames, pool_d, pool_a


## now this is the tier implementation

def _tier1(pool_d: list[FileRecord],pool_a: list[FileRecord],) -> tuple[list[FileRecord], list[FileRecord], list[Change]]:
    changes: list[Change] = []

    # Index appeared by (dev, inode) for O(1) lookup
    appeared_idx: dict[tuple[int, int], list[tuple[int, FileRecord]]] = {}
    for j, r in enumerate(pool_a):
        appeared_idx.setdefault((r.dev, r.inode), []).append((j, r))

    matched_d: set[int] = set()
    matched_a: set[int] = set()

    for i, d in enumerate(pool_d):
        if d.hash is None:
            continue
        for j, a in appeared_idx.get((d.dev, d.inode), []):
            if j in matched_a or a.hash != d.hash:
                continue
            changes.append(_make_rename(d, a, confidence=1, event_type=EventType.RENAMED))
            matched_d.add(i)
            matched_a.add(j)
            break  # one match per disappeared record

    return _remove(pool_d, matched_d), _remove(pool_a, matched_a), changes


def _tier2(pool_d: list[FileRecord],pool_a: list[FileRecord],) -> tuple[list[FileRecord], list[FileRecord], list[Change]]:
    changes: list[Change] = []

    hash_to_d: dict[str, list[tuple[int, FileRecord]]] = {}
    for i, r in enumerate(pool_d):
        if r.hash:
            hash_to_d.setdefault(r.hash, []).append((i, r))

    hash_to_a: dict[str, list[tuple[int, FileRecord]]] = {}
    for j, r in enumerate(pool_a):
        if r.hash:
            hash_to_a.setdefault(r.hash, []).append((j, r))

    matched_d: set[int] = set()
    matched_a: set[int] = set()

    for h, d_list in hash_to_d.items():
        a_list = hash_to_a.get(h, [])
        if len(d_list) == 1 and len(a_list) == 1:
            i, d = d_list[0]
            j, a = a_list[0]
            if i not in matched_d and j not in matched_a:
                changes.append(_make_rename(d, a, confidence=2, event_type=EventType.RENAMED))
                matched_d.add(i)
                matched_a.add(j)

    return _remove(pool_d, matched_d), _remove(pool_a, matched_a), changes


def _tier3(pool_d: list[FileRecord],pool_a: list[FileRecord],) -> tuple[list[FileRecord], list[FileRecord], list[Change]]:
    changes: list[Change] = []

    hash_to_d: dict[str, list[tuple[int, FileRecord]]] = {}
    for i, r in enumerate(pool_d):
        if r.hash:
            hash_to_d.setdefault(r.hash, []).append((i, r))

    hash_to_a: dict[str, list[tuple[int, FileRecord]]] = {}
    for j, r in enumerate(pool_a):
        if r.hash:
            hash_to_a.setdefault(r.hash, []).append((j, r))

    matched_d: set[int] = set()
    matched_a: set[int] = set()

    for h, d_list in hash_to_d.items():
        a_list = hash_to_a.get(h, [])
        # Tier 3 only handles the ambiguous (many-to-many) cases
        if not a_list or (len(d_list) == 1 and len(a_list) == 1):
            continue

        for i, d in d_list:
            if i in matched_d:
                continue
            best_j: int | None = None
            best_score = -1

            for j, a in a_list:
                if j in matched_a:
                    continue
                score = _similarity(d, a)
                if score > best_score:
                    best_score = score
                    best_j = j

            if best_j is not None:
                _, best_a = a_list[[j for j, _ in [(idx, rec) for idx, rec in a_list]].index(best_j)]
                changes.append(_make_rename(d, best_a, confidence=3, event_type=EventType.RENAMED))
                matched_d.add(i)
                matched_a.add(best_j)

    return _remove(pool_d, matched_d), _remove(pool_a, matched_a), changes


def _tier4(pool_d: list[FileRecord],pool_a: list[FileRecord],) -> tuple[list[FileRecord], list[FileRecord], list[Change]]:
    changes: list[Change] = []

    appeared_inode: dict[tuple[int, int], list[tuple[int, FileRecord]]] = {}
    for j, r in enumerate(pool_a):
        appeared_inode.setdefault((r.dev, r.inode), []).append((j, r))

    matched_d: set[int] = set()
    matched_a: set[int] = set()

    for i, d in enumerate(pool_d):
        candidates = [
            (j, a) for j, a in appeared_inode.get((d.dev, d.inode), [])
            if j not in matched_a
        ]
        if len(candidates) == 1:
            j, a = candidates[0]
            changes.append(_make_rename(d, a, confidence=4, event_type=EventType.RENAMED_MODIFIED))
            matched_d.add(i)
            matched_a.add(j)

    return _remove(pool_d, matched_d), _remove(pool_a, matched_a), changes


# Helpers

def _make_rename(src: FileRecord,dst: FileRecord,confidence: int,event_type: EventType,) -> Change:
    return Change(
        event_type=event_type,
        old_path=src.path,
        new_path=dst.path,
        old_hash=src.hash,
        new_hash=dst.hash,
        confidence=confidence,
    )



def _remove(pool: list[FileRecord], indices: set[int]) -> list[FileRecord]:
    # return pool without the records at the given indices.
    return [r for i, r in enumerate(pool) if i not in indices]


def _similarity(a: FileRecord, b: FileRecord) -> int:
    # Heuristic similarity score between two paths (higher = more similar)
    score = 0
    if a.filename == b.filename:
        score += 10
    a_dir = os.path.dirname(a.path)
    b_dir = os.path.dirname(b.path)
    if a_dir == b_dir:
        score += 5
    # Reward shared leading path components
    for p1, p2 in zip(a.path.split(os.sep), b.path.split(os.sep)):
        if p1 == p2:
            score += 1
        else:
            break
    return score
