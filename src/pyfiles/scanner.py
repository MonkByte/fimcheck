## unreadable entries are recorded with file_type="unreadable".

## NOTE this is what scan do, Please read it if you want to understand what def scan does
"""Walk *root* recursively and return one FileRecord per file / symlink.

    Args:
        root:         Absolute path of the monitored directory.
        ignore_fn:    Optional callable(rel_path: str) -> bool.
                      Return True to skip a path entirely.
        hash_files:   When True, compute SHA-256 for each regular file.
                      When False (fast mode), hash is left as None.
        baseline_map: Optional dict mapping relative path → FileRecord from
                      the stored baseline.  When provided together with
                      hash_files=True (hybrid mode), files whose metadata
                      (size, mtime_ns, ctime_ns) is unchanged reuse the
                      baseline hash without reading the file again.

    Returns:
        List of FileRecord objects with paths relative to *root*.
"""

import os
from pyfiles.models import FileRecord
from pyfiles.hasher import hash_file


def scan(root: str,ignore_fn=None,hash_files: bool = True,baseline_map: dict[str, FileRecord] | None = None,) -> list[FileRecord]:

    root = os.path.abspath(root)
    records: list[FileRecord] = []
    _walk(root, root, records, ignore_fn, hash_files, baseline_map)
    return records


def _walk(root: str,current_dir: str,records: list[FileRecord],ignore_fn,hash_files: bool,baseline_map: dict[str, FileRecord] | None,) -> None:
    try:
        entries = list(os.scandir(current_dir))
    except OSError:
        # unreadable directory, for now skip it
        return

    for entry in entries:
        rel_path = os.path.relpath(entry.path, root)

        if ignore_fn is not None and ignore_fn(rel_path):
            continue

        # Collect stat without following symlinks
        try:
            st = entry.stat(follow_symlinks=False)
        except OSError:
            records.append(FileRecord(
                path=rel_path,
                filename=entry.name,
                size=0,
                mtime_ns=0,
                ctime_ns=0,
                dev=0,
                inode=0,
                file_type="unreadable",
                hash=None,
            ))
            continue

        if entry.is_symlink():
            # record the link itself, never follow
            records.append(FileRecord(
                path=rel_path,
                filename=entry.name,
                size=st.st_size,
                mtime_ns=st.st_mtime_ns,
                ctime_ns=st.st_ctime_ns,
                dev=st.st_dev,
                inode=st.st_ino,
                file_type="symlink",
                hash=None,
            ))

        elif entry.is_dir(follow_symlinks=False):
            _walk(root, entry.path, records, ignore_fn, hash_files, baseline_map)

        elif entry.is_file(follow_symlinks=False):
            file_hash = _resolve_hash(
                abs_path=entry.path,
                rel_path=rel_path,
                st=st,
                hash_files=hash_files,
                baseline_map=baseline_map,
            )
            records.append(FileRecord(
                path=rel_path,
                filename=entry.name,
                size=st.st_size,
                mtime_ns=st.st_mtime_ns,
                ctime_ns=st.st_ctime_ns,
                dev=st.st_dev,
                inode=st.st_ino,
                file_type="file",
                hash=file_hash,
            ))

        else:
            # Device file, socket, etc.
            records.append(FileRecord(
                path=rel_path,
                filename=entry.name,
                size=st.st_size,
                mtime_ns=st.st_mtime_ns,
                ctime_ns=st.st_ctime_ns,
                dev=st.st_dev,
                inode=st.st_ino,
                file_type="other",
                hash=None,
            ))


## used to decide how and whether to hash the give given file

def _resolve_hash(abs_path: str,rel_path: str,st: os.stat_result,hash_files: bool,baseline_map: dict[str, FileRecord] | None,) -> str | None:

    if not hash_files:
        return None                                 # fast mode — leave the hashing aside for now

    if baseline_map is not None:                    # hybrid mode: reuse baseline hash if metadata is unchanged
        base = baseline_map.get(rel_path)
        if (
            base is not None
            and base.hash is not None
            and base.size == st.st_size
            and base.mtime_ns == st.st_mtime_ns
            and base.ctime_ns == st.st_ctime_ns
        ):
            return base.hash                        # nothing changed — reuse stored hash

    return hash_file(abs_path)                      # full hash required (metadata changed, new file, or full-scan mode)
