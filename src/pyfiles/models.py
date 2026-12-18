from dataclasses import dataclass
from enum import Enum


@dataclass(frozen=True)
class FileRecord:
    path: str                # relative to monitored root ie $(pwd)
    filename: str
    size: int
    mtime_ns: int            # nanosecond integer — this is what you do to avoid stupid float precision loss
    ctime_ns: int
    dev: int                 # device number; needed to pair with inode uniquely
    inode: int               # works for linux so, need some way for other os
    file_type: str           # "file" | "symlink" | "unreadable" | "other"
    hash: str | None = None  # SHA-256 hex digest; "0" * 64 when not computed


class EventType(str, Enum):
    CREATED          = "created"
    DELETED          = "deleted"
    MODIFIED         = "modified"
    RENAMED          = "renamed"
    RENAMED_MODIFIED = "renamed_modified"
    ACCEPTED         = "accepted"
    UNREADABLE       = "unreadable"


@dataclass
class Change:
    event_type: EventType
    old_path:   str | None = None
    new_path:   str | None = None
    old_hash:   str | None = None
    new_hash:   str | None = None
    confidence: int | None = None  # 1-4 for renames; None for others

    @property
    def display_path(self) -> str:
        if self.event_type in (EventType.RENAMED, EventType.RENAMED_MODIFIED):
            return f"{self.old_path}  →  {self.new_path}"
        return self.new_path or self.old_path or ""
