## this is experimentation to implement something like .gitinore.
## it is not properly done

# Matching rules (simplified gitignore):
#   - A pattern without '/' matches any path component (filename or directory name).
#   - A pattern containing '/' is matched against the full relative path.
#   - Standard shell glob wildcards (* ? [...]) are supported via fnmatch.
import fnmatch
import os


class IgnoreRules:
    # Compiled ignore-rule set that can be used as a callable ignore_fn

    def __init__(self, patterns: list[str]) -> None:
        # Filter out blanks (empty strings may slip through)
        self._patterns: list[str] = [p for p in patterns if p]

    # ------------------------------------------------------------------
    # Factory methods
    # ------------------------------------------------------------------

    @classmethod
    def empty(cls) -> "IgnoreRules":
        # Return a rule set that ignores nothing.
        return cls([])

    @classmethod
    def from_file(cls, path: str) -> "IgnoreRules":
        # Load patterns from *path* (one per line, '#' for comments).
        # Returns an empty rule set if the file does not exist or cannot
        # be read — no crash.

        patterns: list[str] = []
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        patterns.append(line)
        except OSError:
            pass
        return cls(patterns)

    @classmethod
    def from_root(cls, root: str) -> "IgnoreRules":
        # Try to load .fimcheck_ignore from the monitored root directory.
        return cls.from_file(os.path.join(root, ".fimcheck_ignore"))

    # ------------------------------------------------------------------
    # Matching
    # ------------------------------------------------------------------

    def should_ignore(self, rel_path: str) -> bool:
        # Return True if *rel_path* (relative to root) should be excluded.
        # Normalise separators so patterns work on both Linux and Windows
        norm = rel_path.replace(os.sep, "/")
        parts = norm.split("/")
        name = parts[-1]

        for pattern in self._patterns:
            pat = pattern.replace(os.sep, "/")

            if "/" in pat.lstrip("/"):
                # Pattern with slash → match against full relative path
                if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm, pat.lstrip("/")):
                    return True
            else:
                # Pattern without slash → match against each path component
                if any(fnmatch.fnmatch(part, pat) for part in parts):
                    return True

        return False

    # Allow the instance to be used directly as ignore_fn
    def __call__(self, rel_path: str) -> bool:
        return self.should_ignore(rel_path)

    def __repr__(self) -> str:
        return f"IgnoreRules({self._patterns!r})"
