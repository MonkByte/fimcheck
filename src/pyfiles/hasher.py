## used to get the SHA-256 hex of the given file ie the file at *path*
## chunk size is now 1 MiB
## return NONE when file get permission error, vanished etc

import hashlib

def hash_file(path: str, chunk_size: int = 1 << 20) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                buf = f.read(chunk_size)
                if not buf:
                    break
                h.update(buf)
        return h.hexdigest()
    except OSError:
        return None
