import json
import os
import threading
from collections import deque

DEFAULT_MAX_LOG_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_BACKUP_COUNT = 5
DEFAULT_MAX_TAIL_READ_BYTES = 4 * 1024 * 1024  # 4 MiB

_PATH_LOCKS: dict[str, threading.RLock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _lock_for_path(path: str) -> threading.RLock:
    key = os.path.abspath(path)
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock


def _rotate_file(path: str, backup_count: int) -> None:
    if backup_count <= 0:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        return

    oldest = f"{path}.{backup_count}"
    if os.path.exists(oldest):
        os.remove(oldest)

    for idx in range(backup_count - 1, 0, -1):
        src = f"{path}.{idx}"
        dst = f"{path}.{idx + 1}"
        if os.path.exists(src):
            os.replace(src, dst)

    if os.path.exists(path):
        os.replace(path, f"{path}.1")


def append_rotating_line(
    path: str,
    line: str,
    max_bytes: int = DEFAULT_MAX_LOG_BYTES,
    backup_count: int = DEFAULT_BACKUP_COUNT,
) -> None:
    """Append a single UTF-8 line to path with size/count rotation."""
    if not path:
        return
    payload = (line + "\n").encode("utf-8")
    lock = _lock_for_path(path)
    with lock:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if max_bytes > 0 and os.path.exists(path):
            current_size = os.path.getsize(path)
            if current_size > 0 and (current_size + len(payload)) > max_bytes:
                _rotate_file(path, backup_count)
        with open(path, "ab") as f:
            f.write(payload)


def tail_jsonl(
    path: str,
    limit: int = 300,
    max_read_bytes: int = DEFAULT_MAX_TAIL_READ_BYTES,
    chunk_size: int = 65536,
) -> list[dict]:
    """Read at most `limit` newest JSONL records from the tail of `path` using bounded memory."""
    if limit <= 0 or not path or not os.path.exists(path):
        return []

    chunk_size = max(1024, chunk_size)
    max_read_bytes = max(chunk_size, max_read_bytes)

    chunks: deque[bytes] = deque()
    bytes_read = 0
    newline_count = 0
    hit_byte_cap = False

    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        file_size = f.tell()
        if file_size == 0:
            return []

        pos = file_size
        while pos > 0 and bytes_read < max_read_bytes:
            read_len = min(chunk_size, pos, max_read_bytes - bytes_read)
            pos -= read_len
            f.seek(pos)
            data = f.read(read_len)
            chunks.appendleft(data)
            bytes_read += len(data)
            newline_count += data.count(b"\n")
            if newline_count >= limit + 2:
                break

        hit_byte_cap = pos > 0

    raw = b"".join(chunks)
    if hit_byte_cap:
        # Discard potentially truncated leading line when we stopped mid-file.
        nl_idx = raw.find(b"\n")
        if nl_idx != -1:
            raw = raw[nl_idx + 1 :]
        else:
            return []

    records: list[dict] = []
    for raw_line in reversed(raw.splitlines()):
        text = raw_line.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
            if len(records) >= limit:
                break
    return records
