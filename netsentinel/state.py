import os
import sqlite3
import threading
import time


class StateStore:
    """Thread-safe SQLite sliding-window store for detecting low-and-slow (-T1/-T2) scans."""

    def __init__(self, db_path: str = "logs/state.db"):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.db_path = db_path
        self._lock = threading.RLock()
        self._closed = False
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            with self.conn:
                self.conn.execute("""
                    CREATE TABLE IF NOT EXISTS port_events (
                        ts REAL NOT NULL,
                        src_ip TEXT NOT NULL,
                        dport INTEGER NOT NULL
                    )
                """)
                self.conn.execute("CREATE INDEX IF NOT EXISTS idx_ts_ip ON port_events (ts, src_ip)")

    def record_events(self, events: list[tuple[float, str, int]]) -> None:
        if not events:
            return
        with self._lock:
            if self._closed:
                return
            with self.conn:
                self.conn.executemany(
                    "INSERT INTO port_events (ts, src_ip, dport) VALUES (?, ?, ?)",
                    events,
                )

    def prune_old(self, max_age_sec: int = 3600, now: float | None = None) -> None:
        ref = time.time() if now is None else now
        cutoff = ref - max_age_sec
        with self._lock:
            if self._closed:
                return
            with self.conn:
                self.conn.execute("DELETE FROM port_events WHERE ts < ?", (cutoff,))

    def get_slow_scanners(
        self,
        window_sec: int = 900,
        port_threshold: int = 15,
        now: float | None = None,
    ) -> list[tuple[str, int]]:
        """Return (src_ip, unique_port_count) for IPs exceeding threshold within window_sec (default 15 min)."""
        ref = time.time() if now is None else now
        cutoff = ref - window_sec
        with self._lock:
            if self._closed:
                return []
            cursor = self.conn.execute(
                """
                SELECT src_ip, COUNT(DISTINCT dport) as unique_ports
                FROM port_events
                WHERE ts >= ?
                GROUP BY src_ip
                HAVING unique_ports >= ?
                """,
                (cutoff, port_threshold),
            )
            return cursor.fetchall()

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self.conn.close()
                self._closed = True

    def __enter__(self) -> "StateStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
