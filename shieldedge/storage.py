"""
Local SQLite Storage Module for ShieldEdge.
Logs threat detection events in a privacy-preserving manner using SHA-256 hashes.
"""

import os
import sqlite3
import hashlib

DB_FILE = os.environ.get("SHIELDEDGE_DB") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                         "shieldedge_alerts.db")


def hash_input(raw_input: str) -> str:
    """Returns SHA-256 hash of input to ensure zero raw sensitive data is persisted."""
    return hashlib.sha256(raw_input.encode("utf-8")).hexdigest()


class AlertLogger:
    def __init__(self, db_path: str = None):
        db_path = db_path or DB_FILE
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                input_type TEXT,
                input_hash TEXT,
                verdict TEXT,
                confidence REAL,
                remediation TEXT,
                is_false_positive INTEGER DEFAULT 0
            )
            """)
            conn.commit()

    def log_alert(self, input_type: str, raw_input: str, verdict: str, confidence: float, remediation: str = ""):
        inp_hash = hash_input(raw_input)
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO alerts (input_type, input_hash, verdict, confidence, remediation)
            VALUES (?, ?, ?, ?, ?)
            """, (input_type, inp_hash, verdict, confidence, remediation))
            conn.commit()
            return cursor.lastrowid

    def get_recent_alerts(self, limit: int = 10):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, timestamp, input_type, verdict, confidence, is_false_positive FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
            return cursor.fetchall()

    def mark_false_positive(self, alert_id: int) -> bool:
        """User feedback: mark an alert as a false positive ("Report as safe")."""
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute("UPDATE alerts SET is_false_positive = 1 WHERE id = ?", (alert_id,))
            conn.commit()
            return cur.rowcount == 1

    def clear(self) -> int:
        """Delete every stored alert (privacy: clear-all-logs). Returns rows removed."""
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute("DELETE FROM alerts")
            conn.commit()
            return cur.rowcount

    def feedback_stats(self) -> dict:
        with sqlite3.connect(self.db_path) as conn:
            total, fps = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(is_false_positive), 0) FROM alerts WHERE verdict != 'SAFE'"
            ).fetchone()
        return {"flagged": total, "marked_safe_by_user": fps}
