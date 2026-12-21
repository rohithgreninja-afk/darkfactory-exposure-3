import hashlib
import json
import sqlite3

from validation import require


COLLECTIONS = (
    "metadata", "tokens", "used_tokens", "teams", "deployments", "releases",
    "advisories", "open", "closed", "plans", "retries",
)


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


class Store:
    def __init__(self, filename):
        self.db = sqlite3.connect(filename, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute("""
            CREATE TABLE IF NOT EXISTS records (
                collection TEXT NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (collection, key)
            ) WITHOUT ROWID
        """)
        self.set_default_day()

    def set_default_day(self):
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO records VALUES ('metadata', 'day', '0')")

    def get(self, collection, key, default=None):
        row = self.db.execute(
            "SELECT value FROM records WHERE collection = ? AND key = ?",
            (collection, key),
        ).fetchone()
        return json.loads(row[0]) if row else default

    def put(self, collection, key, value):
        self.db.execute("INSERT OR REPLACE INTO records VALUES (?, ?, ?)",
                        (collection, key, encode(value)))

    def entries(self, collection):
        rows = self.db.execute("SELECT key, value FROM records WHERE collection = ? ORDER BY key",
                               (collection,))
        return [(key, json.loads(value)) for key, value in rows]

    def clear(self):
        self.db.execute("DELETE FROM records")

    def export(self):
        records = {name: dict(self.entries(name)) for name in COLLECTIONS}
        return {"format": "exposure-1", "records": records, "checksum": checksum(records)}

    def restore(self, snapshot):
        require(isinstance(snapshot, dict) and set(snapshot) == {"format", "records", "checksum"}
                and snapshot["format"] == "exposure-1", "Unknown state format.")
        records = snapshot["records"]
        require(isinstance(records, dict) and set(records) == set(COLLECTIONS)
                and all(isinstance(rows, dict) for rows in records.values())
                and records["metadata"].keys() == {"day"}
                and type(records["metadata"]["day"]) is int
                and records["metadata"]["day"] >= 0
                and snapshot["checksum"] == checksum(records), "Invalid state snapshot.")
        self.clear()
        self.db.executemany(
            "INSERT INTO records VALUES (?, ?, ?)",
            ((name, key, encode(value))
             for name, rows in records.items() for key, value in rows.items()),
        )


def checksum(records):
    return hashlib.sha256(encode(records).encode("ascii")).hexdigest()
