import hashlib
import json
import sqlite3

from validation import require
from versions import package_record


STAGE_ONE_COLLECTIONS = (
    "metadata", "tokens", "used_tokens", "teams", "deployments", "releases",
    "advisories", "open", "closed", "plans", "retries",
)
COLLECTIONS = STAGE_ONE_COLLECTIONS + ("yanks", "freezes")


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
        return {"format": "exposure-2", "records": records, "checksum": checksum(records)}

    def restore(self, snapshot):
        require(isinstance(snapshot, dict) and set(snapshot) == {"format", "records", "checksum"}
                and snapshot["format"] in ("exposure-1", "exposure-2"), "Unknown state format.")
        records = snapshot["records"]
        collections = STAGE_ONE_COLLECTIONS if snapshot["format"] == "exposure-1" else COLLECTIONS
        require(isinstance(records, dict) and set(records) == set(collections)
                and all(isinstance(rows, dict) for rows in records.values())
                and records["metadata"].keys() == {"day"}
                and type(records["metadata"]["day"]) is int
                and records["metadata"]["day"] >= 0
                and snapshot["checksum"] == checksum(records), "Invalid state snapshot.")
        if snapshot["format"] == "exposure-1":
            records = upgrade_stage_one(records)
        self.clear()
        self.db.executemany(
            "INSERT INTO records VALUES (?, ?, ?)",
            ((name, key, encode(value))
             for name, rows in records.items() for key, value in rows.items()),
        )


def upgrade_stage_one(records):
    records = dict(records)
    records["releases"] = {encode(("plain", name)): releases
                          for name, releases in records["releases"].items()}
    records["advisories"] = {key: package_record(row)
                            for key, row in records["advisories"].items()}
    records["deployments"] = {
        key: {**row, "packages": [package_record(package) for package in row["packages"]]}
        for key, row in records["deployments"].items()
    }
    records["plans"] = {
        key: {**row, "upgrades": [package_record(upgrade) for upgrade in row["upgrades"]]}
        for key, row in records["plans"].items()
    }
    records.update(yanks={}, freezes={})
    return records


def checksum(records):
    return hashlib.sha256(encode(records).encode("ascii")).hexdigest()
