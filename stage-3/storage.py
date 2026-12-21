import hashlib
import json
import sqlite3

from validation import require
from versions import package_record


STAGE_ONE_COLLECTIONS = (
    "metadata", "tokens", "used_tokens", "teams", "deployments", "releases",
    "advisories", "open", "closed", "plans", "retries",
)
STAGE_TWO_COLLECTIONS = STAGE_ONE_COLLECTIONS + ("yanks", "freezes")
COLLECTIONS = STAGE_TWO_COLLECTIONS + ("deployment_history",)


def historical_key(deployment_id, day):
    digits = str(day)
    return f"{deployment_id}/{len(digits):010d}:{digits}"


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
            self.db.execute("INSERT OR IGNORE INTO records VALUES ('metadata', 'history_floor', '0')")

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

    def save_deployment(self, deployment, day):
        deployment_id = deployment["deployment_id"]
        self.put("deployments", deployment_id, deployment)
        self.put("deployment_history", historical_key(deployment_id, day), deployment)

    def deployment_at(self, deployment_id, day):
        row = self.db.execute(
            "SELECT value FROM records WHERE collection = 'deployment_history' "
            "AND key >= ? AND key <= ? ORDER BY key DESC LIMIT 1",
            (deployment_id + "/", historical_key(deployment_id, day)),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def export(self):
        records = {name: dict(self.entries(name)) for name in COLLECTIONS}
        return {"format": "exposure-3", "records": records, "checksum": checksum(records)}

    def restore(self, snapshot):
        formats = {"exposure-1": STAGE_ONE_COLLECTIONS,
                   "exposure-2": STAGE_TWO_COLLECTIONS, "exposure-3": COLLECTIONS}
        require(isinstance(snapshot, dict) and set(snapshot) == {"format", "records", "checksum"}
                and isinstance(snapshot["format"], str) and snapshot["format"] in formats,
                "Unknown state format.")
        records = snapshot["records"]
        collections = formats[snapshot["format"]]
        metadata = {"day", "history_floor"} if snapshot["format"] == "exposure-3" else {"day"}
        require(isinstance(records, dict) and set(records) == set(collections)
                and all(isinstance(rows, dict) for rows in records.values())
                and records["metadata"].keys() == metadata
                and all(type(day) is int and day >= 0 for day in records["metadata"].values())
                and records["metadata"].get("history_floor", 0) <= records["metadata"]["day"]
                and snapshot["checksum"] == checksum(records), "Invalid state snapshot.")
        if snapshot["format"] == "exposure-1":
            records = upgrade_stage_one(records)
        if snapshot["format"] != "exposure-3":
            records = upgrade_stage_two(records)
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


def upgrade_stage_two(records):
    records = dict(records)
    day = records["metadata"]["day"]
    records["metadata"] = {"day": day, "history_floor": day}
    records["deployment_history"] = {
        historical_key(key, day): row for key, row in records["deployments"].items()
    }
    records["releases"] = {
        key: {text: {"day": released_day, "requires": []} for text, released_day in releases.items()}
        for key, releases in records["releases"].items()
    }
    return records


def checksum(records):
    return hashlib.sha256(encode(records).encode("ascii")).hexdigest()
