import os
import re
import sys
from collections import defaultdict
from functools import lru_cache
from heapq import heapify, heappop, heappush
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

import validation as rules
from dependencies import in_range, interval, via_packages
from planning import compatible_plan
from storage import Store, encode
from versions import package_id, package_record, version


class RequestError(Exception):
    def __init__(self, status, code, message):
        self.status = status
        self.payload = {"error": {"code": code, "message": message}}


def missing(message):
    raise RequestError(404, "not_found", message)


def conflict(code, message):
    raise RequestError(409, code, message)


ROUTES = [
    ("POST", r"/releases", "release", ("feed",)),
    ("POST", r"/yanks", "yank", ("feed",)),
    ("POST", r"/advisories", "publish", ("feed",)),
    ("POST", r"/advisories/([^/]+)/exploited", "exploit", ("feed",)),
    ("GET", r"/advisories/([^/]+)", "advisory", ("ops",)),
    ("POST", r"/deployments/([^/]+)/scans", "scan", ("scanner",)),
    ("POST", r"/deployments/([^/]+)/changes", "change", ("ops",)),
    ("GET", r"/deployments/([^/]+)", "deployment", ("ops", "team")),
    ("GET", r"/exposures", "exposures", ("ops", "team")),
    ("GET", r"/summary", "summary", ("ops",)),
    ("POST", r"/tokens", "token", ("ops",)),
    ("POST", r"/plans", "plan", ("ops",)),
    ("POST", r"/freezes", "freeze", ("ops", "team")),
]
ROUTES = [(method, re.compile(path), action, callers)
          for method, path, action, callers in ROUTES]
ASSET_DIR = Path(__file__).resolve().parent
DASHBOARD_ASSETS = {
    "/dashboard": ("dashboard.html", "text/html"),
    "/dashboard.css": ("dashboard.css", "text/css"),
    "/dashboard.js": ("dashboard.js", "text/javascript"),
}


def route(method, path):
    for verb, pattern, action, callers in ROUTES:
        match = pattern.fullmatch(path)
        if method == verb and match:
            return action, callers, match[1] if match.groups() else None
    missing("Unknown endpoint.")


def intervals(advisory):
    ecosystem, _ = package_id(advisory)
    return tuple(interval(ecosystem, item) for item in advisory["ranges"])


def affected(number, ranges):
    return any(in_range(number, limits) for limits in ranges)


def fix_interval(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def weight(deployment, advisory, day, fix_by):
    exploited_day = advisory["exploited_day"]
    return (deployment["criticality"] * advisory["severity"]
            * (10 if exploited_day is not None and exploited_day <= day else 1)
            * (5 if day > fix_by else 1))


class Service:
    def __init__(self, filename):
        self.store = Store(filename)
        self.lock = Lock()

    def handle(self, method, path, query, headers, raw):
        try:
            if (method, path) == ("GET", "/health"):
                return 200, {"status": "ok"}
            with self.lock, self.store.db:
                return self.dispatch(method, path, query, headers, raw)
        except rules.Invalid as error:
            return 422, {"error": {"code": "validation_failed", "message": str(error)}}
        except RequestError as error:
            return error.status, error.payload

    def dispatch(self, method, path, query, headers, raw):
        if (method, path) == ("POST", "/_test/reset"):
            body = rules.loads(raw)
            rules.reset(body)
            self.reset(body)
            return 204, None
        if (method, path) == ("GET", "/_test/export"):
            return 200, self.store.export()
        if (method, path) == ("POST", "/_test/import"):
            self.store.restore(rules.loads(raw))
            return 204, None

        scheme, _, token = headers.get("Authorization", "").partition(" ")
        principal = self.store.get("tokens", encode(token)) if scheme.lower() == "bearer" else None
        if principal is None:
            raise RequestError(401, "unauthenticated", "A valid bearer token is required.")

        action, callers, identifier = route(method, path)
        role, team_id = principal
        if role not in callers:
            raise RequestError(403, "forbidden", "This caller cannot use the endpoint.")
        target = None
        if action in ("scan", "change", "deployment"):
            target = self.deployment(identifier, team_id)
        elif action in ("exploit", "advisory"):
            target = self.store.get("advisories", identifier)
            if target is None:
                missing("Unknown advisory.")

        day = self.store.get("metadata", "day")
        if method == "GET":
            if action == "deployment":
                requested = self.as_of(query, day)
                if requested != day:
                    target = self.store.deployment_at(identifier, requested)
                return 200, {"deployment": target}
            if action == "advisory":
                return 200, {"advisory": target}
            if action == "summary":
                return 200, self.summary(self.as_of(query, day), day)
            return 200, self.exposures(team_id, day, query)

        body = rules.loads(raw)
        rules.mutation(action, body)
        keys = headers.get_all("Idempotency-Key", [])
        rules.require(len(keys) == 1 and 1 <= len(keys[0]) <= 200 and bool(keys[0].strip()),
                      "A valid Idempotency-Key is required.")
        retry_key = encode([principal, keys[0]])
        previous = self.store.get("retries", retry_key)
        if previous is not None:
            if previous["path"] != path or previous["body"] != body:
                conflict("idempotency_key_reuse", "The key is already bound to another request.")
            return previous["status"], previous["result"]

        try:
            if body["day"] < day:
                conflict("stale_time", "The day precedes the highest accepted day.")
            status, result = self.mutate(action, body, target, team_id)
            self.store.put("metadata", "day", body["day"])
        except RequestError as error:
            status, result = error.status, error.payload
        self.store.put("retries", retry_key, {
            "path": path, "body": body, "status": status, "result": result,
        })
        return status, result

    def reset(self, body):
        self.store.clear()
        self.store.put("metadata", "day", 0)
        self.store.put("metadata", "history_floor", 0)
        for role in ("feed", "scanner", "ops"):
            self.register_token(body[f"{role}_token"], [role, None])
        for team in body["teams"]:
            team_id = team["team_id"]
            self.store.put("teams", team_id, team)
            self.register_token(team["token"], ["team", team_id])
        for deployment in body["deployments"]:
            self.store.save_deployment({**deployment, "packages": [], "last_scan_day": None}, 0)

    def register_token(self, token, principal):
        key = encode(token)
        self.store.put("tokens", key, principal)
        self.store.put("used_tokens", key, True)

    def deployment(self, deployment_id, team_id):
        deployment = self.store.get("deployments", deployment_id)
        if deployment is None or (team_id is not None and deployment["team_id"] != team_id):
            missing("Unknown deployment.")
        return deployment

    def mutate(self, action, body, target, team_id):
        if action in ("release", "yank"):
            return self.change_release(action, body)
        if action == "publish":
            return 201, {"advisory": self.publish(body)}
        if action == "exploit":
            if target["exploited_day"] is not None:
                conflict("already_exploited", "The advisory is already flagged as exploited.")
            target["exploited_day"] = body["day"]
            self.store.put("advisories", target["advisory_id"], target)
            return 200, {"advisory": target}
        if action == "scan":
            self.scan(target, body)
            return 200, {"deployment": target}
        if action == "change":
            target.update({key: value for key, value in body.items() if key != "day"})
            self.store.save_deployment(target, body["day"])
            return 200, {"deployment": target}
        if action == "freeze":
            deployment_id = body["deployment_id"]
            self.deployment(deployment_id, team_id)
            freezes = self.store.get("freezes", deployment_id, [])
            self.store.put("freezes", deployment_id, freezes + [body])
            return 201, {"freeze": body}
        if action == "token":
            return 200, {"token": self.rotate_token(body)}
        return 201, {"plan": self.plan(body)}

    @staticmethod
    def find_release(ecosystem, releases, text):
        number = version(ecosystem, text)
        if text in releases:
            return text
        return next((released for released in releases if version(ecosystem, released) == number), None)

    def change_release(self, action, body):
        package = package_id(body)
        ecosystem, _ = package
        key = encode(package)
        releases = self.store.get("releases", key, {})
        canonical = self.find_release(ecosystem, releases, body["version"])
        if action == "release":
            if canonical is not None:
                conflict("already_released", "The version has already been released.")
            requirements = body.get("requires", [])
            releases[body["version"]] = {"day": body["day"], "requires": requirements}
            self.store.put("releases", key, releases)
            return 201, {"release": {**package_record(body), "requires": requirements}}
        if canonical is None:
            conflict("unknown_release", "The version has not been released.")
        yanks = self.store.get("yanks", key, {})
        if canonical in yanks:
            conflict("already_yanked", "The release is already yanked.")
        yanks[canonical] = body["day"]
        self.store.put("yanks", key, yanks)
        return 200, {"yank": {**package_record(body), "version": canonical}}

    def rotate_token(self, body):
        if "team_id" in body:
            team_id = body["team_id"]
            if self.store.get("teams", team_id) is None:
                missing("Unknown team.")
            principal = ["team", team_id]
            response = {"team_id": team_id, "day": body["day"]}
        else:
            principal = [body["role"], None]
            response = {"role": body["role"], "day": body["day"]}
        if self.store.get("used_tokens", encode(body["token"])):
            conflict("token_taken", "The token is already in use or retired.")
        for old_key, owner in self.store.entries("tokens"):
            if owner == principal:
                self.store.db.execute("DELETE FROM records WHERE collection = 'tokens' AND key = ?",
                                      (old_key,))
                break
        self.register_token(body["token"], principal)
        return response

    def publish(self, body):
        advisory_id = body["advisory_id"]
        if self.store.get("advisories", advisory_id) is not None:
            conflict("already_exists", "The advisory already exists.")
        advisory = package_record({key: value for key, value in body.items() if key != "day"})
        advisory.update(published_day=body["day"], exploited_day=None)
        self.store.put("advisories", advisory_id, advisory)
        ranges = intervals(advisory)
        identity = package_id(advisory)
        for deployment_id, deployment in self.store.entries("deployments"):
            for package in deployment["packages"]:
                if package_id(package) == identity and affected(version(identity[0], package["version"]), ranges):
                    exposures = self.store.get("open", deployment_id, {})
                    exposures[advisory_id] = self.open_exposure(advisory, package["version"], body["day"])
                    self.store.put("open", deployment_id, exposures)
                    break
        return advisory

    def scan(self, deployment, body):
        for item in body["packages"]:
            identity = package_id(item)
            releases = self.store.get("releases", encode(identity), {})
            if self.find_release(identity[0], releases, item["version"]) is None:
                conflict("unknown_release", "A scanned package version has not been released.")
        deployment_id = deployment["deployment_id"]
        deployment["packages"] = sorted(map(package_record, body["packages"]), key=package_id)
        deployment["last_scan_day"] = body["day"]
        self.store.save_deployment(deployment, body["day"])
        packages = {package_id(item): item["version"] for item in deployment["packages"]}
        old = self.store.get("open", deployment_id, {})
        current = {}
        for advisory_id, advisory in self.store.entries("advisories"):
            identity = package_id(advisory)
            installed = packages.get(identity)
            if installed is None or not affected(version(identity[0], installed), intervals(advisory)):
                continue
            exposure = old.get(advisory_id)
            current[advisory_id] = ({**exposure, "version": installed} if exposure else
                                    self.open_exposure(advisory, installed, body["day"]))
        closed = [{**row, "advisory_id": advisory_id, "closed_day": body["day"]}
                  for advisory_id, row in old.items() if advisory_id not in current]
        if closed:
            history = self.store.get("closed", deployment_id, [])
            self.store.put("closed", deployment_id, history + closed)
        self.store.put("open", deployment_id, current)

    @staticmethod
    def open_exposure(advisory, installed, day):
        return {"version": installed, "opened_day": day,
                "fix_by": day + fix_interval(advisory["severity"])}

    def as_of(self, query, highest):
        if "as_of" not in query:
            return highest
        days = query["as_of"]
        rules.require(len(days) == 1 and re.fullmatch(r"[0-9]+", days[0]), "Invalid as_of day.")
        day = int(days[0])
        floor = self.store.get("metadata", "history_floor")
        rules.integer(day, "as_of day", floor, highest)
        return day

    def fleet_exposures(self, day, highest, deployment_id=None):
        if deployment_id is None:
            current = dict(self.store.entries("open"))
        else:
            current = {deployment_id: self.store.get("open", deployment_id, {})}
        if day == highest:
            return current

        if deployment_id is None:
            closed = dict(self.store.entries("closed"))
        else:
            closed = {deployment_id: self.store.get("closed", deployment_id, [])}
        past = {}
        for identifier in sorted(current.keys() | closed.keys()):
            entries = {key: row for key, row in current.get(identifier, {}).items()
                       if row["opened_day"] <= day}
            entries.update((row["advisory_id"], {"version": row["version"], "opened_day": row["opened_day"],
                                                "fix_by": row["fix_by"]})
                           for row in closed.get(identifier, [])
                           if row["opened_day"] <= day < row["closed_day"])
            if entries:
                past[identifier] = dict(sorted(entries.items()))
        return past

    def exposures(self, team_id, highest, query):
        deployment = query.get("deployment_id")
        if deployment is not None:
            self.deployment(deployment[0], team_id)
        limit = query.get("limit", ["100"])
        cursor = query.get("after", [""])
        rules.require(all(len(query[name]) == 1 for name in ("deployment_id", "limit", "after", "ecosystem")
                          if name in query), "Duplicate query parameter.")
        ecosystem = None
        if "ecosystem" in query:
            ecosystem = query["ecosystem"][0]
            rules.ecosystem(ecosystem)
        digits = limit[0].lstrip("0")
        rules.require(re.fullmatch(r"[0-9]{1,3}", digits) is not None, "Invalid limit.")
        count = int(digits)
        rules.integer(count, "limit", 1, 500)
        after = None
        if "after" in query:
            parts = cursor[0].split("/")
            rules.require(len(parts) == 2 and all(rules.ID.fullmatch(part) for part in parts),
                          "Invalid exposure cursor.")
            after = tuple(parts)
        day = self.as_of(query, highest)
        advisories = dict(self.store.entries("advisories"))
        deployments = dict(self.store.entries("deployments"))
        sources = self.fleet_exposures(day, highest, deployment[0] if deployment is not None else None)

        @lru_cache(maxsize=None)
        def lookup(identity):
            return {version(identity[0], text): release
                    for text, release in self.store.get("releases", encode(identity), {}).items()}

        result = []
        for deployment_id, rows in sources.items():
            if team_id is not None and deployments[deployment_id]["team_id"] != team_id:
                continue
            via = None
            for advisory_id, exposure in rows.items():
                if after is not None and (deployment_id, advisory_id) <= after:
                    continue
                advisory = advisories[advisory_id]
                if ecosystem is not None and advisory["ecosystem"] != ecosystem:
                    continue
                if len(result) == count:
                    return {"exposures": result, "has_more": True}
                if via is None:
                    record = (deployments[deployment_id] if day == highest else
                              self.store.deployment_at(deployment_id, day))
                    installed = {package_id(item): item["version"] for item in record["packages"]}
                    via = via_packages(record, lookup)
                identity = package_id(advisory)
                exploited_day = advisory["exploited_day"]
                result.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                               "package": advisory["package"], "ecosystem": advisory["ecosystem"], **exposure,
                               "version": installed[identity], "via": via.get(identity, []),
                               "exploited": exploited_day is not None and exploited_day <= day,
                               "overdue": day > exposure["fix_by"]})
        return {"exposures": result, "has_more": False}

    def summary(self, day, highest):
        deployments = dict(self.store.entries("deployments"))
        advisories = dict(self.store.entries("advisories"))
        result = {"day": day, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        for deployment_id, rows in self.fleet_exposures(day, highest).items():
            if not rows:
                continue
            result["open_exposures"] += len(rows)
            deployment = (deployments[deployment_id] if day == highest else
                          self.store.deployment_at(deployment_id, day))
            for advisory_id, exposure in rows.items():
                advisory = advisories[advisory_id]
                result["overdue"] += day > exposure["fix_by"]
                exploited_day = advisory["exploited_day"]
                result["exploited_open"] += exploited_day is not None and exploited_day <= day
                result["risk"] += weight(deployment, advisory, day, exposure["fix_by"])
        return result

    def plan(self, body):
        day, slots = body["day"], body["slots"]
        key = str(day)
        if self.store.get("plans", key) is not None:
            conflict("already_planned", "The day already has a plan.")
        upgrades = self.upgrades(day, slots) if slots else []
        plan = {**body, "upgrades": upgrades}
        self.store.put("plans", key, plan)
        return plan

    def upgrades(self, day, slots):
        deployments = dict(self.store.entries("deployments"))
        advisories = dict(self.store.entries("advisories"))
        releases = dict(self.store.entries("releases"))
        yanks = dict(self.store.entries("yanks"))
        freezes = dict(self.store.entries("freezes"))
        exposures = dict(self.store.entries("open"))
        eligible = {
            key: deployment for key, deployment in deployments.items()
            if day % 7 in deployment["windows"] and not any(
                freeze["from"] <= day <= freeze["until"] for freeze in freezes.get(key, [])
            )
        }
        if any(release["requires"] for package in releases.values() for release in package.values()):
            ranges = {key: intervals(advisory) for key, advisory in advisories.items()}
            ranked = sorted(
                (-weight(eligible[deployment_id], advisories[advisory_id], day, exposure["fix_by"]),
                 deployment_id, advisory_id, package_id(advisories[advisory_id]), ranges[advisory_id])
                for deployment_id, rows in exposures.items() if deployment_id in eligible
                for advisory_id, exposure in rows.items()
            )
            return compatible_plan(eligible, ranked, releases, yanks, slots)
        return self.independent_upgrades(day, slots, eligible, advisories, releases, yanks, exposures)

    @staticmethod
    def independent_upgrades(day, slots, eligible, advisories, releases, yanks, exposures):
        packages = defaultdict(list)
        for advisory_id, advisory in advisories.items():
            packages[package_id(advisory)].append((advisory_id, intervals(advisory)))

        @lru_cache(maxsize=None)
        def release_effects(package):
            effects = []
            key = encode(package)
            ecosystem, _ = package
            withdrawn = yanks.get(key, {})
            available = (text for text in releases.get(key, {}) if text not in withdrawn)
            for number, released in sorted((version(ecosystem, text), text) for text in available):
                hits = frozenset(advisory_id for advisory_id, ranges in packages[package]
                                 if affected(number, ranges))
                effects.append((number, hits, released))
            return effects

        batches = defaultdict(list)
        for deployment_id, open_rows in exposures.items():
            deployment = eligible.get(deployment_id)
            if deployment is None:
                continue
            open_by_package = defaultdict(dict)
            for advisory_id, exposure in open_rows.items():
                advisory = advisories[advisory_id]
                open_by_package[package_id(advisory)][advisory_id] = weight(
                    deployment, advisory, day, exposure["fix_by"],
                )
            for item in deployment["packages"]:
                package = package_id(item)
                weights = open_by_package.get(package)
                if not weights:
                    continue
                ecosystem, name = package
                installed = version(ecosystem, item["version"])
                currently_affected = weights.keys()
                best = None
                for number, hits, released in release_effects(package):
                    if number <= installed:
                        continue
                    closed = currently_affected - hits
                    if not closed:
                        continue
                    introduced = hits - currently_affected
                    score = sum(weights[advisory_id] for advisory_id in closed)
                    score -= sum(weight(deployment, advisories[advisory_id], day, day)
                                 for advisory_id in introduced)
                    score = max(0, score)
                    rank = (-score, -len(closed), number)
                    target = (deployment_id, ecosystem, name)
                    entry = (target, score, len(closed))
                    if ecosystem == "plain":
                        if best is None or rank < best[0]:
                            best = (rank, released, entry)
                    else:
                        batches[ecosystem, name, number, released, ""].append(entry)
                if best is not None:
                    rank, released, entry = best
                    batches[ecosystem, name, rank[2], released, deployment_id].append(entry)

        def priority(batch, entries):
            return (-sum(score for _, score, _ in entries),
                    -sum(count for _, _, count in entries), batch)

        # Selecting a batch uses one slot. Recompute its marginal gain if an
        # earlier batch already selected any of the deployment/package pairs.
        queue = [priority(batch, entries) for batch, entries in batches.items()]
        heapify(queue)
        selected = set()
        upgrades = []
        while slots and queue:
            first, second, batch = heappop(queue)
            entries = [entry for entry in batches[batch] if entry[0] not in selected]
            if not entries:
                continue
            updated = priority(batch, entries)
            if updated[:2] != (first, second):
                batches[batch] = entries
                heappush(queue, updated)
                continue
            _, _, _, released, _ = batch
            for target, _, _ in entries:
                deployment_id, ecosystem, name = target
                selected.add(target)
                upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                                 "package": name, "version": released})
            slots -= 1
        return upgrades


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        target = urlsplit(self.path)
        path = unquote(target.path)
        if self.command == "GET" and path in DASHBOARD_ASSETS:
            filename, media_type = DASHBOARD_ASSETS[path]
            payload = (ASSET_DIR / filename).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", f"{media_type}; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(payload)
            return
        query = parse_qs(target.query, keep_blank_values=True)
        raw = b""
        if self.command == "POST":
            self.connection.settimeout(10 if path in ("/_test/reset", "/_test/import") else 1)
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) == 1 and re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                length = int(lengths[0])
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raw = b""
        status, result = self.server.service.handle(self.command, path, query, self.headers, raw)
        payload = b"" if result is None else encode(result).encode("ascii")
        self.send_response(status)
        if result is not None:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)


class Server(ThreadingHTTPServer):
    request_queue_size = 128


def main():
    sys.set_int_max_str_digits(0)
    filename = os.environ.get("EXPOSURE_DB", "exposure.sqlite3")
    port = int(os.environ.get("PORT", "8080"))
    with Server(("0.0.0.0", port), Handler) as server:
        server.service = Service(filename)
        server.serve_forever()


if __name__ == "__main__":
    main()
