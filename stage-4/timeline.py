from collections import defaultdict

from dependencies import in_range, interval
from versions import package_id, version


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


def event_time(event):
    return event["day"], event["order"]


def visible(event, day, known):
    return event["day"] <= day and event["known"] <= known


def opened_day(scan_steps, advisory_steps, baseline_day, imported):
    scan_index = len(scan_steps) - 1
    advisory_index = len(advisory_steps) - 1
    opened = max(scan_steps[-1][0], advisory_steps[-1][0])[0]
    while scan_index >= 0 and advisory_index >= 0:
        scan_time, number = scan_steps[scan_index]
        advisory_time, ranges = advisory_steps[advisory_index]
        if number is None or not affected(number, ranges):
            return opened
        boundary = max(scan_time, advisory_time)
        opened = boundary[0]
        if boundary == (baseline_day, 0) and imported is not None:
            return imported["opened_day"]
        if scan_time == boundary:
            scan_index -= 1
        if advisory_time == boundary:
            advisory_index -= 1
    return opened


class Projection:
    def __init__(self, store, day, known):
        self.store = store
        self.day = day
        self.known = known
        self.import_day = store.get("metadata", "import_day")
        self.before_import = self.import_day is not None and day < self.import_day
        self.scans = {}
        self.matches = {}
        self.advisories = {}
        self.active = defaultdict(list)
        baseline = dict(store.entries("advisory_baseline"))
        flags = dict(store.entries("exploit_flags"))
        histories = defaultdict(list)
        if not self.before_import:
            for _, event in store.entries("advisory_events"):
                if visible(event, day, known):
                    histories[event["payload"]["advisory_id"]].append(event)
        for identifier in baseline.keys() | histories.keys():
            imported = baseline.get(identifier)
            if imported is not None and imported["published_day"] > day:
                continue
            events = histories.get(identifier, [])
            states = ([((self.import_day, 0), imported)] if imported is not None else [])
            states.extend((event_time(event), event["payload"]) for event in events)
            latest = dict(states[-1][1])
            flag = flags.get(identifier)
            latest["exploited_day"] = (flag["since"] if flag is not None and flag["day"] <= known
                                       else imported["exploited_day"] if imported is not None else None)
            self.advisories[identifier] = latest
            if latest["withdrawn_day"] is not None:
                continue
            rules = [(moment, intervals(state)) for moment, state in states]
            self.active[package_id(latest)].append((identifier, rules))

    def scan_steps(self, deployment_id):
        if deployment_id in self.scans:
            return self.scans[deployment_id]
        scans = []
        baseline = self.store.get("scan_baseline", deployment_id)
        if baseline is not None and baseline["last_scan_day"] is not None:
            scans.append(((self.import_day, 0), baseline["packages"], baseline["last_scan_day"]))
        events = self.store.events_for("scan_events", deployment_id)
        scans.extend((event_time(event), event["payload"], event["day"])
                     for event in events if visible(event, self.day, self.known))
        self.scans[deployment_id] = sorted(scans)
        return self.scans[deployment_id]

    def deployment(self, deployment_id):
        result = self.store.deployment_at(deployment_id, self.day)
        if self.before_import:
            return result
        scans = self.scan_steps(deployment_id)
        if scans:
            _, packages, scan_day = scans[-1]
            return {**result, "packages": packages, "last_scan_day": scan_day}
        return {**result, "packages": [], "last_scan_day": None}

    def exposures(self, deployment_id, deployment=None):
        if self.before_import:
            return self.earlier_exposures(deployment_id, deployment)
        if not self.active:
            return {}
        scans = self.scan_steps(deployment_id)
        if not scans:
            return {}
        current = {package_id(item): item["version"] for item in scans[-1][1]}
        relevant = {}
        for identity, text in current.items():
            number = version(identity[0], text)
            key = (identity, number)
            if key not in self.matches:
                self.matches[key] = [(identifier, rules) for identifier, rules in self.active.get(identity, ())
                                     if affected(number, rules[-1][1])]
            candidates = self.matches[key]
            if candidates:
                relevant[identity] = candidates
        if not relevant:
            return {}

        previous = {key: None for key in relevant}
        histories = defaultdict(list)
        for moment, packages, _ in scans:
            installed = {package_id(item): item["version"] for item in packages}
            for identity in relevant:
                text = installed.get(identity)
                number = None if text is None else version(identity[0], text)
                if number != previous[identity]:
                    histories[identity].append((moment, number))
                    previous[identity] = number

        imported = self.store.get("open", deployment_id, {}) if self.import_day is not None else {}
        result = {}
        for identity, candidates in relevant.items():
            for identifier, rules in candidates:
                opening = opened_day(histories[identity], rules, self.import_day, imported.get(identifier))
                result[identifier] = self.exposure(identifier, current[identity], opening)
        return dict(sorted(result.items()))

    def earlier_exposures(self, deployment_id, deployment):
        if deployment is None:
            deployment = self.deployment(deployment_id)
        installed = {package_id(item): item["version"] for item in deployment["packages"]}
        old = self.store.get("open", deployment_id, {})
        closed = self.store.get("closed", deployment_id, [])
        openings = {identifier: row["opened_day"] for identifier, row in old.items()
                    if row["opened_day"] <= self.day}
        openings.update((row["advisory_id"], row["opened_day"]) for row in closed
                        if row["opened_day"] <= self.day < row["closed_day"])
        return {identifier: self.exposure(identifier, installed[package_id(self.advisories[identifier])], date)
                for identifier, date in sorted(openings.items())}

    def exposure(self, identifier, text, opening):
        advisory = self.advisories[identifier]
        exploited_day = advisory["exploited_day"]
        return {"version": text, "opened_day": opening,
                "fix_by": opening + fix_interval(advisory["severity"]),
                "exploited": exploited_day is not None and exploited_day <= self.day}

    def acceptances(self, deployment_id):
        deadlines = {}
        for acceptance in self.store.get("acceptances", deployment_id, []):
            if acceptance["from"] <= self.day <= acceptance["until"]:
                identifier = acceptance["advisory_id"]
                deadlines[identifier] = max(deadlines.get(identifier, 0), acceptance["until"])
        return deadlines
