from dataclasses import dataclass
from functools import lru_cache

from dependencies import in_range, interval
from storage import encode
from versions import package_id, version


@dataclass(frozen=True)
class Release:
    package: tuple
    text: str
    number: tuple
    requires: dict

    def slot(self, deployment_id):
        ecosystem, name = self.package
        return ecosystem, name, self.text, deployment_id if ecosystem == "plain" else None


def release_catalog(records, yanks):
    @lru_cache(maxsize=None)
    def for_package(identity):
        ecosystem, _ = identity
        key = encode(identity)
        withdrawn = yanks.get(key, {})
        releases = [
            Release(identity, text, version(ecosystem, text),
                    {(ecosystem, rule["package"]): interval(ecosystem, rule["range"])
                     for rule in row["requires"]})
            for text, row in records.get(key, {}).items()
        ]
        return ({release.number: release for release in releases},
                tuple(sorted((release for release in releases if release.text not in withdrawn),
                             key=lambda release: release.number)))
    return for_package


class DeploymentUpgrades:
    def __init__(self, deployment, catalog):
        self.deployment_id = deployment["deployment_id"]
        self.current = {}
        self.available = {}
        self.selected = {}
        for package in deployment["packages"]:
            identity = package_id(package)
            versions, available = catalog(identity)
            number = version(identity[0], package["version"])
            self.current[identity] = versions[number]
            self.available[identity] = tuple(release for release in available if release.number > number)

    def propose(self, package, affected_ranges, occupied, remaining):
        if package in self.selected:
            return None
        for candidate in self.available[package]:
            if any(in_range(candidate.number, limits) for limits in affected_ranges):
                continue
            changes = {package: candidate}
            search = CompatibleUpgrades(self, occupied, remaining)
            proposal = search.extend(changes)
            if proposal is not None:
                return proposal
        return None


class CompatibleUpgrades:
    def __init__(self, deployment, occupied, remaining):
        self.deployment = deployment
        self.occupied = occupied
        self.remaining = remaining
        self.base = deployment.current | deployment.selected
        self.failed = set()

    def extend(self, changes):
        new_slots = {release.slot(self.deployment.deployment_id) for release in changes.values()}
        free = self.remaining - len(new_slots - self.occupied)
        if free < 0:
            return None

        signature = frozenset((package, release.text) for package, release in changes.items())
        if signature in self.failed:
            return None
        after = self.base | changes
        upgraded = self.deployment.selected.keys() | changes.keys()
        alternatives = None
        for source, release in after.items():
            for target, bounds in release.requires.items():
                if source not in upgraded and target not in upgraded:
                    continue
                if target in after and in_range(after[target].number, bounds):
                    continue
                options = self.repairs(source, target, bounds, after, upgraded, free)
                if alternatives is None or len(options) < len(alternatives):
                    alternatives = options
                if not alternatives:
                    self.failed.add(signature)
                    return None

        if alternatives is None:
            return changes
        for repair in alternatives:
            proposal = self.extend(changes | {repair.package: repair})
            if proposal is not None:
                return proposal
        self.failed.add(signature)
        return None

    def repairs(self, source, target, bounds, after, upgraded, free):
        # Any compatible completion must change at least one endpoint of a
        # violated edge. Once assigned, a package cannot be upgraded again.
        options = []
        if target not in upgraded and target in after:
            options.extend(release for release in self.deployment.available[target]
                           if in_range(release.number, bounds))
        if source not in upgraded:
            target_version = after[target].number if target in after else None
            options.extend(release for release in self.deployment.available[source]
                           if target not in release.requires or
                           (target_version is not None and in_range(target_version, release.requires[target])))
        return [release for release in options
                if free > 0 or release.slot(self.deployment.deployment_id) in self.occupied]


def compatible_plan(eligible, ranked_exposures, records, yanks, slots):
    catalog = release_catalog(records, yanks)
    deployments = {}
    occupied = set()
    upgrades = []
    # Another deployment can open a shared slot, so reconsider earlier sets
    # whenever a walk has made progress, even when all slots are now in use.
    candidates = ranked_exposures
    while candidates:
        remaining = []
        progress = False
        for candidate in candidates:
            _, deployment_id, _, package, ranges = candidate
            if deployment_id not in deployments:
                deployments[deployment_id] = DeploymentUpgrades(eligible[deployment_id], catalog)
            plan = deployments[deployment_id]
            if package in plan.selected:
                continue
            proposal = plan.propose(package, ranges, occupied, slots - len(occupied))
            if proposal is None:
                remaining.append(candidate)
                continue
            plan.selected.update(proposal)
            for (ecosystem, name), release in sorted(proposal.items()):
                occupied.add(release.slot(deployment_id))
                upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                                 "package": name, "version": release.text})
            progress = True
        if not progress:
            break
        candidates = remaining
    return upgrades
