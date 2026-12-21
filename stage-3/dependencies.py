from collections import defaultdict

from versions import package_id, version


def interval(ecosystem, item):
    return tuple(None if item[bound] is None else version(ecosystem, item[bound])
                 for bound in ("introduced", "fixed"))


def in_range(number, limits):
    lower, upper = limits
    return (lower is None or lower <= number) and (upper is None or number < upper)


def via_packages(deployment, lookup):
    installed = {package_id(item): item["version"] for item in deployment["packages"]}
    edges = {}
    incoming = set()
    for identity, text in installed.items():
        ecosystem, _ = identity
        release = lookup(identity).get(version(ecosystem, text), {})
        targets = [(ecosystem, item["package"]) for item in release.get("requires", [])
                   if (ecosystem, item["package"]) in installed]
        edges[identity] = targets
        incoming.update(targets)

    via = defaultdict(list)
    for root in sorted(installed.keys() - incoming):
        seen = set()
        pending = [root]
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            via[current].append(root[1])
            pending.extend(edges[current])
    return via
