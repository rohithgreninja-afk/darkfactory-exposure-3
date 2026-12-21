import json
import re

from versions import ECOSYSTEMS, package_id, version


class Invalid(ValueError):
    pass


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def require(condition, message):
    if not condition:
        raise Invalid(message)


def object_fields(value, required, optional=()):
    require(isinstance(value, dict), "Expected an object.")
    require(set(required) <= value.keys() <= set(required) | set(optional),
            "Unexpected or missing fields.")


def integer(value, name, minimum=0, maximum=None):
    require(type(value) is int and value >= minimum
            and (maximum is None or value <= maximum), f"Invalid {name}.")


def matches(value, pattern, name):
    require(isinstance(value, str) and pattern.fullmatch(value), f"Invalid {name}.")


def token(value):
    require(isinstance(value, str) and bool(value), "Invalid token.")


def unique(values, name):
    require(len(values) == len(set(values)), f"Duplicate {name}.")


def windows(value):
    require(isinstance(value, list) and bool(value), "Invalid windows.")
    for day in value:
        integer(day, "window", 0, 6)
    unique(value, "window")


def ecosystem(value):
    require(value in ECOSYSTEMS, "Invalid ecosystem.")


def version_key(ecosystem_name, value):
    require(isinstance(value, str), "Invalid version.")
    try:
        return version(ecosystem_name, value)
    except ValueError as error:
        raise Invalid(str(error)) from error


def package_version(value):
    matches(value["package"], PACKAGE, "package")
    ecosystem_name, _ = package_id(value)
    ecosystem(ecosystem_name)
    version_key(ecosystem_name, value["version"])


def reset(value):
    object_fields(value, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = [value[name] for name in ("feed_token", "scanner_token", "ops_token")]
    require(isinstance(value["teams"], list), "Invalid teams.")
    team_ids = []
    for team in value["teams"]:
        object_fields(team, ("team_id", "token"))
        matches(team["team_id"], ID, "team_id")
        team_ids.append(team["team_id"])
        tokens.append(team["token"])
    for secret in tokens:
        token(secret)
    unique(tokens, "token")

    require(isinstance(value["deployments"], list), "Invalid deployments.")
    deployment_ids = []
    for deployment in value["deployments"]:
        object_fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        matches(deployment["deployment_id"], ID, "deployment_id")
        matches(deployment["team_id"], ID, "team_id")
        require(deployment["team_id"] in team_ids, "Unknown deployment team.")
        integer(deployment["criticality"], "criticality", 1, 5)
        windows(deployment["windows"])
        deployment_ids.append(deployment["deployment_id"])
    unique(team_ids + deployment_ids, "id")


def advisory(value):
    matches(value["advisory_id"], ID, "advisory_id")
    matches(value["package"], PACKAGE, "package")
    ecosystem_name, _ = package_id(value)
    ecosystem(ecosystem_name)
    integer(value["severity"], "severity", 0, 100)
    integer(value["likelihood"], "likelihood", 0, 1000)
    advisory_ranges(ecosystem_name, value["ranges"])


def advisory_ranges(ecosystem_name, ranges):
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 10, "Invalid ranges.")
    for item in ranges:
        version_range(ecosystem_name, item)


def version_range(ecosystem_name, item):
    object_fields(item, ("introduced", "fixed"))
    lower = None if item["introduced"] is None else version_key(ecosystem_name, item["introduced"])
    upper = None if item["fixed"] is None else version_key(ecosystem_name, item["fixed"])
    if lower is not None and upper is not None:
        require(lower < upper, "Range introduced version must precede its fixed version.")


def release_requirements(value):
    requirements = value.get("requires", [])
    require(isinstance(requirements, list) and len(requirements) <= 10, "Invalid requirements.")
    ecosystem_name, own_package = package_id(value)
    names = []
    for item in requirements:
        object_fields(item, ("package", "range"))
        matches(item["package"], PACKAGE, "package")
        require(item["package"] != own_package, "A package cannot require itself.")
        version_range(ecosystem_name, item["range"])
        names.append(item["package"])
    unique(names, "required package")


MUTATION_FIELDS = {
    "release": (("day", "package", "version"), ("ecosystem", "requires")),
    "yank": (("day", "package", "version"), ("ecosystem",)),
    "publish": (("day", "advisory_id", "package", "ranges", "severity", "likelihood"), ("ecosystem",)),
    "exploit": (("day",), ("since",)),
    "amend": (("day",), ("ranges", "severity")),
    "withdraw": (("day",), ()),
    "scan": (("day", "packages"), ()),
    "change": (("day",), ("criticality", "windows")),
    "token": (("day", "token"), ("team_id", "role")),
    "plan": (("day", "slots"), ()),
    "freeze": (("day", "deployment_id", "from", "until"), ()),
    "accept": (("day", "deployment_id", "advisory_id", "until"), ()),
}


def mutation(action, value, target=None):
    required, optional = MUTATION_FIELDS[action]
    object_fields(value, required, optional)
    integer(value["day"], "day")

    if action in ("release", "yank"):
        package_version(value)
        if action == "release":
            release_requirements(value)
    elif action == "publish":
        advisory(value)
    elif action == "amend":
        require(len(value) > 1, "Provide ranges or severity.")
        if "ranges" in value:
            advisory_ranges(target["ecosystem"], value["ranges"])
        if "severity" in value:
            integer(value["severity"], "severity", 0, 100)
    elif action == "exploit" and "since" in value:
        integer(value["since"], "since", 0, value["day"])
    elif action == "scan":
        require(isinstance(value["packages"], list), "Invalid packages.")
        for package in value["packages"]:
            object_fields(package, ("package", "version"), ("ecosystem",))
            package_version(package)
        unique([package_id(package) for package in value["packages"]], "package")
    elif action == "change":
        require(len(value) > 1, "Provide criticality or windows.")
        if "criticality" in value:
            integer(value["criticality"], "criticality", 1, 5)
        if "windows" in value:
            windows(value["windows"])
    elif action == "token":
        require(("team_id" in value) != ("role" in value), "Provide either team_id or role.")
        token(value["token"])
        if "team_id" in value:
            matches(value["team_id"], ID, "team_id")
        else:
            require(value["role"] in ("feed", "scanner"), "Invalid role.")
    elif action == "plan":
        integer(value["slots"], "slots", 0, 1000)
    elif action == "freeze":
        matches(value["deployment_id"], ID, "deployment_id")
        integer(value["from"], "from", value["day"])
        integer(value["until"], "until", value["from"])
    elif action == "accept":
        matches(value["deployment_id"], ID, "deployment_id")
        matches(value["advisory_id"], ID, "advisory_id")
        integer(value["until"], "until", value["day"])


def loads(raw):
    def object_from_pairs(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate JSON field.")
        return result

    def invalid_constant(value):
        raise Invalid(f"Invalid JSON constant {value}.")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_from_pairs,
                          parse_constant=invalid_constant)
    except (ValueError, RecursionError) as error:
        raise Invalid("Malformed JSON.") from error
