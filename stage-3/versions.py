import re
from dataclasses import dataclass
from functools import lru_cache, total_ordering
from itertools import zip_longest


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"
PLAIN = re.compile(CORE)
WREN = re.compile(rf"{CORE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                   rf"(?:(a|b|rc|\.post|\.dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][A-Za-z0-9.+~]*)(?:-([A-Za-z0-9.+~]+))?")
HERON_SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE_CHAR = {char: index for index, char in enumerate(
    "~ ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+"
)}
CRANE_EMPTY = ((CRANE_CHAR[" "],), 0)


@total_ordering
@dataclass(frozen=True)
class CranePart:
    runs: tuple

    def __lt__(self, other):
        for lhs, rhs in zip_longest(self.runs, other.runs, fillvalue=CRANE_EMPTY):
            if lhs != rhs:
                return lhs < rhs
        return False


def crane_part(text):
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        if len(digits) > 9:
            raise ValueError("Invalid crane digit run.")
        symbols = tuple(CRANE_CHAR[char] for char in letters) + (CRANE_CHAR[" "],)
        runs.append((symbols, int(digits or "0")))
    while runs and runs[-1] == CRANE_EMPTY:
        runs.pop()
    return CranePart(tuple(runs))


@lru_cache(maxsize=32768)
def version(ecosystem, text):
    if not isinstance(text, str) or len(text) > 64:
        raise ValueError("Invalid version.")
    pattern = {"plain": PLAIN, "wren": WREN, "heron": HERON, "crane": CRANE}[ecosystem]
    match = pattern.fullmatch(text)
    if not match:
        raise ValueError(f"Invalid {ecosystem} version.")
    if ecosystem == "plain":
        return tuple(map(int, match.groups()))
    if ecosystem == "wren":
        core = tuple(map(int, match.groups()[:3]))
        prerelease = match[4]
        identifiers = []
        if prerelease is not None:
            for identifier in prerelease.split("."):
                if identifier.isdigit():
                    if not re.fullmatch(NUMBER, identifier):
                        raise ValueError("Invalid wren numeric identifier.")
                    identifiers.append((1, int(identifier)))
                else:
                    identifiers.append((0, identifier))
        return core, prerelease is None, tuple(identifiers)
    if ecosystem == "heron":
        epoch, release, suffix, number = match.groups()
        components = tuple(map(int, release.split(".")))
        return int(epoch or "0"), components + (0,) * (5 - len(components)), HERON_SUFFIX[suffix], int(number or "0")
    epoch, upstream, revision = match.groups()
    return int(epoch or "0"), crane_part(upstream), crane_part(revision or "0")


def package_id(record):
    return record.get("ecosystem", "plain"), record["package"]


def package_record(record):
    return {"ecosystem": "plain", **record}
