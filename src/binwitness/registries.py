"""Which packages come from a registry of the deliverer's own, by the hosts that lock files and requirements name. Their names are
not for others to know, so none that such a host alone has is sent to any service."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import NamedTuple

from binwitness.origins import ARCHIVE, FOLDER, REGISTRY, REPOSITORY, host_of
from binwitness.pypi import normalized
from binwitness.uncovered import first_few, packages_of
from binwitness.wording import said

# Public registries and the open mirrors of them, those included that only old lock files name. docs/network.md has the list too.
PUBLIC_HOSTS = frozenset("""
    registry.npmjs.org registry.npmjs.com registry.yarnpkg.com npm.jsr.io
    registry.npmmirror.com cdn.npmmirror.com registry.npm.taobao.org registry.nlark.com r.cnpmjs.org registry.cnpmjs.org
    npmreg.proxy.ustclug.org
    pypi.org files.pythonhosted.org pypi.python.org test.pypi.org test-files.pythonhosted.org
    download.pytorch.org www.piwheels.org pypi.nvidia.com pypi.ngc.nvidia.com pypi.anaconda.org
    pypi.tuna.tsinghua.edu.cn mirrors.tuna.tsinghua.edu.cn mirrors.aliyun.com
    mirrors.cloud.tencent.com mirrors.tencentyun.com mirrors.huaweicloud.com repo.huaweicloud.com
    pypi.douban.com pypi.doubanio.com mirror.baidu.com mirrors.163.com mirrors.volces.com
    pypi.mirrors.ustc.edu.cn mirrors.ustc.edu.cn mirrors.bfsu.edu.cn mirror.sjtu.edu.cn mirrors.zju.edu.cn mirror.nju.edu.cn
    mirrors.pku.edu.cn mirrors.sustech.edu.cn mirrors.hust.edu.cn mirrors.jlu.edu.cn mirror.lzu.edu.cn mirrors.cqu.edu.cn
    """.split())
# Anybody's packages are there, those that only their owner may see among them: from the host nothing follows.
SHARED_HOSTS = frozenset("""
    github.com codeload.github.com raw.githubusercontent.com objects.githubusercontent.com release-assets.githubusercontent.com
    gitlab.com bitbucket.org
    """.split())
OWN, NOT_CHECKED, CHECKED_LOCALLY = "own", "not-checked", "checked-locally"
_LABEL = {"npm": "npm", "pypi": "Python"}


class Sighting(NamedTuple):
    ecosystem: str
    name: str
    version: str
    hosts: tuple[str, ...]      # that it may come from; none where the file does not say
    location: str
    origin: str | None = REGISTRY       # None for an installed copy, which does not say; ARCHIVE or REPOSITORY without hosts: a local one

    @property
    def key(self) -> tuple[str, str]:
        return self.ecosystem, self.name


def is_known(ecosystem: str, name: str) -> bool:
    """Whether a name is one of the published packages that binwitness carries a list of."""
    # Read only when there is a host to doubt: the lists are large.
    if ecosystem == "npm":
        from binwitness.npm_lock_names import NPM_LOCK_NAMES
        from binwitness.npm_names import NPM_NAMES
        return name.lower() in NPM_NAMES or name.lower() in NPM_LOCK_NAMES
    from binwitness.pypi_names import PYPI_NAMES
    return normalized(name) in PYPI_NAMES


@dataclass(frozen=True)
class Named:
    """The names that the options say are public packages: each by itself, or the whole of a scope (``@acme/``)."""
    npm: tuple[str, ...] = ()
    pypi: tuple[str, ...] = ()

    def has(self, ecosystem: str, name: str) -> bool:
        if ecosystem == "npm":
            stated = {one.strip().lower() for one in self.npm}
            return name.lower() in stated or name.startswith("@") and f"{name.lower().partition('/')[0]}/" in stated
        return normalized(name) in {normalized(one.strip()) for one in self.pypi}


def hosts_of_indexes(options: Iterable[tuple[str, str]]) -> tuple[str, ...]:
    """The hosts that pip looks for packages on by the options of its requirements files, as (option, address). None where
    they do not tell: without such an option pip goes by its own settings."""
    options = list(options)
    addresses = [address for option, address in options if option != "--no-index"]
    hosts = [host_of(address) for address in addresses]
    if not any(hosts):
        return ()
    if not any(option in ("--index-url", "--no-index") for option, _ in options):
        hosts.append("pypi.org")
    found = tuple(dict.fromkeys(filter(None, hosts)))
    # From a folder beside them a package may be the project's own, though every host is a public one.
    return () if None in hosts and PUBLIC_HOSTS.issuperset(found) else found


class KeptBack:
    """The packages of ``sightings`` that only hosts have which are not known as public, and whose names are not known either.

    A host that has nothing anybody knows is taken for a registry of the deliverer's own, and what comes from it for their own.
    One that has public packages as well passes on another registry's: what is not known there may be public or not, and is said
    to be not checked, as is what may come from a public registry just as well, and what lies on a host that all share.
    What is from a folder is the deliverer's own too, unless another file asks a registry for it. Of an archive or a repository
    on the machine itself that does not follow: a public package may be kept there as well, and it is said to be not checked.
    ``mirrors``: hosts said to have public packages only, ``named``: packages said to be public. ``told``: what files say of where packages are from that these files
    make no components: those without a version, those of a repository, and those of a folder, which is a part of the project."""

    def __init__(self, sightings: Iterable[Sighting], mirrors: Iterable[str] = (), told: Iterable[Sighting] = (),
                 named: Named = Named()):
        sightings, told = list(sightings), list(told)
        stated = [one for one in (*sightings, *told) if one.hosts or one.origin in (FOLDER, ARCHIVE, REPOSITORY)]
        public_hosts = PUBLIC_HOSTS | {mirror.lower() for mirror in mirrors}
        public = {one.key for one in stated if one.hosts and public_hosts.issuperset(one.hosts)}
        doubted = {one.key for one in stated} - public
        public |= {key for key in doubted - public if is_known(*key) or named.has(*key)}
        self.names = doubted - public
        # Anybody may keep a changed copy of a public package in a repository of their own.
        passes_on = {host for one in stated if one.key in public and one.origin != REPOSITORY and public_hosts.isdisjoint(one.hosts)
                     for host in one.hosts}
        not_told = public_hosts | SHARED_HOSTS | passes_on
        from_a_host = {one.key for one in stated if one.hosts}
        self.own = (self.names & (from_a_host | {one.key for one in stated if one.origin == FOLDER})) - {
            one.key for one in stated if not not_told.isdisjoint(one.hosts)} - {
            one.key for one in (*sightings, *told) if one.origin == REGISTRY and one.key not in from_a_host}
        # An installed copy, of which nothing says where it is from, is of the package that the lock file has from the host.
        self._sightings = [one for one in sightings if one.key in self.names]
        self._hosts: dict[tuple[str, str], set[str]] = {}
        for one in (*self._sightings, *told):
            self._hosts.setdefault(one.key, set()).update(set(one.hosts) - public_hosts)

    def listed(self, is_checked_locally: Callable[[str], bool]) -> list[dict]:
        found: dict[tuple[str, str, str], dict] = {}
        for one in self._sightings:
            entry = found.setdefault((one.ecosystem, one.name, one.version), {
                "ecosystem": one.ecosystem, "package": one.name, "version": one.version, "hosts": sorted(self._hosts[one.key]),
                "status": CHECKED_LOCALLY if is_checked_locally(one.ecosystem) else OWN if one.key in self.own else NOT_CHECKED,
                "locations": []})
            entry["locations"] = sorted({*entry["locations"], one.location})
        return [found[key] for key in sorted(found)]


def told(result: dict, status: str) -> list[str]:
    """What a result says of the packages that were not looked up, by the hosts they are from. ``status``: OWN or NOT_CHECKED."""
    return [text for text, _, _ in told_apart(result, status)]


def told_apart(result: dict, status: str) -> list[tuple[str, str, list[str]]]:
    """The same with what each says without the names, and with the names."""
    by_hosts: dict[tuple[str, tuple[str, ...]], set[str]] = {}
    for entry in result.get("kept_back") or []:
        if entry["status"] == status:
            by_hosts.setdefault((entry["ecosystem"], tuple(entry["hosts"])), set()).add(entry["package"])
    out = []
    for (ecosystem, hosts), names in sorted(by_hosts.items()):
        if status == OWN:
            because = said("taken for your own, for nothing from there is known as public" if hosts else
                           "taken for your own, for no public list has the name")
        else:
            because = said("their names are on no public list, so they were not sent")
        text = said("{packages} from {hosts} not looked up ({because})", packages=packages_of(_LABEL[ecosystem], len(names)), because=because,
                    hosts=hosts or said("a folder of the project" if status == OWN else "a file or a folder beside the project"))
        out.append((said("{what}: {names}", what=text, names=first_few(sorted(names))), text, sorted(names)))
    return out


_OPTIONS = {"maven": "--first-party-group", "npm": "--first-party-npm", "pypi": "--first-party-pypi"}


def own_looking(missing: Iterable[tuple[str, str]], found: Iterable[tuple[str, str]]) -> list[dict]:
    """The names that no registry has, by the option that says of them that they are the deliverer's own. ``found``: the
    packages known to be published. What shares its group or its scope with one of them is a release that is missing there."""
    published = {(ecosystem, _start(ecosystem, name)) for ecosystem, name in found}
    by_start: dict[tuple[str, str], set[str]] = {}
    for ecosystem, name in missing:
        start = _start(ecosystem, name)
        if (ecosystem, start) not in published and (ecosystem == "maven" or not is_known(ecosystem, name)):
            by_start.setdefault((ecosystem, start), set()).add(name)
    for ecosystem, group in sorted(by_start, reverse=True):     # a group after those below it
        above = next((other for kind, other in by_start if kind == ecosystem == "maven" and group.startswith(other + ".")), None)
        if above is not None:
            by_start[ecosystem, above] |= by_start.pop((ecosystem, group))
    return [{"ecosystem": ecosystem, "names": sorted(names), "option": _OPTIONS[ecosystem], "prefix": start}
            for (ecosystem, start), names in sorted(by_start.items())]


def _start(ecosystem: str, name: str) -> str:
    if ecosystem == "maven":
        return name.partition(":")[0]
    if ecosystem == "npm" and name.startswith("@"):
        return name.partition("/")[0] + "/"
    return name
