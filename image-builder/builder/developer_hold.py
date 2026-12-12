#!/usr/bin/env python3
"""DEVELOPER IMAGES ONLY: hold a developer image's matched set, whatever /etc/pacman.conf says.

A developer image (build-mac-image --developer-trust, a set whose import
records developer trust) is built and inspected with one matched set: its
runtime, boot, graphics and support packages and the macOS VM hook. Its
/etc/pacman.conf is the runtime's edge template, and edge moves past the set
(on 2026-11-24 a 7.3 kernel, the aura boot loader that replaces m1n1-aurora and
a Mesa for that kernel), which nothing qualified with it. The marked IgnorePkg
lines this module renders into [options] keep a pacman -Syu from taking any of
it, but the runtime writes /etc/pacman.conf anew from its template, without
them: omarchy-refresh-pacman and omarchy-channel-set (omarchy-apply-pacman
--render, copied over the file) and a first-boot region change
(omarchy-provision-owner's configure_region, omarchy-apply-pacman CHANNEL /).

The hold does not depend on that file. The builder seals a libalpm hook into
pacman's system hook directory, /usr/share/libalpm/hooks, which libalpm reads
under the root on every transaction whatever pacman.conf says (a HookDir= adds
directories, it never removes that one; the runtime's templates set none), and
its guard into /usr/lib/omarchy/developer-hold. The hook runs the guard before
every transaction (PreTransaction) that would install, upgrade, reinstall,
downgrade or remove a held package (Operation = Install, Upgrade and Remove; a
package pacman removes because another replaces it or conflicts with it is a
Remove), or install a guarded one: a name a held package's own .PKGINFO
conflicts with or is replaced by, and every package of the image's pinned
[omarchy] database (var/lib/pacman/sync/omarchy.db) that replaces a held
package, conflicts with it at the set's version (by name or provision), or
provides a held or guarded name. A package the set installs beside the held
ones (its closure) is guarded only where it truly ties to them: a held
package's own conflict or replaces that names it at its installed version, or
a channel build of it that conflicts with or replaces a held package, or that
a held package's conflict meets; every other closure package keeps updating.
pacman passes the guard the matched names (NeedsTargets); it names them and
exits 1, and AbortOnFail stops the transaction before any package changes.
A held package cannot change on the image at all, not even to the same version;
every other package updates as before. libalpm stops at the first AbortOnFail
hook that fails, so no later pre-transaction hook runs (this one's name sorts
before the runtime's 00-omarchy-update-guard.hook). Root can remove or mask the
hook, or run pacman --dbonly, which runs no hooks: it holds the set against an
update, not against the Mac's owner.

The staged macOS VM packages are not held: first boot installs them with
pacman -U from the staged repository. A set whose staged package would make
that install touch the hold is refused here: one named like a held or guarded
package; one that conflicts with a held package, or that a held package
conflicts with, as libalpm matches conflicts both ways (by name or provision,
at the relation's version); one replacing a held package's name at the set's
version; or one depending on a held or guarded name at a version neither the
held set nor an installed closure package provides.
Public and production candidate images never carry any of it.

  developer_hold.py config TEMPLATE IMPORT_JSON ROOT   prints the installed pacman.conf
  developer_hold.py records IMPORT_JSON ROOT           prints the IMAGE and PROVENANCE records
  developer_hold.py install IMPORT_JSON ROOT           seals the hook and guard into ROOT, prints the records

IMPORT_JSON is the imported set (its archives beside it) and ROOT the image
root, whose var/lib/pacman/sync/omarchy.db is the pinned channel database. For
a set that is not a developer set, records prints nothing and the others fail.
"""
from __future__ import annotations

import functools
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Callable, NamedTuple

HERE = Path(__file__).resolve().parent
HOOK_NAME = "00-omarchy-developer-hold.hook"
HOOK = f"usr/share/libalpm/hooks/{HOOK_NAME}"
GUARD_DIRECTORY = "usr/lib/omarchy/developer-hold"
GUARD = f"{GUARD_DIRECTORY}/omarchy-developer-hold"
CHANNEL_DATABASE = "var/lib/pacman/sync/omarchy.db"
DEFAULT_HOOK_DIRECTORY = "/etc/pacman.d/hooks/"
HELD_GROUPS = ("runtime", "boot", "support", "macos-vm")
STAGED_GROUP = "macos-vm-staged"
PACKAGE_NAME = re.compile(r"[A-Za-z0-9@_+][A-Za-z0-9@._+-]*")
RELATION = re.compile(r"([^\s<>=]+)(?:(<=|>=|<|>|=)(\S+))?")

DEVELOPER_MARK = ("# Developer image only (omarchy-mac-installer image-builder --developer-trust): keeps the set "
                  "this image was built and inspected with.")
DEVELOPER_REASON = ("# The channel's newer kernel, boot loader, graphics and platform packages are not qualified with "
                    "it: pacman -Syu skips them, and an update that needs one fails instead.")
DEVELOPER_KEEP = ("# omarchy-refresh-pacman, omarchy-channel-set and a region change write this file anew without "
                  f"these lines; /{HOOK} then refuses any transaction that would change the set.")
GUARD_REASON = "# Nor may an update or a dependency bring in a package that conflicts with or replaces a kept one."

HOOK_TEMPLATE = f"""\
# DEVELOPER IMAGES ONLY (omarchy-mac-installer image-builder --developer-trust): sealed into this
# image by its builder and owned by no package (builder/developer_hold.py). Before any transaction
# that would install, upgrade, reinstall, downgrade or remove a package of the set this image was
# built and inspected with, or install one that replaces, conflicts with or stands in for one, its
# guard refuses and pacman changes nothing, whatever /etc/pacman.conf says.
[Trigger]
Operation = Install
Operation = Upgrade
Operation = Remove
Type = Package
@TARGETS@
[Action]
Description = Holding this developer image's matched package set...
When = PreTransaction
Exec = /{GUARD}
NeedsTargets
AbortOnFail
"""

GUARD_TEMPLATE = f"""\
#!/bin/bash
# DEVELOPER IMAGES ONLY (omarchy-mac-installer image-builder --developer-trust): sealed into this
# image by its builder and owned by no package (builder/developer_hold.py). pacman runs it from
# /{HOOK} (PreTransaction, NeedsTargets, AbortOnFail)
# with the held or guarded packages of the transaction on standard input. It always refuses, so
# pacman stops the transaction before it changes any package.
held=(@HELD@)
guarded=(@GUARDED@)
targets=()
while IFS= read -r target; do
  [[ -n $target ]] && targets+=("$target")
done
{{
  printf '\\nomarchy developer image: refusing this transaction; no package has changed.\\n'
  printf 'This image holds the package set it was built and inspected with (its runtime, boot chain,\\n'
  printf 'graphics and support packages and the macOS VM hook): newer channel builds are not qualified\\n'
  printf 'with it. The transaction would change:\\n'
  for target in "${{targets[@]}}"; do
    if [[ " ${{held[*]}} " == *" $target "* ]]; then
      printf '  %s (held)\\n' "$target"
    else
      printf '  %s (replaces, conflicts with or stands in for a held package)\\n' "$target"
    fi
  done
  ((${{#targets[@]}})) || printf '  (pacman named no package)\\n'
  printf 'On a developer image /etc/pacman.conf ignores these packages; omarchy-refresh-pacman,\\n'
  printf 'omarchy-channel-set and a region change write it anew without those lines (the file they\\n'
  printf 'replace stays as /etc/pacman.conf.bak). To update every other package, put the lines back\\n'
  printf 'or pass pacman --ignore %s\\n' "$(IFS=,; printf '%s' "${{held[*]}}${{guarded[*]:+,${{guarded[*]}}}}")"
}} >&2
exit 1
"""


@functools.cache
def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


test_image_pin = _load("test_image_pin")


def require(ok: object, message: str) -> None:
    if not ok:
        raise ValueError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Hold(NamedTuple):
    """A developer image's hold: what it keeps, what it guards against, and the bytes that do it."""
    held: list[str]
    guarded: list[str]
    channel_database_sha256: str
    block: bytes
    hook: bytes
    guard: bytes

    @property
    def targets(self) -> list[str]:
        return sorted(self.held + self.guarded)

    def records(self) -> str:
        """The lines IMAGE and PROVENANCE carry for it."""
        return (f"developer_retained={' '.join(self.held)}\n"
                f"developer_guarded={' '.join(self.guarded)}\n"
                f"developer_retention_sha256={sha256(self.block)}\n"
                f"developer_hold_hook=/{HOOK}|{sha256(self.hook)}\n"
                f"developer_hold_guard=/{GUARD}|{sha256(self.guard)}\n"
                f"developer_hold_channel_database_sha256={self.channel_database_sha256}\n")

    def report(self) -> dict:
        """What INSPECTION records for it."""
        return {"retained": list(self.held), "guarded": list(self.guarded), "sha256": sha256(self.block),
                "hook": {"path": f"/{HOOK}", "sha256": sha256(self.hook)},
                "guard": {"path": f"/{GUARD}", "sha256": sha256(self.guard)},
                "channel_database_sha256": self.channel_database_sha256}


def developer_image(summary: dict) -> bool:
    """Whether SUMMARY is a developer set's import: candidate-only, with developer trust."""
    trust = summary.get("developer_trust")
    return (summary.get("candidate_only") is True and summary.get("kind", "candidate") == "candidate"
            and isinstance(trust, dict) and trust.get("developer_only") is True)


def parse_pkginfo(text: bytes) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.decode().splitlines():
        if " = " in line:
            key, value = line.split(" = ", 1)
            fields.setdefault(key, []).append(value)
    return fields


def relation(value: str) -> tuple[str, str | None, str | None]:
    """The name, comparison and version of a depend, conflict, replaces or provides entry."""
    match = RELATION.fullmatch(value.strip())
    require(match is not None, f"invalid package relation: {value!r}")
    return match[1], match[2], match[3]


def relation_name(value: str) -> str:
    return relation(value)[0]


def satisfies(version: str | None, comparison: str | None, bound: str | None) -> bool:
    """Whether VERSION (None: an unversioned provision) meets COMPARISON BOUND, as libalpm compares."""
    if comparison is None:
        return True
    if version is None:
        return False
    order = _load("candidate_set").vercmp(version, bound)
    return {"=": order == 0, "<": order < 0, "<=": order <= 0, ">": order > 0, ">=": order >= 0}[comparison]


def provisions(name: str, version: str, info: dict[str, list[str]]) -> list[tuple[str, str | None]]:
    """What the package NAME at VERSION answers a relation on: its own name at its version, then each of its
    provides, at its version only when it gives one with = (libalpm reads no other provision as versioned)."""
    answers: list[tuple[str, str | None]] = [(name, version)]
    for value in info.get("provides", []):
        provision, comparison, provided_version = relation(value)
        answers.append((provision, provided_version if comparison == "=" else None))
    return answers


def depcmp(answers: list[tuple[str, str | None]], value: str) -> bool:
    """libalpm's _alpm_depcmp: whether a package with ANSWERS (provisions) meets the relation VALUE. Its own name
    meets it at its own version; a provision of that name meets an unversioned relation always and a versioned one
    only at the version it provides with =."""
    other, comparison, version = relation(value)
    return any(name == other and satisfies(have, comparison, version) for name, have in answers)


def read_database(path: Path) -> list[dict[str, list[str]]]:
    """The desc fields of every package the sync database at PATH lists, read strictly.

    Nothing is extracted. bsdtar (libarchive, so any compression pacman's database may carry: gzip, xz, bzip2 or
    zstd) only rewrites the database as an uncompressed pax stream, and tarfile reads each member's type from
    that stream: an entry directory (pkg-ver/) must be a directory and its desc and files regular files. Any other
    member, or any other type (a symlink, hardlink, device or fifo), is refused before its contents are read."""
    require(path.is_file() and not path.is_symlink(), f"the image has no pinned channel database /{CHANNEL_DATABASE}")
    stream = subprocess.run(["bsdtar", "-cf", "-", "--format=pax", f"@{path}"], capture_output=True)
    require(stream.returncode == 0, f"/{CHANNEL_DATABASE} is not a repository database")
    try:
        archive = tarfile.open(fileobj=io.BytesIO(stream.stdout), mode="r:")
        members = archive.getmembers()
    except tarfile.TarError:
        raise ValueError(f"/{CHANNEL_DATABASE} is not a repository database") from None
    seen: set[tuple[str, ...]] = set()
    entries: set[str] = set()
    descs: dict[str, tarfile.TarInfo] = {}
    for member in members:
        parts = tuple(member.name.removeprefix("./").rstrip("/").split("/"))
        require(len(parts) in (1, 2) and all(p not in ("", ".", "..") for p in parts)
                and (len(parts) == 1 or parts[1] in ("desc", "files")) and parts not in seen,
                f"unexpected member in /{CHANNEL_DATABASE}: {member.name}")
        seen.add(parts)
        entries.add(parts[0])
        if parts[1:] == ("desc",):
            require(member.isreg(), f"malformed /{CHANNEL_DATABASE} entry {parts[0]}")
            descs[parts[0]] = member
        else:
            require(member.isdir() if len(parts) == 1 else member.isreg(),
                    f"unexpected member in /{CHANNEL_DATABASE}: {member.name}")
    result = []
    for name in sorted(entries):
        require(name in descs, f"malformed /{CHANNEL_DATABASE} entry {name}")
        try:
            text = archive.extractfile(descs[name]).read().decode()
        except UnicodeDecodeError:
            raise ValueError(f"malformed /{CHANNEL_DATABASE} entry {name}") from None
        fields: dict[str, list[str]] = {}
        key = None
        for line in text.splitlines():
            if line.startswith("%") and line.endswith("%") and len(line) > 2:
                key = line.strip("%")
                require(key not in fields, f"a /{CHANNEL_DATABASE} entry names %{key}% twice")
                fields[key] = []
            elif line and key:
                fields[key].append(line)
        require(len(fields.get("NAME", [])) == 1 and len(fields.get("VERSION", [])) == 1,
                f"malformed /{CHANNEL_DATABASE} entry {name}")
        result.append(fields)
    return result


def render_hook(targets: list[str]) -> bytes:
    return HOOK_TEMPLATE.replace("@TARGETS@", "".join(f"Target = {name}\n" for name in targets)).encode()


def render_guard(held: list[str], guarded: list[str]) -> bytes:
    return GUARD_TEMPLATE.replace("@HELD@", " ".join(held)).replace("@GUARDED@", " ".join(guarded)).encode()


def render_block(summary: dict, held: list[str], guarded: list[str]) -> bytes:
    """The marked IgnorePkg block after the test image pin: the held packages the pin leaves out, then the guarded."""
    pin = set(test_image_pin.pinned(summary))
    rest = [name for name in held if name not in pin]
    lines = [DEVELOPER_MARK, DEVELOPER_REASON, DEVELOPER_KEEP]
    if rest:
        lines.append("IgnorePkg = " + " ".join(rest))
    if guarded:
        lines += [GUARD_REASON, "IgnorePkg = " + " ".join(guarded)]
    return ("\n".join(lines) + "\n").encode()


def derive(summary: dict, fields: Callable[[str], dict[str, list[str]]], channel: Path) -> Hold | None:
    """DEVELOPER IMAGES ONLY: the hold for the imported SUMMARY, or None for any other image. FIELDS(name) is
    the .PKGINFO of the set's archive for NAME; CHANNEL is the image's pinned [omarchy] sync database."""
    if not developer_image(summary):
        return None
    packages = summary["packages"]
    held = sorted(p["name"] for p in packages if p.get("group") in HELD_GROUPS)
    require(held and len(set(held)) == len(held), "the developer set names no single set of installed packages to hold")
    for name in held:
        require(PACKAGE_NAME.fullmatch(name), f"invalid package name: {name!r}")
    versions = {p["name"]: p["version"] for p in packages}
    infos = {}
    for name in [*held, *(p["name"] for p in packages if p.get("group") == STAGED_GROUP)]:
        infos[name] = fields(name)
        require(infos[name].get("pkgname") == [name], f"the archive for {name} is not {name}'s")
    answers = {name: provisions(name, versions[name], infos[name]) for name in held}
    provided: dict[str, list[str | None]] = {}
    for name in held:
        for provision, version in answers[name]:
            provided.setdefault(provision, []).append(version)
    closure = {p["name"]: p["version"] for p in packages
               if p.get("group") not in (*HELD_GROUPS, "stage1", STAGED_GROUP)}
    held_conflicts = [value for name in held for value in infos[name].get("conflict", [])]

    def held_conflict_meets(package_answers: list[tuple[str, str | None]]) -> bool:
        return any(depcmp(package_answers, value) for value in held_conflicts)

    @functools.cache
    def closure_answers(package: str) -> list[tuple[str, str | None]]:
        info = fields(package)
        require(info.get("pkgname") == [package], f"the archive for {package} is not {package}'s")
        return provisions(package, closure[package], info)

    roles = set()
    for name in held:
        for key in ("conflict", "replaces"):
            for value in infos[name].get(key, []):
                other, comparison, version = relation(value)
                if other in held or (other in closure and not satisfies(closure[other], comparison, version)):
                    continue
                roles.add(other)
    entries = read_database(channel)
    database = channel.read_bytes()
    alternatives = set()
    for entry in entries:
        name = entry["NAME"][0]
        if name in held or name in roles:
            continue
        replaces = any(relation_name(value) in held and satisfies(versions[relation_name(value)], *relation(value)[1:])
                       for value in entry.get("REPLACES", []))
        conflicts = any(depcmp(answers[other], value) for other in held for value in entry.get("CONFLICTS", []))
        if name in closure:
            entry_answers = provisions(name, entry["VERSION"][0], {"provides": entry.get("PROVIDES", [])})
            tied = replaces or conflicts or held_conflict_meets(entry_answers)
        else:
            tied = replaces or conflicts or any(relation_name(value) in set(held) | roles
                                                for value in entry.get("PROVIDES", []))
        if tied:
            alternatives.add(name)
    guarded = sorted(roles | alternatives)
    for name in guarded:
        require(PACKAGE_NAME.fullmatch(name), f"invalid guarded package name: {name!r}")
    targets = set(held) | set(guarded)
    for name in (p["name"] for p in packages if p.get("group") == STAGED_GROUP):
        require(name not in targets, f"the staged macOS VM package {name} is held or guarded: first boot could not install it")
        staged_answers = provisions(name, versions[name], infos[name])
        for other in held:
            for value in infos[name].get("conflict", []):
                require(not depcmp(answers[other], value),
                        f"the staged macOS VM package {name} conflicts with the held {other} ({value}): first boot "
                        "would remove it, which the developer hold refuses")
            for value in infos[other].get("conflict", []):
                require(not depcmp(staged_answers, value),
                        f"the held {other} conflicts with the staged macOS VM package {name} ({value}): first boot "
                        "would remove it, which the developer hold refuses")
        for value in infos[name].get("replaces", []):
            other, comparison, version = relation(value)
            require(other not in held or not satisfies(versions[other], comparison, version),
                    f"the staged macOS VM package {name} replaces the held {other}: a sync upgrade would remove it, "
                    "which the developer hold refuses")
        for value in infos[name].get("depend", []):
            other, comparison, version = relation(value)
            if other in provided:
                require(any(satisfies(have, comparison, version) for have in provided[other])
                        or any(depcmp(closure_answers(package), value) for package in closure),
                        f"the staged macOS VM package {name} depends on {value}, which the held set does not satisfy: "
                        "first boot would need an update the developer hold refuses")
            else:
                require(other not in targets or any(depcmp(closure_answers(package), value) for package in closure),
                        f"the staged macOS VM package {name} depends on the guarded {other}: "
                        "first boot would need a package the developer hold refuses")
    return Hold(held, guarded, sha256(database), render_block(summary, held, guarded),
                render_hook(sorted(targets)), render_guard(held, guarded))


def archive_fields(directory: Path, summary: dict) -> Callable[[str], dict[str, list[str]]]:
    """The .PKGINFO of each package of the imported set in DIRECTORY, from its archive."""
    files = {p["name"]: p["filename"] for p in summary["packages"]}

    def read(name: str) -> dict[str, list[str]]:
        return parse_pkginfo(subprocess.check_output(["bsdtar", "-xOf", str(directory / files[name]), ".PKGINFO"]))
    return read


def imported(import_json: Path, root: Path) -> tuple[dict, Hold | None]:
    """The set imported at IMPORT_JSON (its archives beside it), and its hold in the image at ROOT if a developer set."""
    summary = json.loads(import_json.read_text())
    return summary, derive(summary, archive_fields(import_json.parent, summary), root / CHANNEL_DATABASE)


def config(template: bytes, summary: dict, hold: Hold,
           drop_repositories: tuple[str, ...] = ()) -> bytes:
    """The installed /etc/pacman.conf: TEMPLATE with any dropped repositories removed, the test image pin and the hold's IgnorePkg block."""
    return test_image_pin.render(template, test_image_pin.pinned(summary), drop_repositories, retained=hold.block)


def _write(path: Path, data: bytes, mode: int) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(descriptor, "wb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)


def install(hold: Hold, root: Path) -> None:
    """Seal the hook and guard into ROOT, which carries neither yet, nor anything that would mask the hook."""
    for directory in ("usr", "usr/share", "usr/share/libalpm", "usr/share/libalpm/hooks", "usr/lib", "usr/lib/omarchy"):
        require((root / directory).is_dir() and not (root / directory).is_symlink(), f"/{directory} is not a directory")
    require(not os.path.lexists(root / GUARD_DIRECTORY) and not os.path.lexists(root / HOOK),
            "the image already carries a developer hold")
    require(not os.path.lexists(root / DEFAULT_HOOK_DIRECTORY.strip("/") / HOOK_NAME),
            f"{DEFAULT_HOOK_DIRECTORY}{HOOK_NAME} would mask the developer hold")
    guard_directory, hook = root / GUARD_DIRECTORY, root / HOOK
    staged = Path(tempfile.mkdtemp(prefix=".developer-hold-", dir=guard_directory.parent))
    staged_hook = hook.with_name(f".{HOOK_NAME}.{staged.name}")
    placed = False
    try:
        os.chmod(staged, 0o755)
        _write(staged / Path(GUARD).name, hold.guard, 0o755)
        _write(staged_hook, hold.hook, 0o644)
        os.rename(staged, guard_directory)
        placed = True
        os.rename(staged_hook, hook)
    except BaseException:
        for path in (staged_hook, staged / Path(GUARD).name, *((guard_directory / Path(GUARD).name,) if placed else ())):
            if os.path.lexists(path):
                os.unlink(path)
        for directory in (staged, *((guard_directory,) if placed else ())):
            if os.path.lexists(directory):
                os.rmdir(directory)
        raise


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] in ("records", "install"):
        summary, hold = imported(Path(argv[1]), Path(argv[2]))
        if hold is None:
            if argv[0] == "install":
                print("only a developer image carries the developer hold", file=sys.stderr)
                return 1
            return 0
        if argv[0] == "install":
            install(hold, Path(argv[2]))
        sys.stdout.write(hold.records())
        return 0
    if argv and argv[0] == "config":
        args = argv[1:]
        drop: list[str] = []
        while len(args) >= 2 and args[0] == "--drop-repository":
            drop.append(args[1])
            args = args[2:]
        if len(args) == 3:
            summary, hold = imported(Path(args[1]), Path(args[2]))
            if hold is None:
                print("only a developer image's pacman.conf carries the developer hold", file=sys.stderr)
                return 1
            sys.stdout.buffer.write(config(Path(args[0]).read_bytes(), summary, hold, tuple(drop)))
            return 0
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (ValueError, OSError, KeyError, subprocess.CalledProcessError) as error:
        print(f"developer_hold.py: {error}", file=sys.stderr)
        raise SystemExit(1)
