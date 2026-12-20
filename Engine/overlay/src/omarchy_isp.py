# SPDX-License-Identifier: MIT
"""Extend the engine's ISP registry and scan both Apple camera daemons.

Keep every inherited supported sensor. IMX558 1925's and IMX958 2224's and
2226's magic and length are the apple_isp driver's setfile entries; other
unqualified sensor IDs are not enabled merely because a byte pattern occurs
in the daemon.
"""

from collections import namedtuple
import logging
import os
from pathlib import Path
import stat
import struct

SetFile = namedtuple("SetFile", "sensor magic name size")
IMX558_1925 = SetFile(0x558, 0x19250306, "1925_03XX", 0xCBC0)
IMX958_2224 = SetFile(0x958, 0x22240106, "2224_01XX", 0x6FF4)
# The M5 Max J714c IMX958 module (build rev 2) is tuned by 2226_02.
IMX958_2226 = SetFile(0x958, 0x22260201, "2226_02XX", 0x6FF4)
EXTRA_SETFILES = (IMX558_1925, IMX958_2224, IMX958_2226)
DAEMON_NAMES = ("appleh13camerad", "appleh16camerad")
DAEMON_SUBDIRS = ("sbin", "libexec")
ALIGNMENT = 0x1000
log = logging.getLogger(__name__)


class IspError(ValueError):
    pass


def extended_setfiles(inherited):
    """Preserve inherited entries, adding 1925, 2224 and 2226 once without silent conflicts."""
    entries = {}
    names = {}
    for entry in (*inherited, *EXTRA_SETFILES):
        previous = entries.get(entry.magic)
        if previous is not None and tuple(previous) != tuple(entry):
            raise IspError(f"conflicting ISP registry entry {entry.magic:#x}")
        if entry.name in names and names[entry.name] != entry.magic:
            raise IspError(f"conflicting ISP firmware name {entry.name}")
        if entry.size < 32 or not entry.name or any(c in entry.name for c in "/\\"):
            raise IspError("invalid ISP setfile registry entry")
        entries[entry.magic] = entry
        names[entry.name] = entry.magic
    return tuple(entries.values())


def _valid_header(header):
    return (
        header[2] == header[3] == header[6] == 0
        and header[4] != 0
        and header[4] & 0xFF000000 == header[4]
        and header[5] != 0
        and header[5] & 0xFFFF0000 == header[5]
        and header[7] == 0x03C00000
    )


def _add(files, name, data):
    if name in files and files[name] != data:
        raise IspError(f"conflicting copies of {name}")
    files[name] = data


def extract(data, setfiles):
    """Extract complete known setfiles at 4 KiB boundaries from one binary."""
    known = {entry.magic: entry for entry in extended_setfiles(setfiles)}
    files = {}
    for offset in range(0, len(data) - 31, ALIGNMENT):
        header = struct.unpack_from(">8I", data, offset)
        if not _valid_header(header) or header[0] not in known:
            continue
        entry = known[header[0]]
        size = (entry.size + 63) & ~63
        if offset + size > len(data):
            raise IspError(f"truncated ISP setfile {entry.name} at {offset:#x}")
        _add(files, f"apple/isp_{entry.name}.dat", bytes(data[offset:offset + size]))
    return files


def _require_no_traversal(path):
    if ".." in path.parts:
        raise IspError(f"unsafe ISP path traversal: {path}")


def _resolve_confined(path, resolved_root):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    try:
        resolved = path.resolve(strict=True)
    except FileNotFoundError:
        target = path.resolve(strict=False)
        if not target.is_relative_to(resolved_root):
            raise IspError(f"ISP path escapes source root: {path}")
        return None
    if not resolved.is_relative_to(resolved_root):
        raise IspError(f"ISP path escapes source root: {path}")
    return resolved


def _is_recovery_daemon_dir(source):
    return (
        (source.name in DAEMON_SUBDIRS and source.parent.name == "usr")
        or source.name == "usr"
    )


def _has_trailing_separator(source_path):
    text = os.fspath(source_path)
    if isinstance(text, bytes):
        return text.endswith((b"/", b"\\"))
    return text.endswith(("/", "\\"))


def _daemon_search_roots(source):
    """Return `((confinement_root, candidate_dir), ...)` for directory-mode scanning."""
    if source.name in DAEMON_SUBDIRS and source.parent.name == "usr":
        usr_dir = source.parent
        recovery_root = usr_dir.parent
        if not recovery_root.exists():
            return ()
        resolved_recovery = recovery_root.resolve(strict=True)
        resolved_usr = _resolve_confined(usr_dir, resolved_recovery)
        if resolved_usr is None:
            return ()
        if not resolved_usr.is_dir():
            raise IspError(f"ISP daemon directory is not a directory: {usr_dir}")
        return tuple((resolved_usr, resolved_usr / sub) for sub in DAEMON_SUBDIRS)

    if source.name == "usr":
        recovery_root = source.parent
        if not recovery_root.exists():
            return ()
        resolved_recovery = recovery_root.resolve(strict=True)
        resolved_usr = _resolve_confined(source, resolved_recovery)
        if resolved_usr is None:
            return ()
        if not resolved_usr.is_dir():
            raise IspError(f"ISP daemon directory is not a directory: {source}")
        return (
            (resolved_usr, resolved_usr),
            *((resolved_usr, resolved_usr / sub) for sub in DAEMON_SUBDIRS),
        )

    if not source.exists():
        return ()
    if not source.is_dir():
        raise IspError(f"ISP daemon directory is not a directory: {source}")
    resolved_source = source.resolve(strict=True)
    resolved_usr = _resolve_confined(source / "usr", resolved_source)
    if resolved_usr is not None:
        if not resolved_usr.is_dir():
            raise IspError(f"ISP daemon directory is not a directory: {source / 'usr'}")
        return (
            (resolved_source, resolved_source),
            *((resolved_usr, resolved_usr / sub) for sub in DAEMON_SUBDIRS),
        )
    return ((resolved_source, resolved_source),)


def _iter_daemon_paths(source_path, names=DAEMON_NAMES):
    source = Path(source_path)
    _require_no_traversal(source)
    directory_expected = (
        _is_recovery_daemon_dir(source) or _has_trailing_separator(source_path)
    )
    if not directory_expected:
        try:
            source_lstat = os.lstat(source)
        except FileNotFoundError:
            return
        if not source.is_dir():
            if stat.S_ISLNK(source_lstat.st_mode):
                resolved_source = _resolve_confined(
                    source, source.parent.resolve(strict=True)
                )
                if resolved_source is None:
                    return
                source = resolved_source
            file_stat = os.stat(source)
            if not stat.S_ISREG(file_stat.st_mode):
                raise IspError(f"ISP daemon is not a regular file: {source}")
            yield source
            return

    search_entries = _daemon_search_roots(source)
    if not search_entries:
        return

    seen_keys = set()
    for confinement_root, directory in search_entries:
        resolved_dir = _resolve_confined(directory, confinement_root)
        if resolved_dir is None:
            continue
        if not resolved_dir.is_dir():
            raise IspError(f"ISP daemon directory is not a directory: {directory}")
        for name in names:
            if (
                not name
                or name in (".", "..")
                or any(sep in name for sep in ("/", "\\"))
            ):
                raise IspError(f"invalid ISP daemon name: {name!r}")
            candidate = resolved_dir / name
            resolved_file = _resolve_confined(candidate, confinement_root)
            if resolved_file is None:
                continue
            file_stat = os.stat(resolved_file)
            if not stat.S_ISREG(file_stat.st_mode):
                raise IspError(f"ISP daemon is not a regular file: {candidate}")
            key = (file_stat.st_dev, file_stat.st_ino)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            yield resolved_file


def find_daemon(recovery_root, daemon_name):
    """Locate one Recovery camera daemon in usr/sbin or usr/libexec safely.

    Returns the resolved Path confined to `recovery_root/usr`, or None when
    absent. Identical copies across both directories resolve to the first copy
    so fallback archiving never creates duplicate archive members; conflicting
    copies or escaping symlinks raise IspError.
    """
    if (
        not isinstance(daemon_name, str)
        or not daemon_name
        or daemon_name in (".", "..")
        or any(sep in daemon_name for sep in ("/", "\\"))
    ):
        raise IspError(f"invalid ISP daemon name: {daemon_name!r}")
    root = Path(recovery_root)
    _require_no_traversal(root)
    if not root.exists():
        return None
    if not root.is_dir():
        raise IspError(f"ISP recovery root is not a directory: {root}")
    resolved_root = root.resolve(strict=True)
    resolved_usr = _resolve_confined(root / "usr", resolved_root)
    if resolved_usr is None:
        return None
    if not resolved_usr.is_dir():
        raise IspError(f"ISP daemon directory is not a directory: {root / 'usr'}")

    found = []
    seen_keys = set()
    for subdir in DAEMON_SUBDIRS:
        resolved_dir = _resolve_confined(resolved_usr / subdir, resolved_usr)
        if resolved_dir is None:
            continue
        if not resolved_dir.is_dir():
            raise IspError(
                f"ISP daemon directory is not a directory: {resolved_usr / subdir}"
            )
        candidate = resolved_dir / daemon_name
        resolved_file = _resolve_confined(candidate, resolved_usr)
        if resolved_file is None:
            continue
        file_stat = os.stat(resolved_file)
        if not stat.S_ISREG(file_stat.st_mode):
            raise IspError(f"ISP daemon is not a regular file: {candidate}")
        if resolved_file.name != daemon_name:
            raise IspError(
                f"ISP daemon symlink resolves to unexpected filename: {candidate}"
            )
        key = (file_stat.st_dev, file_stat.st_ino)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        found.append(resolved_file)

    if not found:
        return None
    if len(found) > 1:
        first_bytes = found[0].read_bytes()
        for other in found[1:]:
            if other.read_bytes() != first_bytes:
                raise IspError(f"conflicting copies of {daemon_name}")
    return found[0]


def collect(source_path, setfiles):
    """Scan Recovery camera daemon directories (usr/sbin and usr/libexec), or one file."""
    source = Path(source_path)
    files = {}
    found_daemon = False
    for path in _iter_daemon_paths(source_path):
        found_daemon = True
        log.info("Extracting ISP firmware from %s", path)
        for name, data in extract(path.read_bytes(), setfiles).items():
            _add(files, name, data)
    if not found_daemon:
        log.warning("No supported Apple camera daemon found in %s", source)
    return files


def collection_class(upstream):
    """A drop-in collection preserving upstream's FWFile and registry API."""
    setfiles = extended_setfiles(upstream.ISP_SETFILES)

    class ISPFWCollection(upstream.ISPFWCollection):
        def extract_isp(self, data):
            for name, blob in sorted(extract(data, setfiles).items()):
                yield upstream.FWFile(name, blob)

        def load(self, source_path):
            for name, blob in sorted(collect(source_path, setfiles).items()):
                self.fwfiles.append((name, upstream.FWFile(name, blob)))

    return ISPFWCollection
