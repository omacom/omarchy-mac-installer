# SPDX-License-Identifier: MIT
"""Standalone macOS APFS stub and firmware collection worker.

This worker isolates upstream Asahi stub construction and peripheral firmware
collection behind a narrow, versioned JSON-in / JSON-out CLI seam. It is
strictly decoupled from the legacy Python control plane (`main.py`,
`omarchy_runtime.py`, `omarchy_planner.py`, `omarchy_execution.py`,
`omarchy_contract.py`, `omarchy_stage1.py`, `omarchy_image.py`,
`omarchy_recovery.py`, and `omarchy_asahi.py`).
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import errno
import hashlib
import io
import json
import logging
import os
from pathlib import Path, PurePosixPath
import plistlib
import posixpath
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import uuid

import omarchy_als
import omarchy_apple_aea
import omarchy_isp
import omarchy_mesa
import omarchy_mt7932
import omarchy_mt7932_policy
import omarchy_wifi

SCHEMA_VERSION = 1

PARTITION_PATTERN = re.compile(r"^disk[0-9]+s[0-9]+$")
DISK_PATTERN = re.compile(r"^disk[0-9]+$")
UUID_PATTERN = re.compile(r"^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$")
SHA256_LOWER_PATTERN = re.compile(r"^[0-9a-f]{64}$")
HEX8_PATTERN = re.compile(rb"^[0-9A-Fa-f]{8}$")
DEVICE_CLASS_PATTERN = re.compile(r"^[a-z][a-z0-9]{1,31}$")
MACHINE_OWNER_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,255}$")
INSTALLER_TITLE_PATTERN = re.compile(r"^[A-Za-z0-9 ._()-]{1,64}$")
IPSW_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")

ALLOWED_IPSW_HOSTS = frozenset(
    {
        "updates.cdn-apple.com",
        "updates-http.cdn-apple.com",
        "swcdn.apple.com",
    }
)

RESTORE_BUNDLE_PATH = "./Restore"
AEA_MAGIC = b"AEA1"
CPIO_NEWC_MAGIC = b"070701"

DISKUTIL_LIST_RETRY_ATTEMPTS = 10
DISKUTIL_LIST_RETRY_DELAY_SECONDS = 0.5
MAX_REQUEST_BYTES = 1 << 20
MAX_ERROR_MESSAGE_CHARS = 512
MAX_WARNING_MESSAGE_CHARS = 256
MAX_WARNINGS = 32

# The rebuilt root key is device-private. Keep collecting it disabled until
# both the firmware writer and installed system enforce root-only 0600 storage.
COLLECT_NEO_ROOT_KEY = False

REQUIRED_VENDORFW_FILES = (
    "vendorfw/firmware.tar",
    "vendorfw/firmware.cpio",
    "vendorfw/manifest.txt",
)
OPTIONAL_ASMEDIA_FILE = "vendorfw/u-boot/asmedia/asm2214a-apple.bin"
FALLBACK_ARCHIVE_OUTPUT = "asahi/all_firmware.tar.gz"
VALID_NEO_PERIPHERALS = frozenset({"radio", "touch-id"})
NEO_REQUIRED_ISP_SENSORS = ("1921_01XX", "1922_02XX", "1925_03XX")

TARGET_EMPTY_VOLUME_MAX_USED_BYTES = 16 * 1024 * 1024
_IGNORED_EMPTY_VOLUME_ENTRIES = frozenset(
    {
        ".fseventsd",
        ".Spotlight-V100",
        ".Trashes",
        ".TemporaryItems",
        ".DocumentRevisions-V100",
        ".DS_Store",
    }
)

REQUIRED_STEP2_FILES = (
    "step2/step2.sh",
    "step2/IAPhysicalMedia.plist",
    "step2/Finish Installation.app/Contents/Info.plist",
    "step2/Finish Installation.app/Contents/MacOS/step2_launcher.sh",
)
REQUIRED_STEP2_DIRS = (
    "step2/Finish Installation.app",
    "step2/Finish Installation.app/Contents",
    "step2/Finish Installation.app/Contents/MacOS",
    "step2/Finish Installation.app/Contents/Resources",
)

_IGNORED_CONSOLE_USERS = frozenset({"", "_mbsetupuser", "loginwindow", "unknown"})
_UPSTREAM_H13_ARCHIVE_ARGS = ["-C", "../../usr/sbin", "appleh13camerad"]

# macOS root compatibility symlinks that appear in standard paths such as
# /var/folders/... and /tmp/...
_ALLOWED_SYSTEM_SYMLINKS = {
    "/var": "private/var",
    "/tmp": "private/tmp",
    "/etc": "private/etc",
}

ALLOWED_REQUEST_KEYS = frozenset(
    {
        "schema_version",
        "target_partition",
        "expected_partition_uuid",
        "expected_offset_bytes",
        "expected_size_bytes",
        "source_os_vgid",
        "ipsw",
        "work_dir",
        "output_dir",
        "collect_firmware",
        "required_neo_peripherals",
        "device_class",
        "expected_disk",
        "assets_dir",
        "include_installer_data",
    }
)
REQUIRED_REQUEST_KEYS = frozenset(
    {
        "schema_version",
        "target_partition",
        "expected_partition_uuid",
        "source_os_vgid",
        "ipsw",
        "work_dir",
        "output_dir",
    }
)
ALLOWED_IPSW_KEYS = frozenset({"version", "url", "sha256"})

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CALLED_PROCESS_RE = re.compile(
    r"Command\s+\[[^\]]*\]\s+(returned non-zero exit status\s+-?\d+|died with\s+[^.;]+)"
)
_URL_USERINFO_RE = re.compile(r"(https?://)[^/\s@]+@")
_URL_QUERY_RE = re.compile(r"(https?://[^\s?#]+)\?[^\s#]*")
_BEARER_BASIC_RE = re.compile(r"(?i)\b(authorization\s*[:=]\s*)?(bearer|basic)\s+\S+")
_QUOTED_SECRET_RE = re.compile(
    r'(?i)(["\']?(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?token|authorization)["\']?\s*[:=]\s*)'
    r'(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'
)
_UNQUOTED_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?token|authorization)\s*([:=])\s*\S+"
)
_CLI_SECRET_RE = re.compile(
    r'(?i)(--stdinpass|--password|--passwd|--passphrase|--token|--secret|--api-key|--authorization|-p)'
    r'(?:=|\s+)(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\S+)'
)

# The Recovery setup that the stub's "Finish Installation" app opens in
# Terminal, replacing asahi-installer's step2.sh: the installer's own name, one
# password prompt and one confirmation. bputil and bless take the owner and
# password as arguments; kmutil has no credential options, so the script
# answers its prompts on a hidden terminal.
STEP2_SCRIPT = """#!/bin/sh
# SPDX-License-Identifier: MIT
# ##TITLE##, second step. Runs in the new install's own recoveryOS.

set -e

VGID="##VGID##"
PREBOOT="##PREBOOT##"
OWNER="##OWNER##"

self="$0"
cd "${self%%step2.sh}"
system_dir="$(cd ../../../; pwd)"
os_name="${system_dir##*/}"

BOLD="$(printf '\\033[1m')"
RST="$(printf '\\033[m')"

LOGS="/tmp/bp.txt /tmp/bless.log /tmp/bputil.log /tmp/bputil.status
/tmp/kmutil.log /tmp/kmutil.status /tmp/kmutil.pid /tmp/kmutil.done"
spinner_pid=""

# Stop the kmutil whose ID is in file $1, and wait until it is gone. A process
# that has since reused the ID is left alone.
stop_pid_in() {
    [ -s "$1" ] || return 0
    pid="$(cat "$1")"
    if command -v ps >/dev/null 2>&1; then
        case "$(ps -p "$pid" -o args= 2>/dev/null)" in
            *kmutil*configure-boot*) ;;
            *) return 0 ;;
        esac
    fi
    kill "$pid" 2>/dev/null || return 0
    waited=0
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$waited" -eq 20 ]; then
            kill -9 "$pid" 2>/dev/null || true
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
}

# On any exit: stop what this script started, restore the terminal, and
# forget the password and the logs.
cleanup() {
    if [ -n "$spinner_pid" ]; then
        kill "$spinner_pid" 2>/dev/null || true
        spinner_pid=""
    fi
    stop_pid_in /tmp/kmutil.pid
    stty echo 2>/dev/null || true
    PASSWORD=""
    rm -f $LOGS
}
trap cleanup EXIT
# bputil runs in the foreground, so Ctrl-C reaches it. kmutil runs under
# script on a hidden terminal; cleanup stops it through its PID file.
trap 'echo; echo "Stopped. Run this again to finish setting up $os_name."; exit 130' INT TERM HUP

# Spin after the current line until file $1 exists. After $2 seconds, stop
# the process whose ID is in file $3, if one is given. Runs in the background.
spin_until() {
    spun=0
    printf ' '
    while [ ! -e "$1" ]; do
        if [ "$spun" -eq $(($2 * 4)) ] && [ -n "$3" ]; then
            stop_pid_in "$3"
        fi
        case $((spun % 4)) in
            0) c='|' ;;
            1) c='/' ;;
            2) c='-' ;;
            *) c='\\' ;;
        esac
        printf '\\b%s' "$c"
        sleep 0.25
        spun=$((spun + 1))
    done
    printf '\\b '
}

# Run the rest of the line with a spinner after the current line, which the
# caller ends. Its exit status lands in file $1; after $2 seconds the process
# in file $3 is stopped.
run_with_spinner() {
    status_file=$1
    deadline=$2
    pid_file=$3
    shift 3
    rm -f "$status_file"
    spin_until "$status_file" "$deadline" "$pid_file" &
    spinner_pid=$!
    status=0
    "$@" || status=$?
    echo "$status" >"$status_file"
    wait "$spinner_pid" 2>/dev/null || true
    spinner_pid=""
    return "$status"
}

bputil_now() {
    bputil ##BOOT_POLICY## -v "$VGID" -u "$OWNER" -p "$PASSWORD" >/tmp/bputil.log 2>&1
}

read_password() {
    printf "Password for %s: " "$OWNER"
    stty -echo
    IFS= read -r PASSWORD
    stty echo
    echo
}

printf '\\033[2J\\033[H'
echo "${BOLD}##TITLE##${RST}"
echo

bputil -d -v "$VGID" >/tmp/bp.txt

if [ -z "$OWNER" ]; then
    printf "Your macOS user name: "
    read -r OWNER
fi

# Whether the startup disk is this Omarchy: bless names a volume of its group.
omarchy_is_startup() {
    boot="$(bless --getBoot 2>/dev/null)" || return 1
    [ -n "$boot" ] || return 1
    diskutil info "$boot" 2>/dev/null | grep -Eiq "^ *APFS Volume Group: +$VGID *\\$" && return 0
    [ "$boot" = "$(diskutil info "$system_dir" 2>/dev/null | sed -n 's/^ *Device Node: *//p')" ]
}

if ! grep -q ': Paired' /tmp/bp.txt; then
    if omarchy_is_startup; then
        echo "This step needs $os_name's own Recovery. $os_name is already the"
        echo "startup disk, so the next start opens it."
    else
        echo "This step needs $os_name's own Recovery. Making $os_name the startup"
        echo "disk so that the next start opens it."
        echo
        # bless takes the known owner and the password on stdin. It exits 0
        # even when it rejects the password, so check the startup disk instead.
        # After three failures, let bless ask on its own.
        tries=0
        while :; do
            read_password
            printf '%s\\n' "$PASSWORD" | bless --setBoot --mount "$system_dir" --user "$OWNER" --stdinpass >/tmp/bless.log 2>&1 || true
            if omarchy_is_startup; then
                break
            fi
            tries=$((tries + 1))
            if [ "$tries" -ge 3 ]; then
                echo "macOS asks itself now. Type your user name and password."
                until bless --setBoot --mount "$system_dir" && omarchy_is_startup; do
                    echo "That didn't work. Press Enter to try again."
                    read -r _
                done
                break
            fi
            echo "That password didn't work for $OWNER. Try again."
            echo
        done
        PASSWORD=""
    fi
    echo
    echo "Press Enter to shut down. Then hold the power button until you see"
    echo "'Loading startup options', choose $os_name, and log in."
    read -r _
    shutdown -h now
    exit 1
fi

if ! grep -q 'one true recoveryOS' /tmp/bp.txt; then
    echo "The power button was released too early to finish setting up."
    echo
    echo "Press Enter to shut down. Then hold the power button, without letting"
    echo "go, until you see 'Loading startup options', and choose $os_name."
    read -r _
    shutdown -h now
    exit 1
fi

echo "This lets $os_name start Linux by lowering the security level of"
echo "$os_name only. ${BOLD}macOS keeps Full Security.${RST}"
##BOOT_POLICY_DISCLOSURE##
echo
# Ask before anything changes: bputil lowers the security level at once.
printf "Are you sure you want to do this? (y or n) "
read -r answer
case "$answer" in
    y|Y|yes|Yes|YES) ;;
    *)
        echo "Nothing was changed. Run this again when you're ready."
        exit 1
        ;;
esac
echo

tries=0
while :; do
    read_password
    printf "Updating %s's security settings..." "$os_name"
    if run_with_spinner /tmp/bputil.status 0 "" bputil_now; then
        echo
        break
    fi
    # Nothing was updated: replace that line. bputil's log opens with its own
    # disclaimer, so don't show it here.
    printf '\\r\\033[K'
    tries=$((tries + 1))
    if [ "$tries" -ge 3 ]; then
        echo "macOS asks itself now. Type your user name and password."
        while ! bputil ##BOOT_POLICY## -v "$VGID"; do
            echo "That didn't work. Press Enter to try again."
            read -r _
        done
        # The typed password was rejected: never offer it to kmutil.
        PASSWORD=""
        break
    fi
    echo "That password didn't work for $OWNER. Try again."
    echo
done

if [ -e "/System/Volumes/iSCPreboot/$VGID/boot" ]; then
    # An external volume: kmutil looks for AdminUserRecoveryInfo.plist in the
    # wrong place.
    diskutil mount "$PREBOOT"
    preboot="$(diskutil info "$PREBOOT" | grep "Mount Point" | sed 's, *Mount Point: *,,')"
    cp -R "$preboot/$VGID/var" "/System/Volumes/iSCPreboot/$VGID/"
fi

printf "Installing Omarchy's boot loader..."
# kmutil asks "are you sure" on stdin, then reads a user name and password
# from its terminal, discarding anything typed ahead. So run it on a hidden
# terminal (script) and type each answer once its prompt appears. The
# password is typed with echo off, so the log never holds it. A small
# wrapper records kmutil's own process ID, so that if kmutil fails or is
# still running after a minute, it is stopped and the owner answers it.
kmutil_log=/tmp/kmutil.log
kmutil_status=/tmp/kmutil.status
kmutil_wait_for() {
    tries=0
    while ! grep -q "$1" "$kmutil_log" 2>/dev/null; do
        [ ! -e /tmp/kmutil.done ] && [ "$tries" -lt 600 ] || return 1
        sleep 0.1
        tries=$((tries + 1))
    done
}
kmutil_answers() {
    kmutil_wait_for 'enter y or n' && printf 'y\\n' &&
        kmutil_wait_for 'Username:' && printf '%s\\n' "$OWNER" &&
        kmutil_wait_for 'Password:' && printf '%s\\n' "$PASSWORD"
    # Keep kmutil's input open until it exits.
    while [ ! -e /tmp/kmutil.done ]; do
        sleep 0.1
    done
}
hidden_kmutil() {
    rm -f /tmp/kmutil.done
    kmutil_answers 2>/dev/null | {
        status=0
        script -q -t 0 "$kmutil_log" \\
            /bin/sh -c 'echo $$ >/tmp/kmutil.pid; exec kmutil configure-boot -c boot.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v "$1"' \\
            sh "$system_dir" >/dev/null 2>&1 || status=$?
        # kmutil must not outlive script: stop it if it did, then forget its ID.
        stop_pid_in /tmp/kmutil.pid
        rm -f /tmp/kmutil.pid
        touch /tmp/kmutil.done
        exit "$status"
    }
}
kmutil_ok=no
if [ -n "$PASSWORD" ] && command -v script >/dev/null 2>&1; then
    rm -f "$kmutil_log" /tmp/kmutil.pid
    if run_with_spinner "$kmutil_status" 60 /tmp/kmutil.pid hidden_kmutil; then
        kmutil_ok=yes
    fi
    echo
    stop_pid_in /tmp/kmutil.pid
fi
PASSWORD=""
if [ "$kmutil_ok" != yes ]; then
    echo
    echo "macOS asks once more. Type y, then your user name and password."
    while ! kmutil configure-boot -c boot.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v "$system_dir"; do
        echo "That didn't work. Press Enter to try again."
        read -r _
    done
fi

mount -u -w "$system_dir"
if [ -e "$system_dir/.IAPhysicalMedia" ]; then
    mv "$system_dir/.IAPhysicalMedia" "$system_dir/IAPhysicalMedia-disabled.plist"
fi
if [ -e "$system_dir/System/Library/CoreServices/SystemVersion-disabled.plist" ]; then
    mv -f "$system_dir/System/Library/CoreServices/SystemVersion-disabled.plist" \\
        "$system_dir/System/Library/CoreServices/SystemVersion.plist"
fi
cleanup

echo
echo "${BOLD}Done.${RST} Press Enter to restart into $os_name."
read -r _
reboot
"""


class StubWorkerError(RuntimeError):
    """Structured fail-closed worker error with bounded code and message."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.safe_message = sanitize_message(message, MAX_ERROR_MESSAGE_CHARS)
        super().__init__(self.safe_message)


class _PostReplaceFsyncError(OSError):
    """Raised when os.fsync(dir_fd) fails after os.replace() already published the file."""


class _ResultWriteError(StubWorkerError):
    """Raised when publishing the result JSON fails, tracking whether os.replace landed."""

    def __init__(self, message: str, *, result_replaced: bool):
        self.result_replaced = result_replaced
        super().__init__("result_write_failed", message)


class InvalidRequestError(StubWorkerError):
    """Raised when CLI arguments or the JSON request fail strict validation."""

    def __init__(self, message: str, code: str = "invalid_request", *, result_unsafe: bool = False):
        self.result_unsafe = result_unsafe
        super().__init__(code, message)


@dataclass(frozen=True)
class IPSWSpec:
    version: str
    url: str
    sha256: str | None = None


@dataclass(frozen=True)
class WorkerRequest:
    schema_version: int
    target_partition: str
    expected_partition_uuid: str
    source_os_vgid: str
    ipsw: IPSWSpec
    work_dir: Path
    output_dir: Path
    collect_firmware: bool = True
    required_neo_peripherals: tuple[str, ...] = ()
    device_class: str | None = None
    expected_disk: str | None = None
    expected_offset_bytes: int | None = None
    expected_size_bytes: int | None = None
    assets_dir: Path | None = None
    include_installer_data: bool = True


@dataclass(frozen=True)
class UpstreamModules:
    asahi_firmware: object
    diskutil: object
    stub: object
    system: object
    util: object


def _load_upstream_modules() -> UpstreamModules:
    """Load only the narrow upstream stub/firmware runtime modules."""
    import asahi_firmware
    import diskutil
    import stub
    import system
    import util

    if not hasattr(asahi_firmware, "core"):
        import asahi_firmware.core  # noqa: F401
    if not hasattr(asahi_firmware, "isp"):
        try:
            import asahi_firmware.isp  # noqa: F401
        except ModuleNotFoundError:
            pass
    if not hasattr(asahi_firmware, "wifi"):
        try:
            import asahi_firmware.wifi  # noqa: F401
        except ModuleNotFoundError:
            pass
    if not hasattr(asahi_firmware, "multitouch"):
        try:
            import asahi_firmware.multitouch  # noqa: F401
        except ModuleNotFoundError:
            pass
    return UpstreamModules(
        asahi_firmware=asahi_firmware,
        diskutil=diskutil,
        stub=stub,
        system=system,
        util=util,
    )


def sanitize_message(message: object, limit: int = MAX_ERROR_MESSAGE_CHARS) -> str:
    """Return a single-line, credential-redacted, length-bounded diagnostic message."""
    if isinstance(message, subprocess.CalledProcessError):
        cmd = getattr(message, "cmd", None)
        if isinstance(cmd, (list, tuple)) and cmd:
            prog = os.path.basename(str(cmd[0]))
        elif isinstance(cmd, str) and cmd:
            prog = os.path.basename(cmd.split()[0])
        else:
            prog = "subprocess"
        text = f"command {prog} failed with exit status {message.returncode}"
    else:
        text = str(message)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    text = " ".join(text.split())
    text = _CALLED_PROCESS_RE.sub(r"subprocess \1", text)
    text = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", text)
    text = _URL_QUERY_RE.sub(r"\1?[REDACTED]", text)
    text = _BEARER_BASIC_RE.sub(lambda m: f"{m.group(1) or ''}{m.group(2)} [REDACTED]", text)
    text = _QUOTED_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _UNQUOTED_SECRET_RE.sub(r"\1\2[REDACTED]", text)
    text = _CLI_SECRET_RE.sub(r"\1 [REDACTED]", text)
    if len(text) > limit:
        text = text[: max(0, limit - 3)].rstrip() + "..."
    return text or "unknown worker error"


class _RedactingLogFilter(logging.Filter):
    """Sanitize all log messages emitted by upstream/peripheral modules during worker runs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = sanitize_message(rendered, MAX_ERROR_MESSAGE_CHARS)
        record.args = ()
        if record.exc_info:
            exc_val = record.exc_info[1] if len(record.exc_info) >= 2 else None
            record.exc_info = None
            record.exc_text = (
                sanitize_message(exc_val, MAX_ERROR_MESSAGE_CHARS)
                if exc_val is not None
                else None
            )
        elif record.exc_text:
            record.exc_text = sanitize_message(record.exc_text, MAX_ERROR_MESSAGE_CHARS)
        return True


@contextlib.contextmanager
def _redacting_logging():
    redactor = _RedactingLogFilter()
    root_logger = logging.getLogger()
    root_logger.addFilter(redactor)
    attached_handlers: list[logging.Handler] = []
    for handler in list(root_logger.handlers):
        handler.addFilter(redactor)
        attached_handlers.append(handler)
    last_resort = getattr(logging, "lastResort", None)
    if isinstance(last_resort, logging.Handler):
        last_resort.addFilter(redactor)
        attached_handlers.append(last_resort)

    old_factory = logging.getLogRecordFactory()

    def _redacting_record_factory(*args, **kwargs):
        record = old_factory(*args, **kwargs)
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        record.msg = sanitize_message(rendered, MAX_ERROR_MESSAGE_CHARS)
        record.args = ()
        if record.exc_info:
            exc_val = record.exc_info[1] if len(record.exc_info) >= 2 else None
            record.exc_info = None
            record.exc_text = (
                sanitize_message(exc_val, MAX_ERROR_MESSAGE_CHARS)
                if exc_val is not None
                else None
            )
        elif record.exc_text:
            record.exc_text = sanitize_message(record.exc_text, MAX_ERROR_MESSAGE_CHARS)
        return record

    logging.setLogRecordFactory(_redacting_record_factory)
    try:
        yield redactor
    finally:
        logging.setLogRecordFactory(old_factory)
        root_logger.removeFilter(redactor)
        for handler in attached_handlers:
            handler.removeFilter(redactor)


@contextlib.contextmanager
def _with_umask(mask: int):
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


def _record_warning(warnings: list[dict[str, str]], code: str, message: str) -> None:
    if len(warnings) >= MAX_WARNINGS:
        return
    warnings.append(
        {
            "code": code,
            "message": sanitize_message(message, MAX_WARNING_MESSAGE_CHARS),
        }
    )


def _open_dir_fd(path: Path, field_name: str, *, require_private_0700: bool) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        dir_fd = os.open(path, flags)
    except OSError as error:
        raise InvalidRequestError(f"{field_name} cannot be opened as a directory: {error}") from error
    try:
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode):
            raise InvalidRequestError(f"{field_name} must be a directory")
        if require_private_0700:
            if info.st_uid != os.geteuid():
                raise InvalidRequestError(f"{field_name} must be owned by the current user")
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise InvalidRequestError(f"{field_name} must have exact private 0700 permissions")
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _openat_regular_readonly(dir_fd: int, name: str, field_name: str) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | os.O_CLOEXEC
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as error:
        raise StubWorkerError("unsafe_path", f"{field_name} cannot be opened safely: {error}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise StubWorkerError("invalid_output", f"expected regular file: {field_name}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _sha256_fd(fd: int) -> tuple[int, str]:
    hasher = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            break
        hasher.update(chunk)
        total += len(chunk)
    return total, hasher.hexdigest()


def _sha256_at(dir_fd: int, name: str, field_name: str) -> tuple[int, str]:
    fd = _openat_regular_readonly(dir_fd, name, field_name)
    try:
        return _sha256_fd(fd)
    finally:
        os.close(fd)


def _read_bounded_at(dir_fd: int, name: str, max_bytes: int, field_name: str) -> bytes:
    fd = _openat_regular_readonly(dir_fd, name, field_name)
    try:
        info = os.fstat(fd)
        if info.st_size > max_bytes:
            raise InvalidRequestError(f"{field_name} exceeds maximum allowed size")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise InvalidRequestError(f"{field_name} exceeds maximum allowed size")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_at(dir_fd: int, name: str, data: bytes, *, mode: int = 0o600) -> None:
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise StubWorkerError("unsafe_path", f"invalid output filename: {name!r}")
    try:
        existing = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise StubWorkerError("unsafe_path", f"refusing to overwrite non-regular entry: {name}")

    tmp_name = f".omarchy-tmp-{secrets.token_hex(8)}"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | os.O_CLOEXEC
    )
    fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    created = True
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
        os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created = False
        try:
            os.fsync(dir_fd)
        except OSError as error:
            raise _PostReplaceFsyncError(error.errno, error.strerror) from error
    finally:
        if fd >= 0:
            os.close(fd)
        if created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _atomic_copy_at(
    src_dir_fd: int,
    src_name: str,
    dst_dir_fd: int,
    dst_name: str,
    *,
    mode: int = 0o600,
) -> tuple[int, str]:
    src_fd = _openat_regular_readonly(src_dir_fd, src_name, src_name)
    tmp_name = f".omarchy-stage-{secrets.token_hex(8)}"
    dst_fd = -1
    created = False
    try:
        try:
            existing = os.lstat(dst_name, dir_fd=dst_dir_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise StubWorkerError("unsafe_path", f"refusing non-regular destination: {dst_name}")
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | os.O_CLOEXEC
        )
        dst_fd = os.open(tmp_name, flags, 0o600, dir_fd=dst_dir_fd)
        created = True
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(src_fd, 1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                n = os.write(dst_fd, view[written:])
                if n <= 0:
                    raise OSError("short write")
                written += n
        os.fsync(dst_fd)
        os.fchmod(dst_fd, mode)
        os.close(dst_fd)
        dst_fd = -1
        os.replace(tmp_name, dst_name, src_dir_fd=dst_dir_fd, dst_dir_fd=dst_dir_fd)
        created = False
        os.fsync(dst_dir_fd)
        return total, hasher.hexdigest()
    finally:
        os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)
        if created:
            try:
                os.unlink(tmp_name, dir_fd=dst_dir_fd)
            except OSError:
                pass


def _open_or_create_private_subdir(parent_fd: int, *components: str) -> int:
    """Walk/create nested 0700 directories relative to parent_fd and return leaf dir FD."""
    current_fd = os.dup(parent_fd)
    try:
        for comp in components:
            if comp in ("", ".", "..") or "/" in comp or "\\" in comp:
                raise StubWorkerError("unsafe_path", f"invalid directory component: {comp!r}")
            try:
                os.mkdir(comp, 0o700, dir_fd=current_fd)
            except FileExistsError:
                pass
            next_fd = os.open(
                comp,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC,
                dir_fd=current_fd,
            )
            try:
                info = os.fstat(next_fd)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o700
                ):
                    raise StubWorkerError("unsafe_path", f"staging directory is not private 0700: {comp}")
            except BaseException:
                os.close(next_fd)
                raise
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except BaseException:
        os.close(current_fd)
        raise


def _open_existing_subdir_fd(parent_fd: int, *components: str, field_name: str) -> int:
    current_fd = os.dup(parent_fd)
    try:
        for comp in components:
            if comp in ("", ".", "..") or "/" in comp or "\\" in comp:
                raise StubWorkerError("unsafe_path", f"invalid path component in {field_name}: {comp!r}")
            try:
                next_fd = os.open(
                    comp,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC,
                    dir_fd=current_fd,
                )
            except OSError as error:
                raise StubWorkerError("unsafe_path", f"cannot open directory in {field_name}: {error}") from error
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except BaseException:
        os.close(current_fd)
        raise


def _validate_raw_path_string(raw: object, field_name: str, *, require_absolute: bool = True) -> str:
    if not isinstance(raw, str) or not raw:
        raise InvalidRequestError(f"{field_name} must be a non-empty path string")
    if "\x00" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise InvalidRequestError(f"{field_name} contains invalid control characters")
    if "\\" in raw:
        raise InvalidRequestError(f"{field_name} contains unsupported path separator")
    posix = PurePosixPath(raw)
    if require_absolute and not posix.is_absolute():
        raise InvalidRequestError(f"{field_name} must be an absolute path")
    if ".." in posix.parts:
        raise InvalidRequestError(f"{field_name} must not contain path traversal")
    return raw


def _reject_symlink_ancestors(path: Path, field_name: str, *, leaf_must_exist: bool) -> None:
    """Walk every path component from root and reject non-system symlinks."""
    if not path.is_absolute():
        path = Path(os.path.abspath(str(path)))
    current = Path(path.anchor)
    parts = path.parts[1:]
    for idx, part in enumerate(parts):
        if part in ("", "."):
            continue
        if part == "..":
            raise InvalidRequestError(f"{field_name} must not contain path traversal")
        current = current / part
        is_leaf = idx == len(parts) - 1
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            if is_leaf and not leaf_must_exist:
                return
            raise InvalidRequestError(f"{field_name} does not exist") from None
        except OSError as error:
            raise InvalidRequestError(f"{field_name} cannot be inspected: {error}") from error
        if stat.S_ISLNK(info.st_mode):
            if is_leaf:
                raise InvalidRequestError(f"{field_name} must not be a symbolic link")
            allowed_target = _ALLOWED_SYSTEM_SYMLINKS.get(str(current))
            try:
                actual_target = os.readlink(current)
            except OSError as error:
                raise InvalidRequestError(f"{field_name} symlink cannot be read: {error}") from error
            if allowed_target is None or actual_target != allowed_target:
                raise InvalidRequestError(f"{field_name} traverses a symbolic link")


def _validate_private_directory(raw: object, field_name: str) -> Path:
    path_str = _validate_raw_path_string(raw, field_name, require_absolute=True)
    path = Path(path_str)
    _reject_symlink_ancestors(path, field_name, leaf_must_exist=True)
    fd = _open_dir_fd(path, field_name, require_private_0700=True)
    os.close(fd)
    return path.resolve(strict=True)


def _validate_assets_directory(raw: object, field_name: str = "assets_dir") -> Path:
    path_str = _validate_raw_path_string(raw, field_name, require_absolute=True)
    path = Path(path_str)
    _reject_symlink_ancestors(path, field_name, leaf_must_exist=True)
    fd = _open_dir_fd(path, field_name, require_private_0700=False)
    try:
        info = os.fstat(fd)
        if info.st_uid not in (0, os.geteuid()):
            raise InvalidRequestError(f"{field_name} must be owned by root or the current user")
        if info.st_mode & 0o022:
            raise InvalidRequestError(f"{field_name} must not be group- or world-writable")
    finally:
        os.close(fd)
    return path.resolve(strict=True)


def _validate_uuid(raw: object, field_name: str) -> str:
    if not isinstance(raw, str) or UUID_PATTERN.fullmatch(raw) is None:
        raise InvalidRequestError(f"{field_name} must be a canonical UUID")
    normalized = raw.upper()
    if uuid.UUID(normalized).int == 0:
        raise InvalidRequestError(f"{field_name} must not be the nil UUID")
    return normalized


def _validate_https_ipsw_url(url: str, *, error_cls=InvalidRequestError, error_code: str | None = None) -> str:
    def fail(msg: str) -> None:
        if error_code is not None:
            raise error_cls(error_code, msg)
        raise error_cls(msg)

    if (
        not isinstance(url, str)
        or not url
        or len(url) > 2048
        or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url)
        or "?" in url
        or "#" in url
    ):
        fail("ipsw.url must be a clean Apple CDN HTTPS IPSW/OTA URL without query or fragment")
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        if error_code is not None:
            raise error_cls(error_code, "ipsw.url contains an invalid port") from error
        raise error_cls("ipsw.url contains an invalid port") from error
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or not parsed.hostname
        or parsed.hostname.lower() not in ALLOWED_IPSW_HOSTS
        or port not in (None, 443)
        or parsed.query != ""
        or parsed.fragment != ""
        or not parsed.path
        or ".." in PurePosixPath(parsed.path).parts
        or not parsed.path.endswith((".ipsw", ".zip"))
        or not url.endswith((".ipsw", ".zip"))
    ):
        fail("ipsw.url must be an authenticated Apple CDN HTTPS IPSW/OTA URL")
    return url


def _validate_ipsw(raw: object) -> IPSWSpec:
    if not isinstance(raw, dict):
        raise InvalidRequestError("ipsw must be a JSON object")
    unknown = set(raw) - ALLOWED_IPSW_KEYS
    if unknown:
        raise InvalidRequestError(f"unknown ipsw keys: {', '.join(sorted(unknown))}")
    missing = {"version", "url"} - set(raw)
    if missing:
        raise InvalidRequestError(f"missing ipsw keys: {', '.join(sorted(missing))}")

    version = raw["version"]
    if (
        not isinstance(version, str)
        or not version
        or version != version.strip()
        or IPSW_VERSION_PATTERN.fullmatch(version) is None
    ):
        raise InvalidRequestError("ipsw.version is invalid")

    sha256_value: str | None = None
    if "sha256" in raw:
        candidate_sha = raw["sha256"]
        if not isinstance(candidate_sha, str) or SHA256_LOWER_PATTERN.fullmatch(candidate_sha) is None:
            raise InvalidRequestError("ipsw.sha256 must be a 64-character lowercase hex digest")
        sha256_value = candidate_sha

    url = raw["url"]
    if (
        not isinstance(url, str)
        or not url
        or len(url) > 2048
        or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url)
    ):
        raise InvalidRequestError("ipsw.url is invalid")

    if url.startswith("https://"):
        if sha256_value is not None:
            raise InvalidRequestError(
                "ipsw.sha256 is only supported for local IPSW files; remote HTTPS URLs stream range requests"
            )
        _validate_https_ipsw_url(url)
        return IPSWSpec(version=version, url=url, sha256=None)

    if url.startswith("/"):
        if sha256_value is None:
            raise InvalidRequestError("local ipsw.url requires an explicit ipsw.sha256 pin")
        local = Path(_validate_raw_path_string(url, "ipsw.url", require_absolute=True))
        _reject_symlink_ancestors(local, "ipsw.url", leaf_must_exist=True)
        parent_fd = _open_dir_fd(local.parent, "ipsw.url parent", require_private_0700=True)
        try:
            fd = _openat_regular_readonly(parent_fd, local.name, "ipsw.url")
            try:
                info = os.fstat(fd)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in (0o400, 0o600):
                    raise InvalidRequestError(
                        "local ipsw.url file must be private non-executable (0400 or 0600)"
                    )
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)
        return IPSWSpec(version=version, url=str(local.resolve(strict=True)), sha256=sha256_value)

    raise InvalidRequestError("ipsw.url must be an allowlisted https:// URL or a pinned private file path")


def _stage_verified_local_ipsw(spec: IPSWSpec, work_dir_fd: int, work_dir: Path) -> IPSWSpec:
    """Copy a pinned local IPSW from one verified FD into private work_dir to eliminate TOCTOU."""
    if not spec.url.startswith("/"):
        return spec
    if spec.sha256 is None:
        raise InvalidRequestError("local ipsw.url requires an explicit ipsw.sha256 pin")
    local = Path(spec.url)
    suffix = ".ipsw" if local.name.endswith(".ipsw") else ".zip"
    staged_name = f".omarchy-ipsw-{secrets.token_hex(8)}{suffix}"
    parent_fd = _open_dir_fd(local.parent, "ipsw.url parent", require_private_0700=True)
    try:
        src_fd = _openat_regular_readonly(parent_fd, local.name, "ipsw.url")
    finally:
        os.close(parent_fd)
    dst_fd = -1
    created = False
    try:
        info = os.fstat(src_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) not in (0o400, 0o600):
            raise StubWorkerError(
                "unsafe_path",
                "local ipsw.url file must be private non-executable (0400 or 0600)",
            )
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | os.O_CLOEXEC
        )
        dst_fd = os.open(staged_name, flags, 0o600, dir_fd=work_dir_fd)
        created = True
        hasher = hashlib.sha256()
        while True:
            chunk = os.read(src_fd, 1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                n = os.write(dst_fd, view[written:])
                if n <= 0:
                    raise OSError("short write")
                written += n
        os.fsync(dst_fd)
        os.fchmod(dst_fd, 0o600)
        os.close(dst_fd)
        dst_fd = -1
        if hasher.hexdigest() != spec.sha256:
            raise StubWorkerError("ipsw_digest_mismatch", "local IPSW SHA-256 does not match ipsw.sha256")
        os.fsync(work_dir_fd)
        created = False
        return IPSWSpec(version=spec.version, url=str(work_dir / staged_name), sha256=spec.sha256)
    finally:
        os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)
        if created:
            try:
                os.unlink(staged_name, dir_fd=work_dir_fd)
            except OSError:
                pass


@contextlib.contextmanager
def _confined_urlcache(stub_module):
    """Enforce Apple CDN HTTPS allowlist across urlcache connections and HTTP redirects."""
    urlcache_mod = getattr(stub_module, "urlcache", None)
    orig_cls = getattr(urlcache_mod, "URLCache", None)
    if urlcache_mod is None or not isinstance(orig_cls, type):
        yield
        return

    class _AllowlistedURLCache(orig_cls):
        def __init__(self, url):
            _validate_https_ipsw_url(
                url, error_cls=StubWorkerError, error_code="ipsw_redirect_rejected"
            )
            super().__init__(url)

        def get_con(self):
            parsed = getattr(self, "url", None)
            host = (getattr(parsed, "hostname", None) or "").lower()
            scheme = getattr(parsed, "scheme", "")
            port = getattr(parsed, "port", None)
            if scheme != "https" or host not in ALLOWED_IPSW_HOSTS or port not in (None, 443):
                raise StubWorkerError(
                    "ipsw_redirect_rejected",
                    "refusing non-allowlisted IPSW connection target",
                )
            return super().get_con()

        def get_size(self):
            for _ in range(10):
                con = self.get_con()
                con.request("HEAD", self.url.path, headers={"Connection": "keep-alive"})
                res = con.getresponse()
                res.read()
                loc = res.getheader("Location", None)
                if loc is not None:
                    resolved = urllib.parse.urljoin(self.url_str, loc)
                    _validate_https_ipsw_url(
                        resolved,
                        error_cls=StubWorkerError,
                        error_code="ipsw_redirect_rejected",
                    )
                    self.url_str = resolved
                    self.url = urllib.parse.urlparse(resolved)
                    if callable(getattr(self, "close_connection", None)):
                        self.close_connection()
                    else:
                        self.con = None
                    continue
                if getattr(res, "status", 200) >= 400:
                    raise StubWorkerError(
                        "ipsw_download_failed",
                        f"IPSW HEAD request failed with HTTP {res.status}",
                    )
                length = res.getheader("Content-length")
                if not length or not str(length).isdigit() or int(length) <= 0:
                    raise StubWorkerError(
                        "ipsw_download_failed",
                        "IPSW HEAD response missing valid Content-Length",
                    )
                return int(length)
            raise StubWorkerError("ipsw_redirect_rejected", "too many IPSW redirects")

    urlcache_mod.URLCache = _AllowlistedURLCache
    try:
        yield
    finally:
        urlcache_mod.URLCache = orig_cls


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidRequestError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def parse_request(raw: object) -> WorkerRequest:
    """Strictly parse and validate a schema_version=1 worker request."""
    if not isinstance(raw, dict):
        raise InvalidRequestError("request must be a JSON object")
    unknown = set(raw) - ALLOWED_REQUEST_KEYS
    if unknown:
        raise InvalidRequestError(f"unknown request keys: {', '.join(sorted(unknown))}")
    missing = REQUIRED_REQUEST_KEYS - set(raw)
    if missing:
        raise InvalidRequestError(f"missing required request keys: {', '.join(sorted(missing))}")

    schema_version = raw["schema_version"]
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise InvalidRequestError(f"unsupported schema_version (expected {SCHEMA_VERSION})")

    target_partition = raw["target_partition"]
    if not isinstance(target_partition, str) or PARTITION_PATTERN.fullmatch(target_partition) is None:
        raise InvalidRequestError("target_partition must match disk<N>s<M>")

    expected_partition_uuid = _validate_uuid(
        raw["expected_partition_uuid"], "expected_partition_uuid"
    )
    source_os_vgid = _validate_uuid(raw["source_os_vgid"], "source_os_vgid")
    ipsw = _validate_ipsw(raw["ipsw"])

    work_dir = _validate_private_directory(raw["work_dir"], "work_dir")
    output_dir = _validate_private_directory(raw["output_dir"], "output_dir")
    if _paths_overlap(work_dir, output_dir):
        raise InvalidRequestError("work_dir and output_dir must be disjoint directories")

    collect_firmware = True
    if "collect_firmware" in raw:
        if type(raw["collect_firmware"]) is not bool:
            raise InvalidRequestError("collect_firmware must be a boolean")
        collect_firmware = raw["collect_firmware"]

    include_installer_data = True
    if "include_installer_data" in raw:
        if type(raw["include_installer_data"]) is not bool:
            raise InvalidRequestError("include_installer_data must be a boolean")
        include_installer_data = raw["include_installer_data"]

    required_neo_peripherals: list[str] = []
    if "required_neo_peripherals" in raw:
        raw_required = raw["required_neo_peripherals"]
        if not isinstance(raw_required, list):
            raise InvalidRequestError("required_neo_peripherals must be a list")
        seen_peripherals = set()
        for item in raw_required:
            if not isinstance(item, str) or item not in VALID_NEO_PERIPHERALS:
                raise InvalidRequestError(f"unknown required_neo_peripherals entry: {item!r}")
            if item in seen_peripherals:
                raise InvalidRequestError(f"duplicate required_neo_peripherals entry: {item!r}")
            seen_peripherals.add(item)
            required_neo_peripherals.append(item)

    if not collect_firmware and required_neo_peripherals:
        raise InvalidRequestError(
            "collect_firmware cannot be false when required_neo_peripherals is non-empty"
        )

    device_class: str | None = None
    if "device_class" in raw:
        value = raw["device_class"]
        if not isinstance(value, str) or DEVICE_CLASS_PATTERN.fullmatch(value) is None:
            raise InvalidRequestError("device_class is invalid")
        device_class = value
        if not collect_firmware and device_class == "j700ap":
            raise InvalidRequestError(
                "collect_firmware cannot be false on j700ap where mandatory peripheral checks apply"
            )

    expected_disk: str | None = None
    if "expected_disk" in raw:
        value = raw["expected_disk"]
        if not isinstance(value, str) or DISK_PATTERN.fullmatch(value) is None:
            raise InvalidRequestError("expected_disk must match disk<N>")
        target_disk = target_partition.rsplit("s", 1)[0]
        if target_disk != value:
            raise InvalidRequestError("target_partition does not belong to expected_disk")
        expected_disk = value

    expected_offset_bytes: int | None = None
    if "expected_offset_bytes" in raw:
        value = raw["expected_offset_bytes"]
        if type(value) is not int or value < 0:
            raise InvalidRequestError("expected_offset_bytes must be a non-negative integer")
        expected_offset_bytes = value

    expected_size_bytes: int | None = None
    if "expected_size_bytes" in raw:
        value = raw["expected_size_bytes"]
        if type(value) is not int or value <= 0:
            raise InvalidRequestError("expected_size_bytes must be a positive integer")
        expected_size_bytes = value

    assets_dir: Path | None = None
    if "assets_dir" in raw:
        assets_dir = _validate_assets_directory(raw["assets_dir"], "assets_dir")
        if _paths_overlap(assets_dir, work_dir) or _paths_overlap(assets_dir, output_dir):
            raise InvalidRequestError("assets_dir must be disjoint from work_dir and output_dir")

    if ipsw.url.startswith("/"):
        local_ipsw = Path(ipsw.url)
        if _paths_overlap(local_ipsw, work_dir) or _paths_overlap(local_ipsw, output_dir):
            raise InvalidRequestError("local ipsw.url must be disjoint from work_dir and output_dir")

    return WorkerRequest(
        schema_version=schema_version,
        target_partition=target_partition,
        expected_partition_uuid=expected_partition_uuid,
        source_os_vgid=source_os_vgid,
        ipsw=ipsw,
        work_dir=work_dir,
        output_dir=output_dir,
        collect_firmware=collect_firmware,
        required_neo_peripherals=tuple(required_neo_peripherals),
        device_class=device_class,
        expected_disk=expected_disk,
        expected_offset_bytes=expected_offset_bytes,
        expected_size_bytes=expected_size_bytes,
        assets_dir=assets_dir,
        include_installer_data=include_installer_data,
    )


def _open_and_read_request_file(path_arg: str) -> tuple[Path, bytes]:
    raw = _validate_raw_path_string(path_arg, "--request", require_absolute=False)
    path = Path(os.path.abspath(raw))
    _reject_symlink_ancestors(path, "--request", leaf_must_exist=True)
    parent_fd = _open_dir_fd(path.parent, "--request parent", require_private_0700=False)
    try:
        try:
            data = _read_bounded_at(parent_fd, path.name, MAX_REQUEST_BYTES, "--request")
        except StubWorkerError as error:
            raise InvalidRequestError(error.safe_message) from error
    finally:
        os.close(parent_fd)
    return path.resolve(strict=True), data


def _open_result_target(path_arg: str) -> tuple[int, str, Path]:
    """Validate --result and return pinned (parent_dir_fd, leaf_name, canonical_path)."""
    raw = _validate_raw_path_string(path_arg, "--result", require_absolute=False)
    path = Path(os.path.abspath(raw))
    _reject_symlink_ancestors(path, "--result", leaf_must_exist=False)
    parent_fd = _open_dir_fd(path.parent, "--result parent", require_private_0700=True)
    try:
        try:
            leaf_info = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            leaf_info = None
        if leaf_info is not None and not stat.S_ISREG(leaf_info.st_mode):
            raise InvalidRequestError("--result must not be a symlink or directory")
        canonical = path.parent.resolve(strict=True) / path.name
        return parent_fd, path.name, canonical
    except BaseException:
        os.close(parent_fd)
        raise


def _existing_inode(path: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _ancestor_inodes(path: Path) -> set[tuple[int, int]]:
    inodes: set[tuple[int, int]] = set()
    cur = path
    for _ in range(512):
        node = _existing_inode(cur)
        if node is not None:
            inodes.add(node)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return inodes


def _paths_overlap(a: Path, b: Path) -> bool:
    """Detect path equality or containment across exact, case-folded, and inode aliases."""
    if a == b or a.is_relative_to(b) or b.is_relative_to(a):
        return True
    a_cf = Path(os.path.normcase(str(a)).casefold())
    b_cf = Path(os.path.normcase(str(b)).casefold())
    if a_cf == b_cf or a_cf.is_relative_to(b_cf) or b_cf.is_relative_to(a_cf):
        return True
    inode_a = _existing_inode(a)
    inode_b = _existing_inode(b)
    if inode_a is not None and inode_a in _ancestor_inodes(b):
        return True
    if inode_b is not None and inode_b in _ancestor_inodes(a):
        return True
    parent_a = _existing_inode(a.parent)
    parent_b = _existing_inode(b.parent)
    if parent_a is not None and parent_a == parent_b and a.name.casefold() == b.name.casefold():
        return True
    return False


def _require_all_paths_disjoint(
    request_path: Path | None,
    result_path: Path | None,
    work_dir: Path,
    output_dir: Path,
    *,
    local_ipsw_path: Path | None = None,
    assets_dir: Path | None = None,
    extra_paths: tuple[tuple[str, Path], ...] = (),
) -> None:
    labelled: list[tuple[str, Path]] = []
    if request_path is not None:
        labelled.append(("--request", request_path))
    if result_path is not None:
        labelled.append(("--result", result_path))
    labelled.extend((("work_dir", work_dir), ("output_dir", output_dir)))
    if local_ipsw_path is not None:
        labelled.append(("ipsw.url", local_ipsw_path))
    if assets_dir is not None:
        labelled.append(("assets_dir", assets_dir))
    labelled.extend(extra_paths)
    for idx, (label_a, path_a) in enumerate(labelled):
        for label_b, path_b in labelled[idx + 1 :]:
            if _paths_overlap(path_a, path_b):
                raise InvalidRequestError(
                    f"{label_a} and {label_b} must be disjoint paths",
                    result_unsafe=("--result" in (label_a, label_b)),
                )


def _valid_console_user(value: str) -> str | None:
    user = value.strip()
    if user in _IGNORED_CONSOLE_USERS:
        return None
    return user


def parse_console_user(output: bytes | str) -> str | None:
    """Return the active macOS console user from `scutil` State:/Users/ConsoleUser."""
    if isinstance(output, bytes):
        text = output.decode("utf-8", errors="replace")
    elif isinstance(output, str):
        text = output
    else:
        return None

    depth = 0
    on_console_user = None
    first_session_user = None
    session_user = None
    session_on_console = False

    def flush_session() -> None:
        nonlocal on_console_user, first_session_user, session_user, session_on_console
        if session_user is not None:
            if first_session_user is None:
                first_session_user = session_user
            if session_on_console and on_console_user is None:
                on_console_user = session_user
        session_user = None
        session_on_console = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "}":
            if depth == 3:
                flush_session()
            depth = max(0, depth - 1)
            continue
        if line.endswith("<dictionary> {") or line.endswith("<array> {") or line == "{":
            depth += 1
            if depth == 3:
                session_user = None
                session_on_console = False
            continue
        if " : " not in line:
            continue
        key, value = line.split(" : ", 1)
        key = key.strip()
        value = value.strip()
        if depth <= 1 and key == "Name":
            user = _valid_console_user(value)
            if user is not None:
                return user
            continue
        if key == "kCGSSessionUserNameKey":
            user = _valid_console_user(value)
            if user is not None:
                if depth == 3:
                    session_user = user
                elif depth == 0 and first_session_user is None:
                    first_session_user = user
        elif key == "kCGSSessionOnConsoleKey" and depth == 3:
            session_on_console = value.upper() == "TRUE"

    flush_session()
    return on_console_user or first_session_user


def read_console_user(run=None) -> str | None:
    runner = subprocess.run if run is None else run
    try:
        result = runner(
            ["/usr/sbin/scutil"],
            input=b"show State:/Users/ConsoleUser\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except OSError:
        return None
    if getattr(result, "returncode", 1) != 0:
        return None
    return parse_console_user(getattr(result, "stdout", b""))


def harden_system_info_login_user(system_module, *, read_user=None, environment=None):
    """Wrap upstream SystemInfo.fetch() so Fast User Switching cannot overwrite login_user."""
    system_info = getattr(system_module, "SystemInfo", None)
    original_fetch = getattr(system_info, "fetch", None)
    if (
        system_info is None
        or not callable(original_fetch)
        or getattr(system_info, "_omarchy_login_user_hardened", False)
    ):
        return system_info

    def fetch_with_console_user(self):
        result = original_fetch(self)
        console_user = (read_console_user if read_user is None else read_user)()
        if console_user is not None:
            self.login_user = console_user
        elif getattr(self, "boot_mode", None) == "macOS":
            current = getattr(self, "login_user", None)
            if not current or current in _IGNORED_CONSOLE_USERS:
                env = os.environ if environment is None else environment
                owner = env.get("OMARCHY_MACHINE_OWNER", "")
                if isinstance(owner, str) and MACHINE_OWNER_PATTERN.fullmatch(owner) is not None:
                    self.login_user = owner
        return result

    system_info.fetch = fetch_with_console_user
    system_info._omarchy_login_user_hardened = True
    return system_info


def harden_diskutil_partition_lookup(
    dutil,
    *,
    max_attempts: int = DISKUTIL_LIST_RETRY_ATTEMPTS,
    retry_delay: float = DISKUTIL_LIST_RETRY_DELAY_SECONDS,
    sleep=None,
):
    """Retry read-only partition discovery briefly if diskutil transiently omits a disk."""
    if dutil is None or getattr(dutil, "_omarchy_partition_lookup_hardened", False):
        return dutil
    original_get_partitions = getattr(dutil, "get_partitions", None)
    if not callable(original_get_partitions):
        return dutil

    def get_partitions_with_retry(dskname):
        get_list = getattr(dutil, "get_list", None)
        disk_parts = getattr(dutil, "disk_parts", None)
        if callable(get_list) and isinstance(disk_parts, dict) and dskname not in disk_parts:
            sleeper = time.sleep if sleep is None else sleep
            for attempt in range(1, max_attempts + 1):
                logging.warning(
                    "diskutil list omitted %r in AllDisksAndPartitions; retrying (%d/%d)...",
                    dskname,
                    attempt,
                    max_attempts,
                )
                sleeper(retry_delay)
                get_list()
                disk_parts = getattr(dutil, "disk_parts", None)
                if not isinstance(disk_parts, dict) or dskname in disk_parts:
                    break
        return original_get_partitions(dskname)

    dutil.get_partitions = get_partitions_with_retry
    dutil._omarchy_partition_lookup_hardened = True
    return dutil


def _verify_owned_recovery_mount(
    mountpoint: str,
    *,
    mounted_by_us: bool,
    attached_dev: int | None,
    parent_dev: int | None,
    allow_already_unmounted: bool = False,
) -> bool:
    """Verify mountpoint is a non-symlink directory owned by this worker's recorded st_dev.

    Called identically by both normal hdiutil detach and exception cleanup (B8).
    Rejects missing or equal (attached_dev == parent_dev) recorded device ownership unconditionally.
    """
    if not mounted_by_us:
        raise StubWorkerError(
            "ramdisk_detach_failed",
            "refusing to detach recovery mountpoint not mounted by this worker",
        )
    if attached_dev is None or parent_dev is None or attached_dev == parent_dev:
        raise StubWorkerError(
            "ramdisk_detach_failed",
            "recovery mountpoint device ownership was not established at attach time",
        )
    path = os.path.abspath(mountpoint)
    try:
        linfo = os.lstat(path)
    except FileNotFoundError:
        if allow_already_unmounted:
            return False
        raise StubWorkerError(
            "ramdisk_detach_failed",
            "recovery mountpoint disappeared before detach",
        ) from None
    except OSError as error:
        raise StubWorkerError(
            "ramdisk_detach_failed",
            f"could not inspect recovery mountpoint: {sanitize_message(error)}",
        ) from error
    if stat.S_ISLNK(linfo.st_mode) or not stat.S_ISDIR(linfo.st_mode):
        raise StubWorkerError(
            "ramdisk_detach_failed",
            "refusing to detach non-directory or symlinked recovery mountpoint",
        )
    if allow_already_unmounted and linfo.st_dev == parent_dev:
        return False
    if linfo.st_dev != attached_dev:
        raise StubWorkerError(
            "ramdisk_detach_failed",
            "recovery mountpoint device changed; refusing to detach unowned mount",
        )
    return True


class _RecoveryMountTracker:
    """subprocess proxy that tracks recovery ramdisk mount st_dev ownership and detach status."""

    def __init__(self, module, *, mountpoint: str = "recovery", replace_image: tuple[str, str] | None = None):
        self._module = module
        self._mountpoint = os.path.abspath(mountpoint)
        self._replace_image = replace_image
        self.mounted_by_us = False
        self.parent_dev: int | None = None
        self.attached_dev: int | None = None
        self.attached_device: str | None = None

    def __getattr__(self, name):
        return getattr(self._module, name)

    def _targets_our_mountpoint(self, command: list[str]) -> bool:
        for idx, arg in enumerate(command):
            if arg == "-mountpoint" and idx + 1 < len(command):
                if os.path.abspath(command[idx + 1]) == self._mountpoint:
                    return True
        if command[:2] == ["hdiutil", "detach"] and len(command) >= 3:
            if os.path.abspath(command[-1]) == self._mountpoint:
                return True
        return False

    def run(self, command, *args, **kwargs):
        cmd = list(command)
        is_attach = cmd[:2] == ["hdiutil", "attach"] and self._targets_our_mountpoint(cmd)
        is_detach = cmd[:2] == ["hdiutil", "detach"] and self._targets_our_mountpoint(cmd)
        if is_attach:
            try:
                self.parent_dev = os.lstat(os.path.dirname(self._mountpoint)).st_dev
            except OSError:
                self.parent_dev = None
        if is_attach and self._replace_image is not None:
            orig, decrypted = self._replace_image
            cmd = [decrypted if part == orig else part for part in cmd]
        if is_detach:
            _verify_owned_recovery_mount(
                self._mountpoint,
                mounted_by_us=self.mounted_by_us,
                attached_dev=self.attached_dev,
                parent_dev=self.parent_dev,
                allow_already_unmounted=False,
            )
        result = self._module.run(cmd, *args, **kwargs)
        if is_attach and getattr(result, "returncode", 0) == 0:
            self.mounted_by_us = True
            try:
                self.attached_dev = os.lstat(self._mountpoint).st_dev
            except OSError:
                self.attached_dev = None
            stdout = getattr(result, "stdout", None)
            if isinstance(stdout, bytes):
                match = re.search(rb"/dev/disk\d+(?:s\d+)?", stdout)
                if match:
                    self.attached_device = match.group(0).decode("ascii")
            elif isinstance(stdout, str):
                match = re.search(r"/dev/disk\d+(?:s\d+)?", stdout)
                if match:
                    self.attached_device = match.group(0)
        if is_detach:
            if getattr(result, "returncode", 0) != 0:
                raise StubWorkerError(
                    "ramdisk_detach_failed",
                    f"hdiutil detach failed with status {getattr(result, 'returncode', 'unknown')}",
                )
            self.mounted_by_us = False
            self.attached_dev = None
            self.attached_device = None
        return result


class _WithFallbackFirmwareArchive:
    """Rewrite camera daemon args and append extra inputs to all_firmware.tar.gz."""

    def __init__(self, module, *, include_camera_daemon: bool = False, extra_files=()):
        self._module = module
        self._include_camera_daemon = include_camera_daemon
        self._extra_files = tuple(extra_files)

    def __getattr__(self, name):
        return getattr(self._module, name)

    def run(self, command, *args, **kwargs):
        if command[:3] == ["tar", "czf", "all_firmware.tar.gz"]:
            command = list(command)
            if self._include_camera_daemon:
                at = next(
                    (
                        i
                        for i in range(len(command) - 2)
                        if command[i : i + 3] == _UPSTREAM_H13_ARCHIVE_ARGS
                    ),
                    None,
                )
                if at is not None:
                    h13 = omarchy_isp.find_daemon("recovery", "appleh13camerad")
                    if h13 is not None:
                        command[at : at + 3] = ["-C", str(h13.parent), h13.name]
                    else:
                        del command[at : at + 3]
                h16 = omarchy_isp.find_daemon("recovery", "appleh16camerad")
                if h16 is not None:
                    command += ["-C", str(h16.parent), h16.name]
            for directory, filename in self._extra_files:
                command += ["-C", directory, filename]
        return self._module.run(command, *args, **kwargs)


@contextlib.contextmanager
def _camera_firmware_collectors(stub_module, firmware_module):
    """Extend ISP extraction and archive appleh16camerad across usr/sbin and usr/libexec."""
    upstream = getattr(firmware_module, "isp", None)
    has_isp = upstream is not None and hasattr(stub_module, "ISPFWCollection")
    has_process = hasattr(stub_module, "subprocess")
    if not has_isp and not has_process:
        yield
        return
    old_isp = stub_module.ISPFWCollection if has_isp else None
    old_process = stub_module.subprocess if has_process else None
    try:
        if has_isp:
            stub_module.ISPFWCollection = omarchy_isp.collection_class(upstream)
        if has_process:
            stub_module.subprocess = _WithFallbackFirmwareArchive(
                old_process,
                include_camera_daemon=True,
            )
        yield
    except omarchy_isp.IspError as error:
        raise StubWorkerError(
            "camera_firmware_failed",
            f"Camera firmware collection failed: {error}",
        ) from error
    finally:
        if has_isp:
            stub_module.ISPFWCollection = old_isp
        if has_process:
            stub_module.subprocess = old_process


@contextlib.contextmanager
def _neo_peripheral_collectors(installer, stub_module, firmware_module):
    """Patch Neo-only ALS, required-sensor assertions, and raw ALS fallback archive."""
    if getattr(getattr(installer, "sysinfo", None), "device_class", "") != "j700ap":
        yield
        return
    try:
        raw = omarchy_als.read_lsci()
        als = omarchy_als.calibration(raw)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise StubWorkerError(
            "neo_als_failed",
            f"MacBook Neo ALS calibration collection failed: {error}",
        ) from error

    class NeoAlsCollection:
        def files(self):
            name = omarchy_als.FIRMWARE_NAME
            return [(name, firmware_module.core.FWFile(name, als))]

    upgraded_isp = omarchy_isp.collection_class(firmware_module.isp)

    class NeoIspCollection(upgraded_isp):
        def __init__(self, source_path):
            super().__init__(source_path)
            names = {name for name, _ in self.files()}
            required = {"apple/isp_" + sensor + ".dat" for sensor in NEO_REQUIRED_ISP_SENSORS}
            missing = required - names
            if missing:
                raise StubWorkerError(
                    "neo_camera_firmware_missing",
                    "MacBook Neo camera firmware is missing: " + ", ".join(sorted(missing)),
                )

    old_als = stub_module.AlsFWCollection
    old_isp = stub_module.ISPFWCollection
    old_process = stub_module.subprocess
    already_archives_camera = (
        isinstance(old_process, _WithFallbackFirmwareArchive)
        and old_process._include_camera_daemon
    )
    with tempfile.TemporaryDirectory(prefix="omarchy-neo-firmware-") as directory:
        with open(os.path.join(directory, "j700-exbright-LSCI.bin"), "wb") as output:
            output.write(raw)
        try:
            stub_module.AlsFWCollection = NeoAlsCollection
            stub_module.ISPFWCollection = NeoIspCollection
            stub_module.subprocess = _WithFallbackFirmwareArchive(
                old_process,
                include_camera_daemon=not already_archives_camera,
                extra_files=((directory, "j700-exbright-LSCI.bin"),),
            )
            yield
        except omarchy_isp.IspError as error:
            raise StubWorkerError(
                "neo_camera_firmware_failed",
                f"MacBook Neo camera firmware collection failed: {error}",
            ) from error
        finally:
            stub_module.AlsFWCollection = old_als
            stub_module.ISPFWCollection = old_isp
            stub_module.subprocess = old_process


@contextlib.contextmanager
def _installed_macos_wifi(installer, stub_module, firmware_module):
    """Collect BCM4388 rev C2 Wi-Fi from installed macOS when Recovery lacks the board."""
    upstream = getattr(firmware_module, "wifi", None)
    if upstream is None or not hasattr(stub_module, "WiFiFWCollection"):
        yield None
        return
    device = getattr(getattr(installer, "sysinfo", None), "device_class", "")
    machine = device[:-2] if device.endswith("ap") else device
    kwargs = {"read_board": lambda: None} if device == "j700ap" else {}
    with omarchy_wifi.collectors(stub_module, upstream, machine, **kwargs) as radios:
        yield radios


@contextlib.contextmanager
def _newer_trackpad_keys(firmware_module):
    """Map C1FE multitouch keys (MacBook Neo trackpad) to trackpad firmware."""
    multitouch = getattr(firmware_module, "multitouch", None)
    if multitouch is None:
        yield
        return
    original = multitouch.device_key_to_kind

    def device_key_to_kind(key):
        if key.startswith("C1FE"):
            return multitouch.DEVICE_KIND_TRACKPAD
        return original(key)

    multitouch.device_key_to_kind = device_key_to_kind
    try:
        yield
    finally:
        multitouch.device_key_to_kind = original


def _detach_recovery_ramdisk(
    mountpoint: str = "recovery",
    *,
    mounted_by_us: bool = True,
    expected_dev: int | None = None,
    parent_dev: int | None = None,
) -> None:
    path = os.path.abspath(mountpoint)
    should_detach = _verify_owned_recovery_mount(
        path,
        mounted_by_us=mounted_by_us,
        attached_dev=expected_dev,
        parent_dev=parent_dev,
        allow_already_unmounted=True,
    )
    if not should_detach:
        return

    last_error: str = "non-zero exit status"
    for command in (
        ["hdiutil", "detach", "-quiet", path],
        ["hdiutil", "detach", "-quiet", "-force", path],
    ):
        try:
            proc = subprocess.run(command, check=False)
        except OSError as error:
            raise StubWorkerError(
                "ramdisk_detach_failed",
                f"could not execute hdiutil detach: {sanitize_message(error)}",
            ) from error
        if proc.returncode == 0:
            return
        last_error = f"exit status {proc.returncode}"
    raise StubWorkerError(
        "ramdisk_detach_failed",
        f"could not detach recovery ramdisk ({last_error})",
    )


def _is_encrypted_at(dir_fd: int, name: str) -> bool:
    fd = _openat_regular_readonly(dir_fd, name, name)
    try:
        return os.read(fd, len(AEA_MAGIC)) == AEA_MAGIC
    finally:
        os.close(fd)


def _is_encrypted(path: str) -> bool:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise StubWorkerError("unsafe_path", f"expected regular image file: {os.path.basename(path)}")
        return os.read(fd, len(AEA_MAGIC)) == AEA_MAGIC
    finally:
        os.close(fd)


def _parse_restore_bundle_parts(raw_path: object) -> list[str]:
    if (
        not isinstance(raw_path, str)
        or not raw_path
        or "\\" in raw_path
        or "\x00" in raw_path
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path)
    ):
        raise StubWorkerError("unsafe_restore_bundle", "RestoreBundlePath is invalid")
    posix = PurePosixPath(raw_path)
    if posix.is_absolute() or ".." in posix.parts:
        raise StubWorkerError("unsafe_restore_bundle", "RestoreBundlePath escapes Preboot volume")
    parts = [p for p in posix.parts if p not in ("", ".")]
    if not parts:
        raise StubWorkerError("unsafe_restore_bundle", "RestoreBundlePath must name a subdirectory")
    return parts


def _validate_restore_bundle_path(
    pb_vgid: str,
    raw_path: object,
    *,
    require_exists: bool = False,
) -> Path:
    """Strictly confine bootcaches['bless2']['RestoreBundlePath'] inside pb_vgid using O_NOFOLLOW."""
    parts = _parse_restore_bundle_parts(raw_path)
    root = Path(pb_vgid)
    # Unconditionally reject non-system symlink ancestors and symlinked root/parent (B4).
    try:
        _reject_symlink_ancestors(root, "Preboot volume root", leaf_must_exist=require_exists)
    except InvalidRequestError as error:
        raise StubWorkerError("unsafe_restore_bundle", error.safe_message) from error
    try:
        parent_info = os.lstat(root.parent)
    except FileNotFoundError:
        parent_info = None
    except OSError as error:
        raise StubWorkerError(
            "unsafe_restore_bundle", f"Preboot parent cannot be inspected: {sanitize_message(error)}"
        ) from error
    if parent_info is not None and (stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode)):
        raise StubWorkerError("unsafe_restore_bundle", "Preboot parent is not a real directory")
    try:
        root_info = os.lstat(root)
    except FileNotFoundError:
        if require_exists:
            raise StubWorkerError("unsafe_restore_bundle", "Preboot volume root is missing") from None
        return root.joinpath(*parts)
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise StubWorkerError("unsafe_restore_bundle", "Preboot volume root is not a real directory")

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        cur_fd = os.open(root, flags)
    except OSError as error:
        raise StubWorkerError("unsafe_restore_bundle", f"cannot open Preboot volume root: {error}") from error
    try:
        cur_info = os.fstat(cur_fd)
        if (
            not stat.S_ISDIR(cur_info.st_mode)
            or cur_info.st_dev != root_info.st_dev
            or cur_info.st_ino != root_info.st_ino
        ):
            raise StubWorkerError("unsafe_restore_bundle", "Preboot volume root changed while inspecting")
        for comp in parts:
            try:
                comp_info = os.lstat(comp, dir_fd=cur_fd)
            except FileNotFoundError:
                if require_exists:
                    raise StubWorkerError("unsafe_restore_bundle", "RestoreBundlePath directory is missing") from None
                break
            if stat.S_ISLNK(comp_info.st_mode) or not stat.S_ISDIR(comp_info.st_mode):
                raise StubWorkerError("unsafe_restore_bundle", f"RestoreBundlePath component is unsafe: {comp}")
            try:
                next_fd = os.open(comp, flags, dir_fd=cur_fd)
            except OSError as error:
                raise StubWorkerError("unsafe_restore_bundle", f"RestoreBundlePath component cannot be opened: {comp}") from error
            os.close(cur_fd)
            cur_fd = next_fd
    finally:
        os.close(cur_fd)
    return root.joinpath(*parts)


def _open_restore_bundle_dir_fd(pb_vgid: str, raw_path: object) -> tuple[int, Path]:
    """Open RestoreBundlePath leaf directory strictly via O_NOFOLLOW at every component."""
    _validate_restore_bundle_path(pb_vgid, raw_path, require_exists=True)
    parts = _parse_restore_bundle_parts(raw_path)
    root = Path(pb_vgid)
    try:
        root_info = os.lstat(root)
    except OSError as error:
        raise StubWorkerError("unsafe_restore_bundle", f"Preboot volume root is missing: {error}") from error
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise StubWorkerError("unsafe_restore_bundle", "Preboot volume root is not a real directory")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        cur_fd = os.open(root, flags)
    except OSError as error:
        raise StubWorkerError("unsafe_restore_bundle", f"cannot open Preboot volume root: {error}") from error
    try:
        for comp in parts:
            try:
                comp_info = os.lstat(comp, dir_fd=cur_fd)
            except FileNotFoundError:
                raise StubWorkerError("unsafe_restore_bundle", "RestoreBundlePath directory is missing") from None
            if stat.S_ISLNK(comp_info.st_mode) or not stat.S_ISDIR(comp_info.st_mode):
                raise StubWorkerError("unsafe_restore_bundle", f"RestoreBundlePath component is unsafe: {comp}")
            try:
                next_fd = os.open(comp, flags, dir_fd=cur_fd)
            except OSError as error:
                raise StubWorkerError("unsafe_restore_bundle", f"RestoreBundlePath cannot be opened: {comp}") from error
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd, root.joinpath(*parts)
    except BaseException:
        os.close(cur_fd)
        raise


def _stage_copy_before_replace(
    src_dir_fd: int,
    src_name: str,
    target_dir_fd: int,
    *,
    mode: int,
) -> str:
    """Copy src_name into an exclusive temp file inside target_dir_fd, fsync, and return tmp_name."""
    src_fd = _openat_regular_readonly(src_dir_fd, src_name, src_name)
    tmp_name = f".omarchy-replace-{secrets.token_hex(8)}"
    dst_fd = -1
    created = False
    try:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | os.O_CLOEXEC
        )
        dst_fd = os.open(tmp_name, flags, 0o600, dir_fd=target_dir_fd)
        created = True
        while True:
            chunk = os.read(src_fd, 1024 * 1024)
            if not chunk:
                break
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                n = os.write(dst_fd, view[written:])
                if n <= 0:
                    raise OSError("short write")
                written += n
        os.fsync(dst_fd)
        os.fchmod(dst_fd, mode)
        os.close(dst_fd)
        dst_fd = -1
        created = False
        return tmp_name
    finally:
        os.close(src_fd)
        if dst_fd >= 0:
            os.close(dst_fd)
        if created:
            try:
                os.unlink(tmp_name, dir_fd=target_dir_fd)
            except OSError:
                pass


def _replace_confined_regular_at(
    src_dir_fd: int,
    src_name: str,
    target_dir_fd: int,
    target_name: str,
    *,
    mode: int = 0o644,
) -> None:
    """Replace a confined regular file atomically, falling back to unlink-first only on pre-replace ENOSPC.

    On space-constrained APFS stub containers, a large decrypted macOS BaseSystem image
    cannot always coexist beside the encrypted copy during staging. When staging hits
    ENOSPC *before* os.replace publishes the new file, we re-verify via fstatat that the
    target is still a confined regular file before unlinking and writing the replacement.
    Post-replace fsync errors NEVER trigger unlink-first fallback.
    """
    try:
        target_info = os.lstat(target_name, dir_fd=target_dir_fd)
    except OSError as error:
        raise StubWorkerError("unsafe_restore_bundle", f"target image is missing: {target_name}") from error
    if not stat.S_ISREG(target_info.st_mode):
        raise StubWorkerError("unsafe_restore_bundle", f"refusing to replace non-regular image: {target_name}")

    try:
        tmp_name = _stage_copy_before_replace(src_dir_fd, src_name, target_dir_fd, mode=mode)
    except OSError as error:
        if error.errno != errno.ENOSPC:
            raise
        recheck = os.lstat(target_name, dir_fd=target_dir_fd)
        if not stat.S_ISREG(recheck.st_mode):
            raise StubWorkerError("unsafe_restore_bundle", f"target image changed type: {target_name}") from error
        os.unlink(target_name, dir_fd=target_dir_fd)
        tmp_name = _stage_copy_before_replace(src_dir_fd, src_name, target_dir_fd, mode=mode)

    try:
        os.replace(tmp_name, target_name, src_dir_fd=target_dir_fd, dst_dir_fd=target_dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name, dir_fd=target_dir_fd)
        except OSError:
            pass
        raise
    # Post-replace fsync runs outside the ENOSPC unlink fallback so a published image is never deleted.
    os.fsync(target_dir_fd)


def _decrypt_into_tempdir(image: str, temp_dir: Path, counter: int) -> Path:
    destination = temp_dir / f"decrypted-{counter}-{os.path.basename(image)}"
    try:
        omarchy_apple_aea.decrypt(image, str(destination))
    except (OSError, subprocess.CalledProcessError, omarchy_apple_aea.AppleInputError) as error:
        raise StubWorkerError(
            "aea_decrypt_failed",
            f"could not decrypt {os.path.basename(image)}: {sanitize_message(error)}",
        ) from error
    return destination


def _use_decrypted_images(installer) -> None:
    """Decrypt macOS 26 AEA recovery and ExclaveOS images in place inside the stub."""
    rec_root = Path(installer.osi.recovery)
    rec_fd = _open_dir_fd(rec_root, "stub Recovery volume", require_private_0700=False)
    try:
        stub_fw_fd = _open_existing_subdir_fd(
            rec_fd,
            installer.osi.vgid,
            "usr",
            "standalone",
            "firmware",
            field_name="stub recovery firmware",
        )
    finally:
        os.close(rec_fd)

    restore_fd = -1
    try:
        if not _is_encrypted_at(stub_fw_fd, "arm64eBaseSystem.dmg"):
            return
        stub_image = os.path.join(
            installer.osi.recovery,
            installer.osi.vgid,
            "usr/standalone/firmware/arm64eBaseSystem.dmg",
        )
        bless2 = (
            installer.bootcaches.get("bless2")
            if isinstance(getattr(installer, "bootcaches", None), dict)
            else None
        )
        if not isinstance(bless2, dict):
            raise StubWorkerError("unsafe_restore_bundle", "bootcaches bless2 metadata is invalid")
        restore_fd, restore_path = _open_restore_bundle_dir_fd(
            installer.pb_vgid, bless2.get("RestoreBundlePath", RESTORE_BUNDLE_PATH)
        )

        with tempfile.TemporaryDirectory(prefix="omarchy-decrypted-", dir=os.getcwd()) as tmp:
            temp_dir = Path(tmp)
            os.chmod(temp_dir, 0o700)
            temp_fd = _open_dir_fd(temp_dir, "decrypted temp dir", require_private_0700=True)
            try:
                host_image = _decrypt_into_tempdir(stub_image, temp_dir, 0)
                host_fd = _openat_regular_readonly(temp_fd, host_image.name, "decrypted recovery image")
                try:
                    size = os.fstat(host_fd).st_size
                    trailer = b""
                    if size >= 512:
                        os.lseek(host_fd, size - 512, os.SEEK_SET)
                        trailer = os.read(host_fd, 4)
                finally:
                    os.close(host_fd)
                if trailer != b"koly":
                    raise StubWorkerError(
                        "invalid_recovery_image",
                        "the decrypted recovery image is not a disk image",
                    )
                copies: list[tuple[str, int, str]] = [
                    (host_image.name, stub_fw_fd, "arm64eBaseSystem.dmg")
                ]
                counter = 1
                for name in sorted(os.listdir(restore_fd)):
                    info = os.lstat(name, dir_fd=restore_fd)
                    if stat.S_ISLNK(info.st_mode):
                        raise StubWorkerError(
                            "unsafe_restore_bundle", f"symlink inside RestoreBundlePath: {name}"
                        )
                    if not stat.S_ISREG(info.st_mode) or not _is_encrypted_at(restore_fd, name):
                        continue
                    decrypted = _decrypt_into_tempdir(str(restore_path / name), temp_dir, counter)
                    copies.append((decrypted.name, restore_fd, name))
                    counter += 1
                for src_name, target_fd, target_name in copies:
                    _replace_confined_regular_at(temp_fd, src_name, target_fd, target_name, mode=0o644)
                    os.unlink(src_name, dir_fd=temp_fd)
            finally:
                os.close(temp_fd)
    finally:
        os.close(stub_fw_fd)
        if restore_fd >= 0:
            os.close(restore_fd)


def _validate_step2_environment(environment=None) -> tuple[str, str]:
    env = os.environ if environment is None else environment
    owner = env.get("OMARCHY_MACHINE_OWNER", "")
    if owner and MACHINE_OWNER_PATTERN.fullmatch(owner) is None:
        raise StubWorkerError("invalid_step2_config", "machine owner name is invalid for Recovery setup")
    title = env.get("OMARCHY_INSTALLER_NAME") or (env.get("DISTRO", "Omarchy") + " installer")
    if INSTALLER_TITLE_PATTERN.fullmatch(title) is None:
        raise StubWorkerError("invalid_step2_config", "installer name is invalid for Recovery setup")
    return owner, title


def _write_step2(installer, *, environment=None) -> None:
    """Write Omarchy's hardened Recovery step2.sh (parity with omarchy_asahi._write_step2)."""
    owner, title = _validate_step2_environment(environment)
    vgid = getattr(getattr(installer, "osi", None), "vgid", None)
    preboot_vgid = getattr(getattr(installer, "osi", None), "preboot_vgid", None)
    for name, value in (("volume group", vgid), ("Preboot volume group", preboot_vgid)):
        if not isinstance(value, str) or UUID_PATTERN.fullmatch(value) is None:
            raise StubWorkerError("invalid_step2_config", f"{name} is invalid for Recovery setup")

    step2_raw = getattr(installer, "step2_sh", None)
    system_root = getattr(getattr(installer, "osi", None), "system", None)
    if not isinstance(step2_raw, str) or not step2_raw or not isinstance(system_root, str) or not system_root:
        raise StubWorkerError("invalid_step2_config", "step2.sh destination path is unavailable")

    step2_path = Path(step2_raw)
    system_path = Path(system_root)
    if system_path.is_symlink() or not system_path.is_dir():
        raise StubWorkerError("unsafe_path", "stub System volume mount is missing or symlinked")
    resolved_system = system_path.resolve(strict=True)
    try:
        rel_step2 = step2_path.relative_to(system_path)
    except ValueError:
        try:
            rel_step2 = step2_path.relative_to(resolved_system)
        except ValueError as error:
            raise StubWorkerError("unsafe_path", "step2.sh destination escapes stub System volume") from error
    if not rel_step2.parts or any(part in ("", ".", "..") for part in rel_step2.parts):
        raise StubWorkerError("unsafe_path", "step2.sh path is invalid")

    allow_custom_args = getattr(getattr(installer, "sysinfo", None), "device_class", "") == "j700ap"
    disclosure = (
        'echo "Custom Aura boot arguments, including USB proxy mode, will be allowed."'
        if allow_custom_args
        else ""
    )
    script = (
        STEP2_SCRIPT.replace("##TITLE##", title)
        .replace("##VGID##", vgid)
        .replace("##PREBOOT##", preboot_vgid)
        .replace("##OWNER##", owner)
        .replace("##BOOT_POLICY_DISCLOSURE##", disclosure)
        .replace("##BOOT_POLICY##", "-nca" if allow_custom_args else "-nc")
    )
    sys_fd = _open_dir_fd(resolved_system, "stub System volume", require_private_0700=False)
    try:
        parent_fd = _open_existing_subdir_fd(sys_fd, *rel_step2.parts[:-1], field_name="step2.sh parent")
        try:
            _atomic_write_at(parent_fd, rel_step2.parts[-1], script.encode("utf-8"), mode=0o755)
        finally:
            os.close(parent_fd)
    finally:
        os.close(sys_fd)


def _validate_neo_firmware_package(pkg) -> None:
    """Verify required Neo firmware files are present in the manifest."""
    names = {entry.split()[1] for entry in pkg.manifest if len(entry.split()) >= 2}
    required = {"apple/tpmtfw-j700.bin", omarchy_als.FIRMWARE_NAME} | {
        "apple/isp_" + sensor + ".dat" for sensor in NEO_REQUIRED_ISP_SENSORS
    }
    missing = required - names
    if missing:
        raise StubWorkerError(
            "neo_firmware_incomplete",
            "MacBook Neo firmware package is incomplete: " + ", ".join(sorted(missing)),
        )


def _neo_country_policy(derive):
    """Return (files, None) or ({}, error) for Neo Wi-Fi country policy derivation."""
    try:
        files = derive() if derive is not None else {}
        missing = sorted(name for name, _country in omarchy_mt7932_policy.POLICIES if not files.get(name))
        if missing:
            raise omarchy_mt7932.Mt7932Error("missing required files: " + ", ".join(missing))
        return files, None
    except Exception as error:
        return {}, error


def _collect_neo_radios(
    installer,
    pkg,
    firmware_module,
    collect=None,
    policy=None,
    *,
    required: bool = False,
    warnings: list[dict[str, str]] | None = None,
) -> None:
    if getattr(getattr(installer, "sysinfo", None), "device_class", "") != "j700ap":
        return
    try:
        if collect is None:
            with omarchy_apple_aea.neo_radio_root() as root:
                files = omarchy_mt7932.collect(root, policy=False)
                policy_files, policy_error = _neo_country_policy(lambda: omarchy_mt7932.country_policy(root))
        else:
            files = collect()
            policy_files, policy_error = _neo_country_policy(policy)
        required_files = (
            {
                "mediatek/mt7932/" + name
                for name in (
                    omarchy_mt7932.WIFI_PATCH,
                    omarchy_mt7932.WIFI_RAM,
                    "ppr.bin",
                    "oca2.bin",
                    "wcal.bin",
                    "config-original.bin",
                )
            }
            | {"mediatek/" + name for name in omarchy_mt7932.BT_FIRMWARE}
            | {
                "mediatek/" + omarchy_mt7932.BT_PTX,
                "mediatek/j700-mt7932-btcal.bin",
                "mediatek/j700-mt7932-bdaddr.bin",
            }
        )
        if required:
            if policy_error is not None:
                raise omarchy_mt7932.Mt7932Error(f"Wi-Fi country policy: {policy_error}")
            required_files |= {name for name, _country in omarchy_mt7932_policy.POLICIES}
        files = {**files, **policy_files}
        missing = sorted(name for name in required_files if not files.get(name))
        if missing:
            raise omarchy_mt7932.Mt7932Error("missing required files: " + ", ".join(missing))
    except (
        OSError,
        ValueError,
        subprocess.CalledProcessError,
        omarchy_mt7932.Mt7932Error,
        omarchy_apple_aea.AppleInputError,
    ) as error:
        if required:
            raise StubWorkerError(
                "neo_radio_firmware_failed",
                f"MacBook Neo radio firmware collection failed: {error}",
            ) from error
        safe = sanitize_message(error, MAX_WARNING_MESSAGE_CHARS)
        logging.warning("MacBook Neo radio firmware unavailable; Wi-Fi and Bluetooth may be unavailable: %s", safe)
        if warnings is not None:
            _record_warning(warnings, "neo_radio_optional_unavailable", f"MacBook Neo radio firmware unavailable: {safe}")
        return
    if policy_error is not None:
        safe = sanitize_message(policy_error, MAX_WARNING_MESSAGE_CHARS)
        logging.warning("MacBook Neo Wi-Fi country policy unavailable; Wi-Fi will not start: %s", safe)
        if warnings is not None:
            _record_warning(
                warnings,
                "neo_wifi_policy_optional_unavailable",
                f"MacBook Neo Wi-Fi country policy unavailable: {safe}",
            )
    for name, data in sorted(files.items()):
        pkg.add_file(name, firmware_module.core.FWFile(name, data))
    logging.info("MacBook Neo radio firmware: %d files", len(files))


def _iboot_system_container(dutil) -> str:
    partition = dutil.disk_parts[dutil.find_system_disk()]["Partitions"][0]
    if partition.get("Content") != "Apple_APFS_ISC":
        raise omarchy_mesa.MesaError("the system disk does not start with its iBoot System Container")
    return "/dev/r" + partition["DeviceIdentifier"]


def _collect_neo_touch_id(
    installer,
    pkg,
    firmware_module,
    collect=None,
    sensor_present=None,
    factory_root_key=None,
    *,
    required: bool = False,
    collect_root_key: bool | None = None,
    warnings: list[dict[str, str]] | None = None,
) -> None:
    if getattr(getattr(installer, "sysinfo", None), "device_class", "") != "j700ap":
        return
    collect_fn = omarchy_mesa.collect if collect is None else collect
    sensor_fn = omarchy_mesa.has_builtin_sensor if sensor_present is None else sensor_present
    root_key_fn = omarchy_mesa.factory_root_key if factory_root_key is None else factory_root_key
    try:
        if not sensor_fn():
            logging.info("MacBook Neo has no built-in Touch ID sensor; skipping calibration")
            return
        root_key = None
        if COLLECT_NEO_ROOT_KEY if collect_root_key is None else collect_root_key:
            try:
                root_key = root_key_fn()
            except (OSError, omarchy_mesa.MesaError) as error:
                logging.warning(
                    "MacBook Neo Touch ID root key unavailable: %s",
                    sanitize_message(error, MAX_WARNING_MESSAGE_CHARS),
                )
        device = _iboot_system_container(installer.dutil)
        files = collect_fn(device) if root_key is None else collect_fn(device, root_key_record=root_key)
        if not files.get(omarchy_mesa.FIRMWARE_NAME):
            raise omarchy_mesa.MesaError("sensor is present but calibration is missing")
    except (
        OSError,
        KeyError,
        IndexError,
        subprocess.CalledProcessError,
        omarchy_mesa.MesaError,
    ) as error:
        if required:
            raise StubWorkerError(
                "neo_touch_id_failed",
                f"MacBook Neo Touch ID collection failed: {error}",
            ) from error
        safe = sanitize_message(error, MAX_WARNING_MESSAGE_CHARS)
        logging.warning("MacBook Neo Touch ID calibration unavailable; fingerprint support is optional: %s", safe)
        if warnings is not None:
            _record_warning(
                warnings,
                "neo_touch_id_optional_unavailable",
                f"MacBook Neo Touch ID calibration unavailable: {safe}",
            )
        return
    for name, data in sorted(files.items()):
        pkg.add_file(name, firmware_module.core.FWFile(name, data))
    logging.info("MacBook Neo Touch ID calibration: %d bytes", sum(map(len, files.values())))


def wrap_stub_installer(
    sysinfo,
    dutil,
    osinfo,
    *,
    upstream: UpstreamModules,
    required_neo_peripherals: tuple[str, ...] = (),
    warnings: list[dict[str, str]] | None = None,
):
    """Construct and wrap StubInstaller with Omarchy decryption, step2, and peripheral rules."""
    stub_module = upstream.stub
    firmware_module = upstream.asahi_firmware
    installer = stub_module.StubInstaller(sysinfo, dutil, osinfo)
    installer.required_neo_peripherals = list(required_neo_peripherals)

    load_identity = installer.load_identity

    def load_identity_naming_restore_bundle():
        identity = load_identity()
        bless2 = installer.bootcaches.get("bless2") if isinstance(getattr(installer, "bootcaches", None), dict) else None
        if not isinstance(bless2, dict):
            raise StubWorkerError("unsafe_restore_bundle", "bootcaches bless2 metadata is missing")
        bless2.setdefault("RestoreBundlePath", RESTORE_BUNDLE_PATH)
        _validate_restore_bundle_path(installer.pb_vgid, bless2["RestoreBundlePath"])
        return identity

    installer.load_identity = load_identity_naming_restore_bundle

    collect_firmware = installer.collect_firmware

    def _collect_firmware_with_tracking(pkg):
        image = os.path.join(
            installer.osi.recovery,
            installer.osi.vgid,
            "usr/standalone/firmware/arm64eBaseSystem.dmg",
        )
        encrypted = _is_encrypted(image)
        prev_subprocess = stub_module.subprocess
        tracker: _RecoveryMountTracker | None = None
        if encrypted:
            with tempfile.TemporaryDirectory(prefix="omarchy-collect-decrypted-", dir=os.getcwd()) as tmp:
                temp_dir = Path(tmp)
                os.chmod(temp_dir, 0o700)
                decrypted = _decrypt_into_tempdir(image, temp_dir, 0)
                tracker = _RecoveryMountTracker(
                    prev_subprocess,
                    mountpoint="recovery",
                    replace_image=(image, str(decrypted)),
                )
                stub_module.subprocess = tracker
                try:
                    return collect_firmware(pkg)
                except BaseException:
                    if tracker.mounted_by_us:
                        _detach_recovery_ramdisk(
                            "recovery",
                            mounted_by_us=tracker.mounted_by_us,
                            expected_dev=tracker.attached_dev,
                            parent_dev=tracker.parent_dev,
                        )
                    raise
                finally:
                    stub_module.subprocess = prev_subprocess
        else:
            tracker = _RecoveryMountTracker(prev_subprocess, mountpoint="recovery")
            stub_module.subprocess = tracker
            try:
                return collect_firmware(pkg)
            except BaseException:
                if tracker.mounted_by_us:
                    _detach_recovery_ramdisk(
                        "recovery",
                        mounted_by_us=tracker.mounted_by_us,
                        expected_dev=tracker.attached_dev,
                        parent_dev=tracker.parent_dev,
                    )
                raise
            finally:
                stub_module.subprocess = prev_subprocess

    def collect_firmware_wrapped(pkg):
        with (
            _newer_trackpad_keys(firmware_module),
            _camera_firmware_collectors(stub_module, firmware_module),
            _neo_peripheral_collectors(installer, stub_module, firmware_module),
            _installed_macos_wifi(installer, stub_module, firmware_module) as radios,
        ):
            result = _collect_firmware_with_tracking(pkg)
            if radios is not None:
                try:
                    radios.require()
                except omarchy_wifi.WiFiError as error:
                    raise StubWorkerError(
                        "wifi_firmware_failed",
                        f"Wi-Fi firmware collection failed: {error}",
                    ) from error
        required = getattr(installer, "required_neo_peripherals", ())
        _collect_neo_radios(
            installer,
            pkg,
            firmware_module,
            required="radio" in required,
            warnings=warnings,
        )
        _collect_neo_touch_id(
            installer,
            pkg,
            firmware_module,
            required="touch-id" in required,
            warnings=warnings,
        )
        if getattr(getattr(installer, "sysinfo", None), "device_class", "") == "j700ap":
            _validate_neo_firmware_package(pkg)
        return result

    installer.collect_firmware = collect_firmware_wrapped

    install_files = installer.install_files

    def install_files_with_decrypted_images_and_step2(cur_os):
        result = install_files(cur_os)
        _use_decrypted_images(installer)
        _write_step2(installer)
        return result

    installer.install_files = install_files_with_decrypted_images_and_step2
    return installer


def _validate_asset_stat(info: os.stat_result, label: str) -> None:
    if stat.S_ISLNK(info.st_mode):
        raise StubWorkerError("unsafe_assets", f"refusing symlink in assets tree: {label}")
    if info.st_uid not in (0, os.geteuid()):
        raise StubWorkerError("unsafe_assets", f"untrusted owner in assets tree: {label}")
    if info.st_mode & 0o022:
        raise StubWorkerError("unsafe_assets", f"group- or world-writable entry in assets tree: {label}")
    if info.st_mode & 0o6000:
        raise StubWorkerError("unsafe_assets", f"setuid/setgid bit forbidden in assets tree: {label}")


def _validate_asset_tree_recursive(dir_fd: int, label: str) -> None:
    _validate_asset_stat(os.fstat(dir_fd), label)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    for name in sorted(os.listdir(dir_fd)):
        child_label = f"{label}/{name}"
        info = os.lstat(name, dir_fd=dir_fd)
        _validate_asset_stat(info, child_label)
        if stat.S_ISDIR(info.st_mode):
            child_fd = os.open(name, flags, dir_fd=dir_fd)
            try:
                opened = os.fstat(child_fd)
                if (
                    not stat.S_ISDIR(opened.st_mode)
                    or opened.st_dev != info.st_dev
                    or opened.st_ino != info.st_ino
                ):
                    raise StubWorkerError("unsafe_assets", f"asset directory changed: {child_label}")
                _validate_asset_tree_recursive(child_fd, child_label)
            finally:
                os.close(child_fd)
        elif not stat.S_ISREG(info.st_mode):
            raise StubWorkerError("unsafe_assets", f"non-regular entry in assets tree: {child_label}")


def _validate_and_copy_tree_at(src_dir_fd: int, dst_dir_fd: int) -> None:
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    for name in sorted(os.listdir(src_dir_fd)):
        info = os.lstat(name, dir_fd=src_dir_fd)
        _validate_asset_stat(info, name)
        if stat.S_ISDIR(info.st_mode):
            os.mkdir(name, 0o755, dir_fd=dst_dir_fd)
            child_src = os.open(name, dir_flags, dir_fd=src_dir_fd)
            try:
                child_dst = os.open(name, dir_flags, dir_fd=dst_dir_fd)
            except BaseException:
                os.close(child_src)
                raise
            try:
                # Explicitly set 0755 so a restrictive caller umask (0077) cannot create 0700 app dirs.
                os.fchmod(child_dst, 0o755)
                _validate_and_copy_tree_at(child_src, child_dst)
            finally:
                os.close(child_src)
                os.close(child_dst)
        elif stat.S_ISREG(info.st_mode):
            # Preserve executable mode (0755) vs non-executable (0644) for step2/ launchers (N2).
            target_mode = 0o755 if (info.st_mode & stat.S_IXUSR) else 0o644
            _atomic_copy_at(src_dir_fd, name, dst_dir_fd, name, mode=target_mode)
        else:
            raise StubWorkerError("unsafe_assets", f"non-regular entry in assets tree: {name}")


def _validate_assets_tree_complete(assets_dir: Path) -> None:
    """Verify all Recovery stub assets exist with trusted provenance before any APFS mutation."""
    assets_fd = _open_dir_fd(assets_dir, "assets_dir", require_private_0700=False)
    try:
        _validate_asset_stat(os.fstat(assets_fd), "assets_dir")
        try:
            logo_info = os.lstat("logo.icns", dir_fd=assets_fd)
        except FileNotFoundError:
            raise StubWorkerError("missing_assets", "assets_dir is missing logo.icns") from None
        _validate_asset_stat(logo_info, "logo.icns")
        if not stat.S_ISREG(logo_info.st_mode):
            raise StubWorkerError("unsafe_assets", "logo.icns must be a regular file")
        try:
            step2_fd = os.open(
                "step2",
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC,
                dir_fd=assets_fd,
            )
        except OSError as error:
            raise StubWorkerError("missing_assets", f"assets_dir is missing step2/: {error}") from error
        try:
            # Recursively verify ownership, permissions, and file types on every descendant in step2/.
            _validate_asset_tree_recursive(step2_fd, "step2")

            for rel_dir in REQUIRED_STEP2_DIRS:
                parts = rel_dir.split("/")[1:]
                try:
                    sub_fd = _open_existing_subdir_fd(step2_fd, *parts, field_name=rel_dir)
                except StubWorkerError as error:
                    raise StubWorkerError("missing_assets", f"assets_dir is missing {rel_dir}") from error
                os.close(sub_fd)

            for rel_file in REQUIRED_STEP2_FILES:
                parts = rel_file.split("/")[1:]
                parent_fd = step2_fd
                close_parent = False
                if len(parts) > 1:
                    try:
                        parent_fd = _open_existing_subdir_fd(step2_fd, *parts[:-1], field_name=rel_file)
                    except StubWorkerError as error:
                        raise StubWorkerError("missing_assets", f"assets_dir is missing {rel_file}") from error
                    close_parent = True
                try:
                    try:
                        leaf_info = os.lstat(parts[-1], dir_fd=parent_fd)
                    except FileNotFoundError:
                        raise StubWorkerError("missing_assets", f"assets_dir is missing {rel_file}") from None
                    _validate_asset_stat(leaf_info, rel_file)
                    if not stat.S_ISREG(leaf_info.st_mode):
                        raise StubWorkerError("unsafe_assets", f"{rel_file} must be a regular file")
                    if rel_file.endswith("/Contents/MacOS/step2_launcher.sh") and (
                        leaf_info.st_mode & stat.S_IXUSR
                    ) == 0:
                        raise StubWorkerError(
                            "unsafe_assets", f"{rel_file} must have owner-executable permissions"
                        )
                finally:
                    if close_parent:
                        os.close(parent_fd)
        finally:
            os.close(step2_fd)
    finally:
        os.close(assets_fd)


def _stage_stub_assets(assets_dir: Path | None, work_dir_fd: int) -> None:
    """Validate and copy engine-root logo.icns and step2/ into empty private work_dir."""
    if assets_dir is None:
        return
    _validate_assets_tree_complete(assets_dir)
    assets_fd = _open_dir_fd(assets_dir, "assets_dir", require_private_0700=False)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        _atomic_copy_at(assets_fd, "logo.icns", work_dir_fd, "logo.icns", mode=0o644)
        os.mkdir("step2", 0o755, dir_fd=work_dir_fd)
        src_step2 = os.open("step2", dir_flags, dir_fd=assets_fd)
        try:
            dst_step2 = os.open("step2", dir_flags, dir_fd=work_dir_fd)
        except BaseException:
            os.close(src_step2)
            raise
        try:
            os.fchmod(dst_step2, 0o755)
            _validate_and_copy_tree_at(src_step2, dst_step2)
        finally:
            os.close(src_step2)
            os.close(dst_step2)
    finally:
        os.close(assets_fd)


def _normalize_archive_member_path(raw_name: str, label: str) -> str:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise StubWorkerError("invalid_firmware_output", f"invalid member name in {label}")
    if raw_name.startswith("/"):
        raise StubWorkerError("invalid_firmware_output", f"absolute member path in {label}: {raw_name}")
    parts = PurePosixPath(raw_name).parts
    if ".." in parts:
        raise StubWorkerError("invalid_firmware_output", f"path traversal in {label}: {raw_name}")
    normalized = posixpath.normpath(raw_name)
    if normalized in (".", "") or normalized.startswith("../") or normalized == "..":
        raise StubWorkerError("invalid_firmware_output", f"unsafe member path in {label}: {raw_name}")
    return normalized


def _read_regular_at(dir_fd: int, name: str, label: str) -> tuple[bytes, int, str]:
    """Read a regular non-symlink file once from dir_fd and return (bytes, size, sha256)."""
    fd = _openat_regular_readonly(dir_fd, name, label)
    try:
        chunks: list[bytes] = []
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
            hasher.update(chunk)
            total += len(chunk)
        return b"".join(chunks), total, hasher.hexdigest()
    finally:
        os.close(fd)


def _rmtree_at(parent_fd: int, name: str) -> None:
    """Recursively remove a directory tree strictly relative to parent_fd without following symlinks."""
    try:
        info = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        os.unlink(name, dir_fd=parent_fd)
        return
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    sub_fd = os.open(name, dir_flags, dir_fd=parent_fd)
    try:
        for child in os.listdir(sub_fd):
            _rmtree_at(sub_fd, child)
    finally:
        os.close(sub_fd)
    os.rmdir(name, dir_fd=parent_fd)


def _verify_firmware_tar_bytes(data: bytes) -> dict[str, tuple[str, str]]:
    """Validate vendorfw/firmware.tar bytes and return {name: ('FILE', sha256) | ('LINK', target)}."""
    if not data:
        raise StubWorkerError("invalid_firmware_output", "firmware.tar is empty")
    inventory: dict[str, tuple[str, str]] = {}
    regular_files: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            members = archive.getmembers()
            if not members:
                raise StubWorkerError("invalid_firmware_output", "firmware.tar contains no entries")
            for member in members:
                name = _normalize_archive_member_path(member.name, "firmware.tar")
                if member.isdir():
                    continue
                if name in inventory:
                    raise StubWorkerError("invalid_firmware_output", f"duplicate entry in firmware.tar: {name}")
                if member.isfile():
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise StubWorkerError("invalid_firmware_output", f"unreadable entry in firmware.tar: {name}")
                    digest = hashlib.sha256(stream.read()).hexdigest()
                    inventory[name] = ("FILE", digest)
                    regular_files.add(name)
                elif member.islnk():
                    target = _normalize_archive_member_path(member.linkname, "firmware.tar")
                    if target not in regular_files:
                        raise StubWorkerError(
                            "invalid_firmware_output",
                            f"firmware.tar hardlink {name} targets absent regular entry {target}",
                        )
                    inventory[name] = ("LINK", target)
                else:
                    raise StubWorkerError(
                        "invalid_firmware_output",
                        f"unsupported member type in firmware.tar: {name}",
                    )
    except (OSError, tarfile.TarError) as error:
        raise StubWorkerError("invalid_firmware_output", f"invalid firmware.tar: {error}") from error
    if not regular_files:
        raise StubWorkerError("invalid_firmware_output", "firmware.tar contains no regular firmware files")
    return inventory


def _verify_firmware_tar(path: Path) -> dict[str, tuple[str, str]]:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise StubWorkerError("invalid_firmware_output", f"invalid firmware.tar: {error}") from error
    return _verify_firmware_tar_bytes(data)


def _verify_fallback_tar_gz_bytes(data: bytes) -> None:
    """Validate all_firmware.tar.gz bytes: non-empty, confined, valid hardlink/symlink targets."""
    if not data:
        raise StubWorkerError("invalid_firmware_output", "all_firmware.tar.gz is empty")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            if not members:
                raise StubWorkerError("invalid_firmware_output", "all_firmware.tar.gz is empty")
            regular_files: set[str] = set()
            for member in members:
                name = _normalize_archive_member_path(member.name, "all_firmware.tar.gz")
                if member.isfile():
                    regular_files.add(name)
                elif member.isdir():
                    continue
                elif member.islnk():
                    target = _normalize_archive_member_path(member.linkname, "all_firmware.tar.gz")
                    if target not in regular_files:
                        raise StubWorkerError(
                            "invalid_firmware_output",
                            f"all_firmware.tar.gz hardlink {name} targets absent regular entry {target}",
                        )
                elif member.issym():
                    if (
                        not member.linkname
                        or "\x00" in member.linkname
                        or member.linkname.startswith("/")
                        or "\\" in member.linkname
                    ):
                        raise StubWorkerError(
                            "invalid_firmware_output",
                            f"unsafe symlink target in all_firmware.tar.gz: {member.linkname}",
                        )
                    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(name), member.linkname))
                    if (
                        resolved in ("", ".", "..")
                        or resolved.startswith("../")
                        or resolved.startswith("/")
                    ):
                        raise StubWorkerError(
                            "invalid_firmware_output",
                            f"escaping symlink in all_firmware.tar.gz: {name} -> {member.linkname}",
                        )
                else:
                    raise StubWorkerError(
                        "invalid_firmware_output",
                        f"unsupported member type in all_firmware.tar.gz: {name}",
                    )
            if not regular_files:
                raise StubWorkerError("invalid_firmware_output", "all_firmware.tar.gz contains no files")
    except (OSError, tarfile.TarError) as error:
        raise StubWorkerError("invalid_firmware_output", f"invalid all_firmware.tar.gz: {error}") from error


def _verify_fallback_tar_gz(path: Path) -> None:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise StubWorkerError("invalid_firmware_output", f"invalid all_firmware.tar.gz: {error}") from error
    _verify_fallback_tar_gz_bytes(data)


def _parse_cpio_entries(data: bytes) -> tuple[list[dict[str, object]], bytes | None]:
    """Parse and strictly validate a SVR4 newc (`070701`) CPIO archive."""
    entries: list[dict[str, object]] = []
    seen_names: set[str] = set()
    by_inode: dict[tuple[int, int, int], list[dict[str, object]]] = {}
    embedded_manifest: bytes | None = None
    offset = 0
    total = len(data)
    saw_trailer = False

    while offset < total:
        aligned = offset + ((4 - (offset & 3)) & 3)
        if aligned + 110 > total:
            raise StubWorkerError("invalid_firmware_output", "truncated CPIO header")
        if data[aligned : aligned + 6] != CPIO_NEWC_MAGIC:
            raise StubWorkerError("invalid_firmware_output", "invalid CPIO magic")
        fields: list[int] = []
        for idx in range(13):
            raw_field = data[aligned + 6 + idx * 8 : aligned + 14 + idx * 8]
            if HEX8_PATTERN.fullmatch(raw_field) is None:
                raise StubWorkerError("invalid_firmware_output", "malformed unsigned CPIO hex field")
            fields.append(int(raw_field, 16))
        inode, mode, _uid, _gid, nlink, _mtime, filesize, devmajor, devminor, _rmaj, _rmin, namesize, _chksum = fields
        if namesize == 0:
            raise StubWorkerError("invalid_firmware_output", "CPIO entry has zero namesize")
        name_start = aligned + 110
        name_end = name_start + namesize
        if name_end > total:
            raise StubWorkerError("invalid_firmware_output", "truncated CPIO entry name")
        raw_name = data[name_start:name_end]
        if not raw_name.endswith(b"\x00") or b"\x00" in raw_name[:-1]:
            raise StubWorkerError("invalid_firmware_output", "invalid NUL framing in CPIO entry name")
        try:
            name = raw_name[:-1].decode("ascii")
        except UnicodeDecodeError as error:
            raise StubWorkerError("invalid_firmware_output", "non-ASCII CPIO entry name") from error
        data_start = name_end + ((4 - (name_end & 3)) & 3)
        data_end = data_start + filesize
        if data_end > total or data_end <= offset:
            raise StubWorkerError("invalid_firmware_output", f"invalid CPIO data bounds for {name}")
        if name == "TRAILER!!!":
            if filesize != 0:
                raise StubWorkerError("invalid_firmware_output", "CPIO trailer must have zero size")
            saw_trailer = True
            offset = data_end
            break
        normalized = _normalize_archive_member_path(name, "firmware.cpio")
        if normalized in seen_names:
            raise StubWorkerError("invalid_firmware_output", f"duplicate CPIO entry: {normalized}")
        seen_names.add(normalized)
        fmt = stat.S_IFMT(mode)
        if fmt not in (stat.S_IFREG, stat.S_IFDIR):
            raise StubWorkerError("invalid_firmware_output", f"unsupported CPIO entry mode for {normalized}")
        if nlink < 1:
            raise StubWorkerError("invalid_firmware_output", f"invalid CPIO nlink for {normalized}")
        payload = data[data_start:data_end]
        digest = hashlib.sha256(payload).hexdigest() if fmt == stat.S_IFREG else None
        if normalized == "vendorfw/.vendorfw.manifest":
            if fmt != stat.S_IFREG:
                raise StubWorkerError(
                    "invalid_firmware_output",
                    "vendorfw/.vendorfw.manifest in CPIO must be a regular file",
                )
            embedded_manifest = payload
        entry = {
            "name": normalized,
            "devmajor": devmajor,
            "devminor": devminor,
            "inode": inode,
            "mode": mode,
            "nlink": nlink,
            "size": filesize,
            "sha256": digest,
        }
        entries.append(entry)
        by_inode.setdefault((devmajor, devminor, inode), []).append(entry)
        offset = data_end

    if not saw_trailer or not entries:
        raise StubWorkerError("invalid_firmware_output", "CPIO archive is empty or missing TRAILER!!!")

    trailing = data[offset:]
    if len(trailing) >= 512 or any(byte != 0 for byte in trailing):
        raise StubWorkerError(
            "invalid_firmware_output",
            "CPIO archive contains unexpected trailing data after TRAILER!!!",
        )

    for inode_key, group in by_inode.items():
        nlinks = {e["nlink"] for e in group}
        if len(nlinks) != 1:
            raise StubWorkerError(
                "invalid_firmware_output",
                f"inconsistent CPIO nlink counts for inode {inode_key}",
            )
        fmts = {stat.S_IFMT(e["mode"]) for e in group}
        if len(fmts) != 1:
            raise StubWorkerError(
                "invalid_firmware_output",
                f"inconsistent CPIO file types sharing inode {inode_key}",
            )
        declared_nlink = next(iter(nlinks))
        if next(iter(fmts)) == stat.S_IFREG:
            if declared_nlink != len(group):
                raise StubWorkerError(
                    "invalid_firmware_output",
                    f"CPIO nlink {declared_nlink} disagrees with entry count {len(group)} for inode {inode_key}",
                )
            if len(group) > 1 and any(e["size"] != 0 for e in group[1:]):
                raise StubWorkerError(
                    "invalid_firmware_output",
                    f"CPIO hardlink entry carries unexpected data for inode {inode_key}",
                )
    return entries, embedded_manifest


def _verify_cpio_archive(path: Path) -> tuple[list[dict[str, object]], bytes | None]:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise StubWorkerError("invalid_firmware_output", f"cannot read {path.name}: {error}") from error
    return _parse_cpio_entries(data)


def _parse_manifest_bytes(raw: bytes, label: str = "manifest.txt") -> tuple[bytes, dict[str, tuple[str, str]]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise StubWorkerError("invalid_firmware_output", f"cannot decode {label}: {error}") from error
    entries: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        if not line.strip():
            raise StubWorkerError("invalid_firmware_output", "vendorfw/manifest.txt contains blank line")
        parts = line.split(" ")
        if len(parts) == 4 and parts[0] == "FILE" and parts[2] == "SHA256":
            name = _normalize_archive_member_path(parts[1], "manifest.txt")
            digest = parts[3]
            if SHA256_LOWER_PATTERN.fullmatch(digest) is None:
                raise StubWorkerError("invalid_firmware_output", f"invalid digest in manifest.txt for {name}")
            if name in entries:
                raise StubWorkerError("invalid_firmware_output", f"duplicate entry in manifest.txt: {name}")
            entries[name] = ("FILE", digest)
        elif len(parts) == 3 and parts[0] == "LINK":
            name = _normalize_archive_member_path(parts[1], "manifest.txt")
            target = _normalize_archive_member_path(parts[2], "manifest.txt")
            if name in entries:
                raise StubWorkerError("invalid_firmware_output", f"duplicate entry in manifest.txt: {name}")
            entries[name] = ("LINK", target)
        else:
            raise StubWorkerError("invalid_firmware_output", f"malformed manifest.txt line: {line}")
    if not entries:
        raise StubWorkerError("invalid_firmware_output", "vendorfw/manifest.txt is empty")
    return raw, entries


def _parse_manifest(path: Path) -> tuple[bytes, dict[str, tuple[str, str]]]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise StubWorkerError("invalid_firmware_output", f"cannot read {path.name}: {error}") from error
    return _parse_manifest_bytes(raw, path.name)


def _resolve_manifest_sha256(
    manifest_entries: dict[str, tuple[str, str]],
    name: str,
) -> str | None:
    seen: set[str] = set()
    cur = name
    while cur in manifest_entries and cur not in seen:
        seen.add(cur)
        kind, value = manifest_entries[cur]
        if kind == "FILE":
            return value
        cur = value
    return None


def _cross_check_firmware_archives(
    manifest_bytes: bytes,
    manifest_entries: dict[str, tuple[str, str]],
    tar_inventory: dict[str, tuple[str, str]],
    cpio_entries: list[dict[str, object]],
    cpio_manifest_bytes: bytes | None,
    *,
    asmedia_sha256: str | None = None,
) -> None:
    if cpio_manifest_bytes is None or cpio_manifest_bytes != manifest_bytes:
        raise StubWorkerError(
            "invalid_firmware_output",
            "firmware.cpio vendorfw/.vendorfw.manifest differs from manifest.txt",
        )
    if tar_inventory != manifest_entries:
        raise StubWorkerError(
            "invalid_firmware_output",
            "firmware.tar inventory does not match vendorfw/manifest.txt",
        )
    cpio_files: dict[str, dict[str, object]] = {}
    for entry in cpio_entries:
        if stat.S_IFMT(entry["mode"]) != stat.S_IFREG:
            continue
        name = entry["name"]
        if name == "vendorfw/.vendorfw.manifest":
            continue
        if not name.startswith("vendorfw/"):
            raise StubWorkerError("invalid_firmware_output", f"unexpected CPIO entry outside vendorfw/: {name}")
        cpio_files[name[len("vendorfw/") :]] = entry

    if set(cpio_files) != set(manifest_entries):
        raise StubWorkerError(
            "invalid_firmware_output",
            "firmware.cpio file list does not match vendorfw/manifest.txt",
        )
    for name, (kind, value) in manifest_entries.items():
        cpio_entry = cpio_files[name]
        if kind == "FILE":
            if cpio_entry["sha256"] != value:
                raise StubWorkerError(
                    "invalid_firmware_output",
                    f"firmware.cpio digest mismatch for {name}",
                )
        else:
            target_entry = cpio_files.get(value)
            cpio_key = (cpio_entry.get("devmajor", 0), cpio_entry.get("devminor", 0), cpio_entry["inode"])
            target_key = (
                (target_entry.get("devmajor", 0), target_entry.get("devminor", 0), target_entry["inode"])
                if target_entry is not None
                else None
            )
            if target_entry is None or cpio_key != target_key:
                raise StubWorkerError(
                    "invalid_firmware_output",
                    f"firmware.cpio hardlink inode mismatch for {name} -> {value}",
                )
    if asmedia_sha256 is not None:
        expected_asmedia = _resolve_manifest_sha256(manifest_entries, "asmedia/asm2214a-apple.bin")
        if expected_asmedia is None or expected_asmedia != asmedia_sha256:
            raise StubWorkerError(
                "invalid_firmware_output",
                "optional asm2214a-apple.bin digest does not match firmware.tar / manifest.txt",
            )


def _stage_firmware_outputs(
    installer,
    work_dir_fd: int,
    work_dir: Path,
    vendorfw_rel: str,
    output_dir_fd: int,
    *,
    include_installer_data: bool,
) -> dict[str, object]:
    """Read once from pinned FDs, validate, stage atomically under output_dir, then publish."""
    src_vendorfw_fd = _open_existing_subdir_fd(work_dir_fd, vendorfw_rel, field_name="work vendorfw")
    try:
        def _read_required(dir_fd: int, fname: str, rel_label: str) -> tuple[bytes, int, str]:
            try:
                info = os.lstat(fname, dir_fd=dir_fd)
            except FileNotFoundError:
                raise StubWorkerError(
                    "missing_firmware_output", f"missing required firmware output: {rel_label}"
                ) from None
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
                raise StubWorkerError("invalid_firmware_output", f"invalid firmware output: {rel_label}")
            data, size, digest = _read_regular_at(dir_fd, fname, rel_label)
            if size <= 0:
                raise StubWorkerError("invalid_firmware_output", f"invalid firmware output: {rel_label}")
            return data, size, digest

        tar_bytes, tar_size, tar_sha = _read_required(src_vendorfw_fd, "firmware.tar", "vendorfw/firmware.tar")
        cpio_bytes, cpio_size, cpio_sha = _read_required(src_vendorfw_fd, "firmware.cpio", "vendorfw/firmware.cpio")
        manifest_bytes, manifest_size, manifest_sha = _read_required(
            src_vendorfw_fd, "manifest.txt", "vendorfw/manifest.txt"
        )
        fallback_bytes, fallback_size, fallback_sha = _read_required(
            work_dir_fd, "all_firmware.tar.gz", FALLBACK_ARCHIVE_OUTPUT
        )

        # Optional vendorfw/u-boot/asmedia/asm2214a-apple.bin read from pinned FD.
        asmedia_bytes: bytes | None = None
        asmedia_size = 0
        asmedia_sha: str | None = None
        try:
            uboot_info = os.lstat("u-boot", dir_fd=src_vendorfw_fd)
        except FileNotFoundError:
            uboot_info = None
        if uboot_info is not None:
            if not stat.S_ISDIR(uboot_info.st_mode) or stat.S_ISLNK(uboot_info.st_mode):
                raise StubWorkerError("invalid_firmware_output", f"invalid optional firmware output: {OPTIONAL_ASMEDIA_FILE}")
            src_asmedia_fd = _open_existing_subdir_fd(src_vendorfw_fd, "u-boot", "asmedia", field_name="asmedia")
            try:
                try:
                    asm_info = os.lstat("asm2214a-apple.bin", dir_fd=src_asmedia_fd)
                except FileNotFoundError:
                    asm_info = None
                if asm_info is not None:
                    if stat.S_ISLNK(asm_info.st_mode) or not stat.S_ISREG(asm_info.st_mode) or asm_info.st_size <= 0:
                        raise StubWorkerError(
                            "invalid_firmware_output", f"invalid optional firmware output: {OPTIONAL_ASMEDIA_FILE}"
                        )
                    asmedia_bytes, asmedia_size, asmedia_sha = _read_regular_at(
                        src_asmedia_fd, "asm2214a-apple.bin", OPTIONAL_ASMEDIA_FILE
                    )
            finally:
                os.close(src_asmedia_fd)
    finally:
        os.close(src_vendorfw_fd)

    # Validate the exact bytes read from the pinned FDs BEFORE writing anything into output_dir.
    tar_inventory = _verify_firmware_tar_bytes(tar_bytes)
    cpio_entries, cpio_manifest = _parse_cpio_entries(cpio_bytes)
    parsed_manifest_bytes, manifest_entries = _parse_manifest_bytes(manifest_bytes)
    _cross_check_firmware_archives(
        parsed_manifest_bytes,
        manifest_entries,
        tar_inventory,
        cpio_entries,
        cpio_manifest,
        asmedia_sha256=asmedia_sha,
    )
    _verify_fallback_tar_gz_bytes(fallback_bytes)

    # Collect optional installer data from pinned FDs before publishing anything.
    asahi_payloads: dict[str, tuple[bytes, int, str]] = {}
    if include_installer_data and callable(getattr(installer, "collect_installer_data", None)):
        with tempfile.TemporaryDirectory(prefix="omarchy-idata-", dir=work_dir) as idata_tmp:
            os.chmod(idata_tmp, 0o700)
            installer.collect_installer_data(idata_tmp)
            idata_fd = _open_dir_fd(Path(idata_tmp), "installer data", require_private_0700=True)
            try:
                for entry_name in sorted(os.listdir(idata_fd)):
                    if entry_name.startswith("._"):
                        continue
                    entry_info = os.lstat(entry_name, dir_fd=idata_fd)
                    if stat.S_ISLNK(entry_info.st_mode) or not stat.S_ISREG(entry_info.st_mode):
                        raise StubWorkerError(
                            "invalid_firmware_output",
                            f"non-regular installer data entry: {entry_name}",
                        )
                    data, size, digest = _read_regular_at(idata_fd, entry_name, f"asahi/{entry_name}")
                    if entry_name == "all_firmware.tar.gz":
                        _verify_fallback_tar_gz_bytes(data)
                    asahi_payloads[entry_name] = (data, size, digest)
            finally:
                os.close(idata_fd)

    if "all_firmware.tar.gz" not in asahi_payloads:
        asahi_payloads["all_firmware.tar.gz"] = (fallback_bytes, fallback_size, fallback_sha)

    # Stage everything into an atomic sibling temporary directory under output_dir_fd,
    # then rename vendorfw/ and asahi/ into place. Clean up completely on any failure.
    stage_name = f".omarchy-publish-{secrets.token_hex(8)}"
    os.mkdir(stage_name, 0o700, dir_fd=output_dir_fd)
    stage_fd = -1
    published_dirs: list[str] = []
    outputs: dict[str, dict[str, object]] = {}
    installer_data_files: list[str] = []
    try:
        stage_fd = _open_existing_subdir_fd(output_dir_fd, stage_name, field_name="output staging")
        stage_vendorfw_fd = _open_or_create_private_subdir(stage_fd, "vendorfw")
        try:
            stage_asahi_fd = _open_or_create_private_subdir(stage_fd, "asahi")
        except BaseException:
            os.close(stage_vendorfw_fd)
            raise
        try:
            for fname, payload_bytes, size, digest in (
                ("firmware.tar", tar_bytes, tar_size, tar_sha),
                ("firmware.cpio", cpio_bytes, cpio_size, cpio_sha),
                ("manifest.txt", manifest_bytes, manifest_size, manifest_sha),
            ):
                _atomic_write_at(stage_vendorfw_fd, fname, payload_bytes, mode=0o600)
                outputs[f"vendorfw/{fname}"] = {"bytes": size, "sha256": digest}

            if asmedia_bytes is not None and asmedia_sha is not None:
                stage_asmedia_fd = _open_or_create_private_subdir(stage_vendorfw_fd, "u-boot", "asmedia")
                try:
                    _atomic_write_at(stage_asmedia_fd, "asm2214a-apple.bin", asmedia_bytes, mode=0o600)
                    outputs[OPTIONAL_ASMEDIA_FILE] = {"bytes": asmedia_size, "sha256": asmedia_sha}
                finally:
                    os.close(stage_asmedia_fd)

            for entry_name in sorted(asahi_payloads):
                data, size, digest = asahi_payloads[entry_name]
                _atomic_write_at(stage_asahi_fd, entry_name, data, mode=0o600)
                installer_data_files.append("asahi/" + entry_name)
                if entry_name == "all_firmware.tar.gz":
                    outputs[FALLBACK_ARCHIVE_OUTPUT] = {"bytes": size, "sha256": digest}

            os.fsync(stage_vendorfw_fd)
            os.fsync(stage_asahi_fd)
        finally:
            os.close(stage_vendorfw_fd)
            os.close(stage_asahi_fd)

        os.fsync(stage_fd)
        for top_dir in ("vendorfw", "asahi"):
            os.rename(top_dir, top_dir, src_dir_fd=stage_fd, dst_dir_fd=output_dir_fd)
            published_dirs.append(top_dir)
        os.close(stage_fd)
        stage_fd = -1
        os.rmdir(stage_name, dir_fd=output_dir_fd)
        os.fsync(output_dir_fd)
    except BaseException:
        if stage_fd >= 0:
            os.close(stage_fd)
        rollback_errors: list[str] = []
        for pub in published_dirs:
            try:
                _rmtree_at(output_dir_fd, pub)
            except OSError as cleanup_err:
                rollback_errors.append(f"{pub}: {sanitize_message(cleanup_err)}")
        try:
            _rmtree_at(output_dir_fd, stage_name)
        except OSError as cleanup_err:
            rollback_errors.append(f"{stage_name}: {sanitize_message(cleanup_err)}")
        if rollback_errors:
            logging.error(
                "firmware staging rollback encountered cleanup error(s): %s",
                "; ".join(rollback_errors),
            )
        raise

    return {
        "collected": True,
        "manifest_entry_count": len(manifest_entries),
        "optional_asmedia_present": asmedia_bytes is not None,
        "outputs": {k: outputs[k] for k in sorted(outputs)},
        "installer_data_files": sorted(set(installer_data_files)),
    }


def _container_identities(part) -> set[str]:
    container = getattr(part, "container", None)
    if not isinstance(container, dict):
        return set()
    ids = set()
    for key in ("ContainerReference", "APFSContainerUUID"):
        val = container.get(key)
        if isinstance(val, str) and val:
            ids.add(f"{key}:{val.upper()}")
    return ids


def _verify_source_os_preboot_ready(source_os) -> None:
    """Require a valid source Preboot mount and readable AdminUserRecoveryInfo.plist before mutation."""
    preboot = getattr(source_os, "preboot", None)
    vgid = getattr(source_os, "vgid", None)
    if not isinstance(preboot, str) or not preboot or not isinstance(vgid, str) or not vgid:
        raise StubWorkerError(
            "source_os_invalid",
            "source macOS volume group lacks a mounted Preboot volume",
        )
    try:
        preboot_path = Path(_validate_raw_path_string(preboot, "source_os.preboot", require_absolute=True))
        _reject_symlink_ancestors(preboot_path, "source_os.preboot", leaf_must_exist=True)
        preboot_fd = _open_dir_fd(preboot_path, "source_os.preboot", require_private_0700=False)
    except InvalidRequestError as error:
        raise StubWorkerError("source_os_invalid", f"source macOS Preboot is unavailable: {error}") from error
    try:
        try:
            db_fd = _open_existing_subdir_fd(
                preboot_fd, vgid, "var", "db", field_name="source AdminUserRecoveryInfo"
            )
        except StubWorkerError as error:
            raise StubWorkerError(
                "source_os_invalid",
                "source macOS Preboot lacks var/db/AdminUserRecoveryInfo.plist",
            ) from error
        try:
            raw_plist = _read_bounded_at(
                db_fd,
                "AdminUserRecoveryInfo.plist",
                4 << 20,
                "source AdminUserRecoveryInfo.plist",
            )
        except (InvalidRequestError, StubWorkerError) as error:
            raise StubWorkerError(
                "source_os_invalid",
                "source macOS AdminUserRecoveryInfo.plist is missing or unreadable",
            ) from error
        finally:
            os.close(db_fd)
    finally:
        os.close(preboot_fd)

    try:
        parsed = plistlib.loads(raw_plist)
    except Exception as error:
        raise StubWorkerError(
            "source_os_invalid",
            "source macOS AdminUserRecoveryInfo.plist is not a valid plist",
        ) from error
    if not isinstance(parsed, dict) or not parsed:
        raise StubWorkerError(
            "source_os_invalid",
            "source macOS AdminUserRecoveryInfo.plist contains no admin user records",
        )
    for username, record in parsed.items():
        if (
            not isinstance(username, str)
            or not username
            or not isinstance(record, dict)
            or not isinstance(record.get("GeneratedUID"), str)
            or not record["GeneratedUID"]
            or not isinstance(record.get("RealName"), str)
            or not record["RealName"]
        ):
            raise StubWorkerError(
                "source_os_invalid",
                "source macOS AdminUserRecoveryInfo.plist entry lacks valid GeneratedUID or RealName",
            )


def _resolve_target_and_source(request: WorkerRequest, parts):
    target_matches = [
        part
        for part in parts
        if not getattr(part, "free", False) and getattr(part, "name", None) == request.target_partition
    ]
    if len(target_matches) != 1:
        raise StubWorkerError(
            "target_partition_not_found",
            f"target partition {request.target_partition} was not uniquely found",
        )
    target_part = target_matches[0]
    if getattr(target_part, "type", None) != "Apple_APFS":
        raise StubWorkerError(
            "target_partition_invalid",
            f"target partition {request.target_partition} is not Apple_APFS",
        )
    observed_uuid = str(getattr(target_part, "uuid", "") or "").upper()
    if observed_uuid != request.expected_partition_uuid:
        raise StubWorkerError(
            "target_partition_uuid_mismatch",
            "target partition UUID does not match expected_partition_uuid",
        )
    if request.expected_offset_bytes is not None:
        observed_offset = getattr(target_part, "offset", None)
        if type(observed_offset) is not int or observed_offset != request.expected_offset_bytes:
            raise StubWorkerError(
                "target_partition_geometry_mismatch",
                "target partition offset does not match expected_offset_bytes",
            )
    if request.expected_size_bytes is not None:
        observed_size = getattr(target_part, "size", None)
        minimum = int(request.expected_size_bytes * 0.95)
        maximum = int(request.expected_size_bytes * 1.05)
        if type(observed_size) is not int or not (minimum <= observed_size <= maximum):
            raise StubWorkerError(
                "target_partition_geometry_mismatch",
                "target partition size does not match expected_size_bytes",
            )

    source_matches = []
    for part in parts:
        for os_entry in getattr(part, "os", None) or ():
            vgid = getattr(os_entry, "vgid", None)
            if isinstance(vgid, str) and vgid.upper() == request.source_os_vgid:
                source_matches.append((part, os_entry))
    if len(source_matches) != 1:
        raise StubWorkerError(
            "source_os_not_found",
            f"source macOS volume group {request.source_os_vgid} was not uniquely found",
        )
    source_part, source_os = source_matches[0]

    # Never target the partition or APFS container holding the source macOS installation.
    source_uuid = str(getattr(source_part, "uuid", "") or "").upper()
    if (
        source_part is target_part
        or getattr(source_part, "name", None) == request.target_partition
        or (source_uuid and source_uuid == observed_uuid)
        or bool(_container_identities(source_part) & _container_identities(target_part))
    ):
        raise StubWorkerError(
            "target_overlaps_source",
            "target_partition must not be or share an APFS container with the source macOS",
        )

    # Reject any pre-existing OS installation or non-empty APFS layout on target_part.
    if getattr(target_part, "os", None):
        raise StubWorkerError(
            "target_partition_not_empty",
            "target_partition already contains an OS installation",
        )
    container = getattr(target_part, "container", None)
    if not isinstance(container, dict) or not isinstance(container.get("Volumes"), list):
        raise StubWorkerError(
            "target_partition_invalid",
            "target_partition APFS container metadata is missing",
        )
    volumes = container["Volumes"]
    if len(volumes) > 1:
        raise StubWorkerError(
            "target_partition_not_empty",
            "target_partition APFS container already holds multiple volumes",
        )
    for vol in volumes:
        if not isinstance(vol, dict):
            raise StubWorkerError("target_partition_invalid", "invalid target container volume record")
        roles = vol.get("Roles") or []
        if roles:
            raise StubWorkerError(
                "target_partition_not_empty",
                "target_partition APFS container already holds role-assigned volumes",
            )
        vol_group = str(vol.get("APFSVolumeGroupID") or "").upper()
        if vol_group and vol_group == request.source_os_vgid:
            raise StubWorkerError(
                "target_overlaps_source",
                "target_partition contains the source macOS volume group",
            )
        if vol.get("FileVault") is True or vol.get("Encryption") is True:
            raise StubWorkerError(
                "target_partition_not_empty",
                "target_partition APFS volume is encrypted and cannot be overwritten as an empty stub",
            )
        used_bytes = vol.get("CapacityInUse")
        if type(used_bytes) is not int or used_bytes < 0:
            raise StubWorkerError(
                "target_partition_not_empty",
                "target_partition APFS volume usage is missing or unverifiable",
            )
        if used_bytes > TARGET_EMPTY_VOLUME_MAX_USED_BYTES:
            raise StubWorkerError(
                "target_partition_not_empty",
                "target_partition APFS volume already contains data",
            )
        mount_point = vol.get("MountPoint")
        if isinstance(mount_point, str) and mount_point:
            try:
                mp_fd = _open_dir_fd(Path(mount_point), "target volume mount", require_private_0700=False)
            except InvalidRequestError as error:
                raise StubWorkerError(
                    "target_partition_invalid",
                    f"target_partition mount point cannot be inspected: {error}",
                ) from error
            try:
                entries = set(os.listdir(mp_fd))
            finally:
                os.close(mp_fd)
            unexpected = entries - _IGNORED_EMPTY_VOLUME_ENTRIES
            if unexpected:
                raise StubWorkerError(
                    "target_partition_not_empty",
                    "target_partition APFS volume already contains existing files",
                )

    _verify_source_os_preboot_ready(source_os)
    return target_part, source_os


def _require_directory_empty(dir_fd: int, field_name: str) -> None:
    if os.listdir(dir_fd):
        raise InvalidRequestError(f"{field_name} must be an empty private directory")


@contextlib.contextmanager
def _without_ipsw_base():
    had_key = "IPSW_BASE" in os.environ
    old_value = os.environ.pop("IPSW_BASE", None)
    try:
        yield
    finally:
        if had_key and old_value is not None:
            os.environ["IPSW_BASE"] = old_value
        else:
            os.environ.pop("IPSW_BASE", None)


def _build_verified_stub_summary(installer, request: WorkerRequest) -> dict[str, object]:
    osi = getattr(installer, "osi", None)
    vgid = getattr(osi, "vgid", None)
    if not isinstance(vgid, str) or UUID_PATTERN.fullmatch(vgid) is None:
        raise StubWorkerError("stub_identity_invalid", "stub volume group UUID is invalid")

    boot_obj_path = getattr(installer, "boot_obj_path", None)
    if not isinstance(boot_obj_path, str) or not boot_obj_path:
        raise StubWorkerError("stub_identity_invalid", "stub boot object path is missing")

    return {
        "partition": request.target_partition,
        "volume_group_uuid": vgid.upper(),
        "system_volume": getattr(osi, "sys_volume", None),
        "system_mount": getattr(osi, "system", None),
        "preboot_volume_group_uuid": (
            getattr(osi, "preboot_vgid", None).upper()
            if isinstance(getattr(osi, "preboot_vgid", None), str)
            else None
        ),
        "boot_object_path": boot_obj_path,
        "iapm_path": getattr(installer, "iapm_path", None),
        "step2_sh_path": getattr(installer, "step2_sh", None),
        "icon_path": getattr(installer, "icon_path", None),
        "ipsw_version": request.ipsw.version,
    }


def _resolve_default_assets_dir(modules: UpstreamModules | None) -> Path | None:
    """Resolve the default stub assets directory from stub.__file__ if available."""
    stub_mod = modules.stub if modules is not None else None
    if stub_mod is None:
        try:
            import stub as stub_mod
        except ModuleNotFoundError:
            return None
    stub_file = getattr(stub_mod, "__file__", None)
    if isinstance(stub_file, str) and stub_file:
        candidate = Path(stub_file).resolve().parent
        if candidate.is_dir():
            return candidate
    return None


def _resolve_effective_assets_dir(request: WorkerRequest, modules: UpstreamModules) -> Path | None:
    if request.assets_dir is not None:
        return request.assets_dir
    default_dir = _resolve_default_assets_dir(modules)
    if default_dir is not None:
        return _validate_assets_directory(str(default_dir), "assets_dir")
    return None


def execute_request(
    request: WorkerRequest,
    *,
    upstream: UpstreamModules | None = None,
    extra_disjoint_paths: tuple[tuple[str, Path], ...] = (),
) -> dict[str, object]:
    """Execute one validated stub-and-firmware request and return structured result."""
    modules = _load_upstream_modules() if upstream is None else upstream
    warnings: list[dict[str, str]] = []

    # Resolve effective assets_dir and check full disjointness BEFORE decoder admission or any writes (B7).
    assets_dir = _resolve_effective_assets_dir(request, modules)
    if assets_dir is not None:
        _require_all_paths_disjoint(
            None,
            None,
            request.work_dir,
            request.output_dir,
            local_ipsw_path=Path(request.ipsw.url) if request.ipsw.url.startswith("/") else None,
            assets_dir=assets_dir,
            extra_paths=extra_disjoint_paths,
        )

    work_dir_fd = _open_dir_fd(request.work_dir, "work_dir", require_private_0700=True)
    try:
        output_dir_fd = _open_dir_fd(request.output_dir, "output_dir", require_private_0700=True)
    except BaseException:
        os.close(work_dir_fd)
        raise
    try:
        _require_directory_empty(work_dir_fd, "work_dir")
        _require_directory_empty(output_dir_fd, "output_dir")

        # Pre-mutation validations: Step 2 env, decoder admission, assets, local IPSW pin.
        _validate_step2_environment()
        try:
            omarchy_apple_aea.decoder()
        except omarchy_apple_aea.AppleInputError as error:
            raise StubWorkerError("decoder_admission_failed", str(error)) from error

        if assets_dir is not None:
            _validate_assets_tree_complete(assets_dir)

        staged_ipsw = _stage_verified_local_ipsw(request.ipsw, work_dir_fd, request.work_dir)

        harden_system_info_login_user(modules.system)
        sysinfo = modules.system.SystemInfo()
        device_class = getattr(sysinfo, "device_class", "")
        if not isinstance(device_class, str) or not device_class:
            raise StubWorkerError("sysinfo_invalid", "system device_class is unavailable")
        if request.device_class is not None and device_class != request.device_class:
            raise StubWorkerError(
                "device_class_mismatch",
                f"observed device_class {device_class} does not match requested {request.device_class}",
            )
        if not request.collect_firmware and device_class == "j700ap":
            raise InvalidRequestError(
                "collect_firmware cannot be false on j700ap where mandatory peripheral checks apply"
            )

        dutil = modules.diskutil.DiskUtil()
        harden_diskutil_partition_lookup(dutil)
        dutil.get_info()

        target_disk = request.target_partition.rsplit("s", 1)[0]
        osinfo_factory = getattr(getattr(modules.stub, "osenum", None), "OSEnum", None)
        if osinfo_factory is None:
            raise StubWorkerError("runtime_unavailable", "stub.osenum.OSEnum is unavailable")

        def refresh_and_resolve():
            parts = dutil.get_partitions(target_disk)
            osinfo = osinfo_factory(sysinfo, dutil, target_disk)
            osinfo.collect(parts)
            return osinfo, *_resolve_target_and_source(request, parts)

        osinfo, target_part, cur_os = refresh_and_resolve()
        installer = wrap_stub_installer(
            sysinfo,
            dutil,
            osinfo,
            upstream=modules,
            required_neo_peripherals=request.required_neo_peripherals,
            warnings=warnings,
        )

        prev_cwd_fd = os.open(
            ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC
        )
        try:
            os.fchdir(work_dir_fd)
            _stage_stub_assets(assets_dir, work_dir_fd)
            with _without_ipsw_base(), _confined_urlcache(modules.stub):
                installer.load_ipsw(staged_ipsw)
                # Re-verify target and source identity immediately before mutating APFS.
                dutil.get_info()
                osinfo, target_part, cur_os = refresh_and_resolve()
                installer.osinfo = osinfo
                # Match omarchy_stage1.py:220-228 so helper umask(0o077) does not make stub
                # System/Preboot/Recovery directories inaccessible while private outputs use fchmod.
                with _with_umask(0o022):
                    installer.prepare_volume(target_part)
                    installer.check_volume()
                    installer.install_files(cur_os)

            # Validate stub identity BEFORE publishing anything into output_dir (B5).
            stub_summary = _build_verified_stub_summary(installer, request)

            if request.collect_firmware:
                vendorfw_rel = f"vendorfw-{secrets.token_hex(8)}"
                os.mkdir(vendorfw_rel, 0o700, dir_fd=work_dir_fd)
                firmware_package = modules.asahi_firmware.core.FWPackage(
                    str(request.work_dir / vendorfw_rel)
                )
                try:
                    installer.collect_firmware(firmware_package)
                finally:
                    firmware_package.close()
                firmware_result = _stage_firmware_outputs(
                    installer,
                    work_dir_fd,
                    request.work_dir,
                    vendorfw_rel,
                    output_dir_fd,
                    include_installer_data=request.include_installer_data,
                )
            else:
                firmware_result = {
                    "collected": False,
                    "manifest_entry_count": 0,
                    "optional_asmedia_present": False,
                    "outputs": {},
                    "installer_data_files": [],
                }
        finally:
            try:
                os.fchdir(prev_cwd_fd)
            finally:
                os.close(prev_cwd_fd)
    finally:
        os.close(work_dir_fd)
        os.close(output_dir_fd)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "device_class": device_class,
        "stub": stub_summary,
        "firmware": firmware_result,
        "warnings": warnings,
    }


def _error_payload(code: str, message: str) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "error": {
            "code": code,
            "message": sanitize_message(message, MAX_ERROR_MESSAGE_CHARS),
        },
    }


class _SingleValueAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"argument {option_string} cannot be specified more than once")
        setattr(namespace, self.dest, values)


class _SanitizedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # Never echo unknown CLI option values back in error messages (B9).
        if "cannot be specified more than once" in message:
            raise InvalidRequestError("CLI option cannot be specified more than once")
        if "required" in message:
            raise InvalidRequestError("missing required CLI arguments (--request and --result)")
        raise InvalidRequestError("invalid CLI arguments (expected --request <path> --result <path>)")


def _write_result_json(
    result_dir_fd: int | None,
    result_name: str | None,
    payload: dict[str, object],
    *,
    raise_on_error: bool = False,
) -> None:
    if result_dir_fd is None or result_name is None:
        if raise_on_error:
            raise _ResultWriteError("result destination is unavailable", result_replaced=False)
        return
    try:
        encoded = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _atomic_write_at(result_dir_fd, result_name, encoded, mode=0o600)
    except Exception as error:
        if raise_on_error:
            raise _ResultWriteError(
                f"failed to publish result JSON: {sanitize_message(error)}",
                result_replaced=isinstance(error, _PostReplaceFsyncError),
            ) from error


def _result_overlaps_raw_paths(
    result_canonical: Path,
    raw: object,
    *,
    default_assets_dir: Path | None = None,
) -> bool:
    if not isinstance(raw, dict):
        return True
    candidates: list[str] = []
    for key in ("work_dir", "output_dir", "assets_dir"):
        val = raw.get(key)
        if isinstance(val, str) and val.startswith("/"):
            candidates.append(val)
    ipsw_raw = raw.get("ipsw")
    if isinstance(ipsw_raw, dict):
        url_val = ipsw_raw.get("url")
        if isinstance(url_val, str) and url_val.startswith("/"):
            candidates.append(url_val)
    for raw_path in candidates:
        try:
            candidate = Path(raw_path).resolve(strict=False)
        except OSError:
            return True
        if _paths_overlap(result_canonical, candidate):
            return True
    if default_assets_dir is not None and _paths_overlap(result_canonical, default_assets_dir):
        return True
    return False


def _rollback_published_outputs(output_dir: Path) -> list[str]:
    """Remove published vendorfw/ and asahi/ after a result-write failure; return any cleanup errors."""
    errors: list[str] = []
    try:
        out_fd = _open_dir_fd(output_dir, "output_dir", require_private_0700=True)
    except Exception as error:
        return [f"open output_dir: {sanitize_message(error)}"]
    try:
        for top_dir in ("vendorfw", "asahi"):
            try:
                _rmtree_at(out_fd, top_dir)
            except OSError as error:
                errors.append(f"{top_dir}: {sanitize_message(error)}")
        try:
            os.fsync(out_fd)
        except OSError as error:
            errors.append(f"fsync output_dir: {sanitize_message(error)}")
    finally:
        os.close(out_fd)
    return errors


def _rollback_published_result(result_dir_fd: int | None, result_name: str | None) -> list[str]:
    """Remove any already-renamed result JSON after a post-replace fsync failure (B5)."""
    if result_dir_fd is None or result_name is None:
        return []
    errors: list[str] = []
    try:
        os.unlink(result_name, dir_fd=result_dir_fd)
    except FileNotFoundError:
        return []
    except OSError as error:
        errors.append(f"unlink result: {sanitize_message(error)}")
    try:
        os.fsync(result_dir_fd)
    except OSError as error:
        errors.append(f"fsync result dir: {sanitize_message(error)}")
    return errors


def main(argv: list[str] | None = None, *, upstream: UpstreamModules | None = None) -> int:
    parser = _SanitizedArgumentParser(
        prog="omarchy_stub_worker",
        description="Standalone macOS APFS stub and firmware collection worker.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--request",
        required=True,
        action=_SingleValueAction,
        help="Path to JSON request file",
    )
    parser.add_argument(
        "--result",
        required=True,
        action=_SingleValueAction,
        help="Path to JSON result output file",
    )

    result_dir_fd: int | None = None
    result_name: str | None = None
    result_safe_to_write = False
    with _redacting_logging():
        try:
            args = parser.parse_args(argv)
            result_dir_fd, result_name, result_canonical = _open_result_target(args.result)
            request_canonical, request_bytes = _open_and_read_request_file(args.request)
            if _paths_overlap(request_canonical, result_canonical):
                raise InvalidRequestError("--request and --result must be disjoint paths")
            # Do NOT touch --result on malformed or duplicate-key JSON before disjointness
            # against all paths in the request can be verified (B7).
            try:
                raw = json.loads(
                    request_bytes.decode("utf-8"),
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
            except InvalidRequestError:
                raise
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise InvalidRequestError(f"request JSON could not be parsed: {error}") from error
            # Resolve default assets_dir up front so even invalid-schema errors never write --result into it (B7).
            default_assets_dir = _resolve_default_assets_dir(upstream)
            try:
                request = parse_request(raw)
            except InvalidRequestError:
                result_safe_to_write = not _result_overlaps_raw_paths(
                    result_canonical, raw, default_assets_dir=default_assets_dir
                )
                raise
            _require_all_paths_disjoint(
                request_canonical,
                result_canonical,
                request.work_dir,
                request.output_dir,
                local_ipsw_path=Path(request.ipsw.url) if request.ipsw.url.startswith("/") else None,
                assets_dir=request.assets_dir,
            )
            # Resolve effective default assets_dir and verify full disjointness BEFORE
            # arming result_safe_to_write and BEFORE decoder admission (B7).
            modules = _load_upstream_modules() if upstream is None else upstream
            effective_assets_dir = _resolve_effective_assets_dir(request, modules)
            if effective_assets_dir is not None:
                _require_all_paths_disjoint(
                    request_canonical,
                    result_canonical,
                    request.work_dir,
                    request.output_dir,
                    local_ipsw_path=Path(request.ipsw.url) if request.ipsw.url.startswith("/") else None,
                    assets_dir=effective_assets_dir,
                )
            result_safe_to_write = True
            payload = execute_request(
                request,
                upstream=modules,
                extra_disjoint_paths=(("--request", request_canonical), ("--result", result_canonical)),
            )
            try:
                _write_result_json(result_dir_fd, result_name, payload, raise_on_error=True)
            except _ResultWriteError as write_error:
                rollback_errors: list[str] = []
                # If os.replace already published "ok": true, unlink result FIRST and ONLY
                # roll back firmware if removing "ok": true succeeded (never leave "ok": true
                # beside deleted firmware). If failure happened before os.replace, preserve
                # any pre-existing result file untouched while rolling back firmware (B5).
                if write_error.result_replaced:
                    result_cleanup_errors = _rollback_published_result(result_dir_fd, result_name)
                    rollback_errors.extend(result_cleanup_errors)
                    if not result_cleanup_errors:
                        rollback_errors.extend(_rollback_published_outputs(request.output_dir))
                else:
                    rollback_errors.extend(_rollback_published_outputs(request.output_dir))
                if rollback_errors:
                    raise StubWorkerError(
                        "result_write_failed",
                        f"{write_error.safe_message}; rollback failed: {'; '.join(rollback_errors)}",
                    ) from write_error
                raise
            return 0
        except InvalidRequestError as error:
            if result_safe_to_write and not error.result_unsafe:
                _write_result_json(
                    result_dir_fd,
                    result_name,
                    _error_payload(error.code, error.safe_message),
                    raise_on_error=False,
                )
            print(f"omarchy_stub_worker: {error.code}: {error.safe_message}", file=sys.stderr)
            return 2
        except StubWorkerError as error:
            if result_safe_to_write and error.code != "result_write_failed":
                _write_result_json(
                    result_dir_fd,
                    result_name,
                    _error_payload(error.code, error.safe_message),
                    raise_on_error=False,
                )
            print(f"omarchy_stub_worker: {error.code}: {error.safe_message}", file=sys.stderr)
            return 1
        except Exception as error:
            safe = sanitize_message(error, MAX_ERROR_MESSAGE_CHARS)
            if result_safe_to_write:
                _write_result_json(
                    result_dir_fd,
                    result_name,
                    _error_payload("worker_failed", safe),
                    raise_on_error=False,
                )
            print(f"omarchy_stub_worker: worker_failed: {safe}", file=sys.stderr)
            return 1
        finally:
            if result_dir_fd is not None:
                os.close(result_dir_fd)


if __name__ == "__main__":
    raise SystemExit(main())
