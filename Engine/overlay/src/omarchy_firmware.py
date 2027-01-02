# SPDX-License-Identifier: MIT
"""Which macOS OS firmware a Mac gets, and the stub size it needs.

Upstream choose_ipsw prints, prompts and exits. The engine must size the
stub before that runs, so the filtering lives here as pure functions and
choose_ipsw keeps only its prompts.
"""

TARGET = "apple-silicon-full-os"
MACOS26 = "26.0"


class FirmwareRequirementError(Exception):
    """No OS firmware the payload allows can be installed from this Mac.

    Upstream choose_ipsw prints the reason and exits. The engine raises this
    instead, so the app can name the macOS version to update to.
    """


def require_available(minver, avail, version_key):
    """Raise FirmwareRequirementError when avail is empty.

    minver and avail are available_ipsws' lists. As upstream, the remedy names
    the lowest version this Mac and payload may use.
    """
    if avail:
        return
    # The engine never runs in expert mode, so an expert-only entry is no
    # reason to update macOS.
    usable = [ipsw for ipsw in minver if not ipsw.expert_only]
    if not usable:
        raise FirmwareRequirementError("no installation firmware fits this Mac")
    lowest = min(usable, key=lambda ipsw: version_key(ipsw.version))
    raise FirmwareRequirementError(
        f"system firmware is older than macOS {lowest.version}")


def available_ipsws(
    ipsw_versions,
    chip_min_versions,
    sysinfo,
    device,
    supported_fw,
    expert,
    version_key,
):
    """Return upstream's (minver, avail), both in ipsw_versions order.

    minver holds the versions this Mac and payload may use at all; avail
    those its current system firmware can boot. Non-expert installs take
    the last element of avail.
    """
    sys_iboot = version_key(sysinfo.sys_firmware)
    sys_macos = version_key(sysinfo.macos_ver)
    sys_sfr = version_key(sysinfo.sfr_full_ver)
    chip_min = version_key(chip_min_versions.get(sysinfo.chip_id, "0"))
    device_min = version_key(device.min_ver)
    minver = [
        ipsw for ipsw in ipsw_versions
        if version_key(ipsw.version) >= max(chip_min, device_min)
        and (supported_fw is None or ipsw.version in supported_fw)
        and (ipsw.devices is None or sysinfo.device_class in ipsw.devices)
    ]
    avail = [
        ipsw for ipsw in minver
        if version_key(ipsw.min_iboot) <= sys_iboot
        and version_key(ipsw.min_macos) <= sys_macos
        and version_key(ipsw.min_sfr) <= sys_sfr
        and (not ipsw.expert_only or expert)
    ]
    return minver, avail


def target_supported_fw(metadata):
    """The supported_fw list of the one Omarchy full-OS template."""
    templates = [
        template
        for template in metadata.get("os_list", [])
        if template.get("omarchy_target") == TARGET
    ]
    if len(templates) != 1:
        return None
    return templates[0].get("supported_fw")


def default_ipsw(
    ipsw_versions,
    chip_min_versions,
    sysinfo,
    device,
    metadata,
    version_key,
):
    """The firmware a non-expert install would choose, or None."""
    _, avail = available_ipsws(
        ipsw_versions,
        chip_min_versions,
        sysinfo,
        device,
        target_supported_fw(metadata),
        False,
        version_key,
    )
    return avail[-1] if avail else None


def stub_size(
    ipsw_versions,
    chip_min_versions,
    sysinfo,
    device,
    metadata,
    version_key,
    *,
    default_size,
    macos26_size,
):
    """Every new install allocates the 6 GB startup stub partition.

    A 2.5 GB stub cannot later upgrade in-place to macOS 26/27.2 firmware
    without relocating the encrypted Linux container (aurora-silicon/apfs#167).
    Sizing every new stub to 6 GB up front avoids that relocation while keeping
    13.5/14.8.3/26.6.2 firmware selection unchanged.
    """
    _ = (ipsw_versions, chip_min_versions, sysinfo, device, metadata,
         version_key, default_size)
    return macos26_size
