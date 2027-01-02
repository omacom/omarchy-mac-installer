#!/usr/bin/env bash
# Offline fixture test suite for prepare-firmware-upgrade.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
PREP_SH="${PREP_SH_OVERRIDE:-$DIR/../prepare-firmware-upgrade}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass() { echo "ok - $1"; }
fail() { echo "not ok - $1" >&2; [ $# -gt 1 ] && printf '%s\n' "$2" >&2; exit 1; }

ESP1_UUID="57104589-18bd-4758-8471-478201cd50bb"
KVER="7.3.0-24-1-ARCH"

make_fdt() {
  python3 - "$1" "$2" "$3" <<'PY'
import struct, sys
out_p, board, soc = sys.argv[1:4]
compat_val = board.encode() + b"\0" + soc.encode() + b"\0"
strings = b"compatible\0"
struct_block = bytearray()
struct_block += struct.pack(">I", 1) + b"\0\0\0\0"
struct_block += struct.pack(">III", 3, len(compat_val), 0) + compat_val
while len(struct_block) % 4:
    struct_block += b"\0"
struct_block += struct.pack(">II", 2, 9)
off_mem = 40
mem_rsv = b"\0" * 16
off_struct = off_mem + len(mem_rsv)
off_str = off_struct + len(struct_block)
totalsize = off_str + len(strings)
hdr = struct.pack(">10I", 0xD00DFEED, totalsize, off_struct, off_str, off_mem, 17, 16, 0, len(strings), len(struct_block))
with open(out_p, "wb") as fh:
    fh.write(hdr + mem_rsv + struct_block + strings)
PY
}

make_uki() {
  python3 - "$1" "$2" "$3" <<'PY'
import struct, sys
out_p, uname_s, vmlinuz_p = sys.argv[1:4]
raw_u = uname_s.encode() + b"\0"
vmlinuz = open(vmlinuz_p, "rb").read()
dos = bytearray(0x80)
dos[0:2] = b"MZ"
struct.pack_into("<I", dos, 0x3C, 0x80)
pe = bytearray(b"PE\0\0") + struct.pack("<HHIIIHH", 0xAA64, 2, 0, 0, 0, 0, 0)
sec1_off = 0x80 + len(pe) + 80
sec2_off = sec1_off + len(raw_u)
sec1 = bytearray(40); sec1[0:6] = b".uname"
struct.pack_into("<IIII", sec1, 8, len(raw_u), 0, len(raw_u), sec1_off)
sec2 = bytearray(40); sec2[0:6] = b".linux"
struct.pack_into("<IIII", sec2, 8, len(vmlinuz), 0, len(vmlinuz), sec2_off)
with open(out_p, "wb") as fh:
    fh.write(bytes(dos + pe + sec1 + sec2 + raw_u + vmlinuz + b"\0" * 16))
PY
}

setup_fixture() {
  local fx="$1" board="$2" soc="$3" os_fw="$4"
  local stage2_rel="m1n1/boot.bin"
  case "$soc" in t8132|t6040|t6041) stage2_rel="m1n1/boot-ctxr.bin" ;; esac
  rm -rf "$fx"
  mkdir -p "$fx/dt/chosen" "$fx/dt/cpus" "$fx/modules/$KVER/dtbs" "$fx/asahi-boot" \
    "$fx/stage1" "$fx/esp1/EFI/BOOT" "$fx/esp1/EFI/Linux" "$fx/esp1/m1n1" \
    "$fx/esp1/vendorfw" "$fx/etc/mkinitcpio.conf.d" "$fx/etc/omarchy-mac" \
    "$fx/etc/modprobe.d" "$fx/var/lib" "$fx/dev" "$fx/sys/module" \
    "$fx/sys/bus/platform/drivers" "$fx/bin"

  printf 'apple,%s\0apple,%s\0' "$board" "$soc" >"$fx/dt/compatible"
  printf '%s\0' "$ESP1_UUID" >"$fx/dt/chosen/asahi,efi-system-partition"
  printf '%s\0' "$os_fw" >"$fx/dt/chosen/asahi,os-fw-version"
  printf 'unknown\0' >"$fx/dt/chosen/asahi,system-fw-version"
  printf 'mBoot-20457.61.4\0' >"$fx/dt/chosen/asahi,iboot1-version"
  for i in 0 1 2 3 4 5 6 7 8 9; do mkdir -p "$fx/dt/cpus/cpu@$i"; done

  printf 'linux-aurora\n' >"$fx/modules/$KVER/pkgbase"
  printf 'FAKE-VMLINUZ-7.3.0-24\n' >"$fx/modules/$KVER/vmlinuz"
  make_fdt "$fx/modules/$KVER/dtbs/${soc}-${board}.dtb" "apple,${board}" "apple,${soc}"
  make_fdt "$fx/modules/$KVER/dtbs/t8122-j613.dtb" "apple,j613" "apple,t8122"
  make_fdt "$fx/modules/$KVER/dtbs/t8132-j713.dtb" "apple,j713" "apple,t8132"

  printf 'AURA-B21.3-STAGE2-##aura_ver##1.0.0b21-gb31fa7f6-aurora,ctxr-exec-window' >"$fx/asahi-boot/m1n1.bin"
  printf 'UBOOT-2026.07.aurora13-1-aurora,ctxr-exec-window' >"$fx/asahi-boot/u-boot-nodtb.bin"
  python3 - "$fx/stage1/aura-boot.macho" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"\xcf\xfa\xed\xfe" + b"\x00" * 2048 + b"AURORA-S1-CFG01\x00" + b"\x00" * 2560)
PY

  cat "$fx/asahi-boot/m1n1.bin" "$fx/modules/$KVER/dtbs/${soc}-${board}.dtb" >"$fx/esp1/$stage2_rel"
  gzip -n -c "$fx/asahi-boot/u-boot-nodtb.bin" >>"$fx/esp1/$stage2_rel"
  if [ "$stage2_rel" != "m1n1/boot.bin" ]; then
    cp "$fx/esp1/$stage2_rel" "$fx/esp1/m1n1/boot.bin"
  fi

  make_uki "$fx/esp1/EFI/Linux/omarchy_linux-aurora.efi" "$KVER" "$fx/modules/$KVER/vmlinuz"
  local b2
  b2="$(b2sum "$fx/esp1/EFI/Linux/omarchy_linux-aurora.efi" | awk '{print $1}')"
  printf 'path: boot():/EFI/Linux/omarchy_linux-aurora.efi#%s\n' "$b2" >"$fx/esp1/limine.conf"
  printf 'FAKE-BOOTAA64\n' >"$fx/esp1/EFI/BOOT/BOOTAA64.EFI"
  printf 'FAKE-TAR\n' >"$fx/esp1/vendorfw/firmware.tar"
  printf 'FAKE-CPIO\n' >"$fx/esp1/vendorfw/firmware.cpio"
  printf 'FAKE-MAN\n' >"$fx/esp1/vendorfw/manifest.txt"
  printf 'MODULES+=(dwc3-apple)\n' >"$fx/etc/mkinitcpio.conf.d/92-omarchy-mac-hid.conf"
  cat >"$fx/sep-readonly" <<'EOF'
sleep_models() {
  cat <<TABLE
# boards chip cores firmware sys-firmware kernel state reason
j613 t8122 - 27.2 - 7.3.0-22 opt-in
j615 t8122 - 27.2 - 7.3.0-22 opt-in
j516s t6030 - 27.2 - 7.3.0-22 opt-in
j516c t6031 - 27.2 - 7.3.0-22 opt-in
j604 t8132 - 26.6.2 - 7.3.0-22 default
j604 t8132 - 27.2 - 7.3.0-24 default
j713 t8132 - 26.6.2 - 7.3.0-24 default
j713 t8132 - 27.2 - 7.3.0-24 opt-in
j715 t8132 - 26.6.2 - 7.3.0-24 default
j715 t8132 - 27.2 - 7.3.0-24 opt-in
j614s t6040 - 26.6.2 - 7.3.0-24 default
j616s t6040 - 26.6.2 - 7.3.0-24 default
j614s t6040 - 27.2 - 7.3.0-24 opt-in
j616s t6040 - 27.2 - 7.3.0-24 opt-in
j614c t6041 - 26.6.2 - 7.3.0-22 opt-in
j614c t6041 - 27.2 - 7.3.0-24 default
j616c t6041 - 26.6.2 - 7.3.0-22 opt-in
j616c t6041 - 27.2 - 7.3.0-24 default
j504,j514s,j514c,j514m,j516m - - - - - not-yet deep sleep is unfinished on this model
j433,j434,j575c,j575d,j623,j624,j773g,j773s - - - - - never desktop Macs use suspend-to-idle
TABLE
}
EOF

  printf '268435456\n' >"$fx/df_avail"
  printf '45%%\n' >"$fx/df_pcent"
  cat >"$fx/bin/df" <<EOF
#!/bin/bash
case "\$*" in
  *avail*) echo "Avail"; cat "$fx/df_avail" ;;
  *pcent*) echo "Use%"; cat "$fx/df_pcent" ;;
  *) echo "unexpected df invocation: \$*" >&2; exit 1 ;;
esac
EOF
  printf '0\n' >"$fx/boot_check_rc"
  cat >"$fx/bin/mock-boot-check" <<EOF
#!/bin/bash
exit "\$(cat "$fx/boot_check_rc")"
EOF
  chmod +x "$fx/bin/df" "$fx/bin/mock-boot-check"
}

run_prep() {
  local fx="$1"; shift
  PATH="$fx/bin:$PATH" \
    OMARCHY_272_ALLOW_NONROOT=1 \
    OMARCHY_272_ESP1_MOUNT="${ESP1_MNT_OVR:-$fx/esp1}" \
    OMARCHY_272_ESP1_PARTUUID="${ESP1_UUID_OVR:-$ESP1_UUID}" \
    OMARCHY_272_DT_ROOT="$fx/dt" \
    OMARCHY_272_MODULES_ROOT="$fx/modules" \
    OMARCHY_272_ASAHI_BOOT_DIR="$fx/asahi-boot" \
    OMARCHY_272_STAGE1_SRC="$fx/stage1/aura-boot.macho" \
    OMARCHY_272_HID_CONF="$fx/etc/mkinitcpio.conf.d/92-omarchy-mac-hid.conf" \
    OMARCHY_272_SEP_READONLY="$fx/sep-readonly" \
    OMARCHY_272_BOOT_CHECK_BIN="${BOOT_CHECK_OVR:-$fx/bin/mock-boot-check}" \
    OMARCHY_272_TOUCHID_ETC_DIR="${TOUCHID_ETC_OVR:-$fx/etc/omarchy-mac}" \
    OMARCHY_272_TOUCHID_VAR_LIB_DIR="${TOUCHID_VAR_LIB_OVR:-$fx/var/lib}" \
    OMARCHY_272_TOUCHID_MODPROBE_CONF="${TOUCHID_MODPROBE_OVR:-$fx/etc/modprobe.d/omarchy-mac-touchid.conf}" \
    OMARCHY_272_TOUCHID_DEV_SEP_BIO="${TOUCHID_DEV_OVR:-$fx/dev/sep-bio}" \
    OMARCHY_272_TOUCHID_SYS_MODULE="${TOUCHID_SYS_MOD_OVR:-$fx/sys/module/apple_sep}" \
    OMARCHY_272_TOUCHID_SYS_DRIVER="${TOUCHID_SYS_DRV_OVR:-$fx/sys/bus/platform/drivers/apple_sep}" \
    OMARCHY_272_KVER="${KVER_OVR:-$KVER}" \
    OMARCHY_272_KERNEL_PKG_VER="${KPKG_OVR:-7.3.0.aurora24-1}" \
    OMARCHY_272_AURA_PKG_VER="${AURA_OVR:-1.0.0b21.3-1}" \
    OMARCHY_272_UBOOT_PKG_VER="${UBOOT_OVR:-2026.07.aurora13-1}" \
    OMARCHY_272_MAC_BOOT_PKG_VER="${MBOOT_OVR:-20261231-1}" \
    OMARCHY_272_DWC3_IN_UKI="${DWC3_OVR:-1}" \
    bash "$PREP_SH" "$@" 2>&1
}

expect_refuse() {
  local label="$1" fx="$2" pat="$3" out=""
  if out="$(run_prep "$fx" --commit)"; then fail "guard '$label' unexpectedly passed" "$out"; fi
  grep -qiE "$pat" <<<"$out" || fail "guard '$label' wrong error" "$out"
  [[ ! -e "$fx/esp1/omarchy" ]] || fail "guard '$label' wrote files"
}

# 1. Enabled models (J613, J604, J616c, J514s, J504) pass dry run, commit, and undo.
for spec in \
  "j613:t8122:14.8.3:m1n1/boot.bin:0" \
  "j604:t8132:26.6.2:m1n1/boot-ctxr.bin:0" \
  "j616c:t6041:26.6.2:m1n1/boot-ctxr.bin:0" \
  "j514s:t6030:14.8.3:m1n1/boot.bin:1" \
  "j504:t8122:14.8.3:m1n1/boot.bin:1"; do
  IFS=: read -r b s fw s2 want_kbd_note <<<"$spec"
  FX="$TMP/fx-$b"
  setup_fixture "$FX" "$b" "$s" "$fw"
  pre_s2="$(sha256sum "$FX/esp1/$s2" | awk '{print $1}')"
  pre_lim="$(sha256sum "$FX/esp1/limine.conf" | awk '{print $1}')"
  out="$(run_prep "$FX")" || fail "$b dry run failed" "$out"
  [[ ! -e "$FX/esp1/omarchy" ]] || fail "$b dry run wrote files"
  if [ "$want_kbd_note" -eq 1 ]; then
    grep -q "wired USB-C keyboard" <<<"$out" || fail "$b missing wired keyboard note" "$out"
  fi
  out="$(run_prep "$FX" --commit)" || fail "$b commit failed" "$out"
  [[ $(sha256sum "$FX/esp1/$s2" | awk '{print $1}') == "$pre_s2" ]] || fail "$b modified $s2"
  [[ $(sha256sum "$FX/esp1/limine.conf" | awk '{print $1}') == "$pre_lim" ]] || fail "$b modified limine.conf"
  extra="$(find "$FX/esp1/omarchy" -type f | LC_ALL=C sort)"
  want="$(printf '%s\n%s\n' "$FX/esp1/omarchy/upgrade-272-ready.json" "$FX/esp1/omarchy/upgrade-272/aura-boot.macho" | LC_ALL=C sort)"
  [[ "$extra" == "$want" ]] || fail "$b wrote unexpected files" "$extra"
  grep -qF "\"stage2Path\": \"$s2\"" "$FX/esp1/omarchy/upgrade-272-ready.json" || fail "$b wrong stage2Path"
  grep -qF '"touchIDOff": true' "$FX/esp1/omarchy/upgrade-272-ready.json" || fail "$b missing touchIDOff: true"
  run_prep "$FX" undo >/dev/null
  [[ -f "$FX/esp1/omarchy/upgrade-272-ready.json" ]] || fail "$b undo dry run removed files"
  run_prep "$FX" undo --commit >/dev/null
  [[ ! -e "$FX/esp1/omarchy" ]] || fail "$b undo --commit left files"
done
pass "enabled models (j613, j604, j616c, j514s, j504) pass dry run, commit, and undo"

# 2. Every other M3/M4/M1/M2/Neo/M5 model is refused by name with a plain reason.
for spec in \
  "j773s:t6040:26.6.2:j773s.*no display.*1083" \
  "j614s:t6040:26.6.2:j614s.*camera.*967" \
  "j616s:t6040:26.6.2:j616s.*deep sleep.*473" \
  "j713:t8132:26.6.2:j713.*deep sleep" \
  "j715:t8132:26.6.2:j715.*deep sleep" \
  "j516c:t6031:14.8.3:j516c.*819" \
  "j514c:t6031:14.8.3:j514c.*819" \
  "j615:t8122:14.8.3:j615.*not enabled yet" \
  "j516s:t6030:14.8.3:j516s.*not enabled yet" \
  "j614c:t6041:26.6.2:j614c.*not enabled yet" \
  "j433:t8122:14.8.3:j433.*lane-cfg=2" \
  "j434:t8122:14.8.3:j434.*lane-cfg=2" \
  "j623:t8132:26.6.2:j623.*lane-cfg=2" \
  "j624:t8132:26.6.2:j624.*lane-cfg=2" \
  "j773g:t8132:26.6.2:j773g.*desktop" \
  "j575c:t6041:26.6.2:j575c.*desktop" \
  "j514m:t6034:14.8.3:needs its own startup files, not handled here yet" \
  "j516m:t6034:14.8.3:needs its own startup files, not handled here yet" \
  "j575d:t6032:14.8.3:t6032" \
  "j313:t8103:13.5:M1" \
  "j415:t8112:13.5:M2" \
  "j700:t8140:26.6.2:Neo" \
  "j815:t8142:27.2:M5/M6"; do
  IFS=: read -r b s fw pat <<<"$spec"
  FX_R="$TMP/fx-ref-$b"
  setup_fixture "$FX_R" "$b" "$s" "$fw"
  expect_refuse "refuse-$b" "$FX_R" "$pat"
done
pass "all 23 disabled models refused by name with plain reason and zero writes"

# 3. aurora,os-fw-version='unknown' falls back to asahi,os-fw-version and fails closed if unreadable.
FX_O1="$TMP/fx-osfw-already272"
setup_fixture "$FX_O1" "j613" "t8122" "27.2"
printf 'unknown\0' >"$FX_O1/dt/chosen/aurora,os-fw-version"
expect_refuse "aurora-unknown-asahi-272" "$FX_O1" "already on startup firmware 27.2"

FX_O2="$TMP/fx-osfw-both-unknown"
setup_fixture "$FX_O2" "j613" "t8122" "unknown"
printf 'unknown\0' >"$FX_O2/dt/chosen/aurora,os-fw-version"
expect_refuse "both-osfw-unknown" "$FX_O2" "cannot read a valid startup firmware version"

FX_O3="$TMP/fx-osfw-missing"
setup_fixture "$FX_O3" "j613" "t8122" "14.8.3"
rm -f "$FX_O3/dt/chosen/asahi,os-fw-version"
expect_refuse "missing-osfw" "$FX_O3" "cannot read a valid startup firmware version"

FX_O4="$TMP/fx-osfw-fallback-ok"
setup_fixture "$FX_O4" "j613" "t8122" "14.8.3"
printf 'unknown\0' >"$FX_O4/dt/chosen/aurora,os-fw-version"
out="$(run_prep "$FX_O4" --commit)" || fail "aurora=unknown with valid asahi=14.8.3 should succeed" "$out"

# Deep sleep regression check still fires on an allowed model if installed sep-readonly drops default -> opt-in,
# even when aurora,os-fw-version is 'unknown' and asahi,os-fw-version is '26.6.2'.
FX_DS="$TMP/fx-ds-drop"
setup_fixture "$FX_DS" "j604" "t8132" "26.6.2"
printf 'unknown\0' >"$FX_DS/dt/chosen/aurora,os-fw-version"
sed -i 's/^j604 t8132 - 27.2 - 7.3.0-24 default$/j604 t8132 - 27.2 - 7.3.0-24 opt-in/' "$FX_DS/sep-readonly"
expect_refuse "deep-sleep-drop-with-aurora-unknown" "$FX_DS" "drops deep sleep from default to opt-in"
pass "aurora,os-fw-version='unknown' falls back properly, fails closed if missing/unknown, and enforces >=27.2 and deep sleep"

# 4. Base M4 (#519) multi-DTB and >16 MiB boot-ctxr.bin refused.
FX_519="$TMP/fx-519"
setup_fixture "$FX_519" "j604" "t8132" "26.6.2"
cat "$FX_519/asahi-boot/m1n1.bin" \
    "$FX_519/modules/$KVER/dtbs/t8132-j604.dtb" \
    "$FX_519/modules/$KVER/dtbs/t8132-j713.dtb" >"$FX_519/esp1/m1n1/boot-ctxr.bin"
gzip -n -c "$FX_519/asahi-boot/u-boot-nodtb.bin" >>"$FX_519/esp1/m1n1/boot-ctxr.bin"
expect_refuse "t8132-multi-dtb-519" "$FX_519" "omarchy update"

FX_BIG="$TMP/fx-big"
setup_fixture "$FX_BIG" "j604" "t8132" "26.6.2"
truncate -s $((16 * 1024 * 1024 + 4096)) "$FX_BIG/esp1/m1n1/boot-ctxr.bin"
expect_refuse "m4-over-16mib" "$FX_BIG" "omarchy update"
pass "Base M4 (#519) refuses multi-DTB and >16 MiB boot-ctxr.bin"

# 5. Package, boot-origin, boot-checker, and undo guards.
FX_G="$TMP/fx-guards"
setup_fixture "$FX_G" "j613" "t8122" "14.8.3"
KPKG_OVR="7.3.0.aurora23-1" expect_refuse "old-kernel-pkg" "$FX_G" "omarchy update"
KVER_OVR="7.3.0-1-89-ARCH" expect_refuse "rel1-kernel" "$FX_G" "omarchy update"
AURA_OVR="1.0.0b18.r20261203-2" expect_refuse "old-aura" "$FX_G" "omarchy update"
UBOOT_OVR="2026.07.aurora12-1" expect_refuse "old-uboot" "$FX_G" "omarchy update"
MBOOT_OVR="20261230-1" expect_refuse "old-mac-boot" "$FX_G" "omarchy update"
DWC3_OVR="0" expect_refuse "missing-dwc3" "$FX_G" "omarchy update"
# Missing boot checker must fail closed.
BOOT_CHECK_OVR="$FX_G/no-such-boot-check" expect_refuse "missing-boot-check-bin" "$FX_G" "required boot checker is missing"

FX_STALE="$TMP/fx-stale"
setup_fixture "$FX_STALE" "j613" "t8122" "14.8.3"
printf 'DIFFERENT-INSTALLED-UBOOT' >"$FX_STALE/asahi-boot/u-boot-nodtb.bin"
expect_refuse "stale-stage2-uboot" "$FX_STALE" "omarchy update"

FX_VML="$TMP/fx-vml"
setup_fixture "$FX_VML" "j613" "t8122" "14.8.3"
printf 'NEWER-INSTALLED-VMLINUZ\n' >"$FX_VML/modules/$KVER/vmlinuz"
expect_refuse "stale-uki-vmlinuz" "$FX_VML" "omarchy update"

FX_BC="$TMP/fx-bc"
setup_fixture "$FX_BC" "j613" "t8122" "14.8.3"
printf '1\n' >"$FX_BC/boot_check_rc"
expect_refuse "boot-check-fail" "$FX_BC" "omarchy update"

# undo --commit must refuse nonexistent or wrong --esp1, and preserve sibling files on valid ESP1.
FX_U="$TMP/fx-undo"
setup_fixture "$FX_U" "j613" "t8122" "14.8.3"
if out="$(ESP1_MNT_OVR="$FX_U/does-not-exist" run_prep "$FX_U" undo --commit)"; then
  fail "undo --commit must refuse missing --esp1" "$out"
fi
grep -q "ESP1 mount missing" <<<"$out" || fail "undo missing --esp1 wrong error" "$out"
if out="$(ESP1_UUID_OVR="00000000-0000-0000-0000-000000000001" run_prep "$FX_U" undo --commit)"; then
  fail "undo --commit must refuse non-booted ESP1" "$out"
fi
grep -q "not booted from ESP1" <<<"$out" || fail "undo wrong ESP1 error" "$out"

run_prep "$FX_U" --commit >/dev/null
printf 'keep=1\n' >"$FX_U/esp1/omarchy/install.conf"
run_prep "$FX_U" undo --commit >/dev/null
[[ -f "$FX_U/esp1/omarchy/install.conf" && ! -e "$FX_U/esp1/omarchy/upgrade-272-ready.json" && ! -e "$FX_U/esp1/omarchy/upgrade-272" ]] \
  || fail "undo --commit failed to preserve sibling omarchy/install.conf"

# Undo refuses to delete a separate T6034 boot.bin file.
mkdir -p "$FX_U/esp1/omarchy/upgrade-272"
: >"$FX_U/esp1/omarchy/upgrade-272/boot.bin"
if out="$(run_prep "$FX_U" undo --commit)"; then fail "undo must refuse T6034 boot.bin" "$out"; fi
grep -q "needs its own startup files, not handled here yet" <<<"$out" || fail "undo should explain T6034 boot.bin refusal" "$out"
pass "all package, boot-origin, boot-checker, and undo guards fail closed"

# 6. Touch ID guard: refuses touchid-on, any aurora-sep-*/apple-sep-* state file,
# enrolled Apple finger under /var/lib/fprint, modprobe config, and live writable driver
# with one plain sentence, never prints or copies contents, and invalidates stale readiness.
TOUCHID_SECRET="SECRET-SEP-PAYLOAD-DO-NOT-PRINT-OR-COPY"
for kind in touchid-on keybag catacomb-master catacomb-bag \
  host-state lockout xart-owned xart-allow-once xart-policy-previous refkey refkey-v2 \
  fprint-apple-sep modprobe-conf dev-sep-bio sys-ks0 sys-ks2 sys-xart-enabled \
  symlink-touchid-on symlink-keybag symlink-catacomb; do
  FX_T="$TMP/fx-touchid-$kind"
  setup_fixture "$FX_T" "j613" "t8122" "14.8.3"
  case "$kind" in
    touchid-on) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/etc/omarchy-mac/touchid-on" ;;
    keybag) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-keybag.bin" ;;
    catacomb-master) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/apple-sep-catacomb-master.bin" ;;
    catacomb-bag) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/apple-sep-catacomb-bag-0123456789abcdef.bin" ;;
    host-state) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-host-state.bin" ;;
    lockout) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-touchid-lockout.bin" ;;
    xart-owned) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-xart-owned.bin" ;;
    xart-allow-once) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-xart-allow-once.bin" ;;
    xart-policy-previous) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-xart-policy-previous.bin" ;;
    refkey) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-refkey.bin" ;;
    refkey-v2) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/aurora-sep-refkey-v2.bin" ;;
    fprint-apple-sep)
      mkdir -p "$FX_T/var/lib/fprint/scott/apple-sep/0"
      printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/var/lib/fprint/scott/apple-sep/0/right-index-finger"
      ;;
    modprobe-conf) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/etc/modprobe.d/omarchy-mac-touchid.conf" ;;
    dev-sep-bio) printf '%s\n' "$TOUCHID_SECRET" >"$FX_T/dev/sep-bio" ;;
    sys-ks0)
      mkdir -p "$FX_T/sys/module/apple_sep/parameters"
      printf '0\n' >"$FX_T/sys/module/apple_sep/parameters/keystore_only"
      ;;
    sys-ks2)
      mkdir -p "$FX_T/sys/module/apple_sep/parameters"
      printf '2\n' >"$FX_T/sys/module/apple_sep/parameters/keystore_only"
      ;;
    sys-xart-enabled)
      mkdir -p "$FX_T/sys/module/apple_sep/parameters" "$FX_T/sys/bus/platform/drivers/apple_sep/240000000.sep/diag"
      printf '1\n' >"$FX_T/sys/module/apple_sep/parameters/keystore_only"
      printf 'enabled\n' >"$FX_T/sys/bus/platform/drivers/apple_sep/240000000.sep/diag/xart"
      ;;
    symlink-touchid-on) ln -s /nonexistent/touchid-on "$FX_T/etc/omarchy-mac/touchid-on" ;;
    symlink-keybag) ln -s /nonexistent/keybag "$FX_T/var/lib/aurora-sep-keybag.bin" ;;
    symlink-catacomb) ln -s /nonexistent/catacomb "$FX_T/var/lib/apple-sep-catacomb-owner.bin" ;;
  esac
  for mode_arg in "" "--commit"; do
    if out="$(run_prep "$FX_T" ${mode_arg:+$mode_arg})"; then
      fail "touchid guard ($kind ${mode_arg:-dry-run}) unexpectedly passed" "$out"
    fi
    [[ "$(printf '%s\n' "$out" | wc -l)" -eq 1 ]] \
      || fail "touchid guard ($kind) should output one plain sentence" "$out"
    grep -qF "Touch ID is set up in Omarchy, which is not supported by the 27.2 upgrade yet; nothing was changed." <<<"$out" \
      || fail "touchid guard ($kind) wrong error" "$out"
    if grep -qF "$TOUCHID_SECRET" <<<"$out"; then
      fail "touchid guard ($kind) leaked file contents" "$out"
    fi
    [[ ! -e "$FX_T/esp1/omarchy" ]] || fail "touchid guard ($kind) wrote files to ESP1"
  done
done

# Non-refusal checks: missing /etc/omarchy-mac, empty /var/lib/fprint, USB fingerprint reader alone,
# /dev/null modprobe mask, read-only deep sleep (keystore_only=1 + diag/xart=disabled), and leftover PAM rules.
FX_T_OK="$TMP/fx-touchid-allowed"
setup_fixture "$FX_T_OK" "j613" "t8122" "14.8.3"
rmdir "$FX_T_OK/etc/omarchy-mac"
mkdir -p "$FX_T_OK/var/lib/fprint/scott/goodixmoc/0" "$FX_T_OK/etc/pam.d" \
  "$FX_T_OK/sys/module/apple_sep/parameters" \
  "$FX_T_OK/sys/bus/platform/drivers/apple_sep/240000000.sep/diag"
printf 'usb-reader-print\n' >"$FX_T_OK/var/lib/fprint/scott/goodixmoc/0/right-index-finger"
printf -- '-auth optional pam_aurora_touchid.so\n' >"$FX_T_OK/etc/pam.d/sudo"
ln -s /dev/null "$FX_T_OK/etc/modprobe.d/omarchy-mac-touchid.conf"
printf '1\n' >"$FX_T_OK/sys/module/apple_sep/parameters/keystore_only"
printf 'disabled\n' >"$FX_T_OK/sys/bus/platform/drivers/apple_sep/240000000.sep/diag/xart"
out="$(run_prep "$FX_T_OK" --commit)" || fail "USB reader + read-only deep sleep + /dev/null mask + PAM should pass" "$out"
grep -qF '"touchIDOff": true' "$FX_T_OK/esp1/omarchy/upgrade-272-ready.json" \
  || fail "missing touchIDOff: true in readiness JSON"

# Empty /var/lib/fprint alone passes; non-dir /var/lib/fprint and missing /var/lib fail closed.
FX_T_EMPTY_FP="$TMP/fx-touchid-empty-fprint"
setup_fixture "$FX_T_EMPTY_FP" "j613" "t8122" "14.8.3"
mkdir -p "$FX_T_EMPTY_FP/var/lib/fprint"
out="$(run_prep "$FX_T_EMPTY_FP" --commit)" || fail "empty /var/lib/fprint should pass" "$out"

FX_T_BAD_FP="$TMP/fx-touchid-bad-fprint"
setup_fixture "$FX_T_BAD_FP" "j613" "t8122" "14.8.3"
printf 'not-a-dir\n' >"$FX_T_BAD_FP/var/lib/fprint"
expect_refuse "non-dir-fprint" "$FX_T_BAD_FP" "confirm Touch ID is off"

FX_T_NOVAR="$TMP/fx-touchid-novar"
setup_fixture "$FX_T_NOVAR" "j613" "t8122" "14.8.3"
TOUCHID_VAR_LIB_OVR="$FX_T_NOVAR/no-such-var-lib" expect_refuse "missing-var-lib" "$FX_T_NOVAR" "confirm Touch ID is off"

# Stale readiness invalidation: dry run warns and keeps file; --commit removes readiness file,
# does NOT claim "nothing was changed", and preserves any T6034 staged boot.bin.
FX_T_STALE="$TMP/fx-touchid-stale"
setup_fixture "$FX_T_STALE" "j613" "t8122" "14.8.3"
run_prep "$FX_T_STALE" --commit >/dev/null
printf 'T6034-STAGED-BOOT\n' >"$FX_T_STALE/esp1/omarchy/upgrade-272/boot.bin"
: >"$FX_T_STALE/etc/omarchy-mac/touchid-on"
if out="$(run_prep "$FX_T_STALE")"; then fail "stale dry-run with touchid-on unexpectedly passed" "$out"; fi
grep -qF "older readiness file" <<<"$out" || fail "stale dry-run missing readiness notice" "$out"
grep -qF "undo --commit" <<<"$out" || fail "stale dry-run missing remediation" "$out"
grep -qF "nothing was changed" <<<"$out" || fail "stale dry-run should confirm nothing changed" "$out"
[[ -f "$FX_T_STALE/esp1/omarchy/upgrade-272-ready.json" ]] || fail "stale dry-run removed readiness file"

if out="$(run_prep "$FX_T_STALE" --commit)"; then fail "stale --commit with touchid-on unexpectedly passed" "$out"; fi
grep -qF "removed the older readiness file" <<<"$out" || fail "stale --commit did not report removal" "$out"
if grep -qiF "nothing was changed" <<<"$out"; then fail "stale --commit wrongly said nothing was changed" "$out"; fi
[[ ! -e "$FX_T_STALE/esp1/omarchy/upgrade-272-ready.json" ]] || fail "stale --commit left readiness file behind"
[[ -f "$FX_T_STALE/esp1/omarchy/upgrade-272/boot.bin" ]] || fail "stale --commit removed T6034 boot.bin"

# Undo still succeeds while Touch ID and SEP files are present.
FX_T_UNDO="$TMP/fx-touchid-undo"
setup_fixture "$FX_T_UNDO" "j613" "t8122" "14.8.3"
run_prep "$FX_T_UNDO" --commit >/dev/null
: >"$FX_T_UNDO/etc/omarchy-mac/touchid-on"
: >"$FX_T_UNDO/var/lib/aurora-sep-keybag.bin"
out="$(run_prep "$FX_T_UNDO" undo --commit)" || fail "undo --commit should succeed with Touch ID on" "$out"
[[ ! -e "$FX_T_UNDO/esp1/omarchy" ]] || fail "undo --commit with Touch ID on left files"
pass "Touch ID guard covers all SEP state/live checks, allows USB+read-only deep sleep, invalidates stale readiness, and preserves undo"
