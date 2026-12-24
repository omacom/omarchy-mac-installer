#ifndef OMARCHY_RECOVERY_VOLUME_BOOTABLE_H
#define OMARCHY_RECOVERY_VOLUME_BOOTABLE_H

/* APFS ioctl/fsctl selector: _IOWR('J', 'W', int32_t) */
#define OMARCHY_RECOVERY_APFSIOC_VOL_BOOTABLE 0xc0044a57UL

/* Symlink-safe, non-root APFS mountpoint-validated VolBootable helpers. */
int omarchy_recovery_set_apfs_volume_bootable(const char *mount_path, int bootable);
int omarchy_recovery_get_apfs_volume_bootable(const char *mount_path, int *is_bootable);

#endif
