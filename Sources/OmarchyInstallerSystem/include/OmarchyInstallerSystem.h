#ifndef OMARCHY_INSTALLER_SYSTEM_H
#define OMARCHY_INSTALLER_SYSTEM_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* APFS ioctl/fsctl selector: _IOWR('J', 'W', int32_t) */
#define OMARCHY_APFSIOC_VOL_BOOTABLE 0xc0044a57UL

/* Standard Darwin file flags for APFS transparent compression and immutability. */
#define OMARCHY_UF_COMPRESSED 0x00000020U
#define OMARCHY_SF_IMMUTABLE 0x00020000U

/* Darwin xattr option to expose com.apple.decmpfs / ResourceFork on compressed files. */
#define OMARCHY_XATTR_SHOWCOMPRESSION 0x0020

int omarchy_installer_flock(int descriptor, int operation);
int omarchy_synchronize_raw_disk(int descriptor);

/* APFS volume bootability (fsctl APFSIOC_VOL_BOOTABLE). */
int omarchy_set_apfs_volume_bootable(const char *mount_path, int bootable);
int omarchy_get_apfs_volume_bootable(const char *mount_path, int *is_bootable);

/* Symlink-safe chflags/fchflags helpers (UF_COMPRESSED / SF_IMMUTABLE). */
int omarchy_set_flags(const char *path, uint32_t flags);
int omarchy_update_flags(const char *path, uint32_t set_mask, uint32_t clear_mask);
int omarchy_fset_flags(int descriptor, uint32_t flags);
int omarchy_fupdate_flags(int descriptor, uint32_t set_mask, uint32_t clear_mask);

/* Descriptor-based extended attribute helpers (com.apple.decmpfs, ResourceFork, FinderInfo). */
int omarchy_fsetxattr(
    int descriptor,
    const char *name,
    const void *value,
    size_t size,
    uint32_t position,
    int options);
ssize_t omarchy_fgetxattr(
    int descriptor,
    const char *name,
    void *value,
    size_t size,
    uint32_t position,
    int options);
int omarchy_fremovexattr(int descriptor, const char *name, int options);

#endif
