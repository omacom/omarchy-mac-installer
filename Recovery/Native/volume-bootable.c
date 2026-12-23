#include "volume-bootable.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void omarchy_close_preserving_errno(int fd) {
  int saved_errno = errno;
  while (close(fd) < 0 && errno == EINTR) {
  }
  errno = saved_errno;
}

static int omarchy_open_validated_nonroot_apfs_mount(const char *mount_path) {
  if (mount_path == NULL || mount_path[0] == '\0') {
    errno = EINVAL;
    return -1;
  }
  int fd;
  do {
    fd = open(mount_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) {
    if (errno == ELOOP || errno == ENOTDIR) {
      errno = EINVAL;
    }
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    omarchy_close_preserving_errno(fd);
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    errno = EINVAL;
    omarchy_close_preserving_errno(fd);
    return -1;
  }
  struct statfs fs;
  if (fstatfs(fd, &fs) != 0) {
    omarchy_close_preserving_errno(fd);
    return -1;
  }
  if (strcmp(fs.f_fstypename, "apfs") != 0 || strcmp(fs.f_mntonname, "/") == 0) {
    errno = EINVAL;
    omarchy_close_preserving_errno(fd);
    return -1;
  }
  struct stat mnt_st;
  if (lstat(fs.f_mntonname, &mnt_st) != 0) {
    omarchy_close_preserving_errno(fd);
    return -1;
  }
  if (st.st_dev != mnt_st.st_dev || st.st_ino != mnt_st.st_ino) {
    errno = EINVAL;
    omarchy_close_preserving_errno(fd);
    return -1;
  }
  return fd;
}

int omarchy_recovery_set_apfs_volume_bootable(const char *mount_path, int bootable) {
  int fd = omarchy_open_validated_nonroot_apfs_mount(mount_path);
  if (fd < 0) {
    return -1;
  }
  int32_t value = bootable ? 1 : -1;
  int rc;
  do {
    rc = ffsctl(fd, OMARCHY_RECOVERY_APFSIOC_VOL_BOOTABLE, &value, 0);
  } while (rc < 0 && errno == EINTR);
  omarchy_close_preserving_errno(fd);
  return rc < 0 ? -1 : 0;
}

int omarchy_recovery_get_apfs_volume_bootable(const char *mount_path, int *is_bootable) {
  if (is_bootable == NULL) {
    errno = EINVAL;
    return -1;
  }
  int fd = omarchy_open_validated_nonroot_apfs_mount(mount_path);
  if (fd < 0) {
    return -1;
  }
  int32_t value = 0;
  int rc;
  do {
    rc = ffsctl(fd, OMARCHY_RECOVERY_APFSIOC_VOL_BOOTABLE, &value, 0);
  } while (rc < 0 && errno == EINTR);
  omarchy_close_preserving_errno(fd);
  if (rc < 0) {
    return -1;
  }
  *is_bootable = (value == 1) ? 1 : 0;
  return 0;
}
