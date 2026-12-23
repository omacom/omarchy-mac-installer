#include "OmarchyInstallerSystem.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static int omarchy_open_nofollow_readonly(const char *path) {
  if (path == NULL || path[0] == '\0') {
    errno = EINVAL;
    return -1;
  }
  int fd;
  do {
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  return fd;
}

static void omarchy_close_preserving_errno(int fd) {
  int saved_errno = errno;
  while (close(fd) < 0 && errno == EINTR) {
  }
  errno = saved_errno;
}

int omarchy_installer_flock(int descriptor, int operation) {
  return flock(descriptor, operation);
}

int omarchy_synchronize_raw_disk(int descriptor) {
  dk_synchronize_t sync;
  memset(&sync, 0, sizeof(sync));
  while (ioctl(descriptor, DKIOCSYNCHRONIZE, &sync) < 0) {
    if (errno == EINTR) {
      continue;
    }
    return -1;
  }
  return 0;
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

int omarchy_set_apfs_volume_bootable(const char *mount_path, int bootable) {
  int fd = omarchy_open_validated_nonroot_apfs_mount(mount_path);
  if (fd < 0) {
    return -1;
  }
  int32_t value = bootable ? 1 : -1;
  int rc;
  do {
    rc = ffsctl(fd, OMARCHY_APFSIOC_VOL_BOOTABLE, &value, 0);
  } while (rc < 0 && errno == EINTR);
  omarchy_close_preserving_errno(fd);
  return rc < 0 ? -1 : 0;
}

int omarchy_get_apfs_volume_bootable(const char *mount_path, int *is_bootable) {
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
    rc = ffsctl(fd, OMARCHY_APFSIOC_VOL_BOOTABLE, &value, 0);
  } while (rc < 0 && errno == EINTR);
  omarchy_close_preserving_errno(fd);
  if (rc < 0) {
    return -1;
  }
  *is_bootable = (value == 1) ? 1 : 0;
  return 0;
}

int omarchy_fset_flags(int descriptor, uint32_t flags) {
  if (descriptor < 0) {
    errno = EBADF;
    return -1;
  }
  while (fchflags(descriptor, (u_int)flags) < 0) {
    if (errno == EINTR) {
      continue;
    }
    return -1;
  }
  return 0;
}

int omarchy_fupdate_flags(int descriptor, uint32_t set_mask, uint32_t clear_mask) {
  if (descriptor < 0) {
    errno = EBADF;
    return -1;
  }
  struct stat st;
  while (fstat(descriptor, &st) < 0) {
    if (errno == EINTR) {
      continue;
    }
    return -1;
  }
  uint32_t updated = ((uint32_t)st.st_flags | set_mask) & ~clear_mask;
  return omarchy_fset_flags(descriptor, updated);
}

int omarchy_set_flags(const char *path, uint32_t flags) {
  int fd = omarchy_open_nofollow_readonly(path);
  if (fd < 0) {
    return -1;
  }
  int result = omarchy_fset_flags(fd, flags);
  omarchy_close_preserving_errno(fd);
  return result;
}

int omarchy_update_flags(const char *path, uint32_t set_mask, uint32_t clear_mask) {
  int fd = omarchy_open_nofollow_readonly(path);
  if (fd < 0) {
    return -1;
  }
  int result = omarchy_fupdate_flags(fd, set_mask, clear_mask);
  omarchy_close_preserving_errno(fd);
  return result;
}

int omarchy_fsetxattr(
    int descriptor,
    const char *name,
    const void *value,
    size_t size,
    uint32_t position,
    int options) {
  if (descriptor < 0) {
    errno = EBADF;
    return -1;
  }
  if (name == NULL || name[0] == '\0' || (size > 0 && value == NULL)) {
    errno = EINVAL;
    return -1;
  }
  while (fsetxattr(descriptor, name, value, size, position, options) < 0) {
    if (errno == EINTR) {
      continue;
    }
    return -1;
  }
  return 0;
}

ssize_t omarchy_fgetxattr(
    int descriptor,
    const char *name,
    void *value,
    size_t size,
    uint32_t position,
    int options) {
  if (descriptor < 0) {
    errno = EBADF;
    return -1;
  }
  if (name == NULL || name[0] == '\0' || (size > 0 && value == NULL)) {
    errno = EINVAL;
    return -1;
  }
  ssize_t result;
  do {
    result = fgetxattr(descriptor, name, value, size, position, options);
  } while (result < 0 && errno == EINTR);
  return result;
}

int omarchy_fremovexattr(int descriptor, const char *name, int options) {
  if (descriptor < 0) {
    errno = EBADF;
    return -1;
  }
  if (name == NULL || name[0] == '\0') {
    errno = EINVAL;
    return -1;
  }
  while (fremovexattr(descriptor, name, options) < 0) {
    if (errno == EINTR) {
      continue;
    }
    return -1;
  }
  return 0;
}
