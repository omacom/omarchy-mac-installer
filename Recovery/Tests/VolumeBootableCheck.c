#include "../Native/volume-bootable.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
  int flag = 99;

  /* NULL and empty paths rejected with EINVAL. */
  errno = 0;
  assert(omarchy_recovery_set_apfs_volume_bootable(NULL, 0) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_set_apfs_volume_bootable("", 1) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_get_apfs_volume_bootable(NULL, &flag) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_get_apfs_volume_bootable("", &flag) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_get_apfs_volume_bootable("/", NULL) == -1);
  assert(errno == EINVAL);

  /* Root volume "/" rejected with EINVAL. */
  errno = 0;
  assert(omarchy_recovery_set_apfs_volume_bootable("/", 0) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_get_apfs_volume_bootable("/", &flag) == -1);
  assert(errno == EINVAL);

  /* Non-existent path rejected. */
  errno = 0;
  assert(omarchy_recovery_set_apfs_volume_bootable("/tmp/omarchy-nonexistent-volboot-check", 0) == -1);
  assert(errno == ENOENT);

  /* Regular temp directory (non-mountpoint) rejected with EINVAL. */
  char tmpl[] = "/tmp/omarchy-volboot-check.XXXXXX";
  char *dir = mkdtemp(tmpl);
  assert(dir != NULL);

  errno = 0;
  assert(omarchy_recovery_set_apfs_volume_bootable(dir, 0) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_get_apfs_volume_bootable(dir, &flag) == -1);
  assert(errno == EINVAL);

  /* Regular file rejected with EINVAL. */
  char file_path[512];
  int fn = snprintf(file_path, sizeof(file_path), "%s/regular", dir);
  assert(fn > 0 && (size_t)fn < sizeof(file_path));
  FILE *fp = fopen(file_path, "w");
  assert(fp != NULL);
  assert(fclose(fp) == 0);

  errno = 0;
  assert(omarchy_recovery_set_apfs_volume_bootable(file_path, 0) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_get_apfs_volume_bootable(file_path, &flag) == -1);
  assert(errno == EINVAL);

  /* Symlink to directory rejected with EINVAL. */
  char link_path[512];
  int n = snprintf(link_path, sizeof(link_path), "%s.link", dir);
  assert(n > 0 && (size_t)n < sizeof(link_path));
  assert(symlink(dir, link_path) == 0);

  errno = 0;
  assert(omarchy_recovery_set_apfs_volume_bootable(link_path, 0) == -1);
  assert(errno == EINVAL);

  errno = 0;
  assert(omarchy_recovery_get_apfs_volume_bootable(link_path, &flag) == -1);
  assert(errno == EINVAL);

  assert(unlink(link_path) == 0);
  assert(unlink(file_path) == 0);
  assert(rmdir(dir) == 0);

  return 0;
}
