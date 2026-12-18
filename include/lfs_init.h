#ifndef _LFS_INIT_H_
#define _LFS_INIT_H_

int littlefs_init(void);
// Call once after littlefs_init and device_init, before USB starts.
int storage_start_applets(void);

#endif /* _LFS_INIT_H_ */
