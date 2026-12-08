/* userland stand-in for drm-kmod's kernel-only drm_os_freebsd.h */
#include <stdint.h>
#include <stddef.h>
typedef int8_t   __s8;
typedef uint8_t  __u8;
typedef int16_t  __s16;
typedef uint16_t __u16;
typedef int32_t  __s32;
typedef uint32_t __u32;
typedef int64_t  __s64;
typedef uint64_t __u64;
typedef size_t   __kernel_size_t;
#define __user
#define __force
