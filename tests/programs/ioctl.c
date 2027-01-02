// ioctl request decoding and device file opens (positive and negative cases).
// Built with:
// zig cc -target x86_64-linux-gnu -O2 -fPIC -shared -s tests/programs/ioctl.c -o tests/bin/ioctl.x86_64-linux-gnu
// zig cc -target aarch64-linux-android -O2 -fPIC -shared -nostdlib -s -Wl,-z,undefs -DANDROID_ABI tests/programs/ioctl.c -o tests/bin/ioctl.aarch64-linux-android
// zig cc -target powerpc64le-linux-gnu -O2 -fPIC -shared -s -DSMALL_SIZE tests/programs/ioctl.c -o tests/bin/ioctl.powerpc64le-linux-gnu
// zig cc -target x86_64-macos -O2 -shared -Wl,-undefined,dynamic_lookup -Wl,-install_name,@rpath/ioctl.dylib -s -DSMALL_SIZE tests/programs/ioctl.c -o tests/bin/ioctl.x86_64-macos
// zig cc -target x86_64-linux-gnu -O2 -fPIC -shared -s -DLOCAL_IOCTL tests/programs/ioctl.c -o tests/bin/ioctl-local.x86_64-linux-gnu

#ifdef LOCAL_IOCTL

__attribute__((noinline))
int ioctl(int fd, unsigned long req, void *p) { return fd ^ (int)req ^ (p != 0); }

int call_local(int fd, void *p) { return ioctl(fd, 0xc0105603UL, p); }

#else

struct job { unsigned id, size; unsigned long buf; };
struct s0 {};
struct s1 { char a[1]; };

#ifdef ANDROID_ABI

/* Android Bionic declares: int ioctl(int fd, int op, ...); */
extern int ioctl(int fd, int op, ...);
extern int open(const char *path, int flags, ...);
static const unsigned int android_note[] __attribute__((section(".note.android.ident"), used)) = {
    8, 4, 1, 0x72646e41, 0x0064696f, 30
};
#define MK_IOC(dir, ty, nr, sz) ((int)(((unsigned)(dir) << 30) | ((unsigned)(sz) << 16) | ((unsigned)(ty) << 8) | (unsigned)(nr)))

int start(int fd, struct job *j) { return ioctl(fd, MK_IOC(3, 'V', 3, sizeof(struct job)), j); }
int open_dev_a(void) { return open("/dev/video0", 2); }

#else

#include <fcntl.h>
#include <sys/ioctl.h>

#ifdef SMALL_SIZE
struct s_max { char a[8191]; };
#else
struct s_max { char a[16383]; };
#endif

int start(int fd, struct job *j) { return ioctl(fd, _IOWR('V', 3, struct job), j); }
int start_again(int fd, struct job *j) { return ioctl(fd, _IOWR('V', 3, struct job), j); }

int all_dirs(int fd, void *p) {
    int r = ioctl(fd, _IO('V', 3), p);
    r += ioctl(fd, _IOR('V', 1, struct s0), p);
    r += ioctl(fd, _IOR('V', 2, struct s1), p);
    r += ioctl(fd, _IOW('V', 4, struct job), p);
    r += ioctl(fd, _IOWR('V', 5, struct s_max), p);
    r += ioctl(fd, _IOR('\'', 6, struct s1), p);
    r += ioctl(fd, _IOW('\\', 7, struct s1), p);
    r += ioctl(fd, _IOWR(0xb7, 8, struct job), p);
    return r;
}

int chosen(int fd, int c, void *p) {
    return ioctl(fd, c ? _IOWR('V', 3, struct job) : _IOW('V', 4, struct job), p);
}

int variable(int fd, unsigned long req, void *p) { return ioctl(fd, req, p); }

#ifndef SMALL_SIZE
int legacy(int fd, void *p) { return ioctl(fd, TCGETS, p) + ioctl(fd, TIOCGWINSZ, p); }
#endif

int not_ioctl(int fd, void *p) { return fcntl(fd, (int)_IOWR('V', 3, struct job), p); }

int open_dev_a(void) {
    return open("/dev/video0", 2) + openat(-100, "/dev/dri/card0", 2) + open("/etc/hostname", 0);
}

int open_dev_b(void) { return open("/dev/video0", 0); }

#endif
#endif
