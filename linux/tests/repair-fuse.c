/* Test-only passthrough filesystem. Faults follow the original vault inode,
 * so a successful atomic replacement really does remove the injected EIO. */
#define FUSE_USE_VERSION 26
#define _GNU_SOURCE
#include <fuse.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static int backing;
static struct stat damaged;
static int replaced;
static const char *local(const char *p) { return p[1] ? p + 1 : "."; }
static int result(int r) { return r < 0 ? -errno : r; }
static int attr(const char *p, struct stat *s) {
    return result(fstatat(backing, local(p), s, AT_SYMLINK_NOFOLLOW));
}
static int opened(const char *p, struct fuse_file_info *f, mode_t mode) {
    /* Directness is supplied by FUSE below; the backing file is buffered. */
    int fd = openat(backing, local(p), (f->flags & ~O_DIRECT) | O_NOFOLLOW, mode);
    if (fd < 0) return -errno;
    f->fh = fd;
    f->direct_io = 1;
    return 0;
}
static int open_file(const char *p, struct fuse_file_info *f) { return opened(p, f, 0); }
static int create_file(const char *p, mode_t m, struct fuse_file_info *f) {
    f->flags |= O_CREAT;
    return opened(p, f, m);
}
static int read_file(const char *p, char *buf, size_t n, off_t off, struct fuse_file_info *f) {
    struct stat s;
    if (fstat(f->fh, &s) < 0) return -errno;
    if (s.st_ino == damaged.st_ino && s.st_dev == damaged.st_dev &&
            off < 8192 && off + (off_t)n > 4096) {
        fprintf(stderr, "EIO %s offset=%lld size=%zu\n", p, (long long)off, n);
        return -EIO;
    }
    return result(pread(f->fh, buf, n, off));
}
static int write_file(const char *p, const char *buf, size_t n, off_t off, struct fuse_file_info *f) {
    if (!strcmp(p, "/.main.keptino.repair") && !faccessat(backing, "fail-write", F_OK, 0))
        return -EIO;
    return result(pwrite(f->fh, buf, n, off));
}
static int release(const char *p, struct fuse_file_info *f) { (void)p; return result(close(f->fh)); }
static int sync_file(const char *p, int data, struct fuse_file_info *f) {
    (void)p; return result(data ? fdatasync(f->fh) : fsync(f->fh));
}
static int sync_dir(const char *p, int data, struct fuse_file_info *f) {
    (void)p; (void)data; (void)f;
    if (replaced && !faccessat(backing,"fail-sync",F_OK,0)) return -EIO;
    return result(fsync(backing));
}
static int rename_file(const char *a,const char *b) {
    int rc = result(renameat(backing,local(a),backing,local(b)));
    if (!rc && !strcmp(b,"/main.keptino")) replaced=1;
    return rc;
}
static int link_file(const char *a,const char *b) {return result(linkat(backing,local(a),backing,local(b),0));}
static int unlink_file(const char *p) {return result(unlinkat(backing,local(p),0));}
static int list(const char *p,void *buf,fuse_fill_dir_t fill,off_t off,struct fuse_file_info *f) {
    (void)p; (void)off; (void)f;
    int fd=openat(backing,".",O_RDONLY|O_DIRECTORY);
    if (fd<0) return -errno;
    DIR *dir=fdopendir(fd);
    if (!dir) {int e=errno; close(fd); return -e;}
    struct dirent *entry;
    while ((entry=readdir(dir)) && !fill(buf,entry->d_name,NULL,0)) {}
    return result(closedir(dir));
}
int main(int argc,char **argv) {
    backing=open(getenv("KEPTINO_FUSE_BACKING"),O_RDONLY|O_DIRECTORY);
    if (backing < 0 || fstatat(backing,"main.keptino",&damaged,0)<0) {perror("backing vault");return 1;}
    struct fuse_operations ops={.getattr=attr,.open=open_file,.create=create_file,
        .read=read_file,.write=write_file,.release=release,.fsync=sync_file,.fsyncdir=sync_dir,
        .rename=rename_file,.link=link_file,.unlink=unlink_file,.readdir=list};
    return fuse_main(argc,argv,&ops,NULL);
}
