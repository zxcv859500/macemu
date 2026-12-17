#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    static const char payload[] = "macemu-native-smoke-v1\n";
    static const char success[] = "MACEMU_NATIVE_SMOKE_V1_OK\n";
    const char *dir;
    char path[4096];
    char readback[sizeof(payload)];
    size_t offset;
    int fd;
    ssize_t n;

    if (argc != 2 || strlen(argv[1]) + sizeof("/.macemu-native-smoke-v1") > sizeof(path)) {
        fputs("expected exactly one run-owned directory argument\n", stderr);
        return 1;
    }
    dir = argv[1];
    snprintf(path, sizeof(path), "%s/.macemu-native-smoke-v1", dir);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        perror("exclusive file creation failed");
        return 1;
    }
    offset = 0;
    while (offset < sizeof(payload) - 1) {
        n = write(fd, payload + offset, sizeof(payload) - 1 - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { perror("file write failed"); close(fd); return 1; }
        offset += (size_t)n;
    }
    if (fsync(fd) != 0 || close(fd) != 0) { perror("file sync or close failed"); return 1; }
    fd = open(path, O_RDONLY);
    if (fd < 0) { perror("file open for read failed"); return 1; }
    offset = 0;
    while (offset < sizeof(readback)) {
        n = read(fd, readback + offset, sizeof(readback) - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { perror("file read failed"); close(fd); return 1; }
        if (n == 0) break;
        offset += (size_t)n;
    }
    if (close(fd) != 0 || offset != sizeof(payload) - 1 || memcmp(readback, payload, offset) != 0) {
        fputs("file contents did not match\n", stderr);
        return 1;
    }
    if (unlink(path) != 0) { perror("file removal failed"); return 1; }
    if (write(STDOUT_FILENO, success, sizeof(success) - 1) != sizeof(success) - 1) {
        perror("success output write failed");
        return 1;
    }
    return 0;
}
