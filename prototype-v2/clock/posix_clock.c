/* Linux-only thin system ABI boundary for SECRET-IVY-002.
 * No environment, caller clock value, network, process mutation or fallback.
 * CLOCK_BOOTTIME includes suspend, CLOCK_REALTIME is Unix wall time.
 * No claims against a compromised kernel or process.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SNAPSHOT_LEN 40
#define NS UINT64_C(1000000000)

static int to_ns(clockid_t id, uint64_t *out) {
    struct timespec t;
    if (clock_gettime(id, &t) != 0 || t.tv_sec < 0 ||
        t.tv_nsec < 0 || t.tv_nsec >= 1000000000L)
        return -1;
    uint64_t s = (uint64_t)t.tv_sec;
    uint64_t n = (uint64_t)t.tv_nsec;
    if (s > (UINT64_MAX - n) / NS) return -1;
    *out = s * NS + n;
    return 0;
}
static void write_le64(uint8_t *out, uint64_t n) {
    for (unsigned i = 0; i < 8; ++i) out[i] = (uint8_t)(n >> (8 * i));
}
static int hex_lower(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
static int boot_identity(uint8_t *out) {
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    char raw[38];
    size_t pos = 0;
    int failed = 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) failed = 1;
    while (!failed && pos < sizeof(raw)) {
        ssize_t n = read(fd, raw + pos, sizeof(raw) - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) failed = 1;
        if (n <= 0) break;
        pos += (size_t)n;
    }
    if (close(fd) != 0 || failed || pos != 37 || raw[36] != '\n')
        return -1;
    unsigned bytes = 0, high = 0, digits = 0, nonzero = 0;
    for (unsigned i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (raw[i] != '-') return -1;
            continue;
        }
        int value = hex_lower(raw[i]);
        if (value < 0) return -1;
        if ((digits++ & 1u) == 0) high = (unsigned)value;
        else {
            if (bytes >= 16) return -1;
            out[bytes] = (uint8_t)((high << 4) | (unsigned)value);
            nonzero |= out[bytes++];
        }
    }
    return bytes == 16 && digits == 32 && nonzero != 0 ? 0 : -1;
}
int32_t secret_clock_snapshot(uint8_t *out, size_t len) {
    uint8_t tmp[SNAPSHOT_LEN] = {0};
    uint64_t before, wall, after;
    if (!out || len != SNAPSHOT_LEN) return -1;
    memset(out, 0, len);
    if (boot_identity(tmp) != 0 ||
        to_ns(CLOCK_BOOTTIME, &before) != 0 ||
        to_ns(CLOCK_REALTIME, &wall) != 0 ||
        to_ns(CLOCK_BOOTTIME, &after) != 0 ||
        before > after)
        return -1;
    write_le64(tmp + 16, wall);
    write_le64(tmp + 24, before);
    write_le64(tmp + 32, after);
    memcpy(out, tmp, SNAPSHOT_LEN);
    return 0;
}
