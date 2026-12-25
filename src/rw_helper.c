#define _GNU_SOURCE

#include "lmm_live.h"
#include "lmm_rw.h"
#include "helper.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct helper_device {
    int fd;
};

static int transfer(void *state, unsigned long command, uint64_t address, void *buffer, size_t size) {
    struct helper_device *device = state;
    struct helper_request request = {.address = address, .buffer = (uint64_t)(uintptr_t)buffer, .size = size};

    if (ioctl(device->fd, command, &request)) return -errno;
    return 0;
}

static int read_kernel(void *state, uint64_t address, void *destination, size_t size) {
    return transfer(state, HELPER_IOCTL_READ, address, destination, size);
}

static int write_kernel(void *state, uint64_t address, const void *source, size_t size) {
    return transfer(state, HELPER_IOCTL_WRITE, address, (void *)(uintptr_t)source, size);
}

static void close_device(void *state) {
    struct helper_device *device = state;

    if (!device) return;
    close(device->fd);
    free(device);
}

static const struct lmm_rw_ops helper_ops = {
    .read = read_kernel,
    .write = write_kernel,
    .close = close_device,
};

int lmm_rw_open_helper(struct lmm_rw *rw) {
    struct helper_device *device;
    struct helper_info info;
    int result;

    if (!rw) return -EINVAL;
    *rw = (struct lmm_rw) {0};
    device = calloc(1, sizeof(*device));
    if (!device) return -ENOMEM;
    device->fd = open("/dev/" HELPER_DEVICE_NAME, O_RDWR | O_CLOEXEC);
    if (device->fd < 0) {
        result = -errno;
        free(device);
        return result;
    }
    if (ioctl(device->fd, HELPER_IOCTL_GET_INFO, &info)) {
        result = -errno;
        close_device(device);
        return result;
    }
    if (info.api_version != HELPER_API_VERSION || !info.test_address || !info.test_size || !info.max_transfer || info.max_transfer > HELPER_MAX_TRANSFER || info.test_size > SIZE_MAX || info.max_transfer > SIZE_MAX) {
        close_device(device);
        return -EPROTO;
    }
    result = lmm_rw_bind(rw, &helper_ops, device, info.test_address, (size_t)info.test_size, (size_t)info.max_transfer);
    if (result) close_device(device);
    return result;
}

/* The write path always belongs to the vulnerability. Reads can instead come
 * from /proc/kcore, which an integrity lockdown leaves open and which needs
 * no device, so that is the default; --read=vuln keeps them on the primitive
 * itself, which is what you want when checking the primitive works. */
static int install_reader(struct lmm_rw *rw, const char *choice) {
    const struct lmm_rw_ops *ops;
    void *state;
    bool prefer_kcore = !choice || !strcmp(choice, "kcore");
    int result;

    if (choice && !strcmp(choice, "vuln")) return 0;
    result = lmm_rw_open_kcore(&ops, &state);
    if (result) {
        if (prefer_kcore) return result;
        return 0; /* an explicit vuln choice tolerates kcore being absent */
    }
    return lmm_rw_set_reader(rw, ops, state);
}

int lmm_live_open(struct lmm_live **out, struct lmm_map_backend *backend) {
    struct lmm_rw rw = {0};
    const char *backend_name = getenv("LMM_RW_BACKEND");
    const char *reader = getenv("LMM_READ_SOURCE");
    int result;

    if (!out || !backend) return -EINVAL;
    if (backend_name && !strcmp(backend_name, "vuln"))
        result = lmm_rw_open_vuln(&rw, getenv("LMM_VULN_OBJECT"));
    else if (backend_name && !strcmp(backend_name, "vduse"))
        result = lmm_rw_open_vduse(&rw);
    else
        result = lmm_rw_open_helper(&rw);
    if (result) return result;
    result = install_reader(&rw, reader);
    if (result) {
        lmm_rw_close(&rw);
        return result;
    }
    return lmm_live_open_with_rw(&rw, out, backend);
}
