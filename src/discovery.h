#ifndef SILANE_DISCOVERY_H
#define SILANE_DISCOVERY_H

#include <elf.h>
#include <stddef.h>
#include <stdint.h>

struct edit {
    uintptr_t offset;
    uint32_t original;
    uint32_t replacement;
};

struct image {
    uintptr_t base;
    const Elf64_Phdr *segments;
    size_t count;
};

struct discovered_edits {
    struct edit fps[5];
    struct edit nethernet[4];
    struct edit lse[2];
    size_t fps_count;
    size_t nethernet_count;
    size_t lse_count;
};

const void *image_range(const struct image *image, uintptr_t offset, size_t size, unsigned flags);
struct discovered_edits discover_edits(const struct image *image);

#endif
