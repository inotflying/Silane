#define _GNU_SOURCE
#include <android/log.h>
#include <dlfcn.h>
#include <link.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>

#include "discovery.h"

#define TAG "Silane"

static const char settings_path[] = "/data/data/com.mojang.minecraftpe/silane.conf";
static unsigned enabled = 7;

struct menu_entry {
    const char *name;
    void *user;
    bool (*selected)(void *);
    void (*click)(void *);
    size_t length;
    struct menu_entry *subentries;
};

static bool selected(void *user)
{
    return (enabled & (uintptr_t)user) != 0;
}

static void toggle(void *user)
{
    unsigned next = enabled ^ (unsigned)(uintptr_t)user;
    FILE *settings = fopen(settings_path, "r+");
    if (!settings)
        settings = fopen(settings_path, "w");
    if (settings) {
        int written = fputc('0' + (int)next, settings);
        if (fclose(settings) == 0 && written != EOF) {
            enabled = next;
            return;
        }
    }
    __android_log_print(ANDROID_LOG_ERROR, TAG, "Could not save patch settings");
}

static struct menu_entry entries[] = {
    {"Frame limiter", (void *)1, selected, toggle, 0, NULL},
    {"NetherNet wait", (void *)2, selected, toggle, 0, NULL},
    {"LSE atomics", (void *)4, selected, toggle, 0, NULL},
};

static void register_menu(void)
{
    static struct menu_entry menu = {"Silane (restart game to apply)", NULL, NULL, NULL, 3, entries};
    void *api = dlopen("libmcpelauncher_menu.so", RTLD_NOW | RTLD_LOCAL);
    if (!api)
        return;
    void (*add_menu)(size_t, struct menu_entry *) = dlsym(api, "mcpelauncher_addmenu");
    if (add_menu)
        add_menu(1, &menu);
    dlclose(api);
}

/* This import also gives the launcher a DT_NEEDED edge to Minecraft. */
extern void Java_com_mojang_minecraftpe_NetworkMonitor_nativeUpdateNetworkStatus(void);

static int find_game(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    uintptr_t anchor = (uintptr_t)&Java_com_mojang_minecraftpe_NetworkMonitor_nativeUpdateNetworkStatus;
    if (anchor < info->dlpi_addr)
        return 0;
    uintptr_t offset = anchor - info->dlpi_addr;
    struct image candidate = {info->dlpi_addr, info->dlpi_phdr, info->dlpi_phnum};
    if (!image_range(&candidate, offset, sizeof(uint32_t), PF_R | PF_X))
        return 0;
    *(struct image *)data = candidate;
    return 1;
}

typedef void *(*launcher_patch_fn)(void *address, void *bytes, size_t size);

static bool write_instruction(launcher_patch_fn patch, uint32_t *address, uint32_t instruction)
{
    return patch(address, &instruction, sizeof(instruction)) == address &&
           *(const volatile uint32_t *)address == instruction;
}

static void apply(const struct image *image, const char *name,
                  const struct edit *edits, size_t count, launcher_patch_fn patch)
{
    if (!count) {
        __android_log_print(ANDROID_LOG_INFO, TAG, "%s skipped: no verified patch for this build", name);
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        const uint32_t *address = image_range(image, edits[i].offset, sizeof(*address), PF_R | PF_X);
        if (!address || *address != edits[i].original) {
            __android_log_print(ANDROID_LOG_WARN, TAG, "%s skipped: code mismatch at %#lx",
                                name, (unsigned long)edits[i].offset);
            return;
        }
    }

    /* The launcher manages per-thread JIT permissions and the instruction cache. */
    for (size_t i = 0; i < count; ++i) {
        uint32_t *address = (uint32_t *)(image->base + edits[i].offset);
        if (write_instruction(patch, address, edits[i].replacement))
            continue;

        __android_log_print(ANDROID_LOG_ERROR, TAG, "%s: launcher patch failed at %#lx",
                            name, (unsigned long)edits[i].offset);
        for (size_t undo = i + 1; undo > 0; --undo) {
            const struct edit *edit = &edits[undo - 1];
            uint32_t *changed = (uint32_t *)(image->base + edit->offset);
            if (*changed != edit->original && !write_instruction(patch, changed, edit->original))
                __android_log_print(ANDROID_LOG_ERROR, TAG, "%s: rollback failed at %#lx",
                                    name, (unsigned long)edit->offset);
        }
        return;
    }

    __android_log_print(ANDROID_LOG_INFO, TAG, "%s: applied", name);
}

static bool darwin_host(void)
{
    /* The launcher's uname can forward to Darwin, whose utsname is larger. */
    union {
        struct utsname android;
        char storage[2048];
    } host = {.storage = {0}};
    return uname(&host.android) == 0 && strcmp(host.storage, "Darwin") == 0;
}

__attribute__((visibility("default")))
void mod_init(void)
{
    if (!darwin_host()) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "Skipped: Darwin ARM64 required");
        return;
    }

    struct image game = {0};
    if (dl_iterate_phdr(find_game, &game) != 1) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "Skipped: Minecraft image not found");
        return;
    }

    void *api = dlopen("libmcpelauncher_mod.so", RTLD_NOW | RTLD_LOCAL);
    launcher_patch_fn patch = api ? (launcher_patch_fn)dlsym(api, "mcpelauncher_patch") : NULL;
    if (!patch) {
        __android_log_print(ANDROID_LOG_WARN, TAG, "Skipped: launcher mcpelauncher_patch API unavailable");
        if (api)
            dlclose(api);
        return;
    }

    FILE *settings = fopen(settings_path, "r");
    if (settings) {
        int value = fgetc(settings);
        if (value >= '0' && value <= '7')
            enabled = (unsigned)(value - '0');
        fclose(settings);
    }

    struct discovered_edits found = discover_edits(&game);
    if (enabled & 1)
        apply(&game, entries[0].name, found.fps, found.fps_count, patch);
    if (enabled & 2)
        apply(&game, entries[1].name, found.nethernet, found.nethernet_count, patch);
    if (enabled & 4)
        apply(&game, entries[2].name, found.lse, found.lse_count, patch);
    dlclose(api);
    register_menu();
}
