#include "discovery.h"

#include <stdbool.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))
#define CODE_FLAGS (PF_R | PF_X)

enum imported_function {
    CLOCK_GETTIME, CONDATTR_SETCLOCK, COND_INIT, COND_TIMEDWAIT,
    STEADY_CLOCK, SCHED_YIELD, SLEEP_FOR, IMPORT_COUNT,
};

enum arm64_opcode {
    ARM64_B = 0x05,
    ARM64_BL = 0x25,
};

static const char *const import_names[IMPORT_COUNT] = {
    [CLOCK_GETTIME] = "clock_gettime",
    [CONDATTR_SETCLOCK] = "pthread_condattr_setclock",
    [COND_INIT] = "pthread_cond_init",
    [COND_TIMEDWAIT] = "pthread_cond_timedwait",
    [STEADY_CLOCK] = "_ZNSt6__ndk16chrono12steady_clock3nowEv",
    [SCHED_YIELD] = "sched_yield",
    [SLEEP_FOR] = "_ZNSt6__ndk111this_thread9sleep_forERKNS_6chrono8durationIxNS_5ratioILl1ELl1000000000EEEEE",
};

struct dynamic_symbols {
    uintptr_t symbols;
    uintptr_t gnu_hash;
    const char *strings;
    size_t strings_size;
    uintptr_t plt_slots[IMPORT_COUNT];
};

const void *image_range(const struct image *image, uintptr_t offset, size_t size, unsigned flags)
{
    for (size_t i = 0; i < image->count; ++i) {
        const Elf64_Phdr *segment = &image->segments[i];
        if (segment->p_type == PT_LOAD && (segment->p_flags & flags) == flags &&
            offset >= segment->p_vaddr && size <= segment->p_filesz &&
            offset - segment->p_vaddr <= segment->p_filesz - size)
            return (const void *)(image->base + offset);
    }
    return NULL;
}

static uint32_t instruction(const struct image *image, uintptr_t offset)
{
    const uint32_t *word = image_range(image, offset, sizeof(*word), CODE_FLAGS);
    return word && offset % sizeof(*word) == 0 ? *word : 0;
}

static const Elf64_Sym *symbol_at(const struct image *image, const struct dynamic_symbols *symbols,
                                 uint32_t index)
{
    return image_range(image, symbols->symbols + (uintptr_t)index * sizeof(Elf64_Sym),
                       sizeof(Elf64_Sym), PF_R);
}

static bool symbol_is(const struct dynamic_symbols *symbols, const Elf64_Sym *symbol, const char *name)
{
    size_t size = strlen(name) + 1;
    return symbol && symbol->st_name < symbols->strings_size &&
           size <= symbols->strings_size - symbol->st_name &&
           memcmp(symbols->strings + symbol->st_name, name, size) == 0;
}

static bool read_dynamic(const struct image *image, struct dynamic_symbols *symbols)
{
    const Elf64_Dyn *dynamic = NULL;
    size_t count = 0;
    for (size_t i = 0; i < image->count; ++i) {
        const Elf64_Phdr *segment = &image->segments[i];
        if (segment->p_type == PT_DYNAMIC) {
            dynamic = image_range(image, segment->p_vaddr, segment->p_filesz, PF_R);
            count = segment->p_filesz / sizeof(*dynamic);
            break;
        }
    }
    if (!dynamic)
        return false;

    uintptr_t strings = 0, relocations = 0;
    size_t relocations_size = 0, symbol_size = 0;
    uint64_t relocation_type = 0;
    for (size_t i = 0; i < count && dynamic[i].d_tag != DT_NULL; ++i) {
        uint64_t value = dynamic[i].d_un.d_val;
        switch (dynamic[i].d_tag) {
        case DT_SYMTAB: symbols->symbols = value; break;
        case DT_GNU_HASH: symbols->gnu_hash = value; break;
        case DT_STRTAB: strings = value; break;
        case DT_STRSZ: symbols->strings_size = value; break;
        case DT_JMPREL: relocations = value; break;
        case DT_PLTRELSZ: relocations_size = value; break;
        case DT_PLTREL: relocation_type = value; break;
        case DT_SYMENT: symbol_size = value; break;
        }
    }
    if (!symbols->symbols || !strings || !symbols->strings_size || !relocations ||
        relocation_type != DT_RELA || symbol_size != sizeof(Elf64_Sym))
        return false;

    symbols->strings = image_range(image, strings, symbols->strings_size, PF_R);
    const Elf64_Rela *rela = image_range(image, relocations, relocations_size, PF_R);
    if (!symbols->strings || !rela)
        return false;
    for (size_t i = 0; i < relocations_size / sizeof(*rela); ++i) {
        if (ELF64_R_TYPE(rela[i].r_info) != R_AARCH64_JUMP_SLOT)
            continue;
        const Elf64_Sym *symbol = symbol_at(image, symbols, ELF64_R_SYM(rela[i].r_info));
        for (size_t j = 0; j < COUNT(import_names); ++j) {
            if (symbol_is(symbols, symbol, import_names[j]))
                symbols->plt_slots[j] = rela[i].r_offset;
        }
    }
    return true;
}

static const Elf64_Sym *export_symbol(const struct image *image,
                                      const struct dynamic_symbols *symbols, const char *name)
{
    if (!symbols->gnu_hash)
        return NULL;
    const uint32_t *header = image_range(image, symbols->gnu_hash, 4 * sizeof(uint32_t), PF_R);
    if (!header || !header[0])
        return NULL;
    uint32_t hash = 5381;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
        hash = hash * 33 + *p;

    uintptr_t buckets_offset = symbols->gnu_hash + 4 * sizeof(uint32_t) +
                               (uintptr_t)header[2] * sizeof(uint64_t);
    const uint32_t *buckets = image_range(image, buckets_offset,
                                          (size_t)header[0] * sizeof(uint32_t), PF_R);
    if (!buckets)
        return NULL;
    uint32_t index = buckets[hash % header[0]];
    if (!index || index < header[1])
        return NULL;
    uintptr_t chains = buckets_offset + (uintptr_t)header[0] * sizeof(uint32_t);
    for (;; ++index) {
        const uint32_t *entry = image_range(image, chains + (uintptr_t)(index - header[1]) * sizeof(uint32_t),
                                            sizeof(uint32_t), PF_R);
        if (!entry)
            return NULL;
        if ((*entry | 1u) == (hash | 1u)) {
            const Elf64_Sym *symbol = symbol_at(image, symbols, index);
            if (symbol_is(symbols, symbol, name) && symbol->st_shndx != SHN_UNDEF &&
                symbol->st_size && image_range(image, symbol->st_value, symbol->st_size, CODE_FLAGS))
                return symbol;
        }
        if (*entry & 1u)
            return NULL;
    }
}

static int64_t sign_extend(uint32_t value, unsigned bits)
{
    uint32_t sign = 1u << (bits - 1);
    return (int64_t)(value ^ sign) - sign;
}

static uintptr_t branch_target(uintptr_t address, uint32_t word)
{
    return address + 4 * sign_extend(word & 0x03ffffffu, 26);
}

static uintptr_t adrp_page(uintptr_t address, uint32_t word)
{
    uint32_t immediate = ((word >> 5) & 0x7ffff) << 2 | ((word >> 29) & 3);
    return (address & ~(uintptr_t)0xfff) + 4096 * sign_extend(immediate, 21);
}

static uintptr_t target_plt_slot(const struct image *image, uintptr_t address)
{
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t word = instruction(image, address);
        if (word >> 26 == ARM64_B) {
            address = branch_target(address, word);
            continue;
        }
        if (word == 0xd503245f) {
            address += 4;
            word = instruction(image, address);
        }
        if ((word & 0x9f00001f) != 0x90000010)
            return 0;
        uint32_t next = instruction(image, address + 4);
        uintptr_t page = adrp_page(address, word);
        if ((next & 0xffc003ff) == 0xf9400211)
            return page + 8 * ((next >> 10) & 0xfff);
        /* Older binaries use an ADRP/ADD/BR veneer to reach distant PLT entries. */
        if ((next & 0xffc003ff) != 0x91000210 || instruction(image, address + 8) != 0xd61f0200)
            return 0;
        address = page + ((next >> 10) & 0xfff);
    }
    return 0;
}

static uintptr_t call_plt_slot(const struct image *image, uintptr_t address)
{
    uint32_t word = instruction(image, address);
    return word >> 26 == ARM64_BL ? target_plt_slot(image, branch_target(address, word)) : 0;
}

static bool calls(const struct image *image, const struct dynamic_symbols *symbols,
                  uintptr_t address, enum imported_function function)
{
    uintptr_t slot = symbols->plt_slots[function];
    return slot && call_plt_slot(image, address) == slot;
}

static bool contains_call(const struct image *image, const struct dynamic_symbols *symbols,
                          uintptr_t start, uintptr_t end, enum imported_function function)
{
    for (uintptr_t pc = start; pc < end; pc += 4) {
        if (calls(image, symbols, pc, function))
            return true;
    }
    return false;
}

static bool sleep_helper_calls_sleep_for(const struct image *image,
                                         const struct dynamic_symbols *symbols, uintptr_t start)
{
    /* Verify a path through the helper, following direct jumps and taking
       the fall-through path at conditional branches. */
    uintptr_t pc = start;
    for (unsigned step = 0; step < 64 && pc >= start && pc - start < 0x100; ++step) {
        uint32_t word = instruction(image, pc);
        /* Stop at an unreadable instruction, register branch, or exception. */
        if (!word || (word & 0xfe000000u) == 0xd6000000u ||
            (word & 0xff000000u) == 0xd4000000u)
            return false;
        if (calls(image, symbols, pc, SLEEP_FOR))
            return true;
        pc = word >> 26 == ARM64_B ? branch_target(pc, word) : pc + 4;
    }
    return false;
}

static void find_webrtc(const struct image *image, const struct dynamic_symbols *symbols,
                        struct discovered_edits *result)
{
    static const char *const constructors[][2] = {
        {"_ZN6webrtc5EventC1Ebb", "_ZN6webrtc5EventC2Ebb"},
        {"_ZN3rtc5EventC1Ebb", "_ZN3rtc5EventC2Ebb"},
    };
    const Elf64_Sym *wait = export_symbol(image, symbols, "_ZN6webrtc5Event4WaitENS_9TimeDeltaES1_");
    size_t family = 0;
    if (!wait) {
        wait = export_symbol(image, symbols, "_ZN3rtc5Event4WaitEN6webrtc9TimeDeltaES2_");
        family = 1;
    }
    uintptr_t clock_slot = symbols->plt_slots[CLOCK_GETTIME];
    uintptr_t wait_slot = symbols->plt_slots[COND_TIMEDWAIT];
    if (!wait || !clock_slot || !wait_slot)
        return;

    uintptr_t previous = 0;
    size_t count = 0;
    for (size_t i = 0; i < COUNT(constructors[family]); ++i) {
        const Elf64_Sym *constructor = export_symbol(image, symbols, constructors[family][i]);
        if (!constructor || constructor->st_value == previous)
            continue;
        previous = constructor->st_value;
        uintptr_t end = previous + constructor->st_size, clock = 0;
        for (uintptr_t pc = previous; pc + 4 < end; pc += 4) {
            if (instruction(image, pc) == 0x52800021 && calls(image, symbols, pc + 4, CONDATTR_SETCLOCK)) {
                if (clock)
                    return;
                clock = pc;
            }
        }
        if (!clock || !contains_call(image, symbols, clock + 8, end, COND_INIT))
            return;
        result->nethernet[count++] = (struct edit){clock, 0x52800021, 0x52800001};
    }
    if (!count)
        return;

    size_t constructor_count = count;
    uintptr_t start = wait->st_value, end = start + wait->st_size;
    bool has_timed_wait = false;
    for (uintptr_t pc = start; pc < end; pc += 4) {
        uintptr_t slot = call_plt_slot(image, pc);
        if (slot == wait_slot)
            has_timed_wait = true;
        if (slot != clock_slot)
            continue;
        bool one_away = pc >= start + 4 && instruction(image, pc - 4) == 0x52800020;
        bool two_away = pc >= start + 8 && instruction(image, pc - 8) == 0x52800020;
        if (one_away == two_away || count == constructor_count + 2)
            return;
        if (two_away) {
            uint32_t between = instruction(image, pc - 4);
            /* MOVZ and the register MOV alias preserve w0 when writing another register. */
            bool move = (between & 0xff800000u) == 0x52800000u ||
                        (between & 0x7fe0ffe0u) == 0x2a0003e0u;
            if (!move || !(between & 31u))
                return;
        }
        uintptr_t offset = pc - (one_away ? 4 : 8);
        if (count > constructor_count && result->nethernet[count - 1].offset == offset)
            return;
        result->nethernet[count++] = (struct edit){offset, 0x52800020, 0x52800000};
    }
    if (has_timed_wait && count == constructor_count + 2)
        result->nethernet_count = count;
}

static struct edit find_frame_limiter(const struct image *image, const struct dynamic_symbols *symbols,
                                      uintptr_t pc, const uint32_t *code)
{
    uint32_t branch = code[1];
    /* The multiply stores the duration in x20 or x22, and the compare must use it. */
    uint32_t multiply = code[5], compare = code[9];
    bool duration_matches = (multiply == 0x9b087ed4 && compare == 0xeb14011f) ||
                            (multiply == 0x9b087ed6 && compare == 0xeb16011f);
    if ((branch & 0xff00001f) != 0x54000003 || code[3] != 0x52807d08 ||
        code[4] != 0xaa0003f5 || !duration_matches || code[8] != 0xcb150008 ||
        code[10] != 0x54ffff8d || code[11] >> 26 != ARM64_B)
        return (struct edit){0};

    uintptr_t branch_pc = pc + 4;
    int64_t distance = sign_extend((branch >> 5) & 0x7ffff, 19);
    uintptr_t sleep_path = branch_pc + 4 * distance;
    if (distance <= 9 || branch_target(pc + 44, code[11]) != sleep_path + 8 ||
        instruction(image, sleep_path) != 0xaa1603e0 ||
        !calls(image, symbols, pc + 8, STEADY_CLOCK) ||
        !calls(image, symbols, pc + 24, SCHED_YIELD) ||
        !calls(image, symbols, pc + 28, STEADY_CLOCK))
        return (struct edit){0};
    uint32_t sleep_call = instruction(image, sleep_path + 4);
    if (sleep_call >> 26 != ARM64_BL)
        return (struct edit){0};
    uintptr_t helper = branch_target(sleep_path + 4, sleep_call);
    if (!sleep_helper_calls_sleep_for(image, symbols, helper))
        return (struct edit){0};
    return (struct edit){branch_pc, branch, 0x14000000u | (uint32_t)distance};
}

static bool executable_segment(const Elf64_Phdr *segment)
{
    return segment->p_type == PT_LOAD && (segment->p_flags & CODE_FLAGS) == CODE_FLAGS &&
           segment->p_vaddr % sizeof(uint32_t) == 0;
}

/* The old limiter computes its residual duration in x20 before entering this loop. */
static const uint32_t legacy_duration[] = {
    0xd29ef9e9, 0xd343fe88, 0xf2bc6a69, 0xaa0003f7, 0xf2d374a9,
    0xf2e41889, 0x9bc97d08, 0x52807d09, 0xd344fd08, 0x9b097d14,
};

static bool legacy_frame_limiter(const struct image *image, const struct dynamic_symbols *symbols,
                                 uintptr_t pc, const uint32_t *code)
{
    uintptr_t loop = pc + sizeof(legacy_duration);
    const uint32_t *body = code + COUNT(legacy_duration);
    return !memcmp(code, legacy_duration, sizeof(legacy_duration)) &&
           body[2] == 0xcb170008 && body[3] == 0xeb08029f && body[4] == 0x54ffff8a &&
           calls(image, symbols, pc - 4, STEADY_CLOCK) &&
           calls(image, symbols, loop, SCHED_YIELD) &&
           calls(image, symbols, loop + 4, STEADY_CLOCK) &&
           calls(image, symbols, loop + 20, STEADY_CLOCK);
}

static uint32_t sleep_veneer_call(const struct image *image, uintptr_t sleep_slot, uintptr_t call_pc)
{
    if (!sleep_slot)
        return 0;

    for (size_t i = 0; i < image->count; ++i) {
        const Elf64_Phdr *segment = &image->segments[i];
        if (!executable_segment(segment))
            continue;
        const uint32_t *code = (const uint32_t *)(image->base + segment->p_vaddr);
        size_t count = segment->p_filesz / sizeof(*code);
        for (size_t j = 2; j < count; ++j) {
            if (code[j] != 0xd61f0200 || (code[j - 2] & 0x9f00001f) != 0x90000010 ||
                (code[j - 1] & 0xffc003ff) != 0x91000210)
                continue;
            uintptr_t veneer = segment->p_vaddr + (j - 2) * sizeof(*code);
            int64_t distance = (int64_t)veneer - (int64_t)call_pc;
            if (distance >= -0x8000000 && distance < 0x8000000 &&
                target_plt_slot(image, veneer) == sleep_slot)
                return 0x94000000u | ((uint32_t)(distance / 4) & 0x03ffffffu);
        }
    }
    return 0;
}

static void legacy_sleep_edits(const struct image *image, const struct dynamic_symbols *symbols,
                               uintptr_t loop, struct discovered_edits *result)
{
    uint32_t call = sleep_veneer_call(image, symbols->plt_slots[SLEEP_FOR], loop + 12);
    if (!call)
        return;

    const uint32_t replacement[] = {
        0xd10043ff, /* sub sp, sp, #16 */
        0xf90003f4, /* str x20, [sp] */
        0x910003e0, /* mov x0, sp */
        call,       /* bl sleep_for veneer */
        0x910043ff, /* add sp, sp, #16 */
    };
    for (size_t i = 0; i < COUNT(replacement); ++i) {
        uintptr_t pc = loop + i * sizeof(uint32_t);
        result->fps[i] = (struct edit){pc, instruction(image, pc), replacement[i]};
    }
    result->fps_count = COUNT(replacement);
}

static const uint32_t atomic_helpers[][9] = {
    {0x34000070, 0xf8200020, 0xd65f03c0, 0xaa0003f0, 0xc85f7c20,
     0x8b100011, 0xc80f7c31, 0x35ffffaf, 0xd65f03c0},
    {0x34000070, 0xf8e00020, 0xd65f03c0, 0xaa0003f0, 0xc85ffc20,
     0x8b100011, 0xc80ffc31, 0x35ffffaf, 0xd65f03c0},
};

struct discovered_edits discover_edits(const struct image *image)
{
    struct discovered_edits result = {.fps_count = 0};
    struct dynamic_symbols symbols = {0};
    bool have_symbols = read_dynamic(image, &symbols);
    if (have_symbols)
        find_webrtc(image, &symbols, &result);

    uintptr_t legacy_loop = 0;
    size_t frame_matches = 0, legacy_matches = 0, atomic_matches[COUNT(atomic_helpers)] = {0};
    for (size_t i = 0; i < image->count; ++i) {
        const Elf64_Phdr *segment = &image->segments[i];
        if (!executable_segment(segment))
            continue;
        const uint32_t *code = (const uint32_t *)(image->base + segment->p_vaddr);
        size_t count = segment->p_filesz / sizeof(*code);
        for (size_t j = 0; j < count; ++j) {
            if (code[j] == legacy_duration[0] && have_symbols && j && count - j >= 16) {
                uintptr_t pc = segment->p_vaddr + j * 4;
                if (legacy_frame_limiter(image, &symbols, pc, code + j)) {
                    legacy_loop = pc + sizeof(legacy_duration);
                    ++legacy_matches;
                }
            }
            if (have_symbols && code[j] == 0x710056bf && count - j >= 12) {
                struct edit edit = find_frame_limiter(image, &symbols, segment->p_vaddr + j * 4, code + j);
                if (edit.offset) {
                    result.fps[0] = edit;
                    ++frame_matches;
                }
            }
            if (code[j] != 0x34000070 || j < 2 ||
                count - j < COUNT(atomic_helpers[0]) ||
                (code[j - 2] & 0x9f00001f) != 0x90000010 ||
                (code[j - 1] & 0xffc003ff) != 0x39400210)
                continue;
            for (size_t a = 0; a < COUNT(atomic_helpers); ++a) {
                if (!memcmp(code + j, atomic_helpers[a], sizeof(atomic_helpers[a]))) {
                    result.lse[a] = (struct edit){segment->p_vaddr + j * 4, 0x34000070, 0xd503201f};
                    ++atomic_matches[a];
                }
            }
        }
    }
    if (frame_matches == 1 && !legacy_matches)
        result.fps_count = 1;
    else if (!frame_matches && legacy_matches == 1)
        legacy_sleep_edits(image, &symbols, legacy_loop, &result);
    if (atomic_matches[0] == 1 && atomic_matches[1] == 1)
        result.lse_count = COUNT(result.lse);
    return result;
}
