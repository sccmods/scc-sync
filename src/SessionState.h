// Resolve the lobby flag from the native create/join writers, rather than guessing
// a retail data-address delta. Both writers must agree and name the known host flag.
#pragma once

namespace sync_session {
inline DWORD Word(const BYTE* p) {
    DWORD value;
    memcpy(&value, p, sizeof(value));
    return value;
}

inline DWORD FindFlag(const BYTE* code, size_t size, DWORD host, DWORD image, DWORD imageSize) {
    DWORD flag = 0;
    unsigned creates = 0;
    for (size_t i = 0; i + 26 <= size; ++i) {
        const BYTE* p = code + i;
        if (p[0] != 0xC6 || p[1] != 0x05 || Word(p + 2) != host - 1 || p[6] != 0 ||
            p[7] != 0x89 || p[8] != 0x1D || p[13] != 0x88 || p[14] != 0x1D ||
            Word(p + 15) != host || p[19] != 0xE8 || p[24] != 0x57 || p[25] != 0xE8) continue;
        DWORD candidate = Word(p + 9);
        if (candidate < image || static_cast<ULONGLONG>(candidate) + 4 > static_cast<ULONGLONG>(image) + imageSize) continue;
        flag = candidate;
        ++creates;
    }
    if (creates != 1) return 0;
    const BYTE join[] = {0x55, 0x8B, 0xEC, 0x8A, 0x4D, 0x08, 0x33, 0xC0, 0x40, 0x83, 0xEC, 0x14, 0x50, 0xA3};
    unsigned joins = 0;
    for (size_t i = 0; i + 24 <= size; ++i) {
        const BYTE* p = code + i;
        if (!memcmp(p, join, sizeof(join)) && Word(p + 14) == flag && p[18] == 0x88 &&
            p[19] == 0x0D && Word(p + 20) == host - 1) ++joins;
    }
    return joins == 1 ? flag : 0;
}

inline DWORD FromImage(BYTE* image, DWORD host) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* pe = reinterpret_cast<const IMAGE_NT_HEADERS*>(image + dos->e_lfanew);
    const auto* sections = IMAGE_FIRST_SECTION(pe);
    DWORD flag = 0;
    for (unsigned i = 0; i < pe->FileHeader.NumberOfSections; ++i) {
        const auto& section = sections[i];
        if (!(section.Characteristics & IMAGE_SCN_MEM_EXECUTE) || !(section.Characteristics & IMAGE_SCN_MEM_READ)) continue;
        if (static_cast<ULONGLONG>(section.VirtualAddress) + section.Misc.VirtualSize > pe->OptionalHeader.SizeOfImage) return 0;
        DWORD candidate = FindFlag(image + section.VirtualAddress, section.Misc.VirtualSize, host,
                                   reinterpret_cast<DWORD>(image), pe->OptionalHeader.SizeOfImage);
        if (candidate) {
            if (flag) return 0;
            flag = candidate;
        }
    }
    return flag;
}
}
