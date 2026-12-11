#pragma once
#include "CrcLayout.h"
#include <limits>

namespace kozcrc {
struct StartupLayout {
    uint32_t entryRva = 0;
    bool hasTls = false;
    std::vector<uint32_t> callbacks;
    std::string error;
};

// The reader takes an RVA. TLS pointer fields are VAs, with the base supplied
// explicitly: preferred base for the file mapping, load base for live memory.
template<class Reader>
StartupLayout readStartupLayout(const Bytes& image, uint64_t pointerBase, Reader read) {
    StartupLayout result;
    auto reject = [&](const char* message) { result.error = message; return result; };
    if (image.size() < sizeof(IMAGE_DOS_HEADER)) return reject("truncated DOS header");
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, image.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 ||
        static_cast<size_t>(dos.e_lfanew) > image.size() ||
        image.size() - static_cast<size_t>(dos.e_lfanew) < sizeof(FixtureNtHeaders))
        return reject("invalid PE header bounds");
    FixtureNtHeaders nt{};
    std::memcpy(&nt, image.data() + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != fixtureMachine ||
        nt.OptionalHeader.Magic != fixturePeMagic ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(FixtureOptionalHeader) ||
        nt.OptionalHeader.SizeOfImage != image.size()) return reject("invalid PE startup header");
    const size_t sections = static_cast<size_t>(dos.e_lfanew) +
        offsetof(FixtureNtHeaders, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    if (sections > image.size() || nt.FileHeader.NumberOfSections >
        (image.size() - sections) / sizeof(IMAGE_SECTION_HEADER)) return reject("invalid section table");
    auto executable = [&](uint32_t rva) {
        if (!rva || rva >= image.size()) return false;
        for (size_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
            IMAGE_SECTION_HEADER section{};
            std::memcpy(&section, image.data() + sections + i * sizeof(section), sizeof(section));
            const uint64_t length = std::max(section.Misc.VirtualSize, section.SizeOfRawData);
            if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) && rva >= section.VirtualAddress &&
                rva - section.VirtualAddress < length) return true;
        }
        return false;
    };
    result.entryRva = nt.OptionalHeader.AddressOfEntryPoint;
    if (!executable(result.entryRva)) return reject("entry point is outside executable image sections");
    if (!pointerBase || pointerBase > std::numeric_limits<uint64_t>::max() - image.size())
        return reject("invalid image base");
#ifndef _WIN64
    if (pointerBase + image.size() > (uint64_t{1} << 32)) return reject("PE32 image address overflow");
#endif
    if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_TLS) return result;
    const auto dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (!dir.VirtualAddress && !dir.Size) return result;
#ifdef _WIN64
    using TlsDirectory = IMAGE_TLS_DIRECTORY64;
    using Pointer = uint64_t;
#else
    using TlsDirectory = IMAGE_TLS_DIRECTORY32;
    using Pointer = uint32_t;
#endif
    if (!dir.VirtualAddress || dir.Size < sizeof(TlsDirectory) || dir.VirtualAddress > image.size() ||
        dir.Size > image.size() - dir.VirtualAddress) return reject("invalid TLS directory bounds");
    TlsDirectory tls{};
    if (!read(dir.VirtualAddress, &tls, sizeof(tls))) return reject("cannot read TLS directory");
    result.hasTls = true;
    if (!tls.AddressOfCallBacks) return result; // TLS storage alone needs no early checkpoint.
    auto rvaOf = [&](uint64_t va, size_t length, uint32_t& rva) {
        if (va < pointerBase || va - pointerBase >= image.size() ||
            length > image.size() - static_cast<size_t>(va - pointerBase)) return false;
        rva = static_cast<uint32_t>(va - pointerBase); return true;
    };
    uint32_t array = 0;
    if (!rvaOf(tls.AddressOfCallBacks, sizeof(Pointer), array))
        return reject("TLS callback array is outside the verified image");
    constexpr size_t maxCallbacks = 64;
    for (size_t i = 0; i <= maxCallbacks; ++i) {
        const size_t slot = static_cast<size_t>(array) + i * sizeof(Pointer);
        if (slot > image.size() || sizeof(Pointer) > image.size() - slot)
            return reject("unterminated TLS callback array");
        Pointer callback = 0;
        if (!read(slot, &callback, sizeof(callback))) return reject("cannot read TLS callback array");
        if (!callback) return result;
        if (i == maxCallbacks) return reject("TLS callback count exceeds the validation limit");
        uint32_t rva = 0;
        if (!rvaOf(callback, 1, rva) || !executable(rva))
            return reject("TLS callback is outside executable verified-image sections");
        if (rva == result.entryRva) return reject("TLS callback and PE entry share an ambiguous checkpoint");
        result.callbacks.push_back(rva);
    }
    return reject("unterminated TLS callback array");
}

inline StartupLayout readFileStartupLayout(const Bytes& image) {
    // readStartupLayout validates these headers before consuming the base.
    IMAGE_DOS_HEADER dos{};
    if (image.size() < sizeof(dos)) return {{}, false, {}, "truncated DOS header"};
    std::memcpy(&dos, image.data(), sizeof(dos));
    if (dos.e_lfanew < 0 || static_cast<size_t>(dos.e_lfanew) > image.size() ||
        image.size() - static_cast<size_t>(dos.e_lfanew) < sizeof(FixtureNtHeaders))
        return {{}, false, {}, "invalid PE header bounds"};
    FixtureNtHeaders nt{};
    std::memcpy(&nt, image.data() + dos.e_lfanew, sizeof(nt));
    return readStartupLayout(image, nt.OptionalHeader.ImageBase, [&](size_t rva, void* out, size_t bytes) {
        if (rva > image.size() || bytes > image.size() - rva) return false;
        std::memcpy(out, image.data() + rva, bytes); return true;
    });
}
}
