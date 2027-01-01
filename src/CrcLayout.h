#pragma once
#include <windows.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace kozcrc {
#ifdef _WIN64
using FixtureNtHeaders = IMAGE_NT_HEADERS64;
using FixtureOptionalHeader = IMAGE_OPTIONAL_HEADER64;
constexpr WORD fixtureMachine = IMAGE_FILE_MACHINE_AMD64;
constexpr WORD fixturePeMagic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
using FixtureNtHeaders = IMAGE_NT_HEADERS32;
using FixtureOptionalHeader = IMAGE_OPTIONAL_HEADER32;
constexpr WORD fixtureMachine = IMAGE_FILE_MACHINE_I386;
constexpr WORD fixturePeMagic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
using Bytes = std::vector<unsigned char>;
struct CrcRecord { uint32_t start, length, expected; };
struct CrcRangeTable {
    size_t rva = 0;
    bool disk = false;
    std::vector<CrcRecord> records;
};
struct CrcLayout {
    uint32_t seed = 0;
    std::vector<CrcRangeTable> tables;
    bool awaitingImage = false;
    // VMProtect 3.12.x materializes its CRC tables only after startup.
    // Such targets bypass serialized-table discovery.
    bool runtimeOnly = false;
    size_t unpackEndRva = 0;
    std::string error;
};

inline uint32_t rol7(uint32_t x) { return (x << 7) | (x >> 25); }
inline uint32_t read32(const Bytes& bytes, size_t offset) {
    uint32_t result = 0;
    std::memcpy(&result, bytes.data() + offset, sizeof(result));
    return result;
}

// Reverse key' = ROL7(key) XOR (cipher XOR key). Its two possible
// solutions differ by all bits; the decoded range and CRC select the one
// belonging to the pinned file. Never choose a branch without validation.
inline bool previousRollingKey(uint32_t cipher, uint32_t next, uint32_t& first) {
    const uint32_t difference = cipher ^ next;
    uint32_t key = 0;
    for (unsigned step = 1; step < 32; ++step) {
        const unsigned bit = (step * 7) % 32;
        const unsigned previous = ((step - 1) * 7) % 32;
        key |= (((difference >> bit) ^ (key >> previous)) & 1u) << bit;
    }
    if ((rol7(key) ^ key) != difference) return false;
    first = key;
    return true;
}
inline uint32_t fixtureCrc(const unsigned char* bytes, size_t length) {
    static const auto lookup = [] {
        std::array<uint32_t, 256> table{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t value = i;
            for (int bit = 0; bit < 8; ++bit)
                value = (value >> 1) ^ ((value & 1) ? 0xedb88320u : 0u);
            table[i] = value;
        }
        return table;
    }();
    uint32_t value = 0;
    for (size_t i = 0; i < length; ++i)
        value = (value >> 8) ^ lookup[(value ^ bytes[i]) & 255];
    return ~value;
}

inline bool mapFixturePe(const Bytes& raw, Bytes& image, size_t& checksumOffset) {
    constexpr size_t budget = 64 * 1024 * 1024;
    image.clear();
    if (raw.size() < sizeof(IMAGE_DOS_HEADER) || raw.size() > budget) return false;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, raw.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) return false;
    const auto ntOffset = static_cast<size_t>(dos.e_lfanew);
    if (ntOffset > raw.size() || raw.size() - ntOffset < sizeof(FixtureNtHeaders)) return false;
    FixtureNtHeaders nt{};
    std::memcpy(&nt, raw.data() + ntOffset, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != fixtureMachine ||
        nt.OptionalHeader.Magic != fixturePeMagic ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(FixtureOptionalHeader)) return false;
    const auto& opt = nt.OptionalHeader;
    if (!opt.SizeOfImage || opt.SizeOfImage > budget || opt.SizeOfHeaders > opt.SizeOfImage ||
        opt.SizeOfHeaders > raw.size()) return false;
    checksumOffset = ntOffset + offsetof(FixtureNtHeaders, OptionalHeader) + offsetof(FixtureOptionalHeader, CheckSum);
    if (checksumOffset <= 1 || checksumOffset + sizeof(uint32_t) > opt.SizeOfHeaders) return false;
    const size_t sections = ntOffset + offsetof(FixtureNtHeaders, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    if (sections > raw.size() || nt.FileHeader.NumberOfSections > (raw.size() - sections) / sizeof(IMAGE_SECTION_HEADER)) return false;
    image.resize(opt.SizeOfImage);
    std::copy_n(raw.begin(), opt.SizeOfHeaders, image.begin());
    for (size_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        std::memcpy(&section, raw.data() + sections + i * sizeof(section), sizeof(section));
        if (section.PointerToRawData > raw.size() || section.SizeOfRawData > raw.size() - section.PointerToRawData ||
            section.VirtualAddress > image.size() || section.SizeOfRawData > image.size() - section.VirtualAddress) return false;
        std::copy_n(raw.begin() + section.PointerToRawData, section.SizeOfRawData, image.begin() + section.VirtualAddress);
    }
    return true;
}

// Identify serialized range tables from the PE format and checksum relationships.
// There are no sample addresses, table counts, XOR masks or rolling seeds here.
// This component only reads bytes; it does not modify the file or debuggee.
inline CrcLayout discoverFixtureLayout(const Bytes& raw, bool allowedDiskMismatch = false,
                                      const Bytes* runtimeImage = nullptr, bool allowPackedPending = false) {
    CrcLayout result;
    Bytes image;
    size_t checksumOffset = 0;
    if (!mapFixturePe(raw, image, checksumOffset)) {
        result.error = "unsupported architecture or malformed PE"; return result;
    }
    IMAGE_DOS_HEADER dos{}; std::memcpy(&dos, raw.data(), sizeof(dos));
    FixtureNtHeaders nt{}; std::memcpy(&nt, raw.data() + dos.e_lfanew, sizeof(nt));
    const size_t sectionHeaders = static_cast<size_t>(dos.e_lfanew) + offsetof(FixtureNtHeaders, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    bool hasUnbackedCode = false;
    size_t unpackEndRva = 0;
    for (size_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER section{};
        std::memcpy(&section, raw.data() + sectionHeaders + i * sizeof(section), sizeof(section));
        if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) && !section.SizeOfRawData && section.Misc.VirtualSize) {
            hasUnbackedCode = true;
            unpackEndRva = std::max(unpackEndRva,
                static_cast<size_t>(section.VirtualAddress) + static_cast<size_t>(section.Misc.VirtualSize) - 1);
        }
    }
    if (runtimeImage) {
        if (runtimeImage->size() != image.size()) { result.error = "runtime image size does not match the pinned PE"; return result; }
        image = *runtimeImage;
    }
    struct HeaderSpan { uint32_t start, length; bool validateFollowing; };
    std::vector<HeaderSpan> headerSpans{{1, static_cast<uint32_t>(checksumOffset - 1), false}};
#ifndef _WIN64
    // Older PE32 layouts may begin coverage after CheckSum instead. Try this
    // interval only when the pre-checksum anchor is absent. Both boundaries
    // come from PE structures, not fixture offsets or version numbers.
    IMAGE_DOS_HEADER header{};
    std::memcpy(&header, raw.data(), sizeof(header));
    const size_t certificateDirectory = static_cast<size_t>(header.e_lfanew) +
        offsetof(FixtureNtHeaders, OptionalHeader) + offsetof(FixtureOptionalHeader, DataDirectory) +
        IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY);
    const uint32_t headerStart = static_cast<uint32_t>(checksumOffset + sizeof(uint32_t));
    if (certificateDirectory <= headerStart || certificateDirectory > raw.size()) {
        result.error = "invalid PE32 header interval"; return result;
    }
    headerSpans.push_back({headerStart, static_cast<uint32_t>(certificateDirectory - headerStart), true});
#endif
    size_t anchors = 0, diskRaw = 0;
    for (const auto& span : headerSpans) {
        const uint32_t headerCrc = fixtureCrc(raw.data() + span.start, span.length);
        for (size_t i = 0; i + 12 <= raw.size(); ++i) {
            const auto seed = read32(raw, i) ^ span.start;
            const auto next = rol7(seed) ^ span.start;
            if ((read32(raw, i + 4) ^ next) != span.length) continue;
            if ((read32(raw, i + 8) ^ rol7(next) ^ span.length) != headerCrc) continue;
            if (span.validateFollowing) {
                // This span may also occur in an image table. A following
                // complete raw-file CRC record must validate as well.
                if (i + 24 > raw.size()) continue;
                uint32_t rolling = rol7(rol7(next) ^ span.length) ^ headerCrc;
                uint32_t values[3]{};
                for (size_t field = 0; field < 3; ++field) {
                    values[field] = read32(raw, i + 12 + field * 4) ^ rolling;
                    rolling = rol7(rolling) ^ values[field];
                }
                if (!values[1] || values[0] > raw.size() || values[1] > raw.size() - values[0] ||
                    fixtureCrc(raw.data() + values[0], values[1]) != values[2]) continue;
            }
            result.seed = seed; diskRaw = i; ++anchors;
        }
        if (anchors) break;
    }
    if (anchors != 1) { result.error = "disk table anchor is missing or ambiguous"; return result; }

    // The header record may occur anywhere in the serialized disk table.
    // Walk back only across complete records whose raw-file CRC matches.
    size_t reverseRecords = 0;
    while (diskRaw >= 12) {
        if (++reverseRecords > 4096) { result.error = "disk table reverse-discovery budget exceeded"; return result; }
        const size_t previous = diskRaw - 12;
        uint32_t key2 = 0, previousSeed = 0;
        size_t matches = 0;
        if (previousRollingKey(read32(raw, previous + 8), result.seed, key2)) {
            for (const uint32_t k2 : {key2, ~key2}) {
                const uint32_t expected = read32(raw, previous + 8) ^ k2;
                uint32_t key1 = 0;
                if (!previousRollingKey(read32(raw, previous + 4), k2, key1)) continue;
                for (const uint32_t k1 : {key1, ~key1}) {
                    const uint32_t length = read32(raw, previous + 4) ^ k1;
                    if (!length || length > raw.size()) continue;
                    uint32_t key0 = 0;
                    if (!previousRollingKey(read32(raw, previous), k1, key0)) continue;
                    for (const uint32_t k0 : {key0, ~key0}) {
                        const uint32_t start = read32(raw, previous) ^ k0;
                        if (start > raw.size() || length > raw.size() - start ||
                            (!allowedDiskMismatch && fixtureCrc(raw.data() + start, length) != expected)) continue;
                        previousSeed = k0; ++matches;
                    }
                }
            }
        }
        if (!matches) break;
        if (matches != 1) { result.error = "preceding disk record is ambiguous"; return result; }
        result.seed = previousSeed; diskRaw = previous;
    }

    // Map the recovered table start, not just its header-record anchor.
    // Match all first records, including unaligned table locations.
    const auto* anchor = raw.data() + diskRaw;
    size_t diskMatches = 0;
    for (size_t i = 0; i + 12 <= image.size(); ++i) {
        const uint32_t start = read32(image, i) ^ result.seed;
        uint32_t key = rol7(result.seed) ^ start;
        const uint32_t length = read32(image, i + 4) ^ key;
        key = rol7(key) ^ length;
        const uint32_t expected = read32(image, i + 8) ^ key;
        bool disk = std::memcmp(image.data() + i, anchor, 12) == 0;
        if (disk) {
            // Newer image tables can begin with the same PE-header record as
            // the disk table. Inspect complete records before assigning the
            // source: a range beyond the raw file belongs to the image.
            uint32_t probeKey = result.seed;
            for (size_t offset = i, count = 0; offset + 12 <= image.size() && count < 4096;
                 offset += 12, ++count) {
                uint32_t values[3]{};
                for (size_t field = 0; field < 3; ++field) {
                    values[field] = read32(image, offset + field * 4) ^ probeKey;
                    probeKey = rol7(probeKey) ^ values[field];
                }
                if (!values[1] || values[0] > image.size() ||
                    values[1] > image.size() - values[0]) break;
                if (values[0] > raw.size() || values[1] > raw.size() - values[0]) {
                    disk = false;
                    break;
                }
            }
        }
        const Bytes& source = disk ? raw : image;
        if (!length || start > source.size() || length > source.size() - start) continue;
        if (!(disk && allowedDiskMismatch) && fixtureCrc(source.data() + start, length) != expected) continue;
        CrcRangeTable table;
        table.rva = i; table.disk = disk;
        uint32_t rolling = result.seed;
        for (size_t offset = i; offset + 12 <= image.size(); offset += 12) {
            uint32_t values[3]{};
            for (size_t field = 0; field < 3; ++field) {
                values[field] = read32(image, offset + field * 4) ^ rolling;
                rolling = rol7(rolling) ^ values[field];
            }
            if (!values[1] || values[0] > source.size() || values[1] > source.size() - values[0]) break;
            // Disk records must validate on the pinned file; generated image
            // ranges may only become available after loader initialization.
            // Disk handling is gated by the user's per-profile SHA-256 list
            // at its caller. An approved negative fixture must retain its failing
            // record and the following records rather than silently truncate.
            if (disk && !allowedDiskMismatch && fixtureCrc(raw.data() + values[0], values[1]) != values[2]) break;
            table.records.push_back({values[0], values[1], values[2]});
        }
        if (!table.records.empty()) {
            if (disk) ++diskMatches;
            result.tables.push_back(std::move(table));
        }
    }
    if (diskMatches == 1 && result.tables.size() == 2 && hasUnbackedCode &&
        allowPackedPending && !runtimeImage) {
        result.awaitingImage = true;
        result.unpackEndRva = unpackEndRva;
        return result;
    }
    if (diskMatches != 1 || result.tables.size() != 3) {
        result.error = "range table set is incomplete or ambiguous (disk matches=" + std::to_string(diskMatches) + ", candidates=";
        for (const auto& table : result.tables)
            result.error += std::to_string(table.rva) + ":" + std::to_string(table.records.size()) + (table.disk ? "D " : "M ");
        result.error += ")";
        result.tables.clear();
    }
    return result;
}
}
