#include "../src/CrcLayout.h"
#include <cstdio>
#include <fstream>
#include <iterator>

using namespace kozcrc;
template<class T> void put(Bytes& b, size_t offset, const T& value) {
    std::memcpy(b.data() + offset, &value, sizeof(value));
}
Bytes synthetic(uint32_t seed, size_t tableA, size_t tableB, size_t diskTable) {
    Bytes raw(0x4400);
    IMAGE_DOS_HEADER dos{}; dos.e_magic = IMAGE_DOS_SIGNATURE; dos.e_lfanew = 0x80; put(raw, 0, dos);
    IMAGE_NT_HEADERS64 nt{};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt.FileHeader.NumberOfSections = 1;
    nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt.OptionalHeader.SizeOfHeaders = 0x400;
    nt.OptionalHeader.SizeOfImage = 0x6000;
    put(raw, 0x80, nt);
    IMAGE_SECTION_HEADER section{};
    section.VirtualAddress = 0x1000; section.PointerToRawData = 0x400;
    section.SizeOfRawData = 0x4000; section.Misc.VirtualSize = 0x4000;
    put(raw, 0x80 + sizeof(nt), section);
    for (size_t i = 0; i < 256; ++i) raw[0x400 + i] = static_cast<unsigned char>(i * 29 + 7);
    const auto encode = [&](size_t rva, CrcRecord record) {
        uint32_t key = seed;
        const uint32_t values[] = {record.start, record.length, record.expected};
        for (size_t i = 0; i < 3; ++i) {
            put(raw, rva - 0xc00 + i * 4, values[i] ^ key);
            key = rol7(key) ^ values[i];
        }
    };
    encode(tableA, {0x1000, 19, fixtureCrc(raw.data() + 0x400, 19)});
    encode(tableB, {0x1080, 23, fixtureCrc(raw.data() + 0x480, 23)});
    const size_t end = 0x80 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    encode(diskTable, {1, static_cast<uint32_t>(end - 1), fixtureCrc(raw.data() + 1, end - 1)});
    return raw;
}
bool checkSynthetic(uint32_t seed, size_t a, size_t b, size_t disk) {
    const Bytes raw = synthetic(seed, a, b, disk);
    const auto layout = discoverFixtureLayout(raw);
    if (!layout.error.empty() || layout.seed != seed || layout.tables.size() != 3) return false;
    const size_t expected[] = {a, b, disk};
    for (size_t i = 0; i < 3; ++i)
        if (layout.tables[i].rva != expected[i] || layout.tables[i].records.size() != 1) return false;
    Bytes ambiguous = raw;
    std::copy_n(raw.begin() + disk - 0xc00, 12, ambiguous.begin() + 0x4200);
    if (discoverFixtureLayout(ambiguous).error.empty()) return false;
    Bytes broken = raw;
    broken[disk - 0xc00 + 8] ^= 1;
    return !discoverFixtureLayout(broken).error.empty();
}
bool checkDiskRecordOrder(bool headerInMiddle) {
    const uint32_t seed = 0x679a204bu;
    const size_t table = 0x3d29;
    auto raw = synthetic(seed, 0x1703, 0x2a17, table);
    const size_t checksum = 0x80 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    const CrcRecord header{1, static_cast<uint32_t>(checksum - 1), fixtureCrc(raw.data() + 1, checksum - 1)};
    const CrcRecord first{0x400, 19, fixtureCrc(raw.data() + 0x400, 19)};
    const CrcRecord last{0x480, 23, fixtureCrc(raw.data() + 0x480, 23)};
    const std::array<CrcRecord, 3> records = headerInMiddle ? std::array<CrcRecord, 3>{first, header, last} :
        std::array<CrcRecord, 3>{first, last, header};
    uint32_t key = seed;
    size_t at = table - 0xc00;
    for (const auto& record : records) for (uint32_t value : {record.start, record.length, record.expected}) {
        put(raw, at, value ^ key); at += 4; key = rol7(key) ^ value;
    }
    const auto layout = discoverFixtureLayout(raw);
    if (!layout.error.empty() || layout.seed != seed || layout.tables.size() != 3) return false;
    for (const auto& found : layout.tables) if (found.disk)
        return found.rva == table && found.records.size() == records.size();
    return false;
}
bool checkSharedHeaderRecord() {
    constexpr uint32_t seed = 0x679a204bu;
    constexpr size_t imageTable = 0x1703, diskTable = 0x3d29;
    auto raw = synthetic(seed, imageTable, 0x2a17, diskTable);
    const size_t imageRaw = imageTable - 0xc00, diskRaw = diskTable - 0xc00;
    const size_t checksum = 0x80 + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    const CrcRecord common{0x128, 0x20, fixtureCrc(raw.data() + 0x128, 0x20)};
    const CrcRecord header{1, static_cast<uint32_t>(checksum - 1), fixtureCrc(raw.data() + 1, checksum - 1)};
    uint32_t key = seed;
    size_t at = diskRaw - 12;
    for (uint32_t value : {common.start, common.length, common.expected}) {
        put(raw, at, value ^ key); at += 4; key = rol7(key) ^ value;
    }
    std::copy_n(raw.begin() + diskRaw - 12, 12, raw.begin() + imageRaw);
    const std::array<unsigned char, 32> zeros{};
    const CrcRecord imageOnly{0x5000, 32, fixtureCrc(zeros.data(), zeros.size())};
    at = imageRaw + 12;
    for (uint32_t value : {imageOnly.start, imageOnly.length, imageOnly.expected}) {
        put(raw, at, value ^ key); at += 4; key = rol7(key) ^ value;
    }
    uint32_t diskKey = seed;
    for (uint32_t value : {common.start, common.length, common.expected})
        diskKey = rol7(diskKey) ^ value;
    size_t diskAt = diskRaw;
    for (uint32_t value : {header.start, header.length, header.expected}) {
        put(raw, diskAt, value ^ diskKey); diskAt += 4; diskKey = rol7(diskKey) ^ value;
    }
    const auto layout = discoverFixtureLayout(raw);
    if (!layout.error.empty() || layout.tables.size() != 3) {
        std::printf("shared-record layout error: %s, tables=%zu\n", layout.error.c_str(), layout.tables.size());
        return false;
    }
    for (const auto& table : layout.tables) if (table.rva == imageTable)
        return !table.disk && table.records.size() == 2 && table.records[1].start == imageOnly.start;
    return false;
}
int wmain(int argc, wchar_t** argv) {
    bool valid = true;
    const auto check = [&](bool passed, const char* name) {
        if (!passed) { std::printf("FAIL: %s\n", name); valid = false; }
    };
    check(checkSynthetic(0xa81723f1, 0x1703, 0x2a17, 0x3d29), "relocated seed A");
    check(checkSynthetic(0x4634ab12, 0x190b, 0x2f33, 0x3e03), "relocated seed B");
    check(checkSynthetic(0, 0x1b21, 0x2b0f, 0x3a1b), "zero seed");
    check(checkDiskRecordOrder(false), "disk header last");
    check(checkDiskRecordOrder(true), "disk header middle");
    check(checkSharedHeaderRecord(), "shared disk and image header record");
    if (!valid) return 1;
    if (argc == 1) { std::puts("synthetic CRC layout tests: PASS"); return 0; }
    if (argc != 3) return 2;
    std::ifstream file(argv[1], std::ios::binary);
    if (!file) return 3;
    Bytes raw{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    const auto layout = discoverFixtureLayout(raw);
    if (!layout.error.empty()) { std::printf("fixture failed: %s\n", layout.error.c_str()); return 1; }
    std::printf("dynamic seed=%08X\n", layout.seed);
    std::vector<size_t> sizes;
    for (const auto& table : layout.tables) {
        std::printf("%s table RVA=%zX records=%zu\n", table.disk ? "disk" : "image", table.rva, table.records.size());
        sizes.push_back(table.records.size());
    }
    std::sort(sizes.begin(), sizes.end());
    const std::vector<size_t> expected = wcscmp(argv[2], L"331") == 0 ? std::vector<size_t>{4, 40, 764} :
        (wcscmp(argv[2], L"340") == 0 || wcscmp(argv[2], L"350") == 0) ? std::vector<size_t>{4, 44, 765} :
        wcscmp(argv[2], L"360") == 0 ? std::vector<size_t>{5, 41, 785} :
        wcscmp(argv[2], L"380") == 0 ? std::vector<size_t>{5, 40, 764} :
        wcscmp(argv[2], L"394") == 0 ? std::vector<size_t>{5, 38, 763} :
        wcscmp(argv[2], L"3101") == 0 ? std::vector<size_t>{5, 20, 745} : std::vector<size_t>{};
    if (sizes != expected) return 1;
    std::puts("relocated synthetic tables + changed seeds + ambiguous/malformed inputs: PASS");
    return 0;
}
