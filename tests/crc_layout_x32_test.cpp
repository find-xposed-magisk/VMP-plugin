#include "../src/CrcLayout.h"
#include <fstream>
#include <iterator>
#include <cstdio>
#include <cassert>
#include <filesystem>

kozcrc::Bytes readFile(const wchar_t* path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
int wmain(int argc, wchar_t** argv) {
    static_assert(sizeof(void*) == 4, "Build this test for x32");
    if (argc != 2) return 2;
    const std::filesystem::path root(argv[1]);
    struct Expected { const wchar_t* version; size_t disk, loader, memory; };
    const Expected expected[] = {
        {L"3.3.1", 4, 172, 4988}, {L"3.4.0", 4, 186, 4984}, {L"3.5.0", 4, 186, 4984},
        {L"3.6.0", 5, 183, 4831}, {L"3.8.0", 5, 53, 4798}, {L"3.9.4", 5, 44, 4785},
        {L"3.10.1", 5, 43, 4879}
    };
    for (const auto& item : expected) {
        const auto file = root / item.version / L"x32" / L"MemorySample-x32.exe";
        const auto layout = kozcrc::discoverFixtureLayout(readFile(file.c_str()));
        assert(layout.error.empty() && layout.tables.size() == 3);
        std::vector<size_t> counts;
        for (const auto& table : layout.tables) {
            if (table.disk) assert(table.records.size() == item.disk);
            counts.push_back(table.records.size());
        }
        std::sort(counts.begin(), counts.end());
        assert((counts == std::vector<size_t>{item.disk, item.loader, item.memory}));
        std::wprintf(L"%ls PE32 table discovery: PASS\n", item.version);
    }
    const auto raw = readFile((root / L"3.3.1/x32/MemorySample-x32.exe").c_str());

    kozcrc::Bytes image;
    size_t checksum = 0;
    assert(kozcrc::mapFixturePe(raw, image, checksum));
    assert(!kozcrc::mapFixturePe(readFile((root / L"3.3.1/x64/MemorySample-x64.exe").c_str()), image, checksum));
    assert(!kozcrc::mapFixturePe(kozcrc::Bytes(64), image, checksum));

    auto corrupt = raw;
    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, raw.data(), sizeof(dos));
    const auto sectionOffset = static_cast<size_t>(dos.e_lfanew) + sizeof(kozcrc::FixtureNtHeaders);
    IMAGE_SECTION_HEADER first{};
    std::memcpy(&first, corrupt.data() + sectionOffset, sizeof(first));
    first.PointerToRawData = 0xfffffff0;
    std::memcpy(corrupt.data() + sectionOffset, &first, sizeof(first));
    assert(!kozcrc::mapFixturePe(corrupt, image, checksum));
    std::puts("PE32 layout, all three table counts, PE64 rejection and malformed-section rejection: PASS");
    return 0;
}
