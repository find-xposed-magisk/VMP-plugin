#include "../src/CrcLayout.h"
#include <fstream>
#include <iterator>
#include <cassert>
#include <cstdio>
using namespace kozcrc;
Bytes read(const wchar_t* path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
int wmain(int argc, wchar_t** argv) {
    if (argc != 4) return 2;
    const auto original = read(argv[1]), changed = read(argv[2]), runtime = read(argv[3]);
    assert(!original.empty() && original.size() == changed.size() && !runtime.empty());
    size_t differences = 0;
    for (size_t i = 0; i < original.size(); ++i) if (original[i] != changed[i]) ++differences;
    assert(differences == 1);
    assert(!discoverFixtureLayout(original, true).error.empty());
    for (const auto* file : {&original, &changed}) {
        const auto pending = discoverFixtureLayout(*file, true, nullptr, true);
        assert(pending.error.empty() && pending.awaitingImage && pending.tables.size() == 2);
        assert(pending.unpackEndRva && pending.unpackEndRva < runtime.size());
        const auto complete = discoverFixtureLayout(*file, true, &runtime);
        assert(complete.error.empty() && !complete.awaitingImage && complete.tables.size() == 3);
        assert(complete.seed == pending.seed);
        size_t badDisk = 0;
        const CrcRangeTable* unpacked = nullptr;
        for (const auto& table : complete.tables) {
            bool initial = false;
            for (const auto& previous : pending.tables) if (table.rva == previous.rva) initial = true;
            if (!initial) unpacked = &table;
            for (const auto& record : table.records) {
                if (table.disk) {
                    if (fixtureCrc(file->data() + record.start, record.length) != record.expected) ++badDisk;
                } else assert(fixtureCrc(runtime.data() + record.start, record.length) == record.expected);
            }
        }
        assert(unpacked && !unpacked->disk && badDisk == (file == &changed ? 1u : 0u));
        auto shortImage = runtime; shortImage.pop_back();
        assert(!discoverFixtureLayout(*file, true, &shortImage).error.empty());
        auto duplicate = runtime;
        IMAGE_DOS_HEADER dos{}; std::memcpy(&dos, file->data(), sizeof(dos));
        FixtureNtHeaders nt{}; std::memcpy(&nt, file->data() + dos.e_lfanew, sizeof(nt));
        const size_t sections = static_cast<size_t>(dos.e_lfanew) + offsetof(FixtureNtHeaders, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
        const size_t tableSize = unpacked->records.size() * 12;
        bool inserted = false;
        size_t lastUnbackedCodeByte = 0;
        for (size_t i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
            IMAGE_SECTION_HEADER section{};
            std::memcpy(&section, file->data() + sections + i * sizeof(section), sizeof(section));
            if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) && !section.SizeOfRawData && section.Misc.VirtualSize)
                lastUnbackedCodeByte = std::max(lastUnbackedCodeByte,
                    static_cast<size_t>(section.VirtualAddress) + static_cast<size_t>(section.Misc.VirtualSize) - 1);
            if (!inserted && !(section.Characteristics & IMAGE_SCN_MEM_EXECUTE) && !section.SizeOfRawData && section.Misc.VirtualSize >= tableSize) {
                std::copy_n(runtime.begin() + unpacked->rva, tableSize, duplicate.begin() + section.VirtualAddress);
                inserted = true;
            }
        }
        assert(pending.unpackEndRva == lastUnbackedCodeByte);
        assert(inserted && !discoverFixtureLayout(*file, true, &duplicate).error.empty());
    }
    std::puts("Packed PE: deferred table, PE-derived unpacking observation, live table completion, unchanged memory ranges, one disk mismatch, size and ambiguity rejection: PASS");
}
