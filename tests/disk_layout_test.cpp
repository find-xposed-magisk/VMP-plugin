#include "../src/AllowedFiles.h"
#include <fstream>
#include <iterator>
#include <cstdio>
#include <filesystem>

using namespace kozcrc;
Bytes read(const wchar_t* path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
int wmain(int argc, wchar_t** argv) {
    if (argc != 3) return 2;
    if (diskBackendAvailable(nullptr) || diskBackendAvailable(L"") || diskBackendAvailable(L"999")) return 1;
    const std::filesystem::path originals(argv[1]), negatives(argv[2]);
    struct Fixture { const wchar_t* version; const wchar_t* profile; size_t disk, loader, memory; };
#ifdef _WIN64
    const wchar_t* architecture = L"x64";
    const Fixture fixtures[] = {
        {L"3.3.1", L"331", 4, 40, 764}, {L"3.4.0", L"340", 4, 44, 765},
        {L"3.5.0", L"350", 4, 44, 765}, {L"3.6.0", L"360", 5, 41, 785},
        {L"3.8.0", L"380", 5, 40, 764}, {L"3.9.4", L"394", 5, 38, 763},
        {L"3.10.1", L"3101", 5, 20, 745}
    };
#else
    const wchar_t* architecture = L"x32";
    const Fixture fixtures[] = {
        {L"3.3.1", L"331", 4, 172, 4988}, {L"3.4.0", L"340", 4, 186, 4984},
        {L"3.5.0", L"350", 4, 186, 4984}, {L"3.6.0", L"360", 5, 183, 4831},
        {L"3.8.0", L"380", 5, 53, 4798}, {L"3.9.4", L"394", 5, 44, 4785},
        {L"3.10.1", L"3101", 5, 43, 4879}
    };
#endif
    for (const auto& fixture : fixtures) {
        if (!diskBackendAvailable(fixture.profile)) return 1;
        const auto original = read((originals / fixture.version / architecture /
            (std::wstring(L"MemorySample-") + architecture + L".exe")).c_str());
        const auto changed = read((negatives / fixture.version / architecture /
            (std::wstring(L"MemorySample-") + architecture + L"-crc-error.exe")).c_str());
        if (original.empty() || original.size() != changed.size()) return 1;
        size_t differences = 0;
        for (size_t i = 0; i < original.size(); ++i) if (original[i] != changed[i]) ++differences;
        if (differences != 1) return 1;
        const auto before = discoverFixtureLayout(original, true), after = discoverFixtureLayout(changed, true);
        if (!before.error.empty() || !after.error.empty() || before.seed != after.seed ||
            before.tables.size() != 3 || after.tables.size() != 3) return 1;
        size_t diskRecords = 0, beforeBad = 0, afterBad = 0;
        std::vector<size_t> sizes;
        for (size_t t = 0; t < 3; ++t) {
            const auto& a = before.tables[t]; const auto& b = after.tables[t];
            if (a.rva != b.rva || a.disk != b.disk || a.records.size() != b.records.size()) return 1;
            sizes.push_back(a.records.size());
            for (size_t r = 0; r < a.records.size(); ++r) {
                const auto& x = a.records[r]; const auto& y = b.records[r];
                if (x.start != y.start || x.length != y.length || x.expected != y.expected) return 1;
                if (a.disk) {
                    ++diskRecords;
                    if (fixtureCrc(original.data() + x.start, x.length) != x.expected) ++beforeBad;
                    if (fixtureCrc(changed.data() + y.start, y.length) != y.expected) ++afterBad;
                }
            }
        }
        std::sort(sizes.begin(), sizes.end());
        if (sizes != std::vector<size_t>{fixture.disk, fixture.loader, fixture.memory} ||
            diskRecords != fixture.disk || beforeBad || afterBad != 1) return 1;
        std::wprintf(L"%ls %ls original/negative: %zu disk records, one changed byte and one disk mismatch: PASS\n",
            fixture.version, architecture, diskRecords);
    }
    return 0;
}
