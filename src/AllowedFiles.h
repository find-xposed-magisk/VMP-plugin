#pragma once
#include "CrcLayout.h"
#include "FixtureAllowlist.h"

namespace kozcrc {
inline bool readPinnedFile(HANDLE file, Bytes& bytes) {
    bytes.clear();
    if (!file || file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{}, zero{};
    constexpr LONGLONG budget = 64 * 1024 * 1024;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > budget ||
        !SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) return false;
    bytes.resize(static_cast<size_t>(size.QuadPart));
    DWORD count = 0;
    if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) || count != bytes.size()) {
        bytes.clear(); return false;
    }
    return true;
}
inline bool diskBackendAvailable(const wchar_t* profile) {
    return crcBackendAvailable(profile);
}
}
