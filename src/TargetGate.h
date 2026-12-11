#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include "FixtureAllowlist.h"

namespace kozcrc {
class TargetGate {
    HANDLE file_ = INVALID_HANDLE_VALUE;
    std::string reason_ = "no target";
    bool deny(const char* reason) {
        if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
        file_ = INVALID_HANDLE_VALUE;
        reason_ = reason;
        return false;
    }
public:
    TargetGate() = default;
    TargetGate(const TargetGate&) = delete;
    TargetGate& operator=(const TargetGate&) = delete;
    ~TargetGate() { reset(); }

    void reset() {
        if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
        file_ = INVALID_HANDLE_VALUE;
        reason_ = "no target";
    }

    bool verify(HANDLE loadedFile) {
        reset();
        reason_ = "target file unavailable";
        if (!loadedFile || loadedFile == INVALID_HANDLE_VALUE) return false;
        file_ = ReOpenFile(loadedFile, GENERIC_READ, FILE_SHARE_READ,
                           FILE_FLAG_SEQUENTIAL_SCAN);
        if (file_ == INVALID_HANDLE_VALUE) {
            reason_ = "cannot lock target file for verification";
            return false;
        }
        reason_ = "target accepted";
        return true;
    }

    bool permits(const wchar_t*) const {
        return file_ != INVALID_HANDLE_VALUE;
    }
    bool readAuthorizedFile(std::vector<unsigned char>& bytes) {
        bytes.clear();
        if (file_ == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file_, &size)) return false;
        LARGE_INTEGER zero{};
        if (!SetFilePointerEx(file_, zero, nullptr, FILE_BEGIN)) return false;
        bytes.resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file_, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) || read != bytes.size()) {
            bytes.clear(); return false;
        }
        return true;
    }
    const char* reason() const { return reason_.c_str(); }
    bool isSameMappedFile(const wchar_t* nativePath) const {
        if (!nativePath || file_ == INVALID_HANDLE_VALUE) return false;
        wchar_t path[32768]{};
        const DWORD count = GetFinalPathNameByHandleW(file_, path, 32768, VOLUME_NAME_NT);
        return count && count < 32768 && _wcsicmp(path, nativePath) == 0;
    }
};
}
