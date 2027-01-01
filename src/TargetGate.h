#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include "AllowedFiles.h"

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
        file_ = ReOpenFile(loadedFile, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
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
        return readPinnedFile(file_, bytes);
    }
    bool dosPath(std::wstring& path) const {
        path.clear();
        if (file_ == INVALID_HANDLE_VALUE) return false;
        wchar_t buffer[32768]{};
        const DWORD count = GetFinalPathNameByHandleW(file_, buffer, ARRAYSIZE(buffer), VOLUME_NAME_DOS);
        if (!count || count >= ARRAYSIZE(buffer)) return false;
        path.assign(buffer, count);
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
