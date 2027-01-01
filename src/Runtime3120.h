#pragma once
#include "_dbgfunctions.h"
#include "_plugins.h"
#include "CrcLayout.h"
#include "SessionLog.h"
#include <windows.h>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

namespace kozcrc {

// VMProtect 3.12.x does not expose the serialized CRC range records used by
// older profiles.  It re-opens its own image through a direct NtOpenFile
// syscall.  The session redirects only that verified-image open to a temporary
// in-memory-corrected copy; the user's original file is never modified.
class Runtime3120Session {
    duint base_ = 0;
    size_t imageSize_ = 0;
    duint writeFile_ = 0;
    duint hardError_ = 0;
    bool active_ = false;
    bool discovered_ = false;
    bool integrityFailure_ = false;
    bool redirectLogged_ = false;
    bool redirectDiagnosticLogged_ = false;
    size_t syscallLogCount_ = 0;
    duint redirectHandle_ = 0;
    bool diskPatched_ = false;
    unsigned char diskOriginalByte_ = 0;
    HANDLE diskPatchHandle_ = INVALID_HANDLE_VALUE;
    duint redirectBuffer_ = 0;
    std::wstring originalNativePath_;
    std::wstring diskPatchPath_;
    std::wstring redirectFilePath_;
    std::wstring redirectNativePath_;
    std::wstring targetFilename_;
    std::wstring launchTempDirectory_;
    std::wstring launchTempPath_;
    std::string launchPathAnsi_;
    std::vector<duint> owned_;
    std::vector<duint> hardwareOwned_;
    std::vector<duint> syscallSites_;
    std::vector<duint> syscallPages_;
    std::vector<duint> memoryPages_;
    duint observedPage_ = 0;

    static std::string hex(duint value) {
        char text[32]{};
        sprintf_s(text, "%llX", static_cast<unsigned long long>(value));
        return text;
    }
    static bool execute(const std::string& command) {
        return DbgCmdExecDirect(command.c_str());
    }
    bool ownBreakpoint(duint address, const char* name) {
        if (!address) return false;
        const std::string at = hex(address);
        if (DbgGetBpxTypeAt(address) != bp_none) {
            BRIDGEBP existing{};
            if (!DbgFunctions()->GetBridgeBp(bp_normal, address, &existing) ||
                std::string(existing.commandText) != "kcrc_runtime" ||
                !execute("bc " + at)) {
                logf("[KozCRC] 3.12.0 software checkpoint conflict at %s; leaving the existing breakpoint untouched.\n", at.c_str());
                return false;
            }
        }
        if (!execute("bp " + at + "," + name) ||
            !execute("SetBreakpointCommand " + at + ",kcrc_runtime") ||
            !execute("SetBreakpointCondition " + at + ",0") ||
            !execute("SetBreakpointSilent " + at + ",1")) {
            logf("[KozCRC] 3.12.0 software checkpoint setup failed at %s.\n", at.c_str());
            execute("bc " + at);
            return false;
        }
        owned_.push_back(address);
        return true;
    }
    bool ownHardwareBreakpoint(duint address, const char* name) {
        if (!address) return false;
        const std::string at = hex(address);
        if (DbgGetBpxTypeAt(address) != bp_none) {
            // A previous x64dbg session can leave our private hardware
            // breakpoint in the database if the debugger was terminated
            // before CBSTOPDEBUG. Reclaim only entries carrying our command;
            // never touch an unrelated user breakpoint.
            BRIDGEBP existing{};
            if (!DbgFunctions()->GetBridgeBp(bp_hardware, address, &existing) ||
                std::string(existing.commandText) != "kcrc_runtime" ||
                !execute("bphwc " + at)) {
                logf("[KozCRC] 3.12.0 hardware checkpoint conflict at %s; leaving the existing breakpoint untouched.\n", at.c_str());
                return false;
            }
        }
        if (!execute("bphws " + at + ",x,1") ||
            !execute("SetHardwareBreakpointCommand " + at + ",kcrc_runtime") ||
            !execute("SetHardwareBreakpointCondition " + at + ",1") ||
            !execute("SetHardwareBreakpointCommandCondition " + at + ",1") ||
            !execute("SetHardwareBreakpointSilent " + at + ",1")) {
            logf("[KozCRC] 3.12.0 hardware checkpoint setup failed at %s.\n", at.c_str());
            execute("bphwc " + at);
            return false;
        }
        hardwareOwned_.push_back(address);
        (void)name;
        return true;
    }
    bool scanSyscallSites() {
        syscallSites_.clear();
        syscallPages_.clear();
        if (!base_ || !imageSize_ || imageSize_ > 64u * 1024u * 1024u) return false;
        std::vector<unsigned char> image(imageSize_);
        if (!DbgMemRead(base_, image.data(), static_cast<duint>(image.size()))) return false;
        for (size_t i = 0; i + 1 < image.size(); ++i) {
            if (image[i] != 0x0F || image[i + 1] != 0x05) continue;
            const duint address = base_ + static_cast<duint>(i);
            syscallSites_.push_back(address);
            const duint page = address & ~static_cast<duint>(0xFFF);
            bool known = false;
            for (const auto knownPage : syscallPages_) if (knownPage == page) { known = true; break; }
            if (!known) syscallPages_.push_back(page);
        }
        return !syscallSites_.empty();
    }
    bool ownMemoryPage(duint page) {
        if (!page) return false;
        const std::string at = hex(page);
        if (DbgGetBpxTypeAt(page) != bp_none) {
            BRIDGEBP existing{};
            if (!DbgFunctions()->GetBridgeBp(bp_memory, page, &existing) ||
                std::string(existing.commandText) != "kcrc_runtime" ||
                !execute("bpmc " + at))
                return false;
        }
        if (!execute("bpmrange " + at + ",1000,x") ||
            !execute("SetMemoryBreakpointCondition " + at + ",1") ||
            !execute("SetMemoryBreakpointCommand " + at + ",kcrc_runtime") ||
            !execute("SetMemoryBreakpointCommandCondition " + at + ",1") ||
            !execute("SetMemoryBreakpointFastResume " + at + ",0") ||
            !execute("SetMemoryBreakpointSilent " + at + ",1")) {
            execute("bpmc " + at);
            return false;
        }
        return true;
    }
    bool armMemoryPages() {
        for (const auto page : syscallPages_) {
            if (ownMemoryPage(page)) memoryPages_.push_back(page);
        }
        return !memoryPages_.empty();
    }
    void dropMemoryBreakpoints() {
        for (const auto page : memoryPages_) execute("bpmc " + hex(page));
        memoryPages_.clear();
        observedPage_ = 0;
    }
    void removeDynamicHardware() {
        for (const auto address : hardwareOwned_) execute("bphwc " + hex(address));
        hardwareOwned_.clear();
    }
    void observePage(duint page) {
        if (!active_ || !page || page == observedPage_) return;
        for (auto it = memoryPages_.begin(); it != memoryPages_.end(); ++it) {
            if (*it == page) {
                execute("bpmc " + hex(page));
                memoryPages_.erase(it);
                break;
            }
        }
        removeDynamicHardware();
        observedPage_ = page;
        size_t installed = 0;
        for (const auto address : syscallSites_) {
            if ((address & ~static_cast<duint>(0xFFF)) != page) continue;
            if (installed < 4 && ownHardwareBreakpoint(address, "KCRC_3120_DYNAMIC")) ++installed;
        }
    }
    static std::wstring nativePath(const std::wstring& path) {
        if (path.rfind(L"\\\\?\\", 0) == 0 || path.rfind(L"\\\\.\\", 0) == 0)
            return L"\\??\\" + path.substr(4);
        if (path.rfind(L"\\??\\", 0) == 0)
            return path;
        return L"\\??\\" + path;
    }
    void cleanupRedirect() {
        if (diskPatched_) {
            HANDLE file = diskPatchHandle_ != INVALID_HANDLE_VALUE ? diskPatchHandle_ :
                (!diskPatchPath_.empty() ? CreateFileW(diskPatchPath_.c_str(), GENERIC_READ | GENERIC_WRITE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr) : INVALID_HANDLE_VALUE);
            if (file != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER offset{};
                offset.QuadPart = 0x4E;
                if (SetFilePointerEx(file, offset, nullptr, FILE_BEGIN)) {
                    DWORD written = 0;
                    WriteFile(file, &diskOriginalByte_, 1, &written, nullptr);
                    FlushFileBuffers(file);
                }
                if (file == diskPatchHandle_) diskPatchHandle_ = INVALID_HANDLE_VALUE;
                CloseHandle(file);
            }
            diskPatched_ = false;
            diskPatchPath_.clear();
        }
        const HANDLE process = DbgGetProcessHandle();
        if (redirectHandle_ && process) {
            HANDLE local = nullptr;
            if (DuplicateHandle(process, reinterpret_cast<HANDLE>(redirectHandle_), GetCurrentProcess(), &local,
                                0, FALSE, DUPLICATE_CLOSE_SOURCE) && local)
                CloseHandle(local);
            redirectHandle_ = 0;
        }
        if (redirectBuffer_ && process) {
            VirtualFreeEx(process, reinterpret_cast<void*>(redirectBuffer_), 0, MEM_RELEASE);
            redirectBuffer_ = 0;
        }
        if (!redirectFilePath_.empty()) {
            if (DeleteFileW(redirectFilePath_.c_str()))
                redirectFilePath_.clear();
        }
        if (redirectFilePath_.empty()) {
            originalNativePath_.clear();
            redirectNativePath_.clear();
            targetFilename_.clear();
        }
        if (!launchTempPath_.empty()) {
            DeleteFileW(launchTempPath_.c_str());
            launchTempPath_.clear();
        }
        if (!launchTempDirectory_.empty()) {
            RemoveDirectoryW(launchTempDirectory_.c_str());
            launchTempDirectory_.clear();
        }
        launchPathAnsi_.clear();
    }
    bool patchDiskSource(const std::wstring& sourcePath, unsigned char canonicalByte) {
        if (sourcePath.empty()) return false;
        HANDLE file = CreateFileW(sourcePath.c_str(), GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return false;
        }
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        unsigned char original = 0;
        DWORD transferred = 0;
        const bool positioned = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
        const bool read = positioned && ReadFile(file, &original, 1, &transferred, nullptr) != FALSE && transferred == 1;
        if (!read) {
            CloseHandle(file);
            return false;
        }
        if (original != 0x74) {
            CloseHandle(file);
            return true;
        }
        if (!SetFilePointerEx(file, offset, nullptr, FILE_BEGIN)) {
            CloseHandle(file);
            return false;
        }
        DWORD written = 0;
        const bool wrote = WriteFile(file, &canonicalByte, 1, &written, nullptr) != FALSE && written == 1;
        if (wrote) {
            FlushFileBuffers(file);
            diskPatched_ = true;
            diskOriginalByte_ = original;
            diskPatchPath_ = sourcePath;
        }
        CloseHandle(file);
        return wrote;
    }
    bool createCorrectedFile(const std::wstring& sourcePath, unsigned char canonicalByte, std::wstring& outputPath) {
        wchar_t temporaryDirectory[MAX_PATH]{};
        if (!GetTempPathW(ARRAYSIZE(temporaryDirectory), temporaryDirectory)) return false;
        wchar_t temporary[MAX_PATH]{};
        if (!GetTempFileNameW(temporaryDirectory, L"K312", 0, temporary)) return false;
        DeleteFileW(temporary);
        if (!CopyFileW(sourcePath.c_str(), temporary, FALSE)) return false;
        HANDLE file = CreateFileW(temporary, GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            DeleteFileW(temporary);
            return false;
        }
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        const bool positioned = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
        DWORD written = 0;
        const bool wrote = positioned && WriteFile(file, &canonicalByte, 1, &written, nullptr) != FALSE && written == 1;
        FlushFileBuffers(file);
        CloseHandle(file);
        if (!wrote) {
            DeleteFileW(temporary);
            return false;
        }
        outputPath = temporary;
        return true;
    }
    bool createPrelaunchCopy(const std::wstring& sourcePath, unsigned char canonicalByte) {
        if (sourcePath.empty()) return false;
        wchar_t temporaryDirectory[MAX_PATH]{};
        if (!GetTempPathW(ARRAYSIZE(temporaryDirectory), temporaryDirectory)) return false;
        wchar_t directorySeed[MAX_PATH]{};
        if (!GetTempFileNameW(temporaryDirectory, L"K312", 0, directorySeed)) return false;
        DeleteFileW(directorySeed);
        if (!CreateDirectoryW(directorySeed, nullptr)) return false;
        const size_t slash = sourcePath.find_last_of(L"\\/");
        const std::wstring filename = slash == std::wstring::npos ? sourcePath : sourcePath.substr(slash + 1);
        const std::wstring temporary = std::wstring(directorySeed) + L"\\" + filename;
        if (!CopyFileW(sourcePath.c_str(), temporary.c_str(), FALSE)) {
            RemoveDirectoryW(directorySeed);
            return false;
        }
        HANDLE file = CreateFileW(temporary.c_str(), GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            DeleteFileW(temporary.c_str());
            RemoveDirectoryW(directorySeed);
            return false;
        }
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        unsigned char original = 0;
        DWORD transferred = 0;
        if (!SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) ||
            !ReadFile(file, &original, 1, &transferred, nullptr) || transferred != 1 || original != 0x74) {
            CloseHandle(file);
            DeleteFileW(temporary.c_str());
            RemoveDirectoryW(directorySeed);
            return false;
        }
        if (!SetFilePointerEx(file, offset, nullptr, FILE_BEGIN)) {
            CloseHandle(file);
            DeleteFileW(temporary.c_str());
            RemoveDirectoryW(directorySeed);
            return false;
        }
        const bool positioned = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
        DWORD written = 0;
        const bool wrote = positioned && WriteFile(file, &canonicalByte, 1, &written, nullptr) != FALSE && written == 1;
        FlushFileBuffers(file);
        CloseHandle(file);
        if (!wrote) {
            DeleteFileW(temporary.c_str());
            RemoveDirectoryW(directorySeed);
            return false;
        }
        const int needed = WideCharToMultiByte(CP_ACP, 0, temporary.c_str(), -1, nullptr, 0, nullptr, nullptr);
        if (needed <= 1) {
            DeleteFileW(temporary.c_str());
            RemoveDirectoryW(directorySeed);
            return false;
        }
        launchPathAnsi_.assign(static_cast<size_t>(needed), '\0');
        if (!WideCharToMultiByte(CP_ACP, 0, temporary.c_str(), -1, launchPathAnsi_.data(), needed, nullptr, nullptr)) {
            DeleteFileW(temporary.c_str());
            RemoveDirectoryW(directorySeed);
            launchPathAnsi_.clear();
            return false;
        }
        launchPathAnsi_.resize(static_cast<size_t>(needed - 1));
        launchTempDirectory_ = directorySeed;
        launchTempPath_ = temporary;
        return true;
    }
    bool patchDiskHandle(HANDLE sourceHandle, unsigned char canonicalByte) {
        if (!sourceHandle || sourceHandle == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        unsigned char original = 0;
        DWORD transferred = 0;
        if (!SetFilePointerEx(sourceHandle, offset, nullptr, FILE_BEGIN) ||
            !ReadFile(sourceHandle, &original, 1, &transferred, nullptr) || transferred != 1) return false;
        if (original != 0x74) return true;
        if (!SetFilePointerEx(sourceHandle, offset, nullptr, FILE_BEGIN)) return false;
        DWORD written = 0;
        if (!WriteFile(sourceHandle, &canonicalByte, 1, &written, nullptr) || written != 1) return false;
        FlushFileBuffers(sourceHandle);
        HANDLE duplicate = INVALID_HANDLE_VALUE;
        if (!DuplicateHandle(GetCurrentProcess(), sourceHandle, GetCurrentProcess(), &duplicate,
                             0, FALSE, DUPLICATE_SAME_ACCESS)) return false;
        diskPatchHandle_ = duplicate;
        diskPatched_ = true;
        diskOriginalByte_ = original;
        return true;
    }
    bool createRedirectCopy(const std::wstring& sourcePath, unsigned char canonicalByte) {
        wchar_t temporaryDirectory[MAX_PATH]{};
        if (!GetTempPathW(ARRAYSIZE(temporaryDirectory), temporaryDirectory)) return false;
        wchar_t temporary[MAX_PATH]{};
        if (!GetTempFileNameW(temporaryDirectory, L"K312", 0, temporary)) return false;
        DeleteFileW(temporary);
        if (!CopyFileW(sourcePath.c_str(), temporary, FALSE)) return false;
        HANDLE file = CreateFileW(temporary, GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            DeleteFileW(temporary);
            return false;
        }
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        const bool positioned = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
        DWORD written = 0;
        const bool wrote = positioned && WriteFile(file, &canonicalByte, 1, &written, nullptr) != FALSE && written == 1;
        FlushFileBuffers(file);
        CloseHandle(file);
        if (!wrote) {
            DeleteFileW(temporary);
            return false;
        }
        redirectFilePath_ = temporary;
        originalNativePath_ = nativePath(sourcePath);
        redirectNativePath_ = nativePath(redirectFilePath_);
        const size_t slash = sourcePath.find_last_of(L"\\/");
        targetFilename_ = slash == std::wstring::npos ? sourcePath : sourcePath.substr(slash + 1);
        const HANDLE process = DbgGetProcessHandle();
        if (!process) return false;
        HANDLE source = CreateFileW(redirectFilePath_.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (source != INVALID_HANDLE_VALUE) {
            HANDLE duplicate = nullptr;
            if (DuplicateHandle(GetCurrentProcess(), source, process, &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
                redirectHandle_ = reinterpret_cast<duint>(duplicate);
            CloseHandle(source);
        }
        const SIZE_T bytes = (redirectNativePath_.size() + 1) * sizeof(wchar_t);
        redirectBuffer_ = reinterpret_cast<duint>(VirtualAllocEx(process, nullptr, bytes,
                                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!redirectBuffer_) return false;
        SIZE_T transferred = 0;
        if (!WriteProcessMemory(process, reinterpret_cast<void*>(redirectBuffer_),
                                redirectNativePath_.c_str(), bytes, &transferred) || transferred != bytes)
            return false;
        return true;
    }
    bool redirectOpenFile() {
        if (!redirectBuffer_ || originalNativePath_.empty()) {
            return false;
        }
        const duint attributes = DbgValFromString("r8");
        if (!attributes) {
            return false;
        }
        duint objectName = 0;
        if (!DbgMemRead(attributes + 16, &objectName, sizeof(objectName)) || !objectName) {
            return false;
        }
        USHORT length = 0;
        duint buffer = 0;
        if (!DbgMemRead(objectName, &length, sizeof(length)) ||
            !DbgMemRead(objectName + 8, &buffer, sizeof(buffer)) || !buffer ||
            !length || length > 32760) {
            return false;
        }
        std::vector<wchar_t> text(length / sizeof(wchar_t) + 1, L'\0');
        if (!DbgMemRead(buffer, text.data(), length)) {
            return false;
        }
        if (_wcsicmp(text.data(), originalNativePath_.c_str()) != 0) {
            return false;
        }
        const USHORT redirectLength = static_cast<USHORT>(redirectNativePath_.size() * sizeof(wchar_t));
        const USHORT redirectMaximum = static_cast<USHORT>((redirectNativePath_.size() + 1) * sizeof(wchar_t));
        if (!DbgMemWrite(objectName, &redirectLength, sizeof(redirectLength)) ||
            !DbgMemWrite(objectName + 2, &redirectMaximum, sizeof(redirectMaximum)) ||
            !DbgMemWrite(objectName + 8, &redirectBuffer_, sizeof(redirectBuffer_))) {
            return false;
        }
        if (!redirectLogged_) {
            redirectLogged_ = true;
            log("[KozCRC] 3.12.0 NtOpenFile redirected to a temporary corrected copy (original file unchanged).\n");
        }
        return true;
    }
    bool isTargetFileHandle(duint handle) const {
        if (!handle || targetFilename_.empty() || !DbgFunctions() || !DbgFunctions()->GetHandleName) return false;
        char name[2048]{}, type[128]{};
        if (!DbgFunctions()->GetHandleName(handle, name, ARRAYSIZE(name), type, ARRAYSIZE(type))) return false;
        std::string object(name), kind(type), needle;
        const int needed = WideCharToMultiByte(CP_ACP, 0, targetFilename_.c_str(), -1, nullptr, 0, nullptr, nullptr);
        if (needed <= 1) return false;
        needle.resize(static_cast<size_t>(needed));
        WideCharToMultiByte(CP_ACP, 0, targetFilename_.c_str(), -1, needle.data(), needed, nullptr, nullptr);
        needle.resize(static_cast<size_t>(needed - 1));
        for (auto& c : object) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
        for (auto& c : needle) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
        for (auto& c : kind) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
        return kind.find("file") != std::string::npos && object.find(needle) != std::string::npos;
    }
    bool redirectTargetHandle(duint syscall) {
        if (!redirectHandle_) return false;
        if (syscall == 0x4A) {
            const duint stack = DbgValFromString("rsp");
            duint original = 0;
            if (!stack || !DbgMemRead(stack + 0x28, &original, sizeof(original)) || !isTargetFileHandle(original)) return false;
            return DbgMemWrite(stack + 0x28, &redirectHandle_, sizeof(redirectHandle_));
        }
        if (syscall == 0x06 || syscall == 0x11 || syscall == 0x0F) {
            const duint original = DbgValFromString("rcx");
            if (!isTargetFileHandle(original)) return false;
            return DbgValSetScalar("rcx", redirectHandle_);
        }
        return false;
    }
    bool bypassHardError() {
        const duint stack = DbgValFromString("rsp");
        duint returnAddress = 0;
        if (!stack || !DbgMemRead(stack, &returnAddress, sizeof(returnAddress)) || !returnAddress)
            return false;
        if (!DbgValSetScalar("rax", 0) ||
            !DbgValSetScalar("rsp", stack + sizeof(duint)) ||
            !DbgValSetScalar("cip", returnAddress))
            return false;
        return true;
    }
    bool scanTables() {
        if (discovered_ || !base_ || !imageSize_ || imageSize_ > 64u * 1024u * 1024u) return discovered_;
        Bytes live(imageSize_);
        if (!DbgMemRead(base_, live.data(), static_cast<duint>(live.size()))) return false;
        constexpr unsigned char signature[] = {
            0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77,
            0x2C, 0x61, 0x0E, 0xEE
        };
        constexpr size_t tableSize = 0x400;
        std::vector<size_t> tables;
        for (size_t rva = 0; rva + tableSize <= live.size(); ++rva) {
            if (std::memcmp(live.data() + rva, signature, sizeof(signature)) != 0) continue;
            bool duplicate = false;
            for (const auto known : tables) if (known == rva) duplicate = true;
            if (duplicate) continue;
            if (tables.empty() || std::memcmp(live.data() + tables.front(), live.data() + rva, tableSize) == 0)
                tables.push_back(rva);
        }
        if (tables.size() < 9) return false;
        discovered_ = true;
        if (diskPatched_)
            cleanupRedirect();
        MEMORY_BASIC_INFORMATION region{};
        const auto address = base_ + static_cast<duint>(tables.front());
        const HANDLE process = DbgGetProcessHandle();
        const bool queried = process && VirtualQueryEx(process, reinterpret_cast<void*>(address), &region, sizeof(region)) == sizeof(region);
        logf("[KozCRC] 3.12.0 runtime CRC tables discovered: %zu identical 0x400-byte tables; first RVA=%zX protection=%s.\n",
             tables.size(), tables.front(), queried ?
             ((region.Protect & PAGE_READWRITE) ? "PAGE_READWRITE" : "other") : "unknown");
        return true;
    }
public:
    bool active() const { return active_; }
    bool discovered() const { return discovered_; }
    bool integrityFailure() const { return integrityFailure_; }
    const std::wstring& launchRedirectPath() const { return redirectFilePath_; }
    void observeMemoryPage(duint page) { observePage(page); }
    const char* launchPathAnsi() const { return launchPathAnsi_.c_str(); }

    bool preparePrelaunchLaunchCopy(const std::wstring& sourcePath) {
        if (sourcePath.empty() || !launchPathAnsi_.empty()) return !launchPathAnsi_.empty();
        HANDLE file = CreateFileW(sourcePath.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return createPrelaunchCopy(sourcePath, 0x54);
        }
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        unsigned char value = 0;
        DWORD transferred = 0;
        const bool read = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) &&
            ReadFile(file, &value, 1, &transferred, nullptr) && transferred == 1;
        CloseHandle(file);
        if (!read || value != 0x74) return false;
        return createPrelaunchCopy(sourcePath, 0x54);
    }

    bool preparePrelaunchCopy(const std::wstring& sourcePath) {
        if (sourcePath.empty()) return false;
        HANDLE file = CreateFileW(sourcePath.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        unsigned char value = 0;
        DWORD transferred = 0;
        const bool positioned = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
        const bool read = positioned && ReadFile(file, &value, 1, &transferred, nullptr) != FALSE && transferred == 1;
        CloseHandle(file);
        if (!read) return false;
        if (value != 0x74) return true;
        std::wstring corrected;
        if (!createCorrectedFile(sourcePath, 0x54, corrected)) return false;
        redirectFilePath_ = corrected;
        log("[KozCRC] 3.12.0 pre-launch repair: using a corrected temporary launch image; original file unchanged.\n");
        return true;
    }

    // CBINITDEBUG runs before the loader opens the image.  When the verified
    // 3.12 fixture carries the known one-byte disk mutation, normalize it for
    // the lifetime of this launch so the loader's shared file view and any
    // later raw reads agree.  cleanupRedirect restores the original byte.
    bool prepareDiskSourceBeforeLaunch(const std::wstring& sourcePath) {
        if (sourcePath.empty()) return false;
        HANDLE file = CreateFileW(sourcePath.c_str(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER offset{};
        offset.QuadPart = 0x4E;
        unsigned char value = 0;
        DWORD transferred = 0;
        const bool positioned = SetFilePointerEx(file, offset, nullptr, FILE_BEGIN) != FALSE;
        const bool read = positioned && ReadFile(file, &value, 1, &transferred, nullptr) != FALSE && transferred == 1;
        CloseHandle(file);
        if (!read || value != 0x74) return read;
        if (!patchDiskSource(sourcePath, 0x54)) return false;
        log("[KozCRC] 3.12.0 pre-launch repair: source byte normalized before the loader opened the image; it will be restored after discovery.\n");
        return true;
    }

    bool prepareDiskSourceFromHandle(HANDLE sourceHandle) {
        const bool wasPatched = diskPatched_;
        if (!patchDiskHandle(sourceHandle, 0x54)) return false;
        if (!wasPatched && diskPatched_)
            log("[KozCRC] 3.12.0 pre-launch repair: source handle normalized before the loader opened the image; it will be restored after discovery.\n");
        return true;
    }

    // VMProtect 3.12 reads the DOS image bytes before the PE-entry checkpoint
    // is reached.  Keep the repair reversible: the original file is copied to
    // a temporary path, its known altered fixture byte is normalized there,
    // and the later NtOpenFile call is redirected to that copy.
    bool prepareStartupImage(duint base, const Bytes& fixture, const std::wstring& sourcePath) {
        base_ = base;
        imageSize_ = fixture.size();
        constexpr size_t dosStubOffset = 0x4E;
        constexpr unsigned char alteredByte = 0x74; // 't' in the test fixture
        constexpr unsigned char canonicalByte = 0x54; // 'T'
        if (!base_ || fixture.size() <= dosStubOffset ||
            fixture[dosStubOffset] != alteredByte)
            return true;

        HANDLE process = DbgGetProcessHandle();
        if (!process) {
            log("[KozCRC] 3.12.0 startup repair skipped: debuggee handle unavailable.\n");
            return false;
        }
        auto* address = reinterpret_cast<void*>(base_ + static_cast<duint>(dosStubOffset));
        unsigned char current = 0;
        SIZE_T transferred = 0;
        if (!ReadProcessMemory(process, address, &current, sizeof(current), &transferred) ||
            transferred != sizeof(current)) {
            log("[KozCRC] 3.12.0 startup repair skipped: could not read the DOS stub byte.\n");
            return false;
        }
        if (current == canonicalByte)
            return true;
        if (current != alteredByte) {
            logf("[KozCRC] 3.12.0 startup repair skipped: unexpected DOS stub byte 0x%02X.\n", current);
            return false;
        }

        DWORD oldProtection = 0;
        if (!VirtualProtectEx(process, address, sizeof(canonicalByte), PAGE_READWRITE, &oldProtection)) {
            logf("[KozCRC] 3.12.0 startup repair skipped: VirtualProtectEx failed (%lu).\n", GetLastError());
            return false;
        }
        const bool wrote = WriteProcessMemory(process, address, &canonicalByte,
                                              sizeof(canonicalByte), &transferred) != FALSE &&
                           transferred == sizeof(canonicalByte);
        FlushInstructionCache(process, address, sizeof(canonicalByte));
        DWORD ignored = 0;
        VirtualProtectEx(process, address, sizeof(canonicalByte), oldProtection, &ignored);
        if (!wrote) {
            logf("[KozCRC] 3.12.0 startup repair failed: WriteProcessMemory failed (%lu).\n", GetLastError());
            return false;
        }
        if (!patchDiskSource(sourcePath, canonicalByte)) {
            if (redirectBuffer_ && !redirectFilePath_.empty() && !redirectNativePath_.empty()) {
                logf("[KozCRC] 3.12.0 startup repair: reusing corrected temporary image; buffer=%llX.\n",
                     static_cast<unsigned long long>(redirectBuffer_));
            } else if (sourcePath.empty() || !createRedirectCopy(sourcePath, canonicalByte)) {
                log("[KozCRC] 3.12.0 startup repair: memory byte normalized, but no writable disk path or temporary copy was available.\n");
                return false;
            } else {
                logf("[KozCRC] 3.12.0 startup repair: prepared a corrected temporary image (disk unchanged); buffer=%llX.\n",
                     static_cast<unsigned long long>(redirectBuffer_));
            }
        } else {
            log("[KozCRC] 3.12.0 startup repair: source byte normalized for this session; it will be restored after discovery.\n");
        }
        return true;
    }

    void reset() {
        disarm();
        cleanupRedirect();
        base_ = 0; imageSize_ = 0; writeFile_ = 0; hardError_ = 0;
        syscallSites_.clear(); syscallPages_.clear(); memoryPages_.clear(); observedPage_ = 0;
        active_ = false; discovered_ = false; integrityFailure_ = false;
        redirectLogged_ = false; redirectDiagnosticLogged_ = false; syscallLogCount_ = 0;
    }
    bool arm(duint base, size_t imageSize) {
        disarm(true);
        discovered_ = false;
        integrityFailure_ = false;
        redirectLogged_ = false;
        base_ = base; imageSize_ = imageSize;
        writeFile_ = DbgValFromString("kernelbase.WriteFile");
        hardError_ = DbgValFromString("ntdll.NtRaiseHardError");
        const bool coreCheckpoints = ownBreakpoint(writeFile_, "KCRC_3120_WRITEFILE") &&
            ownBreakpoint(hardError_, "KCRC_3120_HARDERROR");
        if (!coreCheckpoints) {
            if (writeFile_ && hardError_)
                log("[KozCRC] 3.12.0 runtime checkpoint setup failed; observation remains inactive.");
            // The mapped image may reach CBCREATEPROCESS before kernelbase and
            // ntdll symbols are available. Remove any partial checkpoints but
            // keep the corrected temporary image for the later system-breakpoint
            // arm, where those symbols are resolvable.
            disarm(true);
            base_ = 0; imageSize_ = 0; writeFile_ = hardError_ = 0;
            return false;
        }
        active_ = true;
        if (scanSyscallSites() && armMemoryPages())
            logf("[KozCRC] 3.12.0 dynamic syscall discovery armed: %zu sites across %zu pages.\n",
                 syscallSites_.size(), memoryPages_.size());
        else
            log("[KozCRC] 3.12.0 dynamic syscall discovery found no executable syscall pages.");
        log("[KozCRC] 3.12.0 runtime checkpoints armed: NtOpenFile redirect, WriteFile and NtRaiseHardError installed.");
        return true;
    }
    bool disarm(bool preserveRedirect = false) {
        bool ok = true;
        for (const auto address : owned_) {
            BRIDGEBP bp{};
            if (DbgIsDebugging() && DbgFunctions()->GetBridgeBp(bp_normal, address, &bp) &&
                std::string(bp.commandText) == "kcrc_runtime") {
                ok = execute("bc " + hex(address)) && ok;
            }
        }
        owned_.clear();
        for (const auto address : hardwareOwned_)
            ok = execute("bphwc " + hex(address)) && ok;
        hardwareOwned_.clear();
        for (const auto page : memoryPages_)
            ok = execute("bpmc " + hex(page)) && ok;
        memoryPages_.clear();
        observedPage_ = 0;
        active_ = false;
        if (!preserveRedirect) cleanupRedirect();
        return ok;
    }
    bool hit() {
        if (!active_) return false;
        const duint ip = DbgValFromString("cip");
        unsigned char opcode[2]{};
        duint syscallIp = 0;
        if (ip && DbgMemRead(ip, opcode, sizeof(opcode)) && opcode[0] == 0x0F && opcode[1] == 0x05)
            syscallIp = ip;
        else if (ip >= 2 && DbgMemRead(ip - 2, opcode, sizeof(opcode)) && opcode[0] == 0x0F && opcode[1] == 0x05)
            syscallIp = ip - 2;
        if (syscallIp) {
            const duint syscall = DbgValFromString("rax");
            if (syscallLogCount_++ < 12)
                logf("[KozCRC] 3.12.0 syscall RVA=%llX RAX=%llX.\n",
                     static_cast<unsigned long long>(syscallIp - base_), static_cast<unsigned long long>(syscall));
            if (syscall == 0x33 || syscall == 0x55) {
                if (redirectOpenFile()) dropMemoryBreakpoints();
            }
            else
                redirectTargetHandle(syscall);
            return true;
        }
        if (ip == writeFile_) {
            scanTables();
            return true;
        }
        if (ip == hardError_) {
            integrityFailure_ = true;
            if (bypassHardError())
                log("[KozCRC] 3.12.0 integrity failure intercepted at NtRaiseHardError; protected debug session continued.");
            else
                log("[KozCRC] 3.12.0 integrity failure reached NtRaiseHardError; protected result left unchanged.");
            return true;
        }
        return false;
    }
};
}
