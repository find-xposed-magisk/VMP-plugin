#include "_plugins.h"
#include "resource.h"
#include "Architecture.h"
#include "TargetGate.h"
#include "SessionLog.h"
#include "CrcLayout.h"
#include "NativeCrcDiscovery.h"
#include "AllowedFiles.h"
#include "BoundCrcSession.h"
#include "StartupLayout.h"
#include "Runtime3120.h"
#include <commctrl.h>
#include <shellapi.h>
#pragma comment(lib, "psapi.lib")
#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <string>

#define KOZ_EXPORT extern "C" __declspec(dllexport)

namespace {
constexpr int menuSettings = 1, menuStatus = 2, menuAutoEnable = 3, menuAbout = 4, menuDisabled = 5;
constexpr int menuRefresh = 8;
constexpr int menuProfileFirst = 100;

struct Profile {
    const wchar_t* id;
    const char* label;
    const wchar_t* title;
};
#ifdef _WIN64
constexpr std::array<Profile, 9> profiles{{
#else
constexpr std::array<Profile, 7> profiles{{
#endif
    {L"331", "VMProtect 3.3.1 - " KOZCRC_ARCH_A, L"VMProtect 3.3.1 - " KOZCRC_ARCH_W},
    {L"340", "VMProtect 3.4.0 - " KOZCRC_ARCH_A, L"VMProtect 3.4.0 - " KOZCRC_ARCH_W},
    {L"350", "VMProtect 3.5.0 - " KOZCRC_ARCH_A, L"VMProtect 3.5.0 - " KOZCRC_ARCH_W},
    {L"360", "VMProtect 3.6.0 - " KOZCRC_ARCH_A, L"VMProtect 3.6.0 - " KOZCRC_ARCH_W},
    {L"380", "VMProtect 3.8.0 - " KOZCRC_ARCH_A, L"VMProtect 3.8.0 - " KOZCRC_ARCH_W},
    {L"394", "VMProtect 3.9.4 - " KOZCRC_ARCH_A, L"VMProtect 3.9.4 - " KOZCRC_ARCH_W},
    {L"3101", "VMProtect 3.10.1 - " KOZCRC_ARCH_A, L"VMProtect 3.10.1 - " KOZCRC_ARCH_W},
#ifdef _WIN64
    {L"3104", "VMProtect 3.10.4 - " KOZCRC_ARCH_A, L"VMProtect 3.10.4 - " KOZCRC_ARCH_W},
    {L"3120", "VMProtect 3.12.0 - " KOZCRC_ARCH_A, L"VMProtect 3.12.0 - " KOZCRC_ARCH_W},
#endif
}};
bool isRuntime3120(const wchar_t* profile) {
#ifdef _WIN64
    return profile && !std::wcscmp(profile, L"3120");
#else
    (void)profile;
    return false;
#endif
}
struct Settings {
    size_t selected = 0;
    bool enabled = true;
    bool autoEnable = true;
};
HINSTANCE instance = nullptr;
HWND owner = nullptr;
int pluginHandle = 0;
bool menuReady = false;
Settings settings;
kozcrc::TargetGate targetGate;
kozcrc::CrcLayout crcLayout;
kozcrc::Bytes fixtureImage;
duint fixtureBase = 0;
kozcrc::BoundCrcSession crcSession;
kozcrc::Runtime3120Session runtime3120;
std::wstring initDebuggeePath(const char* callbackPath = nullptr) {
    std::string text;
    if (callbackPath && callbackPath[0]) {
        text = callbackPath;
    } else {
        if (!DbgFunctions() || !DbgFunctions()->GetCmdline) return {};
        char commandLine[32768]{};
        size_t capacity = ARRAYSIZE(commandLine);
        if (!DbgFunctions()->GetCmdline(commandLine, &capacity) || !commandLine[0]) return {};
        text = commandLine;
    }
    size_t first = text.find_first_not_of(" \t");
    if (first == std::string::npos) return {};
    std::string path;
    if (text[first] == '"') {
        const size_t end = text.find('"', first + 1);
        path = text.substr(first + 1, end == std::string::npos ? std::string::npos : end - first - 1);
    } else {
        const size_t end = text.find_first_of(" \t", first);
        path = text.substr(first, end == std::string::npos ? std::string::npos : end - first);
    }
    if (path.empty()) return {};
    const int needed = MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, nullptr, 0);
    if (needed <= 1) return {};
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_ACP, 0, path.c_str(), -1, wide.data(), needed);
    wide.resize(static_cast<size_t>(needed - 1));
    return wide;
}
std::vector<kozcrc::NativeCrcCandidate> pendingCandidates;
duint pendingEntry = 0;
bool ownsEntry = false;
duint pendingTls = 0;
bool ownsTls = false;
duint pendingTlsReturn = 0, tlsReturnStack = 0;
DWORD tlsThread = 0;
size_t tlsReturned = 0;
bool ownsTlsReturn = false;
std::vector<uint32_t> tlsCallbacks;
std::vector<BRIDGEBP> delayedAutomaticBreakpoints;
bool entryInstallFailed = false;
duint autoResumeAddress = 0;
DWORD autoResumeThread = 0;
std::wstring iniPath;
std::mutex settingsMutex;
std::atomic<HWND> settingsWindow{nullptr};
std::atomic<unsigned> pendingGuiCalls{0};

void readSettings()
{
    wchar_t id[32]{};
    GetPrivateProfileStringW(L"Settings", L"Profile", L"331", id, 32, iniPath.c_str());
    settings.enabled = GetPrivateProfileIntW(L"Settings", L"Enabled", 1, iniPath.c_str()) != 0;
    settings.autoEnable = GetPrivateProfileIntW(L"Settings", L"AutoEnable", 1, iniPath.c_str()) != 0;
    for (size_t i = 0; i < profiles.size(); ++i) {
        if (wcscmp(id, profiles[i].id) == 0)
            settings.selected = i;
    }
}

// Replace the INI only after the complete new configuration has been written.
bool saveSettings(const Settings& next)
{
    const auto directory = iniPath.substr(0, iniPath.find_last_of(L"\\/"));
    wchar_t temporary[MAX_PATH]{};
    if (!GetTempFileNameW(directory.c_str(), L"KCR", 0, temporary)) {
        kozcrc::logf("[KozCRC] Could not create temporary INI (Windows error %lu).\n", GetLastError());
        return false;
    }
    bool ok = true;
    if (GetFileAttributesW(iniPath.c_str()) != INVALID_FILE_ATTRIBUTES)
        ok = CopyFileW(iniPath.c_str(), temporary, FALSE) != FALSE;
    auto put = [&](const wchar_t* section, const wchar_t* key, const wchar_t* value) {
        if (ok)
            ok = WritePrivateProfileStringW(section, key, value, temporary) != FALSE;
    };
    put(L"Settings", L"Profile", profiles[next.selected].id);
    put(L"Settings", L"Enabled", next.enabled ? L"1" : L"0");
    put(L"Settings", L"AutoEnable", next.autoEnable ? L"1" : L"0");
    // A cache-flush call may return zero even after all key writes succeeded.
    if (ok)
        WritePrivateProfileStringW(nullptr, nullptr, nullptr, temporary);
    if (ok)
        ok = MoveFileExW(temporary, iniPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
    if (!ok) {
        const DWORD error = GetLastError();
        DeleteFileW(temporary);
        kozcrc::logf("[KozCRC] Could not save INI (Windows error %lu).\n", error);
        return false;
    }
    WritePrivateProfileStringW(nullptr, nullptr, nullptr, iniPath.c_str());
    settings = next;
    return true;
}

void updateMenu()
{
    if (!menuReady)
        return;
    for (size_t i = 0; i < profiles.size(); ++i)
        _plugin_menuentrysetchecked(pluginHandle, menuProfileFirst + static_cast<int>(i), settings.enabled && settings.selected == i);
    _plugin_menuentrysetchecked(pluginHandle, menuDisabled, !settings.enabled);
    _plugin_menuentrysetchecked(pluginHandle, menuAutoEnable, settings.autoEnable);
}

void showAbout(HWND parent)
{
    MSGBOXPARAMSW box{};
    box.cbSize = sizeof(box);
    box.hwndOwner = parent;
    box.hInstance = instance;
    box.lpszText =
        L"KozCRC " KOZCRC_ARCH_W L"\n\nCreator: Ivan Kozlovsky\ncontact@ivankozlovsky.com\nivankozlovsky.com";
    box.lpszCaption = L"About KozCRC";
    box.dwStyle = MB_OK | MB_USERICON;
    box.lpszIcon = MAKEINTRESOURCEW(IDI_KOZCRC);
    MessageBoxIndirectW(&box);
}

void showStatus()
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    const char* handler = crcLayout.runtimeOnly ?
        (runtime3120.discovered() ? "runtime-discovered" : runtime3120.active() ? "runtime-observing" : "runtime-inactive") :
        (crcSession.awaitingImage() ? "awaiting unpacking" : crcSession.active() ? "armed" : "inactive");
    kozcrc::logf("[KozCRC] %s | enabled=%u auto=%u | session=%s | target=%s | profile match=%u | handler=%s | verified=%zu corrected=%zu unrelated=%zu | disk verified=%zu corrected=%zu\n",
        profiles[settings.selected].label, settings.enabled, settings.autoEnable,
        DbgIsDebugging() ? "active" : "idle", targetGate.reason(),
        targetGate.permits(profiles[settings.selected].id), handler,
        crcSession.verified(), crcSession.corrected(), crcSession.unrelated(), crcSession.diskVerified(), crcSession.diskCorrected());
}

std::wstring fromUtf8(const char* text)
{
    if (!text) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, nullptr, 0);
    if (size <= 1) return {};
    std::wstring result(static_cast<size_t>(size), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, result.data(), size)) return {};
    result.pop_back(); return result;
}


void createTooltips(HWND window)
{
    HWND tips = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, window, nullptr, instance, nullptr);
    if (!tips)
        return;
    TOOLINFOW tool{};
    tool.cbSize = sizeof(tool);
    tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    tool.hwnd = window;
    tool.uId = reinterpret_cast<UINT_PTR>(GetDlgItem(window, 200));
    tool.lpszText = const_cast<wchar_t*>(
        L"Select the protected file's VMProtect version.");
    SendMessageW(tips, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
    SendMessageW(tips, TTM_SETMAXTIPWIDTH, 0, 320);
}

INT_PTR CALLBACK settingsProc(HWND window, UINT message, WPARAM wp, LPARAM lp)
{
    auto draft = reinterpret_cast<Settings*>(GetWindowLongPtrW(window, DWLP_USER));
    if (message == WM_INITDIALOG) {
        draft = reinterpret_cast<Settings*>(lp);
        SetWindowLongPtrW(window, DWLP_USER, reinterpret_cast<LONG_PTR>(draft));
        settingsWindow = window;
        const auto smallIcon = reinterpret_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_KOZCRC),
            IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
        const auto largeIcon = reinterpret_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(IDI_KOZCRC),
            IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_SHARED));
        SendMessageW(window, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(smallIcon));
        SendMessageW(window, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(largeIcon));
        for (const auto& profile : profiles)
            SendDlgItemMessageW(window, IDC_PROFILE, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(profile.title));
        SendDlgItemMessageW(window, IDC_PROFILE, CB_SETCURSEL, draft->selected, 0);
        CheckDlgButton(window, IDC_ENABLED, draft->enabled ? BST_CHECKED : BST_UNCHECKED);
        CheckDlgButton(window, IDC_AUTO_ENABLE, draft->autoEnable ? BST_CHECKED : BST_UNCHECKED);
        createTooltips(window);
        return TRUE;
    }
    if (message == WM_COMMAND && draft) {
        switch (LOWORD(wp)) {
        case IDC_PROFILE:
            if (HIWORD(wp) == CBN_SELCHANGE) {
                const auto next = SendDlgItemMessageW(window, IDC_PROFILE, CB_GETCURSEL, 0, 0);
                if (next >= 0 && next < static_cast<LRESULT>(profiles.size())) {
                    draft->selected = static_cast<size_t>(next);
                }
            }
            return TRUE;
        case IDC_ABOUT:
            showAbout(window);
            return TRUE;
        case IDC_INI: {
            if (GetFileAttributesW(iniPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
                MessageBoxW(window, L"Save your settings first to create the INI file.", L"KozCRC", MB_OK | MB_ICONINFORMATION);
                return TRUE;
            }
            const auto result = reinterpret_cast<INT_PTR>(ShellExecuteW(window, L"open", iniPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL));
            if (result <= 32)
                MessageBoxW(window, L"Could not open the INI file in your editor.", L"KozCRC", MB_OK | MB_ICONERROR);
            return TRUE;
        }
        case IDOK: {
            draft->enabled = IsDlgButtonChecked(window, IDC_ENABLED) == BST_CHECKED;
            draft->autoEnable = IsDlgButtonChecked(window, IDC_AUTO_ENABLE) == BST_CHECKED;
            bool saved;
            {
                std::lock_guard<std::mutex> lock(settingsMutex);
                saved = saveSettings(*draft);
                if (saved)
                    updateMenu();
            }
            if (!saved) {
                MessageBoxW(window, L"Could not save settings. See the debugger log.", L"KozCRC", MB_OK | MB_ICONERROR);
                return TRUE;
            }
            EndDialog(window, IDOK);
            return TRUE;
        }
        case IDCANCEL:
            EndDialog(window, IDCANCEL);
            return TRUE;
        }
    }
    if (message == WM_CLOSE) {
        EndDialog(window, IDCANCEL);
        return TRUE;
    }
    if (message == WM_DESTROY)
        settingsWindow = nullptr;
    return FALSE;
}

void showSettings()
{
    if (const HWND window = settingsWindow.load()) {
        SetForegroundWindow(window);
        return;
    }
    Settings draft;
    {
        std::lock_guard<std::mutex> lock(settingsMutex);
        draft = settings;
    }
    if (DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_SETTINGS), owner, settingsProc,
                        reinterpret_cast<LPARAM>(&draft)) == -1)
        kozcrc::log("[KozCRC] Could not open the Settings window.");
}

void dispatchGui(void* data)
{
    const int entry = static_cast<int>(reinterpret_cast<INT_PTR>(data));
    if (entry == menuSettings)
        showSettings();
    else if (entry == menuStatus)
        showStatus();
    else if (entry == menuAbout)
        showAbout(owner);
    else if (entry == menuRefresh) {
        std::lock_guard<std::mutex> lock(settingsMutex); updateMenu();
    }
    else {
        bool saved;
        {
            std::lock_guard<std::mutex> lock(settingsMutex);
            auto next = settings;
            if (entry == menuAutoEnable)
                next.autoEnable = !next.autoEnable;
            else if (entry == menuDisabled)
                next.enabled = false;
            else if (entry >= menuProfileFirst && entry < menuProfileFirst + static_cast<int>(profiles.size()))
            {
                next.selected = static_cast<size_t>(entry - menuProfileFirst);
                next.enabled = true;
            }
            saved = saveSettings(next);
            if (saved)
                updateMenu();
        }
        if (!saved)
            MessageBoxW(owner, L"Could not save settings. See the debugger log.", L"KozCRC", MB_OK | MB_ICONERROR);
    }
    --pendingGuiCalls;
}

void queueGui(int entry)
{
    ++pendingGuiCalls;
    GuiExecuteOnGuiThreadEx(dispatchGui, reinterpret_cast<void*>(static_cast<INT_PTR>(entry)));
}

bool settingsCommand(int, char**) { queueGui(menuSettings); return true; }
bool statusCommand(int, char**) { showStatus(); return true; }
bool profileCommand(int argc, char** argv) {
    if (argc != 2 || DbgIsDebugging()) {
        kozcrc::log("[KozCRC] Use kcrc_profile <id> between sessions; the saved profile is unchanged."); return false;
    }
    const auto profile = fromUtf8(argv[1]);
    bool found = false;
    { std::lock_guard<std::mutex> lock(settingsMutex);
      for (size_t i = 0; i < profiles.size(); ++i) if (profile == profiles[i].id) { settings.selected = i; found = true; break; } }
    if (found) { queueGui(menuRefresh); kozcrc::logf("[KozCRC] Profile %ls selected for the next session; saved settings unchanged.\n", profile.c_str()); }
    return found;
}
bool isDefaultAutomaticBreakpoint(const BRIDGEBP& bp, const char* name) {
    return bp.singleshoot && std::string(bp.name) == name && !bp.fastResume && !bp.silent &&
        !bp.hitCount && !bp.breakCondition[0] && !bp.logText[0] && !bp.logCondition[0] &&
        !bp.commandText[0] && !bp.commandCondition[0];
}
bool deferAutomaticBreakpoint(duint address, const char* name) {
    BRIDGEBP bp{};
    if (!DbgFunctions()->GetBridgeBp(bp_normal, address, &bp) || !bp.enabled ||
        !isDefaultAutomaticBreakpoint(bp, name)) return true;
    char command[64]{};
    sprintf_s(command, "bd %llX", static_cast<unsigned long long>(address));
    if (!DbgCmdExecDirect(command)) return false;
    delayedAutomaticBreakpoints.push_back(bp);
    return true;
}
bool restoreAutomaticBreakpoints(duint only = 0) {
    bool ok = true;
    for (auto it = delayedAutomaticBreakpoints.begin(); it != delayedAutomaticBreakpoints.end();) {
        if (only && it->addr != only) { ++it; continue; }
        BRIDGEBP current{};
        if (DbgIsDebugging() && DbgFunctions()->GetBridgeBp(bp_normal, it->addr, &current)) {
            if (isDefaultAutomaticBreakpoint(current, it->name)) {
                if (!current.enabled) {
                    char command[64]{};
                    sprintf_s(command, "be %llX", static_cast<unsigned long long>(it->addr));
                    if (!DbgCmdExecDirect(command)) { ok = false; ++it; continue; }
                }
            } else kozcrc::log("[KozCRC] A delayed automatic breakpoint was edited; its new settings were preserved.");
        }
        it = delayedAutomaticBreakpoints.erase(it);
    }
    return ok;
}
bool removeCheckpoint(duint& address, bool& owned, const char* name) {
    bool ok = true;
    if (owned && address && DbgIsDebugging()) {
        BRIDGEBP bp{};
        if (DbgFunctions()->GetBridgeBp(bp_normal, address, &bp) &&
            std::string(bp.name) == name &&
            (!bp.commandText[0] || std::string(bp.commandText) == "kcrc_start")) {
            char command[64]{};
            sprintf_s(command, "bc %llX", static_cast<unsigned long long>(address));
            ok = DbgCmdExecDirect(command);
        }
    }
    if (ok) { address = 0; owned = false; }
    return ok;
}
bool removeEntryCheckpoint() {
    autoResumeAddress = 0; autoResumeThread = 0;
    const bool tls = removeCheckpoint(pendingTls, ownsTls, "KCRC_TLS");
    const bool returned = removeCheckpoint(pendingTlsReturn, ownsTlsReturn, "KCRC_TLS_RETURN");
    const bool entry = removeCheckpoint(pendingEntry, ownsEntry, "KCRC_START");
    const bool automatic = restoreAutomaticBreakpoints();
    if (tls && entry && returned && automatic) {
        pendingCandidates.clear(); tlsCallbacks.clear(); tlsThread = 0; tlsReturnStack = 0; tlsReturned = 0;
    }
    return tls && entry && returned && automatic;
}
bool addCheckpoint(duint address, const char* name, bool& owned, bool singleShot = true);
bool startupFailure(const char* message) {
    entryInstallFailed = true;
    kozcrc::logf("[KozCRC] %s; startup paused.\n", message);
    removeEntryCheckpoint();
    crcSession.disarm();
    DbgValSetScalar("$breakpointcondition", 1);
    return false;
}
bool startAtEntry() {
    if (entryInstallFailed) return false;
    const duint ip = DbgValFromString("cip");
    if (pendingTlsReturn && ip == pendingTlsReturn) {
        // The loader uses the same call site for later callbacks. Ignore nested
        // module initialization and other threads which share that call site.
        if (DbgGetThreadId() != tlsThread || DbgValFromString("csp") != tlsReturnStack) return true;
        const auto live = kozcrc::readStartupLayout(fixtureImage, fixtureBase,
            [&](size_t rva, void* out, size_t bytes) {
                return DbgMemRead(fixtureBase + static_cast<duint>(rva), out, static_cast<duint>(bytes));
            });
        if (!live.error.empty() || live.callbacks != tlsCallbacks)
            return startupFailure("TLS callback list changed during loader initialization");
        if (++tlsReturned < tlsCallbacks.size()) {
            if (!restoreAutomaticBreakpoints(fixtureBase + tlsCallbacks[tlsReturned]))
                return startupFailure("Could not restore the next automatic TLS breakpoint");
            return true;
        }
        if (!restoreAutomaticBreakpoints(pendingEntry))
            return startupFailure("Could not restore the automatic PE entry breakpoint");
        if (!removeCheckpoint(pendingTlsReturn, ownsTlsReturn, "KCRC_TLS_RETURN") ||
            !addCheckpoint(pendingEntry, "KCRC_START", ownsEntry))
            return startupFailure("Could not transfer startup observation from TLS to PE entry");
        kozcrc::log("[KozCRC] All TLS callbacks returned. PE entry checkpoint installed after callback initialization.");
        return true;
    }
    const bool tls = pendingTls && ip == pendingTls;
    const bool entry = pendingEntry && ip == pendingEntry;
    if (!tls && !entry) return !entryInstallFailed;
    if (!settings.enabled || !targetGate.permits(profiles[settings.selected].id))
        return removeEntryCheckpoint();
    if (tls) {
#ifdef _WIN64
        const duint module = DbgValFromString("rcx"), reason = DbgValFromString("rdx");
#else
        const duint module = DbgValFromString("[csp+4]"), reason = DbgValFromString("[csp+8]");
#endif
        if (module != fixtureBase || reason != DLL_PROCESS_ATTACH)
            return startupFailure("TLS checkpoint did not match the main image's process-attach callback");
        const duint stack = DbgValFromString("csp");
        duint address = 0;
        char moduleName[MAX_MODULE_SIZE]{};
        if (!DbgMemRead(stack, &address, sizeof(address)) ||
            !DbgGetModuleAt(address, moduleName) || (_stricmp(moduleName, "ntdll.dll") && _stricmp(moduleName, "ntdll")))
            return startupFailure("TLS callback has no validated Windows loader return address");
        pendingTlsReturn = address;
#ifdef _WIN64
        tlsReturnStack = stack + sizeof(duint);
#else
        tlsReturnStack = stack + 4 * sizeof(duint); // NTAPI callback removes its three arguments.
#endif
        tlsThread = DbgGetThreadId(); tlsReturned = 0;
        if (!addCheckpoint(pendingTlsReturn, "KCRC_TLS_RETURN", ownsTlsReturn, false))
            return startupFailure("Could not observe TLS callback completion");
    }
      // The engine consumes the single-shot instruction before this callback.
      // Let its normal pause path remove the database entry as well. Our own
      // checkpoints resume through CBPAUSEDEBUG; borrowed ones keep their pause.
    if (tls) { pendingTls = 0; ownsTls = false; }
    else { pendingEntry = 0; ownsEntry = false; }
    if (entry && (pendingTls || pendingTlsReturn)) {
        removeEntryCheckpoint();
        return startupFailure("PE entry was reached before the validated TLS checkpoint");
    }
    if (crcLayout.runtimeOnly) {
        pendingCandidates.clear();
        // The loader can repopulate the main image after the system breakpoint
        // (section mapping and relocation happen on that path).  Re-apply the
        // verified startup-byte repair immediately before the protected entry
        // executes so the runtime sees the canonical image on every launch.
        std::wstring targetPath;
        targetGate.dosPath(targetPath);
        if (!runtime3120.prepareStartupImage(fixtureBase, fixtureImage, targetPath))
            kozcrc::log("[KozCRC] 3.12.0 entry repair could not be applied; continuing with the runtime checkpoints.\n");
        if (!runtime3120.arm(fixtureBase, fixtureImage.size()))
            kozcrc::log("[KozCRC] 3.12.0 runtime checkpoints could not be installed; observation remains inactive.");
        kozcrc::log("[KozCRC] 3.12.0 runtime checkpoint reached; serialized CRC handler remains deferred.");
        return true;
    }
    const bool wasActive = crcSession.active();
    const bool installed = wasActive ? crcSession.refreshHardware() :
        crcSession.arm(targetGate, profiles[settings.selected].id, crcLayout, fixtureImage, fixtureBase, pendingCandidates);
    if (!installed) {
        removeEntryCheckpoint();
        crcSession.disarm();
        return startupFailure("CRC installation failed; existing user breakpoints retained");
    }
    if (tls) kozcrc::log("[KozCRC] CRC observation started before the first TLS process-attach callback. Callback order and arguments unchanged.");
    if (entry) {
        pendingCandidates.clear();
        if (wasActive) kozcrc::log("[KozCRC] Owned hardware breakpoints restored at PE entry after TLS. CRC counters retained.");
    }
    return true;
}

bool addCheckpoint(duint address, const char* name, bool& owned, bool singleShot) {
    BRIDGEBP existing{};
    if (DbgFunctions()->GetBridgeBp(bp_normal, address, &existing)) {
        if (!existing.enabled || existing.fastResume ||
            (existing.breakCondition[0] && std::string(existing.breakCondition) != "1")) {
            kozcrc::logf("[KozCRC] Startup checkpoint %s conflicts with a disabled, conditional or fast-resume user breakpoint. Settings preserved.\n", name);
            return false;
        }
        return true;
    }
    char text[32]{};
    sprintf_s(text, "%llX", static_cast<unsigned long long>(address));
    const std::string at(text);
    if (!DbgCmdExecDirect(("bp " + at + "," + name + (singleShot ? ",ss" : "")).c_str())) return false;
    owned = true;
    return DbgCmdExecDirect(("SetBreakpointCommand " + at + ",kcrc_start").c_str()) &&
        DbgCmdExecDirect(("SetBreakpointCommandCondition " + at + ",1").c_str()) &&
        DbgCmdExecDirect(("SetBreakpointCondition " + at + (singleShot ? ",1" : ",0")).c_str()) &&
        DbgCmdExecDirect(("SetBreakpointSilent " + at + ",1").c_str());
}
bool startCommand(int, char**) {
    std::lock_guard<std::mutex> lock(settingsMutex);
    const duint ip = DbgValFromString("cip");
    const bool oneShot = (ownsTls && ip == pendingTls) || (ownsEntry && ip == pendingEntry);
    const bool ok = startAtEntry();
    if (ok && oneShot) {
        autoResumeAddress = ip; autoResumeThread = DbgGetThreadId();
    }
    DbgValSetScalar("$breakpointcondition", !ok || oneShot ? 1 : 0);
    return ok;
}
bool resumeCommand(int, char**) {
    bool resume = false;
    {
        std::lock_guard<std::mutex> lock(settingsMutex);
        resume = autoResumeAddress && !entryInstallFailed && settings.enabled &&
            targetGate.permits(profiles[settings.selected].id) && crcSession.active() &&
            DbgIsDebugging() && !DbgIsRunning() && DbgGetThreadId() == autoResumeThread &&
            DbgValFromString("cip") == autoResumeAddress;
        autoResumeAddress = 0; autoResumeThread = 0;
    }
    return !resume || DbgCmdExecDirect("run");
}
bool hitCommand(int, char**) {
    std::lock_guard<std::mutex> lock(settingsMutex);
    return crcSession.hit();
}
bool runtimeCommand(int, char**) {
    std::lock_guard<std::mutex> lock(settingsMutex);
    const bool handled = runtime3120.hit();
    // Hardware breakpoints with a command still enter x64dbg's pause path.
    // Queue the continuation after the command callback so the observation
    // remains transparent to the debuggee while registers/OBJECT_ATTRIBUTES
    // are still editable here.
    if (handled && DbgIsDebugging() && !DbgIsRunning())
        DbgCmdExec("run");
    return handled;
}
}

KOZ_EXPORT bool pluginit(PLUG_INITSTRUCT* info)
{
    info->sdkVersion = PLUG_SDKVERSION;
    info->pluginVersion = 8;
    strcpy_s(info->pluginName, KOZCRC_PLUGIN_NAME);
    pluginHandle = info->pluginHandle;
    wchar_t path[MAX_PATH]{};
    const DWORD length = GetModuleFileNameW(instance, path, MAX_PATH);
    if (!length || length >= MAX_PATH)
        return false;
    iniPath = path;
    iniPath += L".ini";
    kozcrc::sessionLogPath = std::wstring(path) + L".log";
    readSettings();
    INITCOMMONCONTROLSEX common{sizeof(common), ICC_WIN95_CLASSES};
    if (!InitCommonControlsEx(&common))
        return false;
    struct Command { const char* name; CBPLUGINCOMMAND callback; bool debugOnly; };
    const Command commands[] = {
        {"kcrc_settings", settingsCommand, false}, {"kcrc_status", statusCommand, false},
        {"kcrc_hit", hitCommand, true}, {"kcrc_start", startCommand, true}, {"kcrc_resume", resumeCommand, true},
        {"kcrc_profile", profileCommand, false}, {"kcrc_runtime", runtimeCommand, true}
    };
    std::vector<const char*> registered;
    for (const auto& command : commands) {
        if (!_plugin_registercommand(pluginHandle, command.name, command.callback, command.debugOnly)) {
            for (const auto* name : registered) _plugin_unregistercommand(pluginHandle, name);
            return false;
        }
        registered.push_back(command.name);
    }
    kozcrc::log("[KozCRC] Loaded.");
    return true;
}

KOZ_EXPORT void plugsetup(PLUG_SETUPSTRUCT* setup)
{
    owner = setup->hwndDlg;
    const HRSRC resource = FindResourceW(instance, MAKEINTRESOURCEW(IDR_KOZCRC_MENU), RT_RCDATA);
    if (resource) {
        const HGLOBAL loaded = LoadResource(instance, resource);
        ICONDATA icon{};
        icon.data = loaded ? LockResource(loaded) : nullptr;
        icon.size = SizeofResource(instance, resource);
        if (icon.data && icon.size) _plugin_menuseticon(setup->hMenu, &icon);
    }
    for (size_t i = 0; i < profiles.size(); ++i)
        _plugin_menuaddentry(setup->hMenu, menuProfileFirst + static_cast<int>(i), profiles[i].label);
    _plugin_menuaddentry(setup->hMenu, menuDisabled, "Disabled");
    _plugin_menuaddseparator(setup->hMenu);
    _plugin_menuaddentry(setup->hMenu, menuSettings, "Settings...");
    _plugin_menuaddentry(setup->hMenu, menuAutoEnable, "Auto-enable on start");
    _plugin_menuaddentry(setup->hMenu, menuStatus, "Status");
    _plugin_menuaddentry(setup->hMenu, menuAbout, "About");
    menuReady = true;
    updateMenu();
}

KOZ_EXPORT void CBMENUENTRY(CBTYPE, PLUG_CB_MENUENTRY* event)
{
    queueGui(event->hEntry);
}

KOZ_EXPORT void CBINITDEBUG(CBTYPE, PLUG_CB_INITDEBUG*)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    crcSession.ended();
    runtime3120.reset();
    pendingCandidates.clear(); pendingEntry = 0; ownsEntry = false; entryInstallFailed = false;
    autoResumeAddress = 0; autoResumeThread = 0;
    pendingTls = 0; ownsTls = false;
    pendingTlsReturn = 0; ownsTlsReturn = false; tlsReturnStack = 0; tlsThread = 0; tlsReturned = 0; tlsCallbacks.clear();
    delayedAutomaticBreakpoints.clear();
    targetGate.reset();
    crcLayout = {};
    fixtureImage.clear();
    fixtureBase = 0;
    if (settings.enabled && settings.autoEnable) {
        kozcrc::logf("[KozCRC] %s selected. Waiting for target.\n", profiles[settings.selected].label);
    }
}

KOZ_EXPORT void CBCREATEPROCESS(CBTYPE, PLUG_CB_CREATEPROCESS* event)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    const HANDLE file = event && event->CreateProcessInfo ? event->CreateProcessInfo->hFile : nullptr;
    if (settings.enabled && settings.autoEnable && isRuntime3120(profiles[settings.selected].id) && file &&
        !runtime3120.prepareDiskSourceFromHandle(file))
        kozcrc::log("[KozCRC] 3.12.0 source handle could not be normalized before image mapping.\n");
    targetGate.verify(file);
    crcLayout = {};
    fixtureImage.clear();
    fixtureBase = event && event->CreateProcessInfo ? reinterpret_cast<duint>(event->CreateProcessInfo->lpBaseOfImage) : 0;
    kozcrc::logf("[KozCRC] Target verification: %s.\n", targetGate.reason());
    if (settings.enabled && settings.autoEnable) {
        if (!targetGate.permits(profiles[settings.selected].id))
            kozcrc::log("[KozCRC] No CRC handler installed: target file not loaded.");
        else if (!kozcrc::crcBackendAvailable(profiles[settings.selected].id))
            kozcrc::log("[KozCRC] This version's CRC backend is not implemented. No handler installed.");
        else {
            kozcrc::Bytes raw;
            if (!targetGate.readAuthorizedFile(raw)) {
                kozcrc::log("[KozCRC] Cannot read the verified file; no handler installed.");
                return;
            }
            if (isRuntime3120(profiles[settings.selected].id)) {
                size_t checksumOffset = 0;
                if (!kozcrc::mapFixturePe(raw, fixtureImage, checksumOffset)) {
                    crcLayout = {};
                    kozcrc::log("[KozCRC] PE image mapping failed; no runtime handler installed.");
                    return;
                }
                crcLayout = {};
                crcLayout.runtimeOnly = true;
                kozcrc::log("[KozCRC] VMProtect 3.12.0 runtime profile selected; serialized CRC tables deferred until execution.");
                // Try the earliest mapped-image arm as well.  Some 3.12
                // builds perform their disk check before the normal system
                // breakpoint callback; later callbacks retry if the image is
                // not readable yet.
                std::wstring earlyPath;
                targetGate.dosPath(earlyPath);
                if (fixtureBase && runtime3120.prepareStartupImage(fixtureBase, fixtureImage, earlyPath) &&
                    runtime3120.arm(fixtureBase, fixtureImage.size()))
                    kozcrc::log("[KozCRC] 3.12.0 create-process runtime checkpoints armed at the earliest mapped-image point.");
                return;
            }
            const bool ownedDisk = kozcrc::diskBackendAvailable(profiles[settings.selected].id);
            crcLayout = kozcrc::discoverFixtureLayout(raw, ownedDisk, nullptr, ownedDisk);
            if (!crcLayout.error.empty()) {
                kozcrc::logf("[KozCRC] CRC layout rejected: %s. No handler installed.\n", crcLayout.error.c_str());
                return;
            }
            size_t checksumOffset = 0;
            if (!kozcrc::mapFixturePe(raw, fixtureImage, checksumOffset)) {
                crcLayout = {};
                kozcrc::log("[KozCRC] PE image mapping failed; no handler installed.");
                return;
            }
            kozcrc::log(crcLayout.awaitingImage ?
                "[KozCRC] Loader/disk tables validated; image CRC table deferred until unpacking." :
                "[KozCRC] CRC range tables identified dynamically; waiting for system breakpoint.");
            if (ownedDisk)
                kozcrc::log("[KozCRC] Disk CRC enabled for this profile.");
            for (const auto& table : crcLayout.tables)
                kozcrc::logf("[KozCRC] %s ranges: %zu records at RVA %zX.\n",
                    table.disk ? "Disk" : "Image", table.records.size(), table.rva);
        }
    }
}

// The image-load callback occurs earlier than the system-breakpoint/entry
// sequence and is the first point where the packed image is mapped and its
// direct-syscall stubs are readable.  Arm the 3.12 runtime here as well so an
// integrity check performed during loader initialization cannot race the
// later system-breakpoint checkpoint.
KOZ_EXPORT void CBLOADDLL(CBTYPE, PLUG_CB_LOADDLL* event)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    if (!event || !event->LoadDll || !settings.enabled || !settings.autoEnable ||
        !isRuntime3120(profiles[settings.selected].id) || !crcLayout.runtimeOnly ||
        !targetGate.permits(profiles[settings.selected].id) || !fixtureBase || fixtureImage.empty())
        return;
    const duint loadedBase = reinterpret_cast<duint>(event->LoadDll->lpBaseOfDll);
    if (loadedBase != fixtureBase || runtime3120.active()) return;
    std::wstring targetPath;
    targetGate.dosPath(targetPath);
    if (!runtime3120.prepareStartupImage(fixtureBase, fixtureImage, targetPath))
        kozcrc::log("[KozCRC] 3.12.0 image-load repair was not applied; continuing with observation only.");
    if (!runtime3120.arm(fixtureBase, fixtureImage.size()))
        kozcrc::log("[KozCRC] 3.12.0 image-load runtime checkpoints could not be installed.");
    else
        kozcrc::log("[KozCRC] 3.12.0 image-load runtime checkpoints armed before system breakpoint.");
}

KOZ_EXPORT void CBSYSTEMBREAKPOINT(CBTYPE, PLUG_CB_SYSTEMBREAKPOINT*)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    if (!settings.enabled || !settings.autoEnable || !targetGate.permits(profiles[settings.selected].id) ||
        (!crcLayout.runtimeOnly && crcLayout.tables.empty()) || fixtureImage.empty() || !fixtureBase) return;
    // Remove orphaned private checkpoints saved by an interrupted older build.
    // A name alone is insufficient: the private command must match as well.
    BPMAP stale{};
    DbgGetBpList(bp_normal, &stale);
    std::vector<duint> staleAddresses;
    for (int i = 0; i < stale.count; ++i) {
        const auto& bp = stale.bp[i];
        const std::string name(bp.name);
        if (std::string(bp.commandText) == "kcrc_start" &&
            (name == "KCRC_START" || name == "KCRC_TLS" || name == "KCRC_TLS_RETURN"))
            staleAddresses.push_back(bp.addr);
    }
    if (stale.bp) BridgeFree(stale.bp);
    for (const duint address : staleAddresses) {
        char command[64]{};
        sprintf_s(command, "bc %llX", static_cast<unsigned long long>(address));
        if (!DbgCmdExecDirect(command)) {
            kozcrc::log("[KozCRC] Could not remove a stale private checkpoint; no handler installed.");
            return;
        }
    }
    if (crcLayout.runtimeOnly) {
        pendingCandidates.clear();
        std::wstring targetPath;
        targetGate.dosPath(targetPath);
        if (!runtime3120.prepareStartupImage(fixtureBase, fixtureImage, targetPath))
            kozcrc::log("[KozCRC] 3.12.0 startup image normalization was not applied; continuing with observation only.");
        if (!runtime3120.arm(fixtureBase, fixtureImage.size()))
            kozcrc::log("[KozCRC] 3.12.0 early runtime checkpoints could not be installed; entry will retry.");
    } else {
        pendingCandidates = kozcrc::discoverNativeCandidates(fixtureImage, fixtureBase);
    }
    if (!crcLayout.runtimeOnly && pendingCandidates.empty()) {
        pendingCandidates.clear();
        kozcrc::log("[KozCRC] Native CRC discovery found no validated candidates; no handler installed.");
        return;
    }
    const auto file = kozcrc::readFileStartupLayout(fixtureImage);
    const auto live = kozcrc::readStartupLayout(fixtureImage, fixtureBase,
        [&](size_t rva, void* out, size_t bytes) {
            return DbgMemRead(fixtureBase + static_cast<duint>(rva), out, static_cast<duint>(bytes));
        });
    if (!file.error.empty() || !live.error.empty() || file.callbacks != live.callbacks) {
        const auto reason = !file.error.empty() ? file.error : !live.error.empty() ? live.error : "live TLS callback list differs from the verified file";
        kozcrc::logf("[KozCRC] Startup layout rejected: %s. No handler installed.\n", reason.c_str());
        pendingCandidates.clear(); return;
    }
    pendingEntry = fixtureBase + live.entryRva;
    tlsCallbacks = live.callbacks;
    if (!live.callbacks.empty()) pendingTls = fixtureBase + live.callbacks.front();
    if (pendingTls) {
        // Only untouched debugger-generated single-shots are scheduled. Their
        // definitions remain intact, and each is enabled before its own call.
        // Custom/user breakpoints are never deferred.
        bool deferred = deferAutomaticBreakpoint(pendingEntry, "entry breakpoint");
        for (size_t i = 1; deferred && i < tlsCallbacks.size(); ++i) {
            const duint address = fixtureBase + tlsCallbacks[i];
            if (address == pendingTls) continue;
            const auto name = "TLS Callback " + std::to_string(i + 1);
            deferred = deferAutomaticBreakpoint(address, name.c_str());
        }
        if (!deferred) {
            removeEntryCheckpoint();
            kozcrc::log("[KozCRC] Could not schedule automatic TLS/entry breakpoints; no handler installed.");
            return;
        }
        if (!delayedAutomaticBreakpoints.empty())
            kozcrc::logf("[KozCRC] %zu automatic TLS/entry breakpoints deferred until their callback or entry is due; definitions preserved.\n",
                delayedAutomaticBreakpoints.size());
    }
    const bool checkpoint = pendingTls ? addCheckpoint(pendingTls, "KCRC_TLS", ownsTls) :
        addCheckpoint(pendingEntry, "KCRC_START", ownsEntry);
    if (!checkpoint) {
        removeEntryCheckpoint();
        kozcrc::log("[KozCRC] Startup checkpoint installation failed; no handler installed.");
        return;
    }
    if (pendingTls)
        kozcrc::logf("[KozCRC] %zu TLS callbacks validated. Observation starts at the first callback and is refreshed at PE entry.\n", live.callbacks.size());
    else kozcrc::log(live.hasTls ?
        "[KozCRC] TLS data without callbacks accepted. Observation starts at PE entry." :
        "[KozCRC] Discovery ready. Hardware observation starts at PE entry after the loader's initial context restore.");
}

KOZ_EXPORT void CBBREAKPOINT(CBTYPE, PLUG_CB_BREAKPOINT* event)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    if (event && event->breakpoint && event->breakpoint->type == bp_memory && runtime3120.active()) {
        runtime3120.observeMemoryPage(event->breakpoint->addr);
        runtime3120.hit();
        if (DbgIsDebugging() && !DbgIsRunning()) DbgCmdExec("run");
        return;
    }
    if (event && event->breakpoint && event->breakpoint->type == bp_normal &&
        ((!ownsEntry && pendingEntry && event->breakpoint->addr == pendingEntry) ||
         (!ownsTls && pendingTls && event->breakpoint->addr == pendingTls) ||
         (!ownsTlsReturn && pendingTlsReturn && event->breakpoint->addr == pendingTlsReturn)))
        startAtEntry();
}

KOZ_EXPORT void CBPAUSEDEBUG(CBTYPE, PLUG_CB_PAUSEDEBUG*)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    if (autoResumeAddress && DbgGetThreadId() == autoResumeThread &&
        DbgValFromString("cip") == autoResumeAddress && !DbgCmdExec("kcrc_resume")) {
        autoResumeAddress = 0; autoResumeThread = 0;
        kozcrc::log("[KozCRC] Could not queue startup continuation; debugger remains paused.");
    }
}

KOZ_EXPORT void CBSTOPPINGDEBUG(CBTYPE, PLUG_CB_STOPPINGDEBUG*)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    removeEntryCheckpoint();
    runtime3120.disarm();
    if (!crcSession.disarm()) kozcrc::log("[KozCRC] Some owned breakpoints could not be removed before session stop.");
}

KOZ_EXPORT void CBEXITPROCESS(CBTYPE, PLUG_CB_EXITPROCESS* event)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    if (crcSession.awaitingImage())
        kozcrc::log("[KozCRC] Memory CRC setup did not complete before process exit: packed image table unavailable.");
    // STOPDEBUG follows DbClose in x64dbg. Remove transient entries now so
    // a normal process exit cannot save them into the next debug session.
    removeEntryCheckpoint();
    runtime3120.disarm();
    if (!crcSession.disarm())
        kozcrc::log("[KozCRC] Exit cleanup did not complete; inspect owned breakpoint entries before restarting.");
    if (event && event->ExitProcess && targetGate.permits(profiles[settings.selected].id))
        kozcrc::logf("[KozCRC] Own fixture exit code: %lu.\n", event->ExitProcess->dwExitCode);
}

KOZ_EXPORT void CBSTOPDEBUG(CBTYPE, PLUG_CB_STOPDEBUG*)
{
    std::lock_guard<std::mutex> lock(settingsMutex);
    removeEntryCheckpoint();
    runtime3120.disarm();
    crcSession.disarm();
    kozcrc::logf("[KozCRC] Session CRC totals: verified=%zu corrected=%zu unrelated=%zu | disk verified=%zu corrected=%zu.\n",
        crcSession.verified(), crcSession.corrected(), crcSession.unrelated(), crcSession.diskVerified(), crcSession.diskCorrected());
    crcSession.ended();
    targetGate.reset();
    crcLayout = {};
    fixtureImage.clear();
    fixtureBase = 0;
    if (settings.enabled)
        kozcrc::log("[KozCRC] Session ended.");
}

KOZ_EXPORT bool plugstop()
{
    if (settingsWindow.load() || pendingGuiCalls.load())
        return false;
    if ((crcSession.active() || runtime3120.active()) && DbgIsRunning()) return false;
    if (!removeEntryCheckpoint()) return false;
    if (!runtime3120.disarm()) return false;
    if (!crcSession.disarm()) return false;
    _plugin_unregistercommand(pluginHandle, "kcrc_settings");
    _plugin_unregistercommand(pluginHandle, "kcrc_profile");
    _plugin_unregistercommand(pluginHandle, "kcrc_status");
    _plugin_unregistercommand(pluginHandle, "kcrc_hit");
    _plugin_unregistercommand(pluginHandle, "kcrc_start");
    _plugin_unregistercommand(pluginHandle, "kcrc_resume");
    _plugin_unregistercommand(pluginHandle, "kcrc_runtime");
    targetGate.reset();
    menuReady = false;
    return true;
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        instance = module;
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}
