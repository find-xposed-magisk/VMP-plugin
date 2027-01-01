#pragma once
#include <array>
#include <cwchar>

namespace kozcrc {
inline bool crcBackendAvailable(const wchar_t* profile) {
#ifdef _WIN64
    constexpr std::array<const wchar_t*, 9> implemented{{L"331", L"340", L"350", L"360", L"380", L"394", L"3101", L"3104", L"3120"}};
#else
    constexpr std::array<const wchar_t*, 7> implemented{{L"331", L"340", L"350", L"360", L"380", L"394", L"3101"}};
#endif
    if (profile) for (const auto* id : implemented) if (std::wcscmp(profile, id) == 0) return true;
    return false;
}
}
