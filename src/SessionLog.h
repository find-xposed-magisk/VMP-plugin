#pragma once
#include "_plugins.h"
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
namespace kozcrc {
inline std::wstring sessionLogPath;
inline std::mutex sessionLogMutex;
inline void log(const char* text) {
    _plugin_logputs(text);
    std::lock_guard<std::mutex> lock(sessionLogMutex);
    if (sessionLogPath.empty()) return;
    FILE* file = nullptr;
    if (_wfopen_s(&file, sessionLogPath.c_str(), L"ab") || !file) return;
    std::fputs(text, file);
    std::fputc('\n', file);
    std::fclose(file);
}
inline void logf(const char* format, ...) {
    char text[4096]{};
    va_list arguments;
    va_start(arguments, format);
    vsnprintf_s(text, sizeof(text), _TRUNCATE, format, arguments);
    va_end(arguments);
    const size_t length = std::strlen(text);
    if (length && text[length - 1] == '\n') text[length - 1] = 0;
    log(text);
}
}
