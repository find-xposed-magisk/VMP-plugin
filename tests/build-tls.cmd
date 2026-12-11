@echo off
setlocal
set "tlsArch=%~1"
if /I "%tlsArch%"=="x64" (
    set "tlsSymbol=_tls_used"
    if /I not "%VSCMD_ARG_TGT_ARCH%"=="x64" (echo Use an x64 Native Tools Command Prompt. & exit /b 2)
) else if /I "%tlsArch%"=="x32" (
    set "tlsSymbol=__tls_used"
    if /I not "%VSCMD_ARG_TGT_ARCH%"=="x86" (echo Use an x86 Native Tools Command Prompt. & exit /b 2)
) else (exit /b 2)
if not exist "%~dp0..\build\tls\%tlsArch%" mkdir "%~dp0..\build\tls\%tlsArch%"
pushd "%~dp0..\build\tls\%tlsArch%" || exit /b 1
cl /nologo /O2 /MT /EHsc /std:c++17 /W4 /WX /DNOMINMAX "%~dp0startup_layout_test.cpp" /Fe:startup_layout_test.exe
if errorlevel 1 (popd & exit /b 1)
cl /nologo /O2 /GS- /W4 /WX "%~dp0TlsStartupFixture.cpp" /Fe:TlsDataOnly.exe /link /NODEFAULTLIB /ENTRY:fixtureEntry /SUBSYSTEM:CONSOLE /INCLUDE:%tlsSymbol% /DYNAMICBASE /NXCOMPAT kernel32.lib
if errorlevel 1 (popd & exit /b 1)
cl /nologo /O2 /GS- /W4 /WX /DTLS_CALLBACKS "%~dp0TlsStartupFixture.cpp" /Fe:TlsCallbacks.exe /link /NODEFAULTLIB /ENTRY:fixtureEntry /SUBSYSTEM:CONSOLE /INCLUDE:%tlsSymbol% /DYNAMICBASE /NXCOMPAT kernel32.lib
if errorlevel 1 (popd & exit /b 1)
startup_layout_test.exe TlsDataOnly.exe TlsCallbacks.exe
set "tlsResult=%errorlevel%"
popd
exit /b %tlsResult%
