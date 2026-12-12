@echo off
setlocal
set "diskArch=%~1"
if "%~4"=="" (
    echo Usage: tests\build-disk.cmd x64^|x32 "pluginsdk" "protected-root" "crc-error-root"
    exit /b 2
)
if /I "%diskArch%"=="x64" (
    if /I not "%VSCMD_ARG_TGT_ARCH%"=="x64" (echo Use an x64 Native Tools Command Prompt. & exit /b 2)
) else if /I "%diskArch%"=="x32" (
    if /I not "%VSCMD_ARG_TGT_ARCH%"=="x86" (echo Use an x86 Native Tools Command Prompt. & exit /b 2)
) else (exit /b 2)
set "diskSdk=%~f2"
set "diskOriginals=%~f3"
set "diskNegatives=%~f4"
if not exist "%~dp0..\build\tests\%diskArch%" mkdir "%~dp0..\build\tests\%diskArch%"
pushd "%~dp0..\build\tests\%diskArch%" || exit /b 1
cl /nologo /O2 /MT /EHsc /std:c++17 /W4 /WX /DUNICODE /D_UNICODE /DNOMINMAX "%~dp0disk_layout_test.cpp" /Fe:disk_layout_test.exe
if errorlevel 1 (popd & exit /b 1)
disk_layout_test.exe "%diskOriginals%" "%diskNegatives%"
if errorlevel 1 (popd & exit /b 1)
cl /nologo /O2 /MT /EHsc /std:c++17 /W4 /WX /DNOMINMAX /external:I"%diskSdk%" /external:W0 "%~dp0native_crc_helpers_test.cpp" /Fe:native_crc_helpers_test.exe
if errorlevel 1 (popd & exit /b 1)
native_crc_helpers_test.exe
set "diskResult=%errorlevel%"
popd
exit /b %diskResult%
