@echo off
setlocal
set "packedArch=%~1"
if "%~4"=="" (
    echo Usage: tests\build-packed.cmd x64^|x32 "original.exe" "modified.exe" "runtime-image.bin"
    exit /b 2
)
if /I "%packedArch%"=="x64" (
    if /I not "%VSCMD_ARG_TGT_ARCH%"=="x64" (echo Use an x64 Native Tools Command Prompt. & exit /b 2)
) else if /I "%packedArch%"=="x32" (
    if /I not "%VSCMD_ARG_TGT_ARCH%"=="x86" (echo Use an x86 Native Tools Command Prompt. & exit /b 2)
) else (exit /b 2)
set "packedOriginal=%~f2"
set "packedModified=%~f3"
set "packedRuntime=%~f4"
if not exist "%~dp0..\build\tests\%packedArch%" mkdir "%~dp0..\build\tests\%packedArch%"
pushd "%~dp0..\build\tests\%packedArch%" || exit /b 1
cl /nologo /O2 /MT /EHsc /std:c++17 /W4 /WX /DNOMINMAX "%~dp0packed_layout_test.cpp" /Fe:packed_layout_test.exe
if errorlevel 1 (popd & exit /b 1)
packed_layout_test.exe "%packedOriginal%" "%packedModified%" "%packedRuntime%"
set "packedResult=%errorlevel%"
popd
exit /b %packedResult%
