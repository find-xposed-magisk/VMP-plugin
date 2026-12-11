@echo off
setlocal
if "%~1"=="" (echo Pass the path to the x64dbg pluginsdk folder. & exit /b 1)
if /I not "%VSCMD_ARG_TGT_ARCH%"=="x86" (echo Run vcvars32.bat or vcvarsamd64_x86.bat first. & exit /b 1)
if not exist "%~dp0build\x32" mkdir "%~dp0build\x32"
pushd "%~dp0build\x32" || exit /b 1
rc /nologo /i "%~dp0src" /DKOZCRC_X32 /fo dialog.res "%~dp0src\dialog.rc"
if errorlevel 1 (popd & exit /b 1)
cl /nologo /LD /O2 /MT /EHsc /std:c++17 /W4 /WX /DUNICODE /D_UNICODE /DNOMINMAX /DKOZCRC_X32 /external:I"%~f1" /external:W0 "%~dp0src\KozCRC.cpp" dialog.res /link /MACHINE:X86 /OUT:KozCRC.dp32 /LIBPATH:"%~f1" x32dbg.lib x32bridge.lib user32.lib comctl32.lib shell32.lib
set "buildResult=%errorlevel%"
popd
exit /b %buildResult%
