@echo off
setlocal
if "%~1"=="" (echo Pass the path to the x64dbg pluginsdk folder. & exit /b 1)
if not exist "%~dp0build" mkdir "%~dp0build"
pushd "%~dp0build" || exit /b 1
rc /nologo /i "%~dp0src" /fo dialog.res "%~dp0src\dialog.rc"
if errorlevel 1 (popd & exit /b 1)
cl /nologo /LD /O2 /MT /EHsc /std:c++17 /W4 /WX /DUNICODE /D_UNICODE /DNOMINMAX /I"%~f1" "%~dp0src\KozCRC.cpp" dialog.res /link /OUT:KozCRC.dp64 /LIBPATH:"%~f1" x64dbg.lib x64bridge.lib user32.lib comctl32.lib shell32.lib psapi.lib
set "buildResult=%errorlevel%"
popd
exit /b %buildResult%
