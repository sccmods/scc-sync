@echo off
rem Offline test of Conviction.Sync's settings logic: builds sync_test.exe, makes a host and a guest
rem folder from the built mods (out\scripts\*.asi) and the repo's INIs, and runs it. Run build.bat first.
setlocal
for %%I in ("%~dp0..\..\..") do set "ROOT=%%~fI"
if not exist "%ROOT%\out\scripts\*.asi" (
    echo Run build.bat first. 1>&2
    exit /b 2
)
call "%ROOT%\common\msvc.bat"
if errorlevel 1 exit /b 1
set "OBJ=%ROOT%\out\obj\Sync-tests"
if exist "%OBJ%\host" rmdir /s /q "%OBJ%\host"
if exist "%OBJ%\guest" rmdir /s /q "%OBJ%\guest"
mkdir "%OBJ%\host" "%OBJ%\guest" 2>nul
for %%D in (host guest) do (
    copy /y "%ROOT%\out\scripts\*.asi" "%OBJ%\%%D\" >nul
    for /d %%M in ("%ROOT%\mods\*") do copy /y "%%M\*.ini" "%OBJ%\%%D\" >nul 2>nul
)
cl /nologo /std:c++17 /O1 /MT /W3 /EHsc /wd4996 /I "%ROOT%\common" "%~dp0sync_test.cpp" /Fo"%OBJ%\\" /Fe"%OBJ%\sync_test.exe" ^
   /link ws2_32.lib bcrypt.lib user32.lib
if errorlevel 1 exit /b 1
"%OBJ%\sync_test.exe" "%OBJ%\host" "%OBJ%\guest"
