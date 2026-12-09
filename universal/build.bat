@echo off
setlocal
set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"

if exist "%VCVARS%" call "%VCVARS%" >nul

echo [1/2] Building native Windows optimizer-uni.exe (O2 / W3)...
cl /nologo /O2 /W3 /Iinclude /Fe:optimizer-uni.exe src\opt_platform.c src\opt_diag.c src\opt_modules.c src\opt_tui.c src\opt_server.c src\main.c ws2_32.lib advapi32.lib
if errorlevel 1 exit /b 1

echo [2/2] Verifying strict bare ISO C99 fallback build (optimizer-uni-bare.exe)...
cl /nologo /O2 /W3 /DOPT_BARE_C99 /Iinclude /Fe:optimizer-uni-bare.exe src\opt_platform.c src\opt_diag.c src\opt_modules.c src\opt_tui.c src\opt_server.c src\main.c
if errorlevel 1 exit /b 1

del /q *.obj 2>nul
echo Build succeeded: optimizer-uni.exe and optimizer-uni-bare.exe
endlocal
