@echo off
setlocal enabledelayedexpansion

where cl >nul 2>&1
if errorlevel 1 (
    set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    if not exist "!VCVARS!" set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    if not exist "!VCVARS!" set "VCVARS=%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    if exist "!VCVARS!" (
        call "!VCVARS!" >nul
    ) else (
        echo [ERROR] MSVC cl.exe not found. Run from a Visual Studio Developer Command Prompt.
        exit /b 1
    )
)

set SRCS=src\opt_util.c src\opt_platform.c src\opt_diag.c src\opt_modules.c src\opt_tui.c src\opt_server.c src\opt_main.c

echo [BUILD] Compiling native Windows binary (optimizer-uni.exe)...
cl /nologo /O2 /W3 /Fe:optimizer-uni.exe %SRCS% ws2_32.lib advapi32.lib psapi.lib user32.lib
if errorlevel 1 exit /b 1

echo [BUILD] Compiling bare ISO C99 binary (optimizer-uni-bare.exe)...
cl /nologo /O2 /W3 /DOPT_BARE_C99 /Fe:optimizer-uni-bare.exe %SRCS%
if errorlevel 1 exit /b 1

del /q *.obj >nul 2>&1
echo [OK] Built optimizer-uni.exe and optimizer-uni-bare.exe
endlocal
