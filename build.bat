@echo off
setlocal enabledelayedexpansion

call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
    echo [fyb] error: Visual Studio 2022 x64 toolchain not found.
    exit /b 1
)

set "CONFIG=%~1"
if "%CONFIG%"=="" set "CONFIG=Release"

set "OUT_DIR=build\%CONFIG%"
set "LIB_OBJ=build\obj\%CONFIG%\lib"
set "BIN_OBJ=build\obj\%CONFIG%\bin"

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if not exist "%LIB_OBJ%" mkdir "%LIB_OBJ%"
if not exist "%BIN_OBJ%" mkdir "%BIN_OBJ%"

if /I "%CONFIG%"=="Debug" (
    set "CXXFLAGS=/nologo /std:c++17 /EHsc /W4 /Od /Zi /MTd /D_DEBUG /Iinclude /Fd%LIB_OBJ%\vc140.pdb"
    set "LDFLAGS=/nologo /DEBUG"
) else (
    set "CXXFLAGS=/nologo /std:c++17 /EHsc /W4 /O2 /MT /DNDEBUG /Iinclude"
    set "LDFLAGS=/nologo /OPT:REF /OPT:ICF"
)

echo [Fyb-obfuscation ^| BOZO] Compiling (%CONFIG%)...

cl.exe %CXXFLAGS% /c ^
    src\core\mem_guard.cpp ^
    src\core\anti_debug.cpp ^
    src\core\peb_import.cpp ^
    src\crypto\stream_cipher.cpp ^
    src\crypto\key_ratchet.cpp ^
    src\crypto\entropy_shaper.cpp ^
    src\vault\secret_store.cpp ^
    src\vault\asset_pack.cpp ^
    src\pe\pe_hardener.cpp ^
    /Fo"%LIB_OBJ%\\"
if errorlevel 1 exit /b 1

lib.exe /nologo /OUT:"%OUT_DIR%\fyb.lib" "%LIB_OBJ%\*.obj"
if errorlevel 1 exit /b 1

cl.exe %CXXFLAGS% src\cli\main.cpp /Fo"%BIN_OBJ%\cli_main.obj" /Fe"%OUT_DIR%\fyb.exe" /link %LDFLAGS% "%OUT_DIR%\fyb.lib"
if errorlevel 1 exit /b 1

cl.exe %CXXFLAGS% examples\sdk_demo.cpp /Fo"%BIN_OBJ%\sdk_demo.obj" /Fe"%OUT_DIR%\sdk_demo.exe" /link %LDFLAGS% "%OUT_DIR%\fyb.lib"
if errorlevel 1 exit /b 1

cl.exe %CXXFLAGS% examples\license_guard_demo.cpp /Fo"%BIN_OBJ%\license_guard_demo.obj" /Fe"%OUT_DIR%\license_guard_demo.exe" /link %LDFLAGS% "%OUT_DIR%\fyb.lib"
if errorlevel 1 exit /b 1

if /I "%CONFIG%"=="Release" (
    copy /Y "%OUT_DIR%\fyb.lib" "fyb.lib" >nul
    copy /Y "%OUT_DIR%\fyb.exe" "fyb.exe" >nul
)

echo [Fyb-obfuscation ^| BOZO] Output ready in %OUT_DIR%
exit /b 0
