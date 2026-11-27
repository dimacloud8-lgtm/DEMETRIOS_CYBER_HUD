@echo off
setlocal
echo ============================================================
echo  DEMETRIOS CYBER-HUD - PORTABLE BUILDER (WINDOWS 7 - 11)
echo ============================================================

if not exist build mkdir build

where g++ >nul 2>nul
if %errorlevel%==0 (
    echo [INFO] Found MinGW g++. Compiling static standalone EXE...
    g++ -O2 -std=c++17 -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 -DNOMINMAX -DUNICODE -D_UNICODE ^
        src\cyber_hud.cpp -o build\DemetriosCyberHUD.exe ^
        -static -static-libgcc -static-libstdc++ -mwindows -municode ^
        -luser32 -lgdi32 -lpsapi -liphlpapi -lws2_32
    if %errorlevel%==0 (
        echo [SUCCESS] Built: build\DemetriosCyberHUD.exe
        goto :end
    )
)

where cl >nul 2>nul
if %errorlevel%==0 (
    echo [INFO] Found MSVC cl.exe. Compiling static standalone EXE...
    cl /nologo /O2 /MT /EHsc /D_WIN32_WINNT=0x0601 /DWINVER=0x0601 /DNOMINMAX /DUNICODE /D_UNICODE ^
        src\cyber_hud.cpp /Fe:build\DemetriosCyberHUD.exe /Fo:build\ ^
        user32.lib gdi32.lib psapi.lib iphlpapi.lib ws2_32.lib /link /SUBSYSTEM:WINDOWS
    if %errorlevel%==0 (
        echo [SUCCESS] Built: build\DemetriosCyberHUD.exe
        goto :end
    )
)

echo [ERROR] Neither MinGW (g++) nor MSVC (cl.exe) was found in PATH.
echo Please run from "x64 Native Tools Command Prompt for VS" or install MinGW-w64.

:end
pause
