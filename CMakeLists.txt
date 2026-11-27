cmake_minimum_required(VERSION 3.10)
project(DemetriosCyberHUD CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_definitions(-D_WIN32_WINNT=0x0601 -DWINVER=0x0601 -DNOMINMAX -DUNICODE -D_UNICODE)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    add_compile_options(/MT /O2 /W3)
else()
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static -static-libgcc -static-libstdc++ -mwindows -municode")
endif()

add_executable(DemetriosCyberHUD WIN32 src/cyber_hud.cpp)
target_link_libraries(DemetriosCyberHUD user32 gdi32 psapi iphlpapi ws2_32)
