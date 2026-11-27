#define _WIN32_WINNT 0x0601
#define WINVER 0x0601
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <vector>
#include <string>
#include <algorithm>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

// ============================================================================
// DEMETRIOS // CYBER-HUD SYSTEM TELEMETRY & CODE MATRIX (Win7 - Win11)
// Zero external dependencies. Pure Win32 + GDI Double-Buffered Engine.
// ============================================================================

struct ProcessInfo {
    DWORD pid;
    std::wstring name;
    SIZE_T workingSetKB;
    DWORD threads;
};

struct SystemTelemetry {
    double cpuUsage;
    DWORD memLoadPercent;
    ULONGLONG totalPhysMB;
    ULONGLONG availPhysMB;
    ULONGLONG uptimeSec;
    DWORD processCount;
    DWORD threadCount;
    double netRxKBps;
    double netTxKBps;
    std::vector<double> cpuHistory;
    std::vector<double> ramHistory;
    std::vector<double> netHistory;
    std::vector<ProcessInfo> topProcesses;
    std::vector<std::wstring> eventLogs;
};

static SystemTelemetry g_tel;
static ULONGLONG g_prevIdle = 0, g_prevKernel = 0, g_prevUser = 0;
static ULONGLONG g_prevRxBytes = 0, g_prevTxBytes = 0;
static DWORD g_lastNetTick = 0;
static float g_holoAngle = 0.0f;
static int g_codeScroll = 0;
static int g_hexOffset = 0;
static bool g_fullscreen = false;
static bool g_paused = false;
static WINDOWPLACEMENT g_wpPrev = { sizeof(g_wpPrev) };
static std::wstring g_logFilePath;

static HFONT g_fontTitle = NULL;
static HFONT g_fontMono = NULL;
static HFONT g_fontSmall = NULL;

static const char* g_codeLines[] = {
    "#include <ntddk.h>",
    "#include <intrin.h>",
    "// [SYS_CORE] Initializing hardware telemetry ring buffer...",
    "typedef struct _KERNEL_TELEMETRY_FRAME {",
    "    ULONG64 TimestampTSC;",
    "    ULONG   ActiveCores;",
    "    DOUBLE  LoadAverage[4];",
    "    PVOID   PageDirectoryBase;",
    "} KERNEL_TELEMETRY_FRAME, *PKERNEL_TELEMETRY_FRAME;",
    "",
    "NTSTATUS ProbeHardwareCounters(PKERNEL_TELEMETRY_FRAME Frame) {",
    "    if (!Frame) return STATUS_INVALID_PARAMETER;",
    "    Frame->TimestampTSC = __rdtsc();",
    "    ULONG64 cr3 = __readcr3();",
    "    Frame->PageDirectoryBase = (PVOID)(cr3 & ~0xFFFULL);",
    "    KeMemoryBarrier();",
    "    for (ULONG i = 0; i < Frame->ActiveCores; ++i) {",
    "        KAFFINITY mask = (1ULL << i);",
    "        KeSetSystemAffinityThread(mask);",
    "        ULONG64 msr = __readmsr(0x19C); // IA32_THERM_STATUS",
    "        if ((msr & 0x80000000ULL) != 0) {",
    "            DbgPrint(\"[WARN] Core %lu thermal threshold reached\\n\", i);",
    "        }",
    "    }",
    "    return STATUS_SUCCESS;",
    "}",
    "",
    "// [NET_INSPECT] Scanning TCP/IPv4 routing table & sockets...",
    "VOID AuditNetworkInterfaces(MIB_IFTABLE* pIfTable) {",
    "    for (DWORD i = 0; i < pIfTable->dwNumEntries; i++) {",
    "        MIB_IFROW* row = &pIfTable->table[i];",
    "        if (row->dwOperStatus == IF_OPER_STATUS_OPERATIONAL) {",
    "            ULONG64 rx = row->dwInOctets;",
    "            ULONG64 tx = row->dwOutOctets;",
    "            ComputeThroughputDelta(row->dwIndex, rx, tx);",
    "        }",
    "    }",
    "}",
    "",
    "// [MEM_SCAN] Verifying Virtual Address Descriptors (VAD)...",
    "BOOL ValidateWorkingSetIntegrity(HANDLE hProcess) {",
    "    PROCESS_MEMORY_COUNTERS_EX pmc = { sizeof(pmc) };",
    "    if (GetProcessMemoryInfo(hProcess, (PPROCESS_MEMORY_COUNTERS)&pmc, sizeof(pmc))) {",
    "        SIZE_T privBytes = pmc.PrivateUsage;",
    "        if (privBytes > 0x40000000ULL) {",
    "            FlagHighMemoryFootprint(hProcess, privBytes);",
    "        }",
    "        return TRUE;",
    "    }",
    "    return FALSE;",
    "}"
};
static const int g_numCodeLines = sizeof(g_codeLines) / sizeof(g_codeLines[0]);

static ULONGLONG FileTimeToULL(const FILETIME& ft) {
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static void AppendLogLine(const wchar_t* msg) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t line[512];
    swprintf(line, 512, L"[%02u:%02u:%02u] %s", st.wHour, st.wMinute, st.wSecond, msg);

    g_tel.eventLogs.push_back(line);
    if (g_tel.eventLogs.size() > 80) {
        g_tel.eventLogs.erase(g_tel.eventLogs.begin());
    }

    if (!g_logFilePath.empty()) {
        FILE* fp = _wfopen(g_logFilePath.c_str(), L"a, ccs=UTF-8");
        if (fp) {
            fwprintf(fp, L"%s\n", line);
            fclose(fp);
        }
    }
}

static std::wstring SetupPortableStorage() {
    wchar_t exePath[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, exePath, MAX_PATH);
    std::wstring dir(exePath);
    size_t pos = dir.find_last_of(L"\\/");
    if (pos != std::wstring::npos) dir = dir.substr(0, pos);

    std::wstring portableFlag = dir + L"\\portable.dat";
    bool isPortable = (GetFileAttributesW(portableFlag.c_str()) != INVALID_FILE_ATTRIBUTES);
    std::wstring targetDir = isPortable ? (dir + L"\\data") : (dir + L"\\demetrios_data");
    CreateDirectoryW(targetDir.c_str(), NULL);
    return targetDir + L"\\demetrios.log";
}

static void UpdateCpuUsage() {
    FILETIME ftIdle, ftKernel, ftUser;
    if (GetSystemTimes(&ftIdle, &ftKernel, &ftUser)) {
        ULONGLONG idle = FileTimeToULL(ftIdle);
        ULONGLONG kernel = FileTimeToULL(ftKernel);
        ULONGLONG user = FileTimeToULL(ftUser);

        if (g_prevKernel != 0 || g_prevUser != 0) {
            ULONGLONG diffIdle = (idle >= g_prevIdle) ? (idle - g_prevIdle) : 0;
            ULONGLONG diffKernel = (kernel >= g_prevKernel) ? (kernel - g_prevKernel) : 0;
            ULONGLONG diffUser = (user >= g_prevUser) ? (user - g_prevUser) : 0;
            ULONGLONG totalSys = diffKernel + diffUser;
            if (totalSys > 0) {
                ULONGLONG busySys = (totalSys > diffIdle) ? (totalSys - diffIdle) : 0;
                double cpu = (double)busySys * 100.0 / (double)totalSys;
                cpu = (std::max)(0.0, (std::min)(100.0, cpu));
                g_tel.cpuUsage = cpu;
            }
        }
        g_prevIdle = idle;
        g_prevKernel = kernel;
        g_prevUser = user;
    }
}

static void UpdateMemoryAndUptime() {
    MEMORYSTATUSEX mem = { sizeof(mem) };
    if (GlobalMemoryStatusEx(&mem)) {
        g_tel.memLoadPercent = mem.dwMemoryLoad;
        g_tel.totalPhysMB = mem.ullTotalPhys / (1024ULL * 1024ULL);
        g_tel.availPhysMB = mem.ullAvailPhys / (1024ULL * 1024ULL);
    }
    g_tel.uptimeSec = GetTickCount64() / 1000ULL;
}

static void UpdateNetworkStats() {
    DWORD dwSize = 0;
    GetIfTable(NULL, &dwSize, FALSE);
    if (dwSize == 0) return;

    std::vector<BYTE> buf(dwSize);
    MIB_IFTABLE* pTable = reinterpret_cast<MIB_IFTABLE*>(buf.data());
    if (GetIfTable(pTable, &dwSize, FALSE) == NO_ERROR) {
        ULONGLONG totalRx = 0, totalTx = 0;
        for (DWORD i = 0; i < pTable->dwNumEntries; i++) {
            MIB_IFROW& row = pTable->table[i];
            if (row.dwType != MIB_IF_TYPE_LOOPBACK && row.dwOperStatus == MIB_IF_OPER_STATUS_OPERATIONAL) {
                totalRx += row.dwInOctets;
                totalTx += row.dwOutOctets;
            }
        }
        DWORD now = GetTickCount();
        if (g_lastNetTick != 0 && now > g_lastNetTick) {
            double dt = (double)(now - g_lastNetTick) / 1000.0;
            if (dt > 0.05) {
                if (totalRx >= g_prevRxBytes) g_tel.netRxKBps = ((double)(totalRx - g_prevRxBytes) / 1024.0) / dt;
                if (totalTx >= g_prevTxBytes) g_tel.netTxKBps = ((double)(totalTx - g_prevTxBytes) / 1024.0) / dt;
            }
        }
        g_prevRxBytes = totalRx;
        g_prevTxBytes = totalTx;
        g_lastNetTick = now;
    }
}

static bool CompareProcMem(const ProcessInfo& a, const ProcessInfo& b) {
    return a.workingSetKB > b.workingSetKB;
}

static void UpdateProcesses() {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe = { sizeof(pe) };
    std::vector<ProcessInfo> list;
    DWORD totalProcs = 0;
    DWORD totalThreads = 0;

    if (Process32FirstW(hSnap, &pe)) {
        do {
            totalProcs++;
            totalThreads += pe.cntThreads;

            ProcessInfo pi;
            pi.pid = pe.th32ProcessID;
            pi.name = pe.szExeFile;
            pi.threads = pe.cntThreads;
            pi.workingSetKB = 0;

            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
            if (!hProc) {
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            }
            if (hProc) {
                PROCESS_MEMORY_COUNTERS pmc = { sizeof(pmc) };
                if (GetProcessMemoryInfo(hProc, &pmc, sizeof(pmc))) {
                    pi.workingSetKB = pmc.WorkingSetSize / 1024;
                }
                CloseHandle(hProc);
            }
            list.push_back(pi);
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);

    g_tel.processCount = totalProcs;
    g_tel.threadCount = totalThreads;

    std::sort(list.begin(), list.end(), CompareProcMem);
    if (list.size() > 28) list.resize(28);
    g_tel.topProcesses = list;
}

static void SampleTelemetry() {
    UpdateCpuUsage();
    UpdateMemoryAndUptime();
    UpdateNetworkStats();
    UpdateProcesses();

    g_tel.cpuHistory.push_back(g_tel.cpuUsage);
    if (g_tel.cpuHistory.size() > 120) g_tel.cpuHistory.erase(g_tel.cpuHistory.begin());

    g_tel.ramHistory.push_back((double)g_tel.memLoadPercent);
    if (g_tel.ramHistory.size() > 120) g_tel.ramHistory.erase(g_tel.ramHistory.begin());

    double netVal = (std::min)(100.0, (g_tel.netRxKBps + g_tel.netTxKBps) / 10.0);
    g_tel.netHistory.push_back(netVal);
    if (g_tel.netHistory.size() > 120) g_tel.netHistory.erase(g_tel.netHistory.begin());

    if (g_tel.cpuUsage > 85.0) {
        AppendLogLine(L"ALERT: High CPU utilization (>85%) detected.");
    }
}

static void DrawPanelFrame(HDC hdc, RECT rc, const wchar_t* title, COLORREF borderCol) {
    HBRUSH bgBrush = CreateSolidBrush(RGB(8, 14, 22));
    FillRect(hdc, &rc, bgBrush);
    DeleteObject(bgBrush);

    HPEN pen = CreatePen(PS_SOLID, 1, borderCol);
    HPEN oldPen = (HPEN)SelectObject(hdc, pen);
    HBRUSH oldBrush = (HBRUSH)SelectObject(hdc, GetStockObject(NULL_BRUSH));
    Rectangle(hdc, rc.left, rc.top, rc.right, rc.bottom);

    HPEN brightPen = CreatePen(PS_SOLID, 2, RGB(0, 255, 220));
    SelectObject(hdc, brightPen);
    int c = 10;
    MoveToEx(hdc, rc.left, rc.top + c, NULL); LineTo(hdc, rc.left, rc.top); LineTo(hdc, rc.left + c, rc.top);
    MoveToEx(hdc, rc.right - c, rc.top, NULL); LineTo(hdc, rc.right - 1, rc.top); LineTo(hdc, rc.right - 1, rc.top + c);
    MoveToEx(hdc, rc.left, rc.bottom - c, NULL); LineTo(hdc, rc.left, rc.bottom - 1); LineTo(hdc, rc.left + c, rc.bottom - 1);
    MoveToEx(hdc, rc.right - c, rc.bottom - 1, NULL); LineTo(hdc, rc.right - 1, rc.bottom - 1); LineTo(hdc, rc.right - 1, rc.bottom - c);

    RECT hdr = { rc.left + 1, rc.top + 1, rc.right - 1, rc.top + 22 };
    HBRUSH hdrBrush = CreateSolidBrush(RGB(14, 32, 48));
    FillRect(hdc, &hdr, hdrBrush);
    DeleteObject(hdrBrush);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0, 245, 255));
    SelectObject(hdc, g_fontTitle);
    RECT txtRc = { rc.left + 10, rc.top + 3, rc.right - 8, rc.top + 21 };
    DrawTextW(hdc, title, -1, &txtRc, DT_LEFT | DT_SINGLELINE | DT_VCENTER);

    SelectObject(hdc, oldBrush);
    SelectObject(hdc, oldPen);
    DeleteObject(pen);
    DeleteObject(brightPen);
}

static void DrawWaveformGraph(HDC hdc, RECT rc, const std::vector<double>& data, COLORREF lineCol, const wchar_t* label, double currentVal, const wchar_t* unit) {
    HPEN gridPen = CreatePen(PS_DOT, 1, RGB(18, 45, 60));
    HPEN oldPen = (HPEN)SelectObject(hdc, gridPen);
    for (int y = rc.top + 20; y < rc.bottom; y += 20) {
        MoveToEx(hdc, rc.left + 4, y, NULL);
        LineTo(hdc, rc.right - 4, y);
    }
    for (int x = rc.left + 20; x < rc.right; x += 30) {
        MoveToEx(hdc, x, rc.top + 4, NULL);
        LineTo(hdc, x, rc.bottom - 4);
    }

    int w = rc.right - rc.left - 8;
    int h = rc.bottom - rc.top - 24;
    if (w > 10 && h > 10 && data.size() > 1) {
        HPEN wavePen = CreatePen(PS_SOLID, 2, lineCol);
        SelectObject(hdc, wavePen);
        size_t n = data.size();
        size_t denom = (std::max)((size_t)1, n - 1);
        for (size_t i = 0; i < n; ++i) {
            int px = rc.left + 4 + (int)((double)i / (double)denom * (double)w);
            double v = (std::max)(0.0, (std::min)(100.0, data[i]));
            int py = rc.bottom - 4 - (int)((v / 100.0) * (double)h);
            if (i == 0) MoveToEx(hdc, px, py, NULL);
            else LineTo(hdc, px, py);
        }
        SelectObject(hdc, gridPen);
        DeleteObject(wavePen);
    }

    wchar_t buf[128];
    swprintf(buf, 128, L"%s: %.1f%s", label, currentVal, unit);
    SetTextColor(hdc, lineCol);
    SelectObject(hdc, g_fontSmall);
    TextOutW(hdc, rc.left + 8, rc.top + 4, buf, (int)wcslen(buf));

    SelectObject(hdc, oldPen);
    DeleteObject(gridPen);
}

static void DrawHologram(HDC hdc, RECT rc) {
    int cx = (rc.left + rc.right) / 2;
    int cy = (rc.top + rc.bottom) / 2 + 8;
    float radius = (float)(std::min)(rc.right - rc.left, rc.bottom - rc.top) * 0.30f;
    if (radius < 20.0f) return;

    HPEN radarPen = CreatePen(PS_SOLID, 1, RGB(15, 65, 75));
    HPEN oldPen = (HPEN)SelectObject(hdc, radarPen);
    HBRUSH oldBrush = (HBRUSH)SelectObject(hdc, GetStockObject(NULL_BRUSH));
    for (int r = 1; r <= 3; ++r) {
        int rr = (int)(radius * r * 0.42f);
        Ellipse(hdc, cx - rr, cy - rr, cx + rr, cy + rr);
    }
    MoveToEx(hdc, cx - (int)(radius * 1.3f), cy, NULL); LineTo(hdc, cx + (int)(radius * 1.3f), cy);
    MoveToEx(hdc, cx, cy - (int)(radius * 1.3f), NULL); LineTo(hdc, cx, cy + (int)(radius * 1.3f));

    const float t = (1.0f + sqrtf(5.0f)) / 2.0f;
    float verts[12][3] = {
        {-1,  t,  0}, { 1,  t,  0}, {-1, -t,  0}, { 1, -t,  0},
        { 0, -1,  t}, { 0,  1,  t}, { 0, -1, -t}, { 0,  1, -t},
        { t,  0, -1}, { t,  0,  1}, {-t,  0, -1}, {-t,  0,  1}
    };
    const int edges[30][2] = {
        {0,11},{0,5},{0,1},{0,7},{0,10}, {1,5},{5,11},{11,10},{10,7},{7,1},
        {3,9},{3,4},{3,2},{3,6},{3,8}, {4,9},{2,4},{6,2},{8,6},{9,8},
        {1,9},{5,4},{11,2},{10,6},{7,8}, {0,1},{3,2},{5,9},{11,4},{7,6}
    };

    POINT proj[12];
    float ca = cosf(g_holoAngle), sa = sinf(g_holoAngle);
    float cb = cosf(g_holoAngle * 0.6f), sb = sinf(g_holoAngle * 0.6f);

    for (int i = 0; i < 12; ++i) {
        float x = verts[i][0], y = verts[i][1], z = verts[i][2];
        float x1 = x * ca - z * sa;
        float z1 = x * sa + z * ca;
        float y2 = y * cb - z1 * sb;
        float z2 = y * sb + z1 * cb;

        float scale = (radius * 0.65f) / (3.2f - z2 * 0.35f);
        proj[i].x = cx + (int)(x1 * scale);
        proj[i].y = cy + (int)(y2 * scale);
    }

    int rCol = (int)(g_tel.cpuUsage * 2.55);
    int gCol = 255 - (int)(g_tel.cpuUsage * 1.2);
    HPEN holoPen = CreatePen(PS_SOLID, 1, RGB((std::min)(255, rCol), (std::max)(80, gCol), 255));
    SelectObject(hdc, holoPen);

    for (int e = 0; e < 30; ++e) {
        int a = edges[e][0], b = edges[e][1];
        MoveToEx(hdc, proj[a].x, proj[a].y, NULL);
        LineTo(hdc, proj[b].x, proj[b].y);
    }

    for (int i = 0; i < 12; ++i) {
        Rectangle(hdc, proj[i].x - 2, proj[i].y - 2, proj[i].x + 3, proj[i].y + 3);
    }

    SetTextColor(hdc, RGB(0, 255, 170));
    SelectObject(hdc, g_fontSmall);
    wchar_t holoTxt[96];
    swprintf(holoTxt, 96, L"CORE MATRIX SYNC | ROT: %.2f RAD | LOAD: %.1f%%", g_holoAngle, g_tel.cpuUsage);
    TextOutW(hdc, rc.left + 10, rc.bottom - 20, holoTxt, (int)wcslen(holoTxt));

    SelectObject(hdc, oldBrush);
    SelectObject(hdc, oldPen);
    DeleteObject(radarPen);
    DeleteObject(holoPen);
}

static void RenderHUD(HDC hdc, int width, int height) {
    RECT full = { 0, 0, width, height };
    HBRUSH rootBg = CreateSolidBrush(RGB(4, 8, 14));
    FillRect(hdc, &full, rootBg);
    DeleteObject(rootBg);

    int pad = 8;
    int topBarH = 34;

    RECT topRc = { pad, pad, width - pad, pad + topBarH };
    HBRUSH topBg = CreateSolidBrush(RGB(10, 24, 38));
    FillRect(hdc, &topRc, topBg);
    DeleteObject(topBg);

    HPEN topPen = CreatePen(PS_SOLID, 1, RGB(0, 210, 230));
    HPEN oldPen = (HPEN)SelectObject(hdc, topPen);
    HBRUSH oldBrush = (HBRUSH)SelectObject(hdc, GetStockObject(NULL_BRUSH));
    Rectangle(hdc, topRc.left, topRc.top, topRc.right, topRc.bottom);
    SelectObject(hdc, oldBrush);
    SelectObject(hdc, oldPen);
    DeleteObject(topPen);

    wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = L"LOCALHOST";
    DWORD cSize = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(compName, &cSize);

    ULONGLONG upH = g_tel.uptimeSec / 3600;
    ULONGLONG upM = (g_tel.uptimeSec % 3600) / 60;
    ULONGLONG upS = g_tel.uptimeSec % 60;

    wchar_t banner[256];
    swprintf(banner, 256,
        L"DEMETRIOS // CYBER-HUD   |   NODE: %s   |   PROCS: %lu  THREADS: %lu   |   UPTIME: %02llu:%02llu:%02llu   |   %s[F11] FULLSCREEN  [P] PAUSE  [ESC] EXIT",
        compName, g_tel.processCount, g_tel.threadCount, upH, upM, upS,
        g_paused ? L"[PAUSED]  " : L"");

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(0, 255, 230));
    SelectObject(hdc, g_fontTitle);
    RECT bannerTxt = { topRc.left + 12, topRc.top + 2, topRc.right - 12, topRc.bottom - 2 };
    DrawTextW(hdc, banner, -1, &bannerTxt, DT_LEFT | DT_SINGLELINE | DT_VCENTER);

    int workTop = topRc.bottom + pad;
    int workH = height - workTop - pad;
    if (workH < 100) return;

    int col1W = (int)((width - pad * 4) * 0.34);
    int col2W = (int)((width - pad * 4) * 0.33);
    int col3W = (width - pad * 4) - col1W - col2W;

    int x1 = pad;
    int x2 = x1 + col1W + pad;
    int x3 = x2 + col2W + pad;

    int codeH = (int)(workH * 0.64);
    RECT codeRc = { x1, workTop, x1 + col1W, workTop + codeH };
    DrawPanelFrame(hdc, codeRc, L"[01] KERNEL & TELEMETRY SOURCE STREAM (LIVE)", RGB(0, 140, 170));

    SelectObject(hdc, g_fontMono);
    int lineY = codeRc.top + 28;
    int lineStep = 16;
    int maxCodeLines = (codeRc.bottom - lineY - 6) / lineStep;
    for (int i = 0; i < maxCodeLines; ++i) {
        int idx = (g_codeScroll + i) % g_numCodeLines;
        const char* src = g_codeLines[idx];

        if (src[0] == '/' && src[1] == '/') SetTextColor(hdc, RGB(80, 180, 120));
        else if (src[0] == '#') SetTextColor(hdc, RGB(255, 120, 200));
        else if (strstr(src, "return") || strstr(src, "if ") || strstr(src, "for ")) SetTextColor(hdc, RGB(0, 220, 255));
        else SetTextColor(hdc, RGB(170, 235, 255));

        char lineBuf[256];
        snprintf(lineBuf, sizeof(lineBuf), "%04d | %s", (g_codeScroll + i) % 9999, src);
        TextOutA(hdc, codeRc.left + 8, lineY, lineBuf, (int)strlen(lineBuf));
        lineY += lineStep;
    }

    RECT hexRc = { x1, codeRc.bottom + pad, x1 + col1W, workTop + workH };
    DrawPanelFrame(hdc, hexRc, L"[02] VIRTUAL MEMORY HEX DUMP (0xFFFFF800)", RGB(0, 140, 170));
    SelectObject(hdc, g_fontSmall);
    int hexY = hexRc.top + 26;
    int hexRows = (hexRc.bottom - hexY - 4) / 15;
    for (int r = 0; r < hexRows; ++r) {
        unsigned int addr = 0x00401000 + ((g_hexOffset + r) * 16);
        unsigned int b0 = (addr ^ (unsigned int)g_tel.availPhysMB) & 0xFF;
        unsigned int b1 = ((addr >> 4) + (unsigned int)g_tel.cpuUsage) & 0xFF;
        unsigned int b2 = (g_tel.processCount + r * 17) & 0xFF;
        unsigned int b3 = (g_tel.threadCount ^ (r * 31)) & 0xFF;

        char hexLine[128];
        snprintf(hexLine, sizeof(hexLine), "%08X: %02X %02X %02X %02X %02X %02X %02X %02X | %c%c%c%c....",
            addr, b0, b1, b2, b3, (b0 ^ 0x5A), (b1 ^ 0xA5), (b2 ^ 0x3C), (b3 ^ 0xC3),
            (b0 >= 32 && b0 < 127) ? b0 : '.',
            (b1 >= 32 && b1 < 127) ? b1 : '.',
            (b2 >= 32 && b2 < 127) ? b2 : '.',
            (b3 >= 32 && b3 < 127) ? b3 : '.');

        SetTextColor(hdc, (r % 2 == 0) ? RGB(0, 210, 160) : RGB(0, 160, 130));
        TextOutA(hdc, hexRc.left + 8, hexY, hexLine, (int)strlen(hexLine));
        hexY += 15;
    }

    int holoH = (int)(workH * 0.44);
    RECT holoRc = { x2, workTop, x2 + col2W, workTop + holoH };
    DrawPanelFrame(hdc, holoRc, L"[03] 3D HOLOGRAPHIC CORE TOPOLOGY", RGB(0, 160, 200));
    DrawHologram(hdc, holoRc);

    int graphsTop = holoRc.bottom + pad;
    int graphsTotalH = (workTop + workH) - graphsTop;
    int gH = (graphsTotalH - pad * 2) / 3;

    RECT cpuRc = { x2, graphsTop, x2 + col2W, graphsTop + gH };
    DrawPanelFrame(hdc, cpuRc, L"[04] CPU EXECUTION LOAD", RGB(0, 140, 170));
    RECT cpuInner = { cpuRc.left + 4, cpuRc.top + 22, cpuRc.right - 4, cpuRc.bottom - 4 };
    DrawWaveformGraph(hdc, cpuInner, g_tel.cpuHistory, RGB(0, 255, 180), L"CPU", g_tel.cpuUsage, L"%");

    RECT ramRc = { x2, cpuRc.bottom + pad, x2 + col2W, cpuRc.bottom + pad + gH };
    wchar_t ramTitle[96];
    ULONGLONG usedMB = (g_tel.totalPhysMB > g_tel.availPhysMB) ? (g_tel.totalPhysMB - g_tel.availPhysMB) : 0;
    swprintf(ramTitle, 96, L"[05] RAM ALLOCATION (%llu / %llu MB)", usedMB, g_tel.totalPhysMB);
    DrawPanelFrame(hdc, ramRc, ramTitle, RGB(0, 140, 170));
    RECT ramInner = { ramRc.left + 4, ramRc.top + 22, ramRc.right - 4, ramRc.bottom - 4 };
    DrawWaveformGraph(hdc, ramInner, g_tel.ramHistory, RGB(0, 200, 255), L"RAM", (double)g_tel.memLoadPercent, L"%");

    RECT netRc = { x2, ramRc.bottom + pad, x2 + col2W, workTop + workH };
    wchar_t netTitle[96];
    swprintf(netTitle, 96, L"[06] NET I/O (RX: %.1f KB/s | TX: %.1f KB/s)", g_tel.netRxKBps, g_tel.netTxKBps);
    DrawPanelFrame(hdc, netRc, netTitle, RGB(0, 140, 170));
    RECT netInner = { netRc.left + 4, netRc.top + 22, netRc.right - 4, netRc.bottom - 4 };
    DrawWaveformGraph(hdc, netInner, g_tel.netHistory, RGB(255, 190, 0), L"NET", g_tel.netRxKBps + g_tel.netTxKBps, L" KB/s");

    int procH = (int)(workH * 0.62);
    RECT procRc = { x3, workTop, x3 + col3W, workTop + procH };
    DrawPanelFrame(hdc, procRc, L"[07] ACTIVE OS PROCESSES (REAL-TIME)", RGB(0, 140, 170));

    SelectObject(hdc, g_fontSmall);
    SetTextColor(hdc, RGB(255, 210, 80));
    TextOutW(hdc, procRc.left + 10, procRc.top + 26, L"PID      THR   MEM (MB)    PROCESS IMAGE", 42);

    int py = procRc.top + 45;
    int maxProcs = (procRc.bottom - py - 6) / 16;
    for (size_t i = 0; i < g_tel.topProcesses.size() && (int)i < maxProcs; ++i) {
        const ProcessInfo& p = g_tel.topProcesses[i];
        double mb = p.workingSetKB / 1024.0;

        if (mb > 300.0) SetTextColor(hdc, RGB(255, 95, 95));
        else if (mb > 100.0) SetTextColor(hdc, RGB(255, 215, 90));
        else SetTextColor(hdc, RGB(140, 245, 200));

        wchar_t row[160];
        swprintf(row, 160, L"%-7lu  %-4lu  %7.1f     %-24s", p.pid, p.threads, mb, p.name.c_str());
        TextOutW(hdc, procRc.left + 10, py, row, (int)wcslen(row));
        py += 16;
    }

    RECT diagRc = { x3, procRc.bottom + pad, x3 + col3W, workTop + workH };
    DrawPanelFrame(hdc, diagRc, L"[08] DIAGNOSTICS & EVENT STREAM", RGB(0, 140, 170));

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    ULARGE_INTEGER freeBytes, totalBytes, totalFree;
    GetDiskFreeSpaceExW(L"C:\\", &freeBytes, &totalBytes, &totalFree);
    double cFreeGB = (double)freeBytes.QuadPart / (1024.0 * 1024.0 * 1024.0);
    double cTotalGB = (double)totalBytes.QuadPart / (1024.0 * 1024.0 * 1024.0);

    wchar_t diagLine[160];
    swprintf(diagLine, 160, L"> ARCH: %s | CORES: %lu | C:\\ FREE: %.1f/%.1f GB",
        (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) ? L"x64" : L"x86",
        si.dwNumberOfProcessors, cFreeGB, cTotalGB);

    int dy = diagRc.top + 26;
    SetTextColor(hdc, RGB(0, 255, 160));
    TextOutW(hdc, diagRc.left + 10, dy, diagLine, (int)wcslen(diagLine));
    dy += 16;

    for (size_t i = 0; i < g_tel.eventLogs.size() && dy < diagRc.bottom - 14; ++i) {
        size_t idx = g_tel.eventLogs.size() - 1 - i;
        SetTextColor(hdc, RGB(150, 215, 240));
        TextOutW(hdc, diagRc.left + 10, dy, g_tel.eventLogs[idx].c_str(), (int)g_tel.eventLogs[idx].size());
        dy += 15;
    }
}

static void ToggleFullscreen(HWND hwnd) {
    DWORD dwStyle = GetWindowLong(hwnd, GWL_STYLE);
    if (!g_fullscreen) {
        MONITORINFO mi = { sizeof(mi) };
        if (GetWindowPlacement(hwnd, &g_wpPrev) && GetMonitorInfo(MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY), &mi)) {
            SetWindowLong(hwnd, GWL_STYLE, dwStyle & ~WS_OVERLAPPEDWINDOW);
            SetWindowPos(hwnd, HWND_TOP,
                mi.rcMonitor.left, mi.rcMonitor.top,
                mi.rcMonitor.right - mi.rcMonitor.left,
                mi.rcMonitor.bottom - mi.rcMonitor.top,
                SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
            g_fullscreen = true;
        }
    } else {
        SetWindowLong(hwnd, GWL_STYLE, dwStyle | WS_OVERLAPPEDWINDOW);
        SetWindowPlacement(hwnd, &g_wpPrev);
        SetWindowPos(hwnd, NULL, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
        g_fullscreen = false;
    }
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            g_fontTitle = CreateFontW(15, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
            g_fontMono = CreateFontW(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");
            g_fontSmall = CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

            g_logFilePath = SetupPortableStorage();
            AppendLogLine(L"DEMETRIOS CYBER-HUD initialized (Win7-Win11 portable).");
            SampleTelemetry();
            SetTimer(hwnd, 1, 33, NULL);
            SetTimer(hwnd, 2, 800, NULL);
            return 0;

        case WM_TIMER:
            if (wParam == 1) {
                if (!g_paused) {
                    g_holoAngle += 0.045f;
                    if (g_holoAngle > 6.283185f) g_holoAngle -= 6.283185f;
                    static int frameDiv = 0;
                    if (++frameDiv >= 4) {
                        g_codeScroll = (g_codeScroll + 1) % g_numCodeLines;
                        g_hexOffset = (g_hexOffset + 1) % 4096;
                        frameDiv = 0;
                    }
                }
                InvalidateRect(hwnd, NULL, FALSE);
            } else if (wParam == 2) {
                if (!g_paused) {
                    SampleTelemetry();
                }
            }
            return 0;

        case WM_KEYDOWN:
            if (wParam == VK_ESCAPE) {
                PostQuitMessage(0);
            } else if (wParam == VK_F11) {
                ToggleFullscreen(hwnd);
            } else if (wParam == 'P') {
                g_paused = !g_paused;
                AppendLogLine(g_paused ? L"Telemetry stream paused." : L"Telemetry stream resumed.");
            }
            return 0;

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            int w = rc.right - rc.left;
            int h = rc.bottom - rc.top;

            if (w > 0 && h > 0) {
                HDC memDC = CreateCompatibleDC(hdc);
                HBITMAP memBmp = CreateCompatibleBitmap(hdc, w, h);
                HBITMAP oldBmp = (HBITMAP)SelectObject(memDC, memBmp);

                RenderHUD(memDC, w, h);

                BitBlt(hdc, 0, 0, w, h, memDC, 0, 0, SRCCOPY);
                SelectObject(memDC, oldBmp);
                DeleteObject(memBmp);
                DeleteDC(memDC);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_DESTROY:
            KillTimer(hwnd, 1);
            KillTimer(hwnd, 2);
            if (g_fontTitle) DeleteObject(g_fontTitle);
            if (g_fontMono) DeleteObject(g_fontMono);
            if (g_fontSmall) DeleteObject(g_fontSmall);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    wc.lpszClassName = L"DemetriosCyberHUDClass";

    if (!RegisterClassExW(&wc)) return 1;

    int screenW = GetSystemMetrics(SM_CXSCREEN);
    int screenH = GetSystemMetrics(SM_CYSCREEN);
    int winW = (int)(screenW * 0.90);
    int winH = (int)(screenH * 0.88);
    int posX = (screenW - winW) / 2;
    int posY = (screenH - winH) / 2;

    HWND hwnd = CreateWindowExW(
        0,
        wc.lpszClassName,
        L"DEMETRIOS // CYBER-HUD SYSTEM TELEMETRY (Win7 - Win11 Portable)",
        WS_OVERLAPPEDWINDOW,
        posX, posY, winW, winH,
        NULL, NULL, hInstance, NULL
    );

    if (!hwnd) return 1;

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR, int nCmdShow) {
    return wWinMain(hInstance, hPrevInstance, GetCommandLineW(), nCmdShow);
}
