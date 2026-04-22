// DLL Loader - Professional Windows DLL Injector
// Modern dark-themed GUI with Win32 API

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include < tlhelp32.h>
#include <shlobj.h>
#include <vector>
#include <string>
#include <commctrl.h>
#include <iostream>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "ws2_32.lib")

// ============================================================================
// CONSTANTS & RESOURCES
// ============================================================================

#define IDC_PROCESS_LIST    1001
#define IDC_DLL_PATH       1002
#define IDC_BROWSE_BTN    1003
#define IDC_INJECT_BTN    1004
#define IDC_LOG_EDIT      1005
#define IDC_STATUS_LABEL 1006
#define IDC_REFRESH_BTN   1007

// Dark theme colors
const COLORREF BG_MAIN        = RGB(18, 18, 18);
const COLORREF BG_DARKER      = RGB(12, 12, 12);
const COLORREF BG_CONTROL     = RGB(30, 30, 30);
const COLORREF BG_HOVER       = RGB(45, 45, 45);
const COLORREF BG_SELECTED   = RGB(60, 60, 60);
const COLORREF TEXT_MAIN    = RGB(220, 220, 220);
const COLORREF TEXT_DIM     = RGB(140, 140, 140);
const COLORREF ACCENT        = RGB(0, 180, 215);
const COLORREF ACCENT_HOVER  = RGB(0, 210, 240);
const COLORREF SUCCESS      = RGB(80, 200, 120);
const COLORREF ERROR        = RGB(220, 80, 80);
const COLORREF BORDER        = RGB(50, 50, 50);

// ============================================================================
// STRUCTURES
// ============================================================================

struct ProcessInfo {
    DWORD pid;
    std::wstring name;
    std::wstring path;
};

// ============================================================================
// GLOBAL VARIABLES
// ============================================================================

HINSTANCE g_hInst;
HWND g_hProcessList;
HWND g_hDllPath;
HWND g_hLogEdit;
HWND g_hInjectBtn;
HWND g_hStatusLabel;
std::vector<ProcessInfo> g_processes;

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

void Log(const wchar_t* msg) {
    std::wstring text = msg;
    text += L"\r\n";
    
    int len = GetWindowTextLength(g_hLogEdit);
    SendMessage(g_hLogEdit, EM_SETSEL, len, len);
    SendMessage(g_hLogEdit, EM_REPLACESEL, FALSE, (LPARAM)text.c_str());
}

void LogError(const wchar_t* msg) {
    std::wstring text = L"[ERROR] ";
    text += msg;
    Log(text.c_str());
}

void LogSuccess(const wchar_t* msg) {
    std::wstring text = L"[SUCCESS] ";
    text += msg;
    Log(text.c_str());
}

void SetStatus(const wchar_t* msg, COLORREF color = TEXT_MAIN) {
    SetWindowText(g_hStatusLabel, msg);
    InvalidateRect(g_hStatusLabel, NULL, TRUE);
}

std::wstring GetLastErrorStr() {
    DWORD err = GetLastError();
    wchar_t buf[256];
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, err, 0, buf, 256, NULL);
    return std::wstring(buf);
}

// ============================================================================
// PROCESS ENUMERATION
// ============================================================================

void RefreshProcessList() {
    g_processes.clear();
    ListBox_ResetContent(g_hProcessList);
    
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        LogError(L"Failed to create process snapshot");
        return;
    }
    
    PROCESSENTRY32W pe = {sizeof(PROCESSENTRY32W)};
    if (Process32FirstW(hSnap, &pe)) {
        do {
            ProcessInfo pi;
            pi.pid = pe.th32ProcessID;
            pi.name = pe.szExeFile;
            
            // Try to get full path
            HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pi.pid);
            if (hProcess) {
                wchar_t path[MAX_PATH];
                DWORD size = MAX_PATH;
                if (QueryFullProcessImageNameW(hProcess, 0, path, &size)) {
                    pi.path = path;
                }
                CloseHandle(hProcess);
            }
            
            g_processes.push_back(pi);
            
            // Display in list: "name (PID)"
            wchar_t display[512];
            swprintf(display, L"%s (%lu)", pi.name.c_str(), pi.pid);
            ListBox_AddString(g_hProcessList, display);
            
        } while (Process32NextW(hSnap, &pe));
    }
    
    CloseHandle(hSnap);
    
    wchar_t buf[64];
    swprintf(buf, L"Loaded %zu processes", g_processes.size());
    LogSuccess(buf);
    SetStatus(buf);
}

// ============================================================================
// DLL INJECTION
// ============================================================================

bool InjectDLL(DWORD pid, const wchar_t* dllPath) {
    // Validate process
    HANDLE hProcess = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE, FALSE, pid);
    if (!hProcess) {
        LogError(L"Cannot open process");
        return false;
    }
    
    // Get process path for validation
    wchar_t processPath[MAX_PATH];
    DWORD size = MAX_PATH;
    if (!QueryFullProcessImageNameW(hProcess, 0, processPath, &size)) {
        wcscpy(processPath, L"Unknown");
    }
    
    // Allocate memory in target process
    size_t pathLen = (wcslen(dllPath) + 1) * sizeof(wchar_t);
    LPVOID remoteMem = VirtualAllocEx(hProcess, NULL, pathLen, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteMem) {
        LogError(L"Failed to allocate memory in target");
        CloseHandle(hProcess);
        return false;
    }
    
    // Write DLL path
    if (!WriteProcessMemory(hProcess, remoteMem, (LPVOID)dllPath, pathLen, NULL)) {
        LogError(L"Failed to write DLL path");
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }
    
    // Get LoadLibraryA address (ANSI version works for both ASCII and Unicode)
    LPVOID loadLibAddr = (LPVOID)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    
    // Create remote thread
    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, 
        (LPTHREAD_START_ROUTINE)loadLibAddr, remoteMem, 0, NULL);
    
    if (!hThread) {
        LogError(L"Failed to create remote thread");
        LogError(GetLastErrorStr().c_str());
        VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return false;
    }
    
    // Wait for thread to complete
    WaitForSingleObject(hThread, INFINITE);
    
    // Check result
    DWORD exitCode;
    GetExitCodeThread(hThread, &exitCode);
    
    CloseHandle(hThread);
    VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hProcess);
    
    if (exitCode == 0) {
        LogError(L"DLL load returned 0 - may have failed");
        return false;
    }
    
    return true;
}

// ============================================================================
// WINDOW PROCEDURES
// ============================================================================

void CenterWindow(HWND hWnd) {
    HWND hParent = GetParent(hWnd);
    if (!hParent) hParent = GetDesktopWindow();
    
    RECT rw, pw;
    GetWindowRect(hParent, &pw);
    GetWindowRect(hWnd, &rw);
    
    int x = pw.left + (pw.right - pw.left - rw.right + rw.left) / 2;
    int y = pw.top + (pw.bottom - pw.top - rw.bottom + rw.top) / 2;
    
    SetWindowPos(hWnd, NULL, x, y, 0, 0, SWP_NOZORDER | SWP_NOSIZE);
}

LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        // Set window background
        HBRUSH bgBrush = CreateSolidBrush(BG_MAIN);
        SetClassLongPtr(hWnd, GCLP_HBRBACKGROUND, (LONG_PTR)bgBrush);
        
        // Title bar area
        HWND hTitle = CreateWindowW(L"STATIC", L"DLL Loader", 
            WS_VISIBLE | WS_CHILD | SS_LEFT,
            20, 15, 300, 30, hWnd, NULL, g_hInst, NULL);
        SendMessage(hTitle, WM_SETFONT, (WPARAM)CreateFontW(24, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // Process List Label
        HWND hProcLabel = CreateWindowW(L"STATIC", L"Select Process:", 
            WS_VISIBLE | WS_CHILD,
            20, 60, 150, 20, hWnd, NULL, g_hInst, NULL);
        SendMessage(hProcLabel, WM_SETFONT, (WPARAM)CreateFontW(14, 0, 0, 0, FW_MEDIUM, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // Process listbox
        g_hProcessList = CreateWindowW(L"LISTBOX", L"",
            WS_VISIBLE | WS_CHILD | WS_BORDER | LBS_STANDARD | LBS_NOTIFY | WS_VSCROLL,
            20, 85, 360, 200, hWnd, (HMENU)IDC_PROCESS_LIST, g_hInst, NULL);
        SendMessage(g_hProcessList, WM_SETFONT, (WPARAM)CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Consolas"), 0);
        
        // Refresh button
        HWND hRefresh = CreateWindowW(L"BUTTON", L"↻ Refresh",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON,
            395, 85, 85, 28, hWnd, (HMENU)IDC_REFRESH_BTN, g_hInst, NULL);
        SendMessage(hRefresh, WM_SETFONT, (WPARAM)CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // DLL Path Label
        HWND hDllLabel = CreateWindowW(L"STATIC", L"DLL Path:", 
            WS_VISIBLE | WS_CHILD,
            20, 300, 150, 20, hWnd, NULL, g_hInst, NULL);
        SendMessage(hDllLabel, WM_SETFONT, (WPARAM)CreateFontW(14, 0, 0, 0, FW_MEDIUM, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // DLL Path edit
        g_hDllPath = CreateWindowW(L"EDIT", L"",
            WS_VISIBLE | WS_CHILD | WS_BORDER | ES_LEFT,
            20, 325, 340, 28, hWnd, (HMENU)IDC_DLL_PATH, g_hInst, NULL);
        SendMessage(g_hDllPath, WM_SETFONT, (WPARAM)CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Consolas"), 0);
        
        // Browse button
        HWND hBrowse = CreateWindowW(L"BUTTON", L"Browse",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON,
            370, 325, 80, 28, hWnd, (HMENU)IDC_BROWSE_BTN, g_hInst, NULL);
        SendMessage(hBrowse, WM_SETFONT, (WPARAM)CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // Inject button
        g_hInjectBtn = CreateWindowW(L"BUTTON", L"▶ Inject DLL",
            WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON | BS_DEFPUSHBUTTON,
            20, 365, 150, 35, hWnd, (HMENU)IDC_INJECT_BTN, g_hInst, NULL);
        SendMessage(g_hInjectBtn, WM_SETFONT, (WPARAM)CreateFontW(14, 0, 0, 0, FW_MEDIUM, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // Log Label
        HWND hLogLabel = CreateWindowW(L"STATIC", L"Log:", 
            WS_VISIBLE | WS_CHILD,
            20, 415, 150, 20, hWnd, NULL, g_hInst, NULL);
        SendMessage(hLogLabel, WM_SETFONT, (WPARAM)CreateFontW(14, 0, 0, 0, FW_MEDIUM, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // Log edit
        g_hLogEdit = CreateWindowW(L"EDIT", L"",
            WS_VISIBLE | WS_CHILD | WS_BORDER | ES_LEFT | ES_MULTILINE | ES_READONLY | WS_VSCROLL,
            20, 440, 460, 120, hWnd, (HMENU)IDC_LOG_EDIT, g_hInst, NULL);
        SendMessage(g_hLogEdit, WM_SETFONT, (WPARAM)CreateFontW(12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Consolas"), 0);
        
        // Status label
        g_hStatusLabel = CreateWindowW(L"STATIC", L"Ready", 
            WS_VISIBLE | WS_CHILD | SS_LEFT,
            180, 372, 300, 25, hWnd, (HMENU)IDC_STATUS_LABEL, g_hInst, NULL);
        SendMessage(g_hStatusLabel, WM_SETFONT, (WPARAM)CreateFontW(13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_MODERN, L"Segoe UI"), 0);
        
        // Apply dark theme to all controls
        HWND children[] = {g_hProcessList, g_hDllPath, g_hLogEdit};
        for (auto& c : children) {
            SetWindowLongPtr(c, GWL_EXSTYLE, GetWindowLongPtr(c, GWL_EXSTYLE) | WS_EX_CLIENTEDGE);
        }
        
        // Initial load
        RefreshProcessList();
        
        // Set initial focus
        SetFocus(g_hProcessList);
        
        Log(L"DLL Loader initialized. Select a process and choose a DLL.");
        break;
    }
    
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        
        switch (id) {
        case IDC_REFRESH_BTN:
            RefreshProcessList();
            break;
            
        case IDC_BROWSE_BTN: {
            OPENFILENAMEW ofn = {sizeof(ofn)};
            wchar_t file[MAX_PATH] = L"";
            wchar_t filter[] = L"DLL Files\0*.dll\0All Files\0*.*\0";
            
            ofn.hwndOwner = hWnd;
            ofn.lpstrFilter = filter;
            ofn.lpstrFile = file;
            ofn.nMaxFile = MAX_PATH;
            ofn.lpstrTitle = L"Select DLL to Inject";
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            
            if (GetOpenFileNameW(&ofn)) {
                SetWindowText(g_hDllPath, file);
                Log(file);
            }
            break;
        }
            
        case IDC_INJECT_BTN: {
            // Get selected process
            int sel = ListBox_GetCurSel(g_hProcessList);
            if (sel == LB_ERR) {
                SetStatus(L"Select a process first", ERROR);
                LogError(L"No process selected");
                break;
            }
            
            // Get DLL path
            wchar_t dllPath[MAX_PATH];
            GetWindowText(g_hDllPath, dllPath, MAX_PATH);
            if (!dllPath[0]) {
                SetStatus(L"Select a DLL first", ERROR);
                LogError(L"No DLL path specified");
                break;
            }
            
            // Check file exists
            if (GetFileAttributesW(dllPath) == INVALID_FILE_ATTRIBUTES) {
                SetStatus(L"DLL file not found", ERROR);
                LogError(L"DLL file not found");
                break;
            }
            
            // Get absolute path
            wchar_t absPath[MAX_PATH];
            if (!_wfullpath(absPath, dllPath, MAX_PATH)) {
                wcscpy(absPath, dllPath);
            }
            
            // Inject
            wchar_t status[256];
            swprintf(status, L"Injecting into PID %lu...", g_processes[sel].pid);
            SetStatus(status, ACCENT);
            Log(status);
            
            if (InjectDLL(g_processes[sel].pid, absPath)) {
                swprintf(status, L"Injected: %s", g_processes[sel].name.c_str());
                SetStatus(L"Injection successful!", SUCCESS);
                LogSuccess(status);
            } else {
                SetStatus(L"Injection failed", ERROR);
            }
            break;
        }
        }
        break;
    }
    
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, TEXT_MAIN);
        SetBkMode(hdc, TRANSPARENT);
        return (LRESULT)GetStockBrush(NULL_BRUSH);
    }
    
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC hdc = (HDC)wParam;
        SetBkColor(hdc, BG_DARKER);
        SetTextColor(hdc, TEXT_MAIN);
        return (LRESULT)CreateSolidBrush(BG_DARKER);
    }
    
    case WM_CTLCOLORBTN: {
        HDC hdc = (HDC)wParam;
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, TEXT_MAIN);
        return (LRESULT)CreateSolidBrush(BG_CONTROL);
    }
    
    case WM_CLOSE:
        DestroyWindow(hWnd);
        break;
        
    case WM_DESTROY:
        PostQuitMessage(0);
        break;
        
    default:
        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
    return 0;
}

// ============================================================================
// APPLICATION ENTRY POINT
// ============================================================================

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR cmdLine, int showCmd) {
    g_hInst = hInstance;
    
    // Enable visual styles
    INITCOMMONCONTROLSEX icex = {sizeof(icex), ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icex);
    
    // WNDCLASSEX
    WNDCLASSEXW wc = {sizeof(wc)};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(BG_MAIN);
    wc.lpszMenuName = NULL;
    wc.lpszClassName = L"DLLLoaderClass";
    wc.hIconSm = LoadIconW(NULL, IDI_APPLICATION);
    
    RegisterClassExW(&wc);
    
    // Create window
    HWND hWnd = CreateWindowExW(
        0, L"DLLLoaderClass", L"DLL Loader",
        WS_MINIMIZEBOX | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, 510, 600,
        NULL, NULL, hInstance, NULL
    );
    
    if (!hWnd) {
        MessageBoxW(NULL, L"Failed to create window", L"Error", MB_OK | MB_ICONERROR);
        return 1;
    }
    
    CenterWindow(hWnd);
    ShowWindow(hWnd, showCmd);
    
    // Message loop
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    
    return (int)msg.wParam;
}