// Bersaglio di prova per xyre.ac: simula SU SE STESSO gli artefatti tipici di un'iniezione
// (non tocca nessun altro processo). Serve solo a verificare che lo scanner li rilevi.
#include <windows.h>
#include <cstdio>
#include <cstring>

#pragma comment(lib, "user32.lib")

static DWORD WINAPI Sleeper(LPVOID) { Sleep(INFINITE); return 0; }
static const wchar_t* kTargetTitle = L"xyre.ac selftest target";

static HWND MakeWindow(const wchar_t* cls, const wchar_t* title, DWORD ex, DWORD style, RECT r) {
    WNDCLASSW wc{}; wc.lpfnWndProc = DefWindowProcW; wc.hInstance = GetModuleHandleW(nullptr); wc.lpszClassName = cls;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(ex, cls, title, style, r.left, r.top, r.right - r.left, r.bottom - r.top, nullptr, nullptr, wc.hInstance, nullptr);
    ShowWindow(w, SW_SHOWNOACTIVATE); ShowWindow(w, SW_SHOWNOACTIVATE);
    return w;
}
static void Pump() { MSG m; while (GetMessageW(&m, nullptr, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); } }

// modalità "--overlay <pid>": un SECONDO processo che simula un cheat external streamproof:
// finestra trasparente click-through sopra il bersaglio, esclusa dalla cattura, più un handle di scrittura sul bersaglio
static int OverlayMode(DWORD pid) {
    HWND target = FindWindowW(nullptr, kTargetTitle);
    RECT r{ 100, 100, 580, 420 };
    if (target) GetWindowRect(target, &r);
    HWND w = MakeWindow(L"AcsTestOverlay", L"xyre.ac selftest overlay", WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, WS_POPUP, r);
    SetLayeredWindowAttributes(w, 0, 1, LWA_ALPHA);
    SetWindowDisplayAffinity(w, WDA_EXCLUDEFROMCAPTURE);
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    printf("overlay pronto, handle %p\n", (void*)h); fflush(stdout);
    Pump();
    return 0;
}

int main(int argc, char** argv) {
    if (argc >= 3 && !strcmp(argv[1], "--overlay")) return OverlayMode(strtoul(argv[2], nullptr, 10));

    // 1) "manual map": copia della propria immagine PE in memoria privata eseguibile
    BYTE* self = (BYTE*)GetModuleHandleW(nullptr);
    auto nt = (IMAGE_NT_HEADERS*)(self + ((IMAGE_DOS_HEADER*)self)->e_lfanew);
    SIZE_T size = nt->OptionalHeader.SizeOfImage;
    BYTE* map = (BYTE*)VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(map, self, size);

    // 2) allocazione con header assenti e layout a sezioni (RX + RW)
    BYTE* erased = (BYTE*)VirtualAlloc(nullptr, 0x6000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(erased + 0x1000, 0x2000, PAGE_EXECUTE_READ, &old);

    // 3) thread che parte da memoria privata (stub: mov rax, Sleeper; jmp rax)
    BYTE* stub = (BYTE*)VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    BYTE code[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
    void* target = (void*)Sleeper;
    memcpy(code + 2, &target, 8);
    memcpy(stub, code, sizeof(code));
    CreateThread(nullptr, 0, (LPTHREAD_START_ROUTINE)stub, nullptr, 0, nullptr);

    // 4) hook inline su una funzione di sistema che qui non viene mai chiamata (salto verso memoria privata)
    BYTE* fn = (BYTE*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Beep");
    BYTE hook[12] = { 0x48, 0xB8, 0,0,0,0,0,0,0,0, 0xFF, 0xE0 };
    void* dest = stub + 0x100;
    memcpy(hook + 2, &dest, 8);
    VirtualProtect(fn, sizeof(hook), PAGE_EXECUTE_READWRITE, &old);
    memcpy(fn, hook, sizeof(hook));
    VirtualProtect(fn, sizeof(hook), old, &old);

    // 5) DLL "loader" caricata e subito scaricata (resta solo nella traccia degli unload di ntdll)
    HMODULE loader = LoadLibraryW(L"acs_test_loader.dll");
    if (loader) FreeLibrary(loader);
    else printf("acs_test_loader.dll non trovata\n");

    printf("selftest pronto, pid %lu\n", GetCurrentProcessId());
    fflush(stdout);
    // finestra del "gioco" (serve per provare il rilevamento degli overlay)
    MakeWindow(L"AcsTestTarget", kTargetTitle, 0, WS_OVERLAPPEDWINDOW, RECT{ 100, 100, 580, 420 });
    Pump();
    return 0;
}
