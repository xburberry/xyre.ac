// Bersaglio di prova per xyre.ac: simula SU SE STESSO gli artefatti tipici di un'iniezione
// (non tocca nessun altro processo). Serve solo a verificare che lo scanner li rilevi.
#include <windows.h>
#include <cstdio>
#include <cstring>

#include <tlhelp32.h>
#include <intrin.h>
#pragma comment(lib, "user32.lib")

static DWORD WINAPI Sleeper(LPVOID) { Sleep(INFINITE); return 0; }
// ogni pochi secondi carica e scarica la DLL di prova: serve a verificare il monitor in tempo reale
static DWORD WINAPI Reloader(LPVOID) {
    for (;;) { Sleep(4000); if (HMODULE m = LoadLibraryW(L"acs_test_loader.dll")) FreeLibrary(m); }
}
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
// modalità "--remotethread <pid>": crea nel bersaglio di prova un thread innocuo (esegue Sleep ed esce).
// Simula il gesto di un injector verso il NOSTRO processo di test, per verificare il monitor in tempo reale.
static int RemoteThreadMode(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, pid);
    if (!h) { printf("apertura fallita %lu\n", GetLastError()); return 1; }
    HANDLE th = CreateRemoteThread(h, nullptr, 0, (LPTHREAD_START_ROUTINE)Sleep, (LPVOID)500, 0, nullptr);
    printf("thread remoto %p\n", (void*)th);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    Sleep(8000);        // resta vivo qualche secondo: lo scanner deve poter leggere chi è stato
    return 0;
}

static int OverlayMode(DWORD pid) {
    HWND target = FindWindowW(nullptr, kTargetTitle);
    RECT r{ 100, 100, 580, 420 };
    if (target) GetWindowRect(target, &r);
    HWND w = MakeWindow(L"AcsTestOverlay", L"xyre.ac selftest overlay", WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, WS_POPUP, r);
    SetLayeredWindowAttributes(w, 0, 1, LWA_ALPHA);
    SetWindowDisplayAffinity(w, WDA_EXCLUDEFROMCAPTURE);
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    // handle su un thread del bersaglio con il diritto di cambiarne il contesto (thread hijacking); non viene usato
    HANDLE th = nullptr;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te{ sizeof(te) };
    if (Thread32First(snap, &te)) do {
        if (te.th32OwnerProcessID == pid) { th = OpenThread(THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID); break; }
    } while (Thread32Next(snap, &te));
    CloseHandle(snap);
    printf("overlay pronto, handle %p, thread %p\n", (void*)h, (void*)th); fflush(stdout);
    Pump();
    return 0;
}

int main(int argc, char** argv) {
    if (argc >= 3 && !strcmp(argv[1], "--overlay")) return OverlayMode(strtoul(argv[2], nullptr, 10));
    if (argc >= 3 && !strcmp(argv[1], "--remotethread")) return RemoteThreadMode(strtoul(argv[2], nullptr, 10));
    // "--idle": non fa nulla (serve quando il file viene copiato con il nome di un processo di sistema)
    if (argc >= 2 && !strcmp(argv[1], "--idle")) { Sleep(INFINITE); return 0; }
    // "--pebspoof": riscrive nel proprio PEB il percorso dell'eseguibile per farsi passare per un altro programma
    if (argc >= 2 && !strcmp(argv[1], "--pebspoof")) {
        BYTE* peb = (BYTE*)__readgsqword(0x60);
        BYTE* params = *(BYTE**)(peb + 0x20);
        USHORT* len = (USHORT*)(params + 0x60); wchar_t* buf = *(wchar_t**)(params + 0x68);
        const wchar_t fake[] = L"C:\\Windows\\System32\\notepad.exe";
        if (sizeof(fake) <= len[1]) { memcpy(buf, fake, sizeof(fake)); len[0] = sizeof(fake) - sizeof(wchar_t); }
        Sleep(INFINITE); return 0;
    }

    // 1) "manual map": copia della propria immagine PE in memoria privata eseguibile
    BYTE* self = (BYTE*)GetModuleHandleW(nullptr);
    auto nt = (IMAGE_NT_HEADERS*)(self + ((IMAGE_DOS_HEADER*)self)->e_lfanew);
    SIZE_T size = nt->OptionalHeader.SizeOfImage;
    BYTE* map = (BYTE*)VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(map, self, size);

    // 2) "manual map con header cancellati": altra copia dell'immagine, prima pagina azzerata, solo .text eseguibile
    BYTE* erased = (BYTE*)VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD old;
    memcpy(erased, self, size);
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) VirtualProtect(erased + sec[i].VirtualAddress, sec[i].Misc.VirtualSize, PAGE_EXECUTE_READ, &old);
    SecureZeroMemory(erased, 0x1000);

    // 2b) "module stomping": una DLL di sistema mappata ma mai eseguita (nessun DllMain), con 16 pagine di codice
    //     sovrascritte; le ultime 4 restano anche scrivibili ed eseguibili
    if (HMODULE victim = LoadLibraryExW(L"winmm.dll", nullptr, DONT_RESOLVE_DLL_REFERENCES)) {
        BYTE* vb = (BYTE*)victim;
        auto vnt = (IMAGE_NT_HEADERS*)(vb + ((IMAGE_DOS_HEADER*)vb)->e_lfanew);
        IMAGE_SECTION_HEADER* vs = IMAGE_FIRST_SECTION(vnt);
        for (WORD i = 0; i < vnt->FileHeader.NumberOfSections; i++) {
            if (!(vs[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) || vs[i].Misc.VirtualSize < 0x12000) continue;
            BYTE* code = vb + vs[i].VirtualAddress + 0x1000;
            VirtualProtect(code, 0x10000, PAGE_EXECUTE_READWRITE, &old);
            memset(code, 0xCC, 0x10000);
            VirtualProtect(code, 0xC000, PAGE_EXECUTE_READ, &old);
            break;
        }
    }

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
    CreateThread(nullptr, 0, Reloader, nullptr, 0, nullptr);
    // finestra del "gioco" (serve per provare il rilevamento degli overlay)
    MakeWindow(L"AcsTestTarget", kTargetTitle, 0, WS_OVERLAPPEDWINDOW, RECT{ 100, 100, 580, 420 });
    Pump();
    return 0;
}
