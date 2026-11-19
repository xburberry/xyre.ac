// xyre.ac - scanner anti-cheat user-mode per Windows x64
// Rileva: DLL injection, manual map, thread iniettati, hook/patch del codice,
// handle esterni sul processo, overlay, driver non firmati / vulnerabili,
// stato di DSE / test signing / Secure Boot / hypervisor, bootloader EFI non firmati.
//
// Build: cl /nologo /std:c++17 /O2 /EHsc /utf-8 /W3 xyre.cpp
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <dwmapi.h>
#include <winevt.h>
#include <setupapi.h>
#include <shellapi.h>
#include <sddl.h>
#include <tbs.h>
#include <winhttp.h>
#include <ncrypt.h>
#include <fltuser.h>
#include <cfgmgr32.h>
#include <esent.h>
#include <initguid.h>       // deve precedere devpkey.h e pciprop.h: fa definire qui le chiavi delle proprietà dei dispositivi
#include <devpkey.h>
#include <pciprop.h>
#include <intrin.h>
#include "acs_config.h"     // chiave pubblica del server e URL API di default (generato da server/keygen.js)
#include <cstdio>
#include <cstdarg>
#include <cwctype>
#include <ctime>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <functional>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "fltlib.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "esent.lib")

typedef unsigned long long u64;

// ───────────────────────────── output / findings ─────────────────────────────

enum Sev { S_INFO = 0, S_LOW, S_MEDIUM, S_HIGH, S_CRITICAL };
static const wchar_t* kSevName[] = { L"INFO", L"LOW", L"MEDIUM", L"HIGH", L"CRITICAL" };
static const WORD kSevColor[] = { 8, 11, 14, 12, 13 };

struct Finding { Sev sev; std::wstring cat, title, detail; };
static std::vector<Finding> g_findings;
static std::set<std::wstring> g_seen;
static HANDLE g_con = nullptr;
static bool g_elevated = false;

static std::string Utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring Wide(const char* a) {
    int n = MultiByteToWideChar(CP_ACP, 0, a, -1, nullptr, 0);
    std::wstring w(n > 0 ? n - 1 : 0, 0);
    if (n > 1) MultiByteToWideChar(CP_ACP, 0, a, -1, &w[0], n);
    return w;
}
static void Out(const std::wstring& w) {
    std::string s = Utf8(w);
    fwrite(s.data(), 1, s.size(), stdout);
    fflush(stdout);
}
static std::wstring F(const wchar_t* fmt, ...) {
    wchar_t buf[2048];
    va_list ap; va_start(ap, fmt);
    _vsnwprintf_s(buf, _countof(buf), _TRUNCATE, fmt, ap);
    va_end(ap);
    return buf;
}
static std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}
static std::wstring BaseName(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    return i == std::wstring::npos ? p : p.substr(i + 1);
}
static std::wstring DirName(const std::wstring& p) {
    size_t i = p.find_last_of(L"\\/");
    return i == std::wstring::npos ? L"" : p.substr(0, i);
}
static bool Contains(const std::wstring& hay, const wchar_t* needle) {
    return hay.find(needle) != std::wstring::npos;
}

static std::wstring g_ctx;          // prefisso del titolo (es. il processo host che si sta analizzando)
static Sev g_minSev = S_INFO;       // sotto questa gravità non si segnala (usato per gli host overlay, molto rumorosi)
static bool g_strictRwx = false;    // nei processi di sistema la memoria privata RWX è già di per sé un segnale forte
static std::set<void*> g_systemHeldObjects;     // oggetti-processo di cui il processo System tiene un handle

static void Report(Sev sev, const wchar_t* cat, const std::wstring& titleIn, const std::wstring& detail = L"") {
    if (sev < g_minSev) return;
    std::wstring title = g_ctx + titleIn;
    std::wstring key = std::wstring(cat) + L"|" + title + L"|" + detail;
    if (!g_seen.insert(key).second) return;
    g_findings.push_back({ sev, cat, title, detail });
    SetConsoleTextAttribute(g_con, kSevColor[sev]);
    Out(F(L"[%-8s] ", kSevName[sev]));
    SetConsoleTextAttribute(g_con, 15);
    Out(F(L"%s: %s\n", cat, title.c_str()));
    SetConsoleTextAttribute(g_con, 7);
    if (!detail.empty()) Out(L"           " + detail + L"\n");
}
static void Section(const wchar_t* name) {
    SetConsoleTextAttribute(g_con, 10);
    Out(F(L"\n== %s ==\n", name));
    SetConsoleTextAttribute(g_con, 7);
}

// ───────────────────────────── native API ─────────────────────────────

extern "C" NTSTATUS NTAPI NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
extern "C" NTSTATUS NTAPI NtQueryInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG);

#define SysModuleInformation        ((SYSTEM_INFORMATION_CLASS)11)
#define SysKernelDebuggerInfo       ((SYSTEM_INFORMATION_CLASS)35)
#define SysExtendedHandleInfo       ((SYSTEM_INFORMATION_CLASS)64)
#define SysCodeIntegrityInfo        ((SYSTEM_INFORMATION_CLASS)103)
#define SysSecureBootInfo           ((SYSTEM_INFORMATION_CLASS)145)
#define ThreadQuerySetWin32Start    ((THREADINFOCLASS)9)

struct KMODULE {
    HANDLE Section; PVOID MappedBase; PVOID ImageBase; ULONG ImageSize; ULONG Flags;
    USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName;
    UCHAR FullPathName[256];
};
struct KMODULES { ULONG Count; KMODULE Modules[1]; };

struct HENTRY {
    PVOID Object; ULONG_PTR Pid; ULONG_PTR Handle; ULONG Access;
    USHORT BackTrace; USHORT TypeIndex; ULONG Attributes; ULONG Reserved;
};
struct HINFO { ULONG_PTR Count; ULONG_PTR Reserved; HENTRY Handles[1]; };

static bool QuerySystem(SYSTEM_INFORMATION_CLASS cls, std::vector<BYTE>& buf) {
    ULONG size = 1 << 20;
    for (int i = 0; i < 10; i++) {
        buf.resize(size);
        ULONG ret = 0;
        NTSTATUS st = NtQuerySystemInformation(cls, buf.data(), size, &ret);
        if (st >= 0) return true;
        if ((ULONG)st != 0xC0000004 && (ULONG)st != 0xC0000023) return false;
        size = std::max<ULONG>(size * 2, ret + 0x10000);
    }
    return false;
}

// ───────────────────────────── helpers di sistema ─────────────────────────────

static bool IsElevated() {
    HANDLE tok; TOKEN_ELEVATION e{}; DWORD cb = 0; bool r = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenElevation, &e, sizeof(e), &cb)) r = e.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    return r;
}
static void EnablePrivilege(const wchar_t* name) {
    HANDLE tok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(tok);
}
static std::wstring WinDir() {
    wchar_t b[MAX_PATH]; GetWindowsDirectoryW(b, MAX_PATH); return b;
}

// \Device\HarddiskVolumeN\... -> C:\...
static std::wstring DeviceToDos(const std::wstring& dev) {
    static std::vector<std::pair<std::wstring, std::wstring>> map;
    if (map.empty()) {
        wchar_t drives[512];
        if (GetLogicalDriveStringsW(511, drives)) {
            for (wchar_t* d = drives; *d; d += wcslen(d) + 1) {
                wchar_t letter[3] = { d[0], L':', 0 }, target[512];
                if (QueryDosDeviceW(letter, target, 512)) map.push_back({ std::wstring(target) + L"\\", std::wstring(letter) + L"\\" });
            }
        }
    }
    for (auto& m : map)
        if (_wcsnicmp(dev.c_str(), m.first.c_str(), m.first.size()) == 0) return m.second + dev.substr(m.first.size());
    return dev;
}

static std::wstring ProcPath(DWORD pid) {
    std::wstring r;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) {
        wchar_t b[1024]; DWORD n = 1024;
        if (QueryFullProcessImageNameW(h, 0, b, &n)) r = b;
        CloseHandle(h);
    }
    return r;
}
static std::map<DWORD, std::wstring> ProcessList() {
    std::map<DWORD, std::wstring> m;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE) return m;
    PROCESSENTRY32W pe{ sizeof(pe) };
    if (Process32FirstW(s, &pe)) do m[pe.th32ProcessID] = pe.szExeFile; while (Process32NextW(s, &pe));
    CloseHandle(s);
    return m;
}

// ───────────────────────────── firma Authenticode ─────────────────────────────

enum SigState { SIG_TRUSTED, SIG_UNTRUSTED, SIG_NONE, SIG_ERROR };

static LONG VerifyEmbedded(const wchar_t* path) {
    WINTRUST_FILE_INFO fi{}; fi.cbStruct = sizeof(fi); fi.pcwszFilePath = path;
    WINTRUST_DATA wd{}; wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY; wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID g = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG r = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &g, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &g, &wd);
    return r;
}
static bool VerifyCatalogAlg(const wchar_t* path, HANDLE file, const wchar_t* alg) {
    HCATADMIN adm = nullptr;
    if (!CryptCATAdminAcquireContext2(&adm, nullptr, alg, nullptr, 0)) return false;
    bool ok = false;
    DWORD cb = 0;
    SetFilePointer(file, 0, nullptr, FILE_BEGIN);
    CryptCATAdminCalcHashFromFileHandle2(adm, file, &cb, nullptr, 0);
    std::vector<BYTE> hash(cb);
    if (cb && CryptCATAdminCalcHashFromFileHandle2(adm, file, &cb, hash.data(), 0)) {
        HCATINFO ci = CryptCATAdminEnumCatalogFromHash(adm, hash.data(), cb, 0, nullptr);
        if (ci) {
            CATALOG_INFO info{}; info.cbStruct = sizeof(info);
            if (CryptCATCatalogInfoFromContext(ci, &info, 0)) {
                std::wstring tag;
                for (DWORD i = 0; i < cb; i++) tag += F(L"%02X", hash[i]);
                WINTRUST_CATALOG_INFO wci{}; wci.cbStruct = sizeof(wci);
                wci.pcwszCatalogFilePath = info.wszCatalogFile;
                wci.pcwszMemberFilePath = path; wci.pcwszMemberTag = tag.c_str();
                wci.pbCalculatedFileHash = hash.data(); wci.cbCalculatedFileHash = cb;
                wci.hCatAdmin = adm;
                WINTRUST_DATA wd{}; wd.cbStruct = sizeof(wd);
                wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wd.dwUnionChoice = WTD_CHOICE_CATALOG; wd.pCatalog = &wci;
                wd.dwStateAction = WTD_STATEACTION_VERIFY; wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
                GUID g = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                ok = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &g, &wd) == ERROR_SUCCESS;
                wd.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &g, &wd);
            }
            CryptCATAdminReleaseCatalogContext(adm, ci, 0);
        }
    }
    CryptCATAdminReleaseContext(adm, 0);
    return ok;
}
static SigState FileSig(const std::wstring& path) {
    static std::map<std::wstring, SigState> cache;
    std::wstring key = Lower(path);
    auto it = cache.find(key);
    if (it != cache.end()) return it->second;
    SigState st;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) st = SIG_ERROR;
    else {
        LONG r = VerifyEmbedded(path.c_str());
        if (r == ERROR_SUCCESS) st = SIG_TRUSTED;
        else if (VerifyCatalogAlg(path.c_str(), f, BCRYPT_SHA256_ALGORITHM) || VerifyCatalogAlg(path.c_str(), f, BCRYPT_SHA1_ALGORITHM)) st = SIG_TRUSTED;
        else if (r == TRUST_E_NOSIGNATURE || r == TRUST_E_SUBJECT_FORM_UNKNOWN || r == TRUST_E_PROVIDER_UNKNOWN) st = SIG_NONE;
        else st = SIG_UNTRUSTED;
        CloseHandle(f);
    }
    cache[key] = st;
    return st;
}
static const wchar_t* SigText(SigState s) {
    switch (s) {
    case SIG_TRUSTED: return L"firmato";
    case SIG_UNTRUSTED: return L"firma NON valida";
    case SIG_NONE: return L"NON firmato";
    default: return L"file non leggibile";
    }
}

// ───────────────────────────── target ─────────────────────────────

struct Module { u64 base; u64 size; std::wstring path, name; };
struct Region { u64 base, allocBase, size; DWORD state, protect, type; };

struct Target {
    DWORD pid = 0;
    HANDLE h = nullptr;
    bool is32 = false;
    bool jit = false;
    std::wstring path, dir;
    std::vector<Module> mods;
    std::vector<Region> regions;

    bool Read(u64 addr, void* buf, SIZE_T n) const {
        SIZE_T got = 0;
        return ReadProcessMemory(h, (LPCVOID)addr, buf, n, &got) && got == n;
    }
    const Module* FindModule(u64 addr) const {
        for (auto& m : mods) if (addr >= m.base && addr < m.base + m.size) return &m;
        return nullptr;
    }
    std::wstring MappedFile(u64 addr) const {
        wchar_t b[1024];
        if (GetMappedFileNameW(h, (LPVOID)addr, b, 1024)) return DeviceToDos(b);
        return L"";
    }
};

static bool IsExec(DWORD p) { return (p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0; }
static std::wstring ProtText(DWORD p) {
    switch (p & 0xFF) {
    case PAGE_EXECUTE: return L"X"; case PAGE_EXECUTE_READ: return L"RX";
    case PAGE_EXECUTE_READWRITE: return L"RWX"; case PAGE_EXECUTE_WRITECOPY: return L"RWX(wc)";
    case PAGE_READONLY: return L"R"; case PAGE_READWRITE: return L"RW";
    case PAGE_WRITECOPY: return L"RW(wc)"; case PAGE_NOACCESS: return L"-";
    }
    return F(L"0x%X", p);
}

static void LoadModules(Target& t) {
    t.mods.clear();
    HANDLE s = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 20 && s == INVALID_HANDLE_VALUE; i++) {
        s = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, t.pid);
        if (s == INVALID_HANDLE_VALUE && GetLastError() != ERROR_BAD_LENGTH) break;
    }
    if (s == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me{ sizeof(me) };
    if (Module32FirstW(s, &me)) do {
        Module m; m.base = (u64)me.modBaseAddr; m.size = me.modBaseSize;
        std::wstring real = t.MappedFile(m.base);   // file realmente mappato (affidabile anche con WOW64)
        m.path = real.empty() ? me.szExePath : real;
        m.name = BaseName(m.path);
        t.mods.push_back(m);
    } while (Module32NextW(s, &me));
    CloseHandle(s);

    static const wchar_t* jitMods[] = { L"clr.dll", L"coreclr.dll", L"clrjit.dll", L"mscorwks.dll", L"mono", L"jvm.dll",
        L"v8.dll", L"libcef.dll", L"chrome_elf.dll", L"jscript9.dll", L"chakra", L"luajit", L"lua51.dll", L"xul.dll", L"node.dll" };
    t.jit = false;
    for (auto& m : t.mods) { std::wstring n = Lower(m.name); for (auto j : jitMods) if (Contains(n, j)) t.jit = true; }
    // motori che generano codice a runtime ma non hanno una DLL dedicata: Qt QML, e Chromium/Electron compilati dentro l'exe
    static const wchar_t* jitMods2[] = { L"qt6qml", L"qt5qml", L"webengine", L"electron", L"mscoree.dll", L"python3", L"hermes", L"webview2", L"msedge" };
    for (auto& m : t.mods) { std::wstring n = Lower(m.name); for (auto j : jitMods2) if (Contains(n, j)) t.jit = true; }
    for (auto f : { L"\\icudtl.dat", L"\\v8_context_snapshot.bin", L"\\snapshot_blob.bin" })
        if (!t.dir.empty() && GetFileAttributesW((t.dir + f).c_str()) != INVALID_FILE_ATTRIBUTES) t.jit = true;
}

static void LoadRegions(Target& t) {
    t.regions.clear();
    SYSTEM_INFO si; GetNativeSystemInfo(&si);
    u64 addr = 0, maxAddr = (u64)si.lpMaximumApplicationAddress;
    MEMORY_BASIC_INFORMATION mbi;
    while (addr < maxAddr && VirtualQueryEx(t.h, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State == MEM_COMMIT)
            t.regions.push_back({ (u64)mbi.BaseAddress, (u64)mbi.AllocationBase, (u64)mbi.RegionSize, mbi.State, mbi.Protect, mbi.Type });
        u64 next = (u64)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
}

static std::wstring DescribeAddr(const Target& t, u64 addr, SigState* sigOut = nullptr, bool* inModule = nullptr) {
    const Module* m = t.FindModule(addr);
    if (inModule) *inModule = m != nullptr;
    if (m) {
        SigState s = FileSig(m->path);
        if (sigOut) *sigOut = s;
        return F(L"%s+0x%llX [%s]", m->name.c_str(), addr - m->base, SigText(s));
    }
    if (sigOut) *sigOut = SIG_NONE;
    MEMORY_BASIC_INFORMATION mbi{};
    VirtualQueryEx(t.h, (LPCVOID)addr, &mbi, sizeof(mbi));
    const wchar_t* type = mbi.Type == MEM_PRIVATE ? L"memoria privata" : mbi.Type == MEM_MAPPED ? L"memoria mappata" : mbi.Type == MEM_IMAGE ? L"immagine non in lista moduli" : L"memoria non valida";
    return F(L"0x%llX (%s, fuori da ogni modulo)", addr, type);
}

// ───────────────────────────── 1. moduli caricati ─────────────────────────────

static bool RiskyDir(const std::wstring& lowerPath) {
    static const wchar_t* bad[] = { L"\\temp\\", L"\\appdata\\", L"\\downloads\\", L"\\desktop\\", L"\\users\\public\\", L"\\programdata\\", L"\\$recycle.bin\\" };
    for (auto b : bad) if (Contains(lowerPath, b)) return true;
    return false;
}

static void CheckModules(Target& t) {
    std::wstring win = Lower(WinDir()) + L"\\", gameDir = Lower(t.dir) + L"\\";
    for (auto& m : t.mods) {
        SigState s = FileSig(m.path);
        if (s == SIG_TRUSTED) continue;
        std::wstring lp = Lower(m.path);
        bool inGame = lp.compare(0, gameDir.size(), gameDir) == 0;
        bool inWin = lp.compare(0, win.size(), win) == 0;
        Sev sev;
        if (_wcsicmp(m.path.c_str(), t.path.c_str()) == 0) sev = S_INFO;   // l'eseguibile del gioco stesso
        else if (s == SIG_ERROR) sev = S_HIGH;                      // DLL caricata e poi cancellata/nascosta
        else if (s == SIG_UNTRUSTED) sev = S_HIGH;              // firma rotta = file manomesso
        else if (RiskyDir(lp) || inWin) sev = S_HIGH;
        else if (inGame) sev = S_LOW;
        else sev = S_MEDIUM;
        Report(sev, L"DLL", F(L"Modulo %s nel processo: %s", SigText(s), m.name.c_str()),
            F(L"%s  base=0x%llX%s", m.path.c_str(), m.base, inGame ? L"  (cartella del gioco)" : L"  (FUORI dalla cartella del gioco)"));
    }
}

// ───────────────────────────── 2. memoria (manual map / shellcode) ─────────────────────────────

// Cosa contiene un'allocazione privata eseguibile: distingue un trampolino di pochi byte da una DLL intera mappata a mano.
struct MemTraits {
    bool dosStub = false; int sectionNames = 0, apiNames = 0, cheatWords = 0, prologues = 0;
    std::wstring apis, words;
    std::wstring Describe() const {
        std::wstring s = F(L" | contenuto: %d prologhi di funzione", prologues);
        if (apiNames) s += F(L", %d nomi di API (%s)", apiNames, apis.c_str());
        if (sectionNames) s += F(L", %d nomi di sezione PE", sectionNames);
        if (dosStub) s += L", testo dell'intestazione DOS";
        if (cheatWords) s += F(L", parole da cheat: %s", words.c_str());
        return s;
    }
};
static MemTraits AnalyzePrivateCode(const Target& t, const std::vector<std::pair<u64, u64>>& parts) {
    MemTraits tr;
    static const char* apis[] = { "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "VirtualProtect", "GetAsyncKeyState", "ReadProcessMemory", "WriteProcessMemory",
        "CreateToolhelp32Snapshot", "NtQueryVirtualMemory", "D3D11CreateDeviceAndSwapChain", "SetWindowsHookExW", "GetModuleHandleA" };
    static const char* sections[] = { ".text\0\0", ".rdata\0", ".reloc\0", ".pdata\0" };
    static const char* words[] = { "imgui", "aimbot", "triggerbot", "wallhack", "norecoil", "no recoil", "silent aim", "silentaim", "esp box", "skeleton esp", "magic bullet", "godmode" };
    std::set<const char*> seenApi, seenSec, seenWord;
    std::vector<BYTE> buf(0x10000), low;
    u64 budget = 8ull << 20;        // al massimo 8 MB per allocazione
    for (auto& [base, size] : parts) {
        for (u64 o = 0; o < size && budget; o += buf.size()) {
            SIZE_T n = (SIZE_T)std::min<u64>({ buf.size(), size - o, budget });
            if (!t.Read(base + o, buf.data(), n)) continue;
            budget -= n;
            const BYTE* b = buf.data(); const BYTE* e = b + n;
            auto has = [&](const BYTE* hb, const BYTE* he, const char* s, size_t l) { return std::search(hb, he, (const BYTE*)s, (const BYTE*)s + l) != he; };
            if (!tr.dosStub && has(b, e, "This program cannot be run in DOS mode", 38)) tr.dosStub = true;
            for (auto s : sections) if (!seenSec.count(s) && has(b, e, s, 7)) seenSec.insert(s);
            for (auto s : apis) if (!seenApi.count(s) && has(b, e, s, strlen(s))) { seenApi.insert(s); if (seenApi.size() <= 3) tr.apis += (tr.apis.empty() ? L"" : L", ") + Wide(s); }
            low.assign(b, e);
            for (auto& c : low) if (c >= 'A' && c <= 'Z') c += 32;
            for (auto s : words) if (!seenWord.count(s) && has(low.data(), low.data() + low.size(), s, strlen(s))) { seenWord.insert(s); tr.words += (tr.words.empty() ? L"" : L", ") + Wide(s); }
            for (SIZE_T i = 0; i + 4 <= n; i++)     // inizi di funzione tipici del codice x64 compilato: sub rsp,N / mov [rsp+N],rbx
                if (b[i] == 0x48 && ((b[i + 1] == 0x83 && b[i + 2] == 0xEC) || (b[i + 1] == 0x89 && b[i + 2] == 0x5C && b[i + 3] == 0x24))) tr.prologues++;
        }
    }
    tr.sectionNames = (int)seenSec.size(); tr.apiNames = (int)seenApi.size(); tr.cheatWords = (int)seenWord.size();
    return tr;
}

static void CheckMemory(Target& t) {
    int shown = 0, hidden = 0;
    auto emit = [&](Sev s, const std::wstring& title, const std::wstring& det) {
        if (shown < 30 || s >= S_HIGH) { Report(s, L"MEMORIA", title, det); shown++; } else hidden++;
    };

    // per allocazione: protezioni presenti (serve per riconoscere un layout "da PE")
    struct Alloc { u64 size = 0; bool exec = false, nonExec = false, pe = false; u64 execBase = 0; DWORD execProt = 0; u64 execSize = 0; std::vector<std::pair<u64, u64>> parts; };
    std::map<u64, Alloc> privAllocs;
    std::set<u64> reportedImages;

    for (auto& r : t.regions) {
        bool exec = IsExec(r.protect);
        if (r.type == MEM_PRIVATE) {
            Alloc& a = privAllocs[r.allocBase];
            a.size += r.size;
            if (!(r.protect & (PAGE_NOACCESS | PAGE_GUARD))) a.parts.push_back({ r.base, r.size });
            if (exec) { a.exec = true; a.execSize += r.size; if (!a.execBase) { a.execBase = r.base; a.execProt = r.protect; } }
            else if (!(r.protect & (PAGE_NOACCESS | PAGE_GUARD))) a.nonExec = true;
            if (r.base == r.allocBase) {
                BYTE hdr[0x400];
                if (t.Read(r.base, hdr, sizeof(hdr)) && hdr[0] == 'M' && hdr[1] == 'Z') {
                    LONG e = *(LONG*)(hdr + 0x3C);
                    if (e > 0 && e < 0x3F0 && *(DWORD*)(hdr + e) == IMAGE_NT_SIGNATURE) a.pe = true;
                }
            }
        }
        else if (r.type == MEM_MAPPED && exec) {
            emit(S_HIGH, L"Memoria mappata (non immagine) eseguibile", F(L"0x%llX size=0x%llX prot=%s file=%s", r.base, r.size, ProtText(r.protect).c_str(), t.MappedFile(r.base).c_str()));
        }
        else if (r.type == MEM_IMAGE) {
            bool known = false;
            for (auto& m : t.mods) if (m.base == r.allocBase) { known = true; break; }
            if (!known && reportedImages.insert(r.allocBase).second) {
                std::wstring f = t.MappedFile(r.allocBase);
                SigState s = f.empty() ? SIG_ERROR : FileSig(f);
                if (s != SIG_TRUSTED)
                    emit(S_HIGH, L"Immagine PE mappata ma assente dalla lista moduli (modulo nascosto/unlinked)",
                        F(L"base=0x%llX file=%s [%s]", r.allocBase, f.empty() ? L"<sconosciuto>" : f.c_str(), SigText(s)));
            }
        }
    }

    // molte allocazioni eseguibili distinte = un motore che genera codice (anche se non riconosciuto dal nome): un'iniezione ne crea poche
    int execAllocs = 0;
    for (auto& [base, a] : privAllocs) if (a.exec) execAllocs++;
    bool manyExec = execAllocs >= 8;
    for (auto& [base, a] : privAllocs) {
        MemTraits tr; std::wstring where = F(L"allocazione=0x%llX size=0x%llX codice=0x%llX (%s, 0x%llX byte)", base, a.size, a.execBase, ProtText(a.execProt).c_str(), a.execSize);
        if (a.exec) tr = AnalyzePrivateCode(t, a.parts);
        if (a.exec && tr.cheatWords >= (t.jit ? 2 : 1)) {
            emit(S_CRITICAL, L"Codice in memoria privata con stringhe tipiche di un cheat", where + tr.Describe()); continue;
        }
        if (a.exec && !a.pe && (tr.dosStub || tr.sectionNames >= 2)) {
            emit(S_CRITICAL, L"PE mappato a mano con intestazione cancellata solo in parte (ne restano i pezzi in memoria privata eseguibile)", where + tr.Describe()); continue;
        }
        // il codice generato a runtime (JIT) non contiene i nomi delle API di Windows: una DLL compilata sì
        if (a.exec && !a.pe && tr.apiNames >= 2 && tr.prologues >= 20) {
            emit(t.jit ? S_HIGH : S_CRITICAL, L"DLL compilata mappata a mano in memoria privata: intestazione cancellata, ma codice e nomi delle API sono ancora lì", where + tr.Describe()); continue;
        }
        if (a.exec && !a.pe && !t.jit && !manyExec && tr.prologues >= 40 && a.execSize >= 0x2000) {
            emit(S_HIGH, L"Codice compilato in memoria privata, fuori da ogni modulo", where + tr.Describe()); continue;
        }
        if (a.pe && a.exec) {
            emit(S_CRITICAL, L"PE manualmente mappato in memoria privata (header MZ/PE + pagine eseguibili)",
                F(L"allocazione=0x%llX size=0x%llX", base, a.size));
        } else if (a.pe) {
            emit(S_MEDIUM, L"Header PE in memoria privata (payload/DLL in buffer)", F(L"allocazione=0x%llX size=0x%llX", base, a.size));
        } else if (a.exec && a.nonExec && a.size >= 0x3000) {
            emit(t.jit ? S_MEDIUM : S_HIGH, L"Allocazione privata con layout da PE (sezioni X + R/RW): tipico manual map con header cancellati",
                F(L"allocazione=0x%llX size=0x%llX codice=0x%llX (%s, 0x%llX byte)%s", base, a.size, a.execBase, ProtText(a.execProt).c_str(), a.execSize, t.jit ? L"  [runtime JIT presente: possibile falso positivo]" : L""));
        } else if (a.exec && g_strictRwx && !t.jit && (a.execProt & 0xFF) == PAGE_EXECUTE_READWRITE && a.execSize > 0x1000) {
            // una sola pagina RWX è la dimensione dei trampolini degli hook di programmi legittimi (shell alternative, overlay): non basta
            emit(S_HIGH, L"Memoria privata RWX in un processo di sistema: area tipica del codice iniettato da un driver",
                F(L"0x%llX size=0x%llX | i processi di Windows non creano memoria scrivibile ed eseguibile insieme", a.execBase, a.execSize));
        } else if (a.exec) {
            emit(t.jit ? S_LOW : S_MEDIUM, L"Memoria privata eseguibile (shellcode / trampolino / JIT)",
                F(L"0x%llX size=0x%llX prot=%s", a.execBase, a.execSize, ProtText(a.execProt).c_str()));
        }
    }
    if (hidden) Report(S_INFO, L"MEMORIA", F(L"...altre %d regioni sospette di gravità minore non elencate", hidden));
}

// Module stomping: codice di una DLL legittima sovrascritto in memoria. Le pagine di codice di una DLL sono condivise
// tra tutti i processi; quando un processo le modifica, Windows gliene dà una copia privata. Contare le pagine di
// codice non più condivise rivela la sovrascrittura senza dover rileggere il file dal disco.
static void CheckImageStomping(Target& t) {
    for (auto& m : t.mods) {
        std::vector<u64> pages; std::vector<std::pair<u64, DWORD>> execRegions;
        for (auto& r : t.regions) {
            if (r.type != MEM_IMAGE || r.allocBase != m.base || !IsExec(r.protect)) continue;
            execRegions.push_back({ r.base, r.protect });
            for (u64 a = r.base; a < r.base + r.size; a += 0x1000) pages.push_back(a);
        }
        if (pages.empty()) continue;
        bool isMain = _wcsicmp(m.path.c_str(), t.path.c_str()) == 0;

        // 1) sezioni di codice lasciate scrivibili: nel file non lo sono
        BYTE hdr[0x1000];
        if (t.Read(m.base, hdr, sizeof(hdr)) && hdr[0] == 'M' && hdr[1] == 'Z') {
            LONG lf = *(LONG*)(hdr + 0x3C);
            if (lf > 0 && lf < 0xE00 && *(DWORD*)(hdr + lf) == IMAGE_NT_SIGNATURE) {
                auto nt = (IMAGE_NT_HEADERS64*)(hdr + lf);
                auto sec = IMAGE_FIRST_SECTION(nt); WORD ns = nt->FileHeader.NumberOfSections;
                if ((BYTE*)(sec + ns) <= hdr + sizeof(hdr))
                    for (auto& [rb, prot] : execRegions) {
                        if ((prot & 0xFF) != PAGE_EXECUTE_READWRITE && (prot & 0xFF) != PAGE_EXECUTE_WRITECOPY) continue;
                        DWORD rva = (DWORD)(rb - m.base);
                        for (WORD i = 0; i < ns; i++)
                            if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + std::max<DWORD>(sec[i].Misc.VirtualSize, 1) && !(sec[i].Characteristics & IMAGE_SCN_MEM_WRITE)) {
                                char nm[9] = {}; memcpy(nm, sec[i].Name, 8);
                                Report(isMain ? S_MEDIUM : S_HIGH, L"STOMPING", F(L"Sezione di codice resa scrivibile in memoria: %s (%S)", m.name.c_str(), nm),
                                    F(L"0x%llX prot=%s | nel file la sezione è di sola esecuzione: qualcuno ha cambiato i permessi per modificarla", rb, ProtText(prot).c_str()));
                                break;
                            }
                    }
            }
        }

        // 2) pagine di codice non più condivise
        size_t stride = pages.size() > 8192 ? pages.size() / 8192 + 1 : 1;
        std::vector<PSAPI_WORKING_SET_EX_INFORMATION> ws;
        for (size_t i = 0; i < pages.size(); i += stride) { PSAPI_WORKING_SET_EX_INFORMATION w{}; w.VirtualAddress = (PVOID)pages[i]; ws.push_back(w); }
        if (!QueryWorkingSetEx(t.h, ws.data(), (DWORD)(ws.size() * sizeof(ws[0])))) continue;
        size_t valid = 0, priv = 0; u64 first = 0;
        for (auto& w : ws) if (w.VirtualAttributes.Valid) { valid++; if (!w.VirtualAttributes.Shared) { if (!priv) first = (u64)w.VirtualAddress; priv++; } }
        priv *= stride;
        // pochi hook modificano 1-3 pagine (overlay, antivirus): si segnala solo una sovrascrittura estesa
        if (priv >= 8 || (valid >= 8 && priv * 2 > valid * stride))
            Report(isMain ? S_LOW : S_HIGH, L"STOMPING", F(L"Codice di %s sovrascritto in memoria (module stomping): circa %zu pagine modificate", m.name.c_str(), priv),
                F(L"%s | prima pagina modificata 0x%llX%s", m.path.c_str(), first, isMain ? L" | è l'eseguibile principale: può essere un packer o una protezione" : L" | una DLL usata come contenitore per codice estraneo"));
    }
}

// ───────────────────────────── 3. thread ─────────────────────────────

static void CheckThreads(Target& t) {
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (s == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te{ sizeof(te) };
    std::map<const Module*, int> foreignThreads;       // thread avviati da moduli non firmati esterni al processo, raggruppati per modulo
    if (Thread32First(s, &te)) do {
        if (te.th32OwnerProcessID != t.pid) continue;
        HANDLE th = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
        if (!th) continue;
        u64 start = 0;
        if (NtQueryInformationThread(th, ThreadQuerySetWin32Start, &start, sizeof(PVOID), nullptr) >= 0 && start) {
            if (!t.FindModule(start)) {
                MEMORY_BASIC_INFORMATION mbi{};
                VirtualQueryEx(t.h, (LPCVOID)start, &mbi, sizeof(mbi));
                Sev sev = mbi.Type == MEM_PRIVATE ? (t.jit ? S_HIGH : S_CRITICAL) : S_HIGH;
                Report(sev, L"THREAD", F(L"Thread %lu con start address fuori da ogni modulo (thread iniettato)", te.th32ThreadID), DescribeAddr(t, start));
            } else {
                const Module* m = t.FindModule(start);
                SigState sg = FileSig(m->path);
                if (sg != SIG_TRUSTED && Lower(m->path).compare(0, t.dir.size(), Lower(t.dir)) != 0) foreignThreads[m]++;
            }
        }
        CloseHandle(th);
    } while (Thread32Next(s, &te));
    CloseHandle(s);
    for (auto& [m, count] : foreignThreads) {
        // un programma installato (es. una shell alternativa) è meno sospetto di una DLL in una cartella qualsiasi
        bool installed = Contains(Lower(m->path), L"\\program files");
        Report(installed ? S_MEDIUM : S_HIGH, L"THREAD", F(L"%d thread avviati dal modulo %s esterno al processo: %s", count, SigText(FileSig(m->path)), m->name.c_str()), m->path);
    }
}

// ───────────────────────────── 4. integrità del codice (hook / patch) ─────────────────────────────

static bool ReadFileAll(const std::wstring& path, std::vector<BYTE>& out) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz; bool ok = false;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart < (1ll << 30)) {
        out.resize((size_t)sz.QuadPart);
        DWORD got = 0; size_t off = 0; ok = true;
        while (off < out.size()) {
            DWORD chunk = (DWORD)std::min<size_t>(out.size() - off, 1 << 24);
            if (!ReadFile(f, out.data() + off, chunk, &got, nullptr) || !got) { ok = false; break; }
            off += got;
        }
    }
    CloseHandle(f);
    return ok;
}

// segue jmp/trampolini per capire dove porta un hook
static u64 FollowJump(const Target& t, u64 a) {
    for (int i = 0; i < 6; i++) {
        BYTE b[16];
        if (!t.Read(a, b, sizeof(b))) break;
        u64 d = 0;
        if (b[0] == 0xE9) d = a + 5 + (LONGLONG) * (int*)(b + 1);
        else if (b[0] == 0xEB) d = a + 2 + (LONGLONG)(signed char)b[1];
        else if (b[0] == 0xFF && b[1] == 0x25) {
            if (t.is32) { DWORD p = *(DWORD*)(b + 2), v = 0; if (t.Read(p, &v, 4)) d = v; }
            else { u64 p = a + 6 + (LONGLONG) * (int*)(b + 2); t.Read(p, &d, 8); }
        }
        else if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) d = *(u64*)(b + 2);
        else if (b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) d = *(u64*)(b + 2);
        else if (b[0] == 0x68 && b[5] == 0xC3) d = *(DWORD*)(b + 1);
        else break;
        if (!d) break;
        a = d;
        if (t.FindModule(a)) break;
    }
    return a;
}

struct Diff { DWORD rva, len; };

static void CheckModuleIntegrity(const Target& t, const Module& m, bool isMain) {
    std::vector<BYTE> file;
    if (!ReadFileAll(m.path, file) || file.size() < 0x200) return;
    auto dos = (IMAGE_DOS_HEADER*)file.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file.size()) return;
    auto nt64 = (IMAGE_NT_HEADERS64*)(file.data() + dos->e_lfanew);
    auto nt32 = (IMAGE_NT_HEADERS32*)nt64;
    if (nt64->Signature != IMAGE_NT_SIGNATURE) return;
    bool pe64 = nt64->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    u64 imageBase = pe64 ? nt64->OptionalHeader.ImageBase : nt32->OptionalHeader.ImageBase;
    DWORD sizeOfImage = pe64 ? nt64->OptionalHeader.SizeOfImage : nt32->OptionalHeader.SizeOfImage;
    DWORD sizeOfHeaders = pe64 ? nt64->OptionalHeader.SizeOfHeaders : nt32->OptionalHeader.SizeOfHeaders;
    IMAGE_DATA_DIRECTORY* dir = pe64 ? nt64->OptionalHeader.DataDirectory : nt32->OptionalHeader.DataDirectory;
    if (sizeOfImage == 0 || sizeOfImage > (512u << 20)) return;
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt64);
    WORD nsec = nt64->FileHeader.NumberOfSections;
    if ((BYTE*)(sec + nsec) > file.data() + file.size()) return;

    // ricostruisce l'immagine come la mapperebbe il loader
    std::vector<BYTE> img(sizeOfImage, 0);
    memcpy(img.data(), file.data(), std::min<size_t>({ sizeOfHeaders, file.size(), img.size() }));
    for (WORD i = 0; i < nsec; i++) {
        u64 va = sec[i].VirtualAddress, raw = sec[i].PointerToRawData, rs = sec[i].SizeOfRawData;
        if (!rs || va >= img.size() || raw >= file.size()) continue;
        rs = std::min<u64>({ rs, img.size() - va, file.size() - raw });
        memcpy(img.data() + va, file.data() + raw, (size_t)rs);
    }
    // relocation
    u64 delta = m.base - imageBase;
    IMAGE_DATA_DIRECTORY rd = dir[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta && rd.VirtualAddress && rd.Size && (u64)rd.VirtualAddress + rd.Size <= img.size()) {
        DWORD off = 0;
        while (off + 8 <= rd.Size) {
            auto blk = (IMAGE_BASE_RELOCATION*)(img.data() + rd.VirtualAddress + off);
            if (blk->SizeOfBlock < 8 || off + blk->SizeOfBlock > rd.Size) break;
            WORD* e = (WORD*)(blk + 1);
            DWORD n = (blk->SizeOfBlock - 8) / 2;
            for (DWORD i = 0; i < n; i++) {
                u64 at = (u64)blk->VirtualAddress + (e[i] & 0xFFF);
                int type = e[i] >> 12;
                if (type == IMAGE_REL_BASED_DIR64 && at + 8 <= img.size()) *(u64*)(img.data() + at) += delta;
                else if (type == IMAGE_REL_BASED_HIGHLOW && at + 4 <= img.size()) *(DWORD*)(img.data() + at) += (DWORD)delta;
            }
            off += blk->SizeOfBlock;
        }
    }
    // export -> nomi simbolici
    std::vector<std::pair<DWORD, std::string>> exps;
    IMAGE_DATA_DIRECTORY ed = dir[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (ed.VirtualAddress && (u64)ed.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) <= img.size()) {
        auto ex = (IMAGE_EXPORT_DIRECTORY*)(img.data() + ed.VirtualAddress);
        u64 sz = img.size();
        if ((u64)ex->AddressOfFunctions + 4ull * ex->NumberOfFunctions <= sz && (u64)ex->AddressOfNames + 4ull * ex->NumberOfNames <= sz &&
            (u64)ex->AddressOfNameOrdinals + 2ull * ex->NumberOfNames <= sz) {
            DWORD* funcs = (DWORD*)(img.data() + ex->AddressOfFunctions);
            DWORD* names = (DWORD*)(img.data() + ex->AddressOfNames);
            WORD* ords = (WORD*)(img.data() + ex->AddressOfNameOrdinals);
            for (DWORD i = 0; i < ex->NumberOfNames; i++) {
                if (ords[i] >= ex->NumberOfFunctions || names[i] >= sz) continue;
                const char* nm = (const char*)img.data() + names[i];
                size_t maxLen = (size_t)(sz - names[i]);
                exps.push_back({ funcs[ords[i]], std::string(nm, strnlen(nm, std::min<size_t>(maxLen, 96))) });
            }
            std::sort(exps.begin(), exps.end());
        }
    }
    auto symbol = [&](DWORD rva) -> std::wstring {
        auto it = std::upper_bound(exps.begin(), exps.end(), std::make_pair(rva, std::string("\x7f")));
        if (it == exps.begin()) return L"";
        --it;
        if (rva - it->first > 0x2000) return L"";
        return rva == it->first ? F(L" (%S)", it->second.c_str()) : F(L" (%S+0x%X)", it->second.c_str(), rva - it->first);
    };

    IMAGE_DATA_DIRECTORY iat = dir[IMAGE_DIRECTORY_ENTRY_IAT];
    std::vector<Diff> diffs;
    u64 diffBytes = 0, scanned = 0;
    std::vector<BYTE> remote(0x1000);
    for (WORD i = 0; i < nsec; i++) {
        DWORD ch = sec[i].Characteristics;
        if (!(ch & IMAGE_SCN_MEM_EXECUTE) || (ch & IMAGE_SCN_MEM_WRITE) || (ch & IMAGE_SCN_MEM_DISCARDABLE)) continue;
        u64 va = sec[i].VirtualAddress, vs = std::max<DWORD>(sec[i].Misc.VirtualSize, 1);
        if (va >= img.size()) continue;
        vs = std::min<u64>(vs, img.size() - va);
        for (u64 o = 0; o < vs; o += 0x1000) {
            SIZE_T n = (SIZE_T)std::min<u64>(0x1000, vs - o);
            if (!t.Read(m.base + va + o, remote.data(), n)) continue;
            scanned += n;
            const BYTE* loc = img.data() + va + o;
            if (memcmp(loc, remote.data(), n) == 0) continue;
            for (SIZE_T k = 0; k < n; k++) {
                if (loc[k] == remote[k]) continue;
                DWORD rva = (DWORD)(va + o + k);
                if (iat.Size && rva >= iat.VirtualAddress && rva < iat.VirtualAddress + iat.Size) continue;
                diffBytes++;
                if (!diffs.empty() && rva <= diffs.back().rva + diffs.back().len + 8) diffs.back().len = rva - diffs.back().rva + 1;
                else diffs.push_back({ rva, 1 });
            }
        }
    }
    if (diffs.empty()) return;

    if (diffs.size() > 150 || (scanned && diffBytes * 5 > scanned)) {
        Report(isMain ? S_LOW : S_MEDIUM, L"INTEGRITA",
            F(L"%s: codice in memoria molto diverso dal file (%llu byte in %zu zone)", m.name.c_str(), diffBytes, diffs.size()),
            L"Tipico di packer/protector (VMProtect, Themida, Denuvo) oppure di modulo sostituito (hollowing). Da valutare a mano.");
        return;
    }
    int shown = 0;
    for (auto& d : diffs) {
        if (shown++ >= 8) { Report(S_INFO, L"INTEGRITA", F(L"%s: altre %zu zone modificate non elencate", m.name.c_str(), diffs.size() - 8)); break; }
        u64 addr = m.base + d.rva;
        BYTE cur[12] = {}, org[12] = {};
        DWORD n = std::min<DWORD>(d.len, 12);
        t.Read(addr, cur, n);
        memcpy(org, img.data() + d.rva, std::min<size_t>(n, img.size() - d.rva));
        std::wstring sc, so;
        for (DWORD k = 0; k < n; k++) { sc += F(L"%02X ", cur[k]); so += F(L"%02X ", org[k]); }

        // il primo byte del salto può coincidere con l'originale: si prova anche qualche byte prima
        u64 dest = addr;
        for (u64 back = 0; back <= 5 && dest == addr; back++) {
            u64 d2 = FollowJump(t, addr - back);
            if (d2 != addr - back) { dest = d2; break; }
        }
        Sev sev = S_HIGH;
        std::wstring where = L"patch dei byte (nessun salto riconosciuto)";
        if (dest != addr) {
            SigState ds; bool inMod;
            std::wstring dd = DescribeAddr(t, dest, &ds, &inMod);
            where = L"HOOK -> " + dd;
            if (!inMod) sev = S_CRITICAL;
            else if (ds == SIG_TRUSTED) sev = S_LOW;      // overlay legittimi (Steam, Discord, driver GPU...)
            else sev = S_HIGH;
        }
        Report(sev, L"INTEGRITA", F(L"Codice modificato in %s+0x%X%s", m.name.c_str(), d.rva, symbol(d.rva).c_str()),
            F(L"%u byte | ora: %s| originale: %s| %s", d.len, sc.c_str(), so.c_str(), where.c_str()));
    }
}

static void CheckIntegrity(Target& t) {
    for (auto& m : t.mods) CheckModuleIntegrity(t, m, _wcsicmp(m.path.c_str(), t.path.c_str()) == 0);
}

// ───────────────────────────── 5. handle esterni (cheat external) ─────────────────────────────

// livello di integrità di un processo (0x2000 medio, 0x3000 alto/amministratore, 0x4000 sistema); 0 se non leggibile
static DWORD TokenIntegrity(HANDLE proc) {
    HANDLE tok; DWORD rid = 0;
    if (!OpenProcessToken(proc, TOKEN_QUERY, &tok)) return 0;
    BYTE buf[128]; DWORD cb = 0;
    if (GetTokenInformation(tok, TokenIntegrityLevel, buf, sizeof(buf), &cb)) {
        PSID sid = ((TOKEN_MANDATORY_LABEL*)buf)->Label.Sid;
        rid = *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1);
    }
    CloseHandle(tok);
    return rid;
}
static DWORD PidIntegrity(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    DWORD r = TokenIntegrity(h); CloseHandle(h);
    return r;
}
static const wchar_t* IntegrityText(DWORD rid) { return rid >= 0x4000 ? L"sistema" : rid >= 0x3000 ? L"alto" : rid >= 0x2000 ? L"medio" : rid ? L"basso" : L"?"; }

static std::wstring AccessText(ULONG a) {
    std::wstring s;
    if (a & PROCESS_VM_READ) s += L"VM_READ ";
    if (a & PROCESS_VM_WRITE) s += L"VM_WRITE ";
    if (a & PROCESS_VM_OPERATION) s += L"VM_OPERATION ";
    if (a & PROCESS_CREATE_THREAD) s += L"CREATE_THREAD ";
    if (a & PROCESS_DUP_HANDLE) s += L"DUP_HANDLE ";
    if (a & PROCESS_SUSPEND_RESUME) s += L"SUSPEND_RESUME ";
    return s;
}

static void CheckHandles(Target& t) {
    std::vector<BYTE> buf;
    if (!QuerySystem(SysExtendedHandleInfo, buf)) { Report(S_INFO, L"HANDLE", L"Impossibile enumerare gli handle di sistema"); return; }
    HINFO* hi = (HINFO*)buf.data();
    DWORD self = GetCurrentProcessId();
    PVOID object = nullptr; USHORT typeIdx = 0; bool found = false;
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        if (e.Pid == self && e.Handle == (ULONG_PTR)t.h) { object = e.Object; typeIdx = e.TypeIndex; found = true; break; }
    }
    if (!found) return;

    std::map<DWORD, ULONG> owners;
    std::map<DWORD, HANDLE> dupSrc;
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        DWORD pid = (DWORD)e.Pid;
        if (e.TypeIndex != typeIdx || pid == self || pid == t.pid || pid == 4 || pid == 0) continue;
        const ULONG danger = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE;
        if (!(e.Access & danger)) continue;
        bool match = false;
        if (object) match = e.Object == object;
        else {
            // indirizzi kernel nascosti (non admin): si duplica l'handle e si confronta il PID
            auto it = dupSrc.find(pid);
            if (it == dupSrc.end()) it = dupSrc.insert({ pid, OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid) }).first;
            HANDLE dup = nullptr;
            if (it->second && DuplicateHandle(it->second, (HANDLE)e.Handle, GetCurrentProcess(), &dup, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
                match = GetProcessId(dup) == t.pid;
                CloseHandle(dup);
            }
        }
        if (match) owners[pid] |= e.Access;
    }
    for (auto& d : dupSrc) if (d.second) CloseHandle(d.second);

    auto procs = ProcessList();
    std::wstring win = Lower(WinDir()) + L"\\";
    for (auto& [pid, access] : owners) {
        std::wstring path = ProcPath(pid), name = procs.count(pid) ? procs[pid] : L"<sconosciuto>";
        bool writer = (access & (PROCESS_VM_WRITE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION)) != 0;
        if (path.empty()) {
            static const wchar_t* sysProt[] = { L"csrss.exe", L"lsass.exe", L"services.exe", L"smss.exe", L"wininit.exe", L"msmpeng.exe", L"system", L"registry", L"memory compression" };
            bool sys = false; for (auto s : sysProt) if (_wcsicmp(name.c_str(), s) == 0) sys = true;
            if (!sys) Report(g_elevated ? S_MEDIUM : S_LOW, L"HANDLE", F(L"Processo non ispezionabile con handle sul processo: %s (pid %lu)", name.c_str(), pid),
                AccessText(access) + (g_elevated ? L"" : L"| riesegui come amministratore per identificarlo"));
            continue;
        }
        SigState s = FileSig(path);
        std::wstring lp = Lower(path);
        // Windows non concede diritti di scrittura verso un processo di integrità superiore: se un handle così esiste,
        // è stato duplicato da un processo privilegiato oppure i suoi diritti sono stati alzati da un driver
        DWORD ownerIl = PidIntegrity(pid), targetIl = TokenIntegrity(t.h);
        if (writer && ownerIl && targetIl && ownerIl < targetIl)
            Report(S_HIGH, L"HANDLE", F(L"%s (pid %lu) ha diritti di scrittura sul processo pur avendo un livello di integrità inferiore", name.c_str(), pid),
                F(L"%s | integrità %s contro %s del bersaglio | diritti: %s| impossibile con una normale OpenProcess", path.c_str(), IntegrityText(ownerIl), IntegrityText(targetIl), AccessText(access).c_str()));
        if (s == SIG_TRUSTED && lp.compare(0, win.size(), win) == 0) continue;   // componenti di Windows
        Sev sev = s == SIG_TRUSTED ? (writer ? S_LOW : S_INFO) : (writer ? S_CRITICAL : S_HIGH);
        Report(sev, L"HANDLE", F(L"%s (pid %lu, %s) ha un handle aperto sul processo", name.c_str(), pid, SigText(s)),
            F(L"%s| diritti: %s", path.c_str(), AccessText(access).c_str()));
    }
}

// Handle sui THREAD del gioco: con SET_CONTEXT si dirotta un thread esistente verso il proprio codice senza crearne
// di nuovi (thread hijacking), quindi senza far scattare i controlli sui thread iniettati.
static void CheckThreadHandles(Target& t) {
    std::vector<HANDLE> mine;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te{ sizeof(te) };
    if (Thread32First(snap, &te)) do {
        if (te.th32OwnerProcessID != t.pid || mine.size() >= 512) continue;
        if (HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID)) mine.push_back(h);
    } while (Thread32Next(snap, &te));
    CloseHandle(snap);
    std::vector<BYTE> buf;
    if (mine.empty() || !QuerySystem(SysExtendedHandleInfo, buf)) { for (auto h : mine) CloseHandle(h); return; }
    HINFO* hi = (HINFO*)buf.data();
    DWORD self = GetCurrentProcessId();
    std::set<ULONG_PTR> mineSet; for (auto h : mine) mineSet.insert((ULONG_PTR)h);
    std::set<PVOID> objs; USHORT type = 0;
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        if (e.Pid == self && mineSet.count(e.Handle)) { type = e.TypeIndex; if (e.Object) objs.insert(e.Object); }
    }
    const ULONG danger = THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME;
    std::map<DWORD, ULONG> owners; std::map<DWORD, HANDLE> dupSrc; int dups = 0;
    for (ULONG_PTR i = 0; type && i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        DWORD pid = (DWORD)e.Pid;
        if (e.TypeIndex != type || pid == self || pid == t.pid || pid == 4 || pid == 0 || !(e.Access & danger)) continue;
        bool match = false;
        if (!objs.empty()) match = objs.count(e.Object) != 0;
        else if (dups++ < 20000) {      // senza privilegi gli indirizzi kernel sono nascosti: si duplica l'handle e si chiede a chi appartiene il thread
            auto it = dupSrc.find(pid);
            if (it == dupSrc.end()) it = dupSrc.insert({ pid, OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid) }).first;
            HANDLE dup = nullptr;
            if (it->second && DuplicateHandle(it->second, (HANDLE)e.Handle, GetCurrentProcess(), &dup, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
                match = GetProcessIdOfThread(dup) == t.pid;
                CloseHandle(dup);
            }
        }
        if (match) owners[pid] |= e.Access;
    }
    for (auto& d : dupSrc) if (d.second) CloseHandle(d.second);
    for (auto h : mine) CloseHandle(h);

    auto procs = ProcessList();
    std::wstring win = Lower(WinDir()) + L"\\";
    for (auto& [pid, access] : owners) {
        std::wstring path = ProcPath(pid), name = procs.count(pid) ? procs[pid] : L"<sconosciuto>";
        if (path.empty()) continue;                                              // processi protetti di Windows (csrss ha handle su ogni thread)
        SigState s = FileSig(path);
        if (s == SIG_TRUSTED && Lower(path).compare(0, win.size(), win) == 0) continue;
        bool hijack = (access & THREAD_SET_CONTEXT) != 0;
        std::wstring rights = std::wstring(hijack ? L"SET_CONTEXT (può dirottare l'esecuzione) " : L"") + ((access & THREAD_GET_CONTEXT) ? L"GET_CONTEXT " : L"") + ((access & THREAD_SUSPEND_RESUME) ? L"SUSPEND_RESUME " : L"");
        Report(s == SIG_TRUSTED ? S_LOW : hijack ? S_CRITICAL : S_HIGH, L"HANDLE", F(L"%s (pid %lu, %s) ha un handle sui thread del processo", name.c_str(), pid, SigText(s)), path + L" | diritti: " + rights);
    }
}

// ───────────────────────────── 6. overlay / debugger / tool noti ─────────────────────────────

struct WinPick { DWORD pid; std::vector<RECT> rects; };
static BOOL CALLBACK PickMain(HWND w, LPARAM lp) {
    WinPick* p = (WinPick*)lp; DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (pid != p->pid || !IsWindowVisible(w) || IsIconic(w)) return TRUE;
    RECT r; GetWindowRect(w, &r);
    if (r.right - r.left >= 200 && r.bottom - r.top >= 150) p->rects.push_back(r);     // tutte le finestre "vere" del gioco
    return TRUE;
}
struct OvCtx { Target* t; std::vector<RECT>* games; std::map<DWORD, std::wstring>* procs; };
static BOOL CALLBACK FindOverlays(HWND w, LPARAM lp) {
    OvCtx* c = (OvCtx*)lp; DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (pid == c->t->pid || pid == GetCurrentProcessId() || !IsWindowVisible(w) || IsIconic(w)) return TRUE;
    LONG ex = GetWindowLongW(w, GWL_EXSTYLE);
    if (!(ex & WS_EX_LAYERED) || !(ex & (WS_EX_TRANSPARENT | WS_EX_TOPMOST))) return TRUE;
    DWORD cloaked = 0;
    DwmGetWindowAttribute(w, DWMWA_CLOAKED, &cloaked, sizeof(cloaked));
    if (cloaked) return TRUE;
    RECT r, in; GetWindowRect(w, &r);
    bool covers = false;        // copre almeno metà di una finestra del gioco
    for (auto& g : *c->games) {
        if (!IntersectRect(&in, &r, &g)) continue;
        LONGLONG a = (LONGLONG)(in.right - in.left) * (in.bottom - in.top), ga = (LONGLONG)(g.right - g.left) * (g.bottom - g.top);
        if (a * 2 >= ga) { covers = true; break; }
    }
    if (!covers) return TRUE;
    std::wstring path = ProcPath(pid), name = c->procs->count(pid) ? (*c->procs)[pid] : L"?";
    SigState s = path.empty() ? SIG_ERROR : FileSig(path);
    if (s == SIG_TRUSTED && Lower(path).compare(0, WinDir().size(), Lower(WinDir())) == 0) return TRUE;
    wchar_t title[128] = L"", cls[128] = L"";
    GetWindowTextW(w, title, 128); GetClassNameW(w, cls, 128);
    bool clickThrough = (ex & WS_EX_TRANSPARENT) != 0;
    Sev sev = s == SIG_TRUSTED ? S_LOW : (clickThrough ? S_HIGH : S_MEDIUM);
    Report(sev, L"OVERLAY", F(L"Finestra overlay sopra il gioco da %s (pid %lu, %s)", name.c_str(), pid, SigText(s)),
        F(L"titolo=\"%s\" classe=\"%s\"%s%s | %s", title, cls, (ex & WS_EX_TOPMOST) ? L" TOPMOST" : L"", clickThrough ? L" CLICK-THROUGH" : L"", path.c_str()));
    return TRUE;
}
static void CheckOverlays(Target& t) {
    WinPick p{ t.pid, {} };
    EnumWindows(PickMain, (LPARAM)&p);
    if (p.rects.empty()) return;
    auto procs = ProcessList();
    OvCtx c{ &t, &p.rects, &procs };
    EnumWindows(FindOverlays, (LPARAM)&c);
}

static void CheckDebugger(Target& t) {
    BOOL dbg = FALSE;
    if (CheckRemoteDebuggerPresent(t.h, &dbg) && dbg) Report(S_HIGH, L"DEBUG", L"Un debugger è agganciato al processo del gioco");
}

static BOOL CALLBACK ToolWindows(HWND w, LPARAM) {
    if (!IsWindowVisible(w)) return TRUE;
    wchar_t title[256] = L"";
    GetWindowTextW(w, title, 256);
    std::wstring tl = Lower(title);
    static const wchar_t* bad[] = { L"cheat engine", L"x64dbg", L"x32dbg", L"process hacker", L"system informer", L"reclass", L"extreme injector",
        L"xenos", L"ksdumper", L"dll injector", L"scylla", L"ollydbg", L"cheat table" };
    for (auto b : bad) if (Contains(tl, b)) {
        DWORD pid = 0; GetWindowThreadProcessId(w, &pid);
        Report(S_MEDIUM, L"TOOL", F(L"Finestra di tool noto: \"%s\" (pid %lu)", title, pid), ProcPath(pid));
        break;
    }
    return TRUE;
}
static void CheckTools() {
    static const wchar_t* bad[] = { L"cheatengine", L"cheat engine", L"x64dbg", L"x32dbg", L"ollydbg", L"processhacker", L"systeminformer", L"reclass",
        L"dnspy", L"ksdumper", L"extreme injector", L"extremeinjector", L"xenos", L"httpdebugger", L"scylla", L"ida64", L"idaq", L"windbg", L"kdmapper", L"guidedhacking" };
    for (auto& [pid, name] : ProcessList()) {
        std::wstring n = Lower(name);
        for (auto b : bad) if (Contains(n, b)) { Report(S_MEDIUM, L"TOOL", F(L"Processo di tool noto in esecuzione: %s (pid %lu)", name.c_str(), pid), ProcPath(pid)); break; }
    }
    EnumWindows(ToolWindows, 0);
}

// ───────────────────────────── 7. kernel: integrità, driver ─────────────────────────────

static void CheckKernelPosture() {
    struct { ULONG Length; ULONG Options; } ci{ 8, 0 };
    if (NtQuerySystemInformation(SysCodeIntegrityInfo, &ci, sizeof(ci), nullptr) >= 0) {
        ULONG o = ci.Options;
        if (!(o & 0x01)) Report(S_CRITICAL, L"KERNEL", L"Driver Signature Enforcement DISATTIVATO (si può caricare qualsiasi driver)", F(L"CodeIntegrityOptions=0x%X", o));
        if (o & 0x02) Report(S_CRITICAL, L"KERNEL", L"Test Signing ATTIVO (driver autofirmati caricabili)", F(L"CodeIntegrityOptions=0x%X", o));
        if (o & 0x80) Report(S_HIGH, L"KERNEL", L"Code Integrity in debug mode", F(L"CodeIntegrityOptions=0x%X", o));
        if (o & 0x400) Report(S_INFO, L"KERNEL", L"HVCI (Memory Integrity) attivo: i mapper di driver non firmati sono bloccati");
        else Report(S_LOW, L"KERNEL", L"HVCI (Memory Integrity) NON attivo: i driver manual-mapped (kdmapper e simili) sono possibili", F(L"CodeIntegrityOptions=0x%X", o));
    }
    struct { BOOLEAN Enabled; BOOLEAN NotPresent; } kd{};
    if (NtQuerySystemInformation(SysKernelDebuggerInfo, &kd, sizeof(kd), nullptr) >= 0 && kd.Enabled)
        Report(S_HIGH, L"KERNEL", L"Kernel debugger abilitato", kd.NotPresent ? L"abilitato ma non collegato" : L"debugger COLLEGATO");
}

static const wchar_t* kVulnDrivers[] = {
    L"iqvw64e.sys", L"iqvw64.sys", L"capcom.sys", L"gdrv.sys", L"dbk64.sys", L"dbk32.sys", L"kprocesshacker.sys", L"rtcore64.sys", L"rtcore32.sys",
    L"winring0x64.sys", L"winring0.sys", L"winio64.sys", L"eneio64.sys", L"ene.sys", L"mhyprot2.sys", L"mhyprot3.sys", L"inpoutx64.sys", L"phymemx64.sys",
    L"physmem.sys", L"atillk64.sys", L"asrdrv101.sys", L"asrdrv102.sys", L"asrdrv103.sys", L"asrdrv104.sys", L"asrdrv106.sys", L"glckio2.sys", L"speedfan.sys",
    L"aswarpot.sys", L"dbutil_2_3.sys", L"dbutildrv2.sys", L"msio64.sys", L"hw64.sys", L"bs_def64.sys", L"asupio64.sys", L"asio.sys", L"asio2.sys", L"asio3.sys",
    L"zam64.sys", L"zamguard64.sys", L"viragt64.sys", L"echo_driver.sys", L"gmer64.sys", L"ksdumper.sys", L"blackbonedrv10.sys", L"nvoclock.sys",
    L"cpuz141.sys", L"lha.sys", L"amifldrv64.sys", L"directio64.sys", L"hwrwdrv.sys", L"pcdsrvc_x64.pkms", L"nicm.sys", L"vboxdrv.sys_old", L"procexp152.sys",
};
static bool IsVulnDriver(const std::wstring& lowerName) {
    for (auto v : kVulnDrivers) if (lowerName == v) return true;
    return false;
}

static std::wstring NormalizeDriverPath(const std::wstring& raw) {
    std::wstring p = raw, win = WinDir(), lp = Lower(raw);
    if (lp.compare(0, 12, L"\\systemroot\\") == 0) p = win + L"\\" + raw.substr(12);
    else if (lp.compare(0, 4, L"\\??\\") == 0) p = raw.substr(4);
    else if (lp.compare(0, 9, L"system32\\") == 0) p = win + L"\\" + raw;
    else if (lp.compare(0, 9, L"\\windows\\") == 0) p = win.substr(0, 2) + raw;
    else if (raw.find(L'\\') == std::wstring::npos) {
        // nome senza percorso: di norma in System32\drivers, ma alcuni driver (es. Sysmon) stanno nella cartella di Windows
        p = win + L"\\System32\\drivers\\" + raw;
        if (GetFileAttributesW(p.c_str()) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW((win + L"\\" + raw).c_str()) != INVALID_FILE_ATTRIBUTES) p = win + L"\\" + raw;
    }
    return p;
}

static std::wstring VersionString(const std::wstring& path, const wchar_t* field);

static void CheckDrivers() {
    std::vector<BYTE> buf;
    if (!QuerySystem(SysModuleInformation, buf)) { Report(S_INFO, L"DRIVER", L"Impossibile enumerare i driver caricati"); return; }
    KMODULES* km = (KMODULES*)buf.data();
    int total = 0, bad = 0;
    for (ULONG i = 0; i < km->Count; i++) {
        std::wstring path = NormalizeDriverPath(Wide((const char*)km->Modules[i].FullPathName));
        std::wstring name = Lower(BaseName(path));
        if (name.compare(0, 5, L"dump_") == 0) continue;     // driver di crash dump: non hanno file su disco
        total++;
        if (IsVulnDriver(name)) {
            Report(name == L"procexp152.sys" ? S_LOW : S_CRITICAL, L"DRIVER", F(L"Driver vulnerabile/abusabile caricato: %s", name.c_str()),
                path + L" | usato da mapper (kdmapper ecc.) per ottenere lettura/scrittura kernel"); bad++;
        } else {
            // i mapper copiano il driver vulnerabile con un nome casuale: il nome originale resta scritto nelle risorse del file
            std::wstring orig = Lower(VersionString(path, L"OriginalFilename"));
            if (!orig.empty() && orig != name && IsVulnDriver(orig) && orig != L"procexp152.sys") {
                Report(S_CRITICAL, L"DRIVER", F(L"Driver vulnerabile caricato sotto falso nome: %s è in realtà %s", name.c_str(), orig.c_str()), path + L" | copia rinominata per sfuggire alle liste di blocco"); bad++;
            }
        }
        SigState s = FileSig(path);
        if (s == SIG_ERROR) {
            if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) { Report(S_HIGH, L"DRIVER", F(L"Driver caricato ma il file non esiste più su disco: %s", name.c_str()), path); bad++; }
        }
        else if (s != SIG_TRUSTED) { Report(S_HIGH, L"DRIVER", F(L"Driver kernel %s: %s", SigText(s), name.c_str()), path); bad++; }
    }
    Report(S_INFO, L"DRIVER", F(L"%d driver kernel caricati analizzati, %d anomali", total, bad));

    // servizi driver registrati con percorso in cartelle utente (residui tipici dei loader)
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &root) != ERROR_SUCCESS) return;
    wchar_t sub[256];
    for (DWORD i = 0;; i++) {
        DWORD n = 256;
        if (RegEnumKeyExW(root, i, sub, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        DWORD type = 0, cb = sizeof(type);
        if (RegGetValueW(root, sub, L"Type", RRF_RT_REG_DWORD, nullptr, &type, &cb) != ERROR_SUCCESS || (type != 1 && type != 2)) continue;
        wchar_t img[1024]; cb = sizeof(img);
        if (RegGetValueW(root, sub, L"ImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, img, &cb) != ERROR_SUCCESS) continue;
        std::wstring li = Lower(img), bn = BaseName(li);
        if (RiskyDir(li) || Contains(li, L"\\users\\"))
            Report(S_HIGH, L"DRIVER", F(L"Servizio driver '%s' punta a una cartella utente", sub), img);
        else if (IsVulnDriver(bn) && bn != L"procexp152.sys")
            Report(S_MEDIUM, L"DRIVER", F(L"Servizio registrato per un driver vulnerabile: '%s'", sub), img);
    }
    RegCloseKey(root);
}

// ───────────────────────────── 8. boot / EFI / hypervisor ─────────────────────────────

static bool g_secureBoot = false;

static void CheckBoot() {
    FIRMWARE_TYPE ft = FirmwareTypeUnknown;
    GetFirmwareType(&ft);
    if (ft == FirmwareTypeBios) Report(S_MEDIUM, L"BOOT", L"Avvio Legacy BIOS/CSM: nessun Secure Boot possibile, bootkit non verificabili");
    struct { BOOLEAN Enabled; BOOLEAN Capable; } sb{};
    bool known = NtQuerySystemInformation(SysSecureBootInfo, &sb, sizeof(sb), nullptr) >= 0;
    if (!known) {
        DWORD v = 0, cb = sizeof(v);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State", L"UEFISecureBootEnabled", RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS) { sb.Enabled = v != 0; known = true; }
    }
    g_secureBoot = known && sb.Enabled;
    if (g_secureBoot) Report(S_INFO, L"BOOT", L"Secure Boot attivo");
    else if (ft == FirmwareTypeUefi) Report(S_MEDIUM, L"BOOT", L"Secure Boot DISATTIVATO: cheat EFI / bootkit / mapper pre-boot possono caricarsi senza lasciare tracce in Windows");

    int r[4];
    __cpuid(r, 1);
    if (r[2] & (1 << 31)) {
        __cpuid(r, 0x40000000);
        char vendor[13] = {}; memcpy(vendor, &r[1], 4); memcpy(vendor + 4, &r[2], 4); memcpy(vendor + 8, &r[3], 4);
        std::string v = vendor;
        if (v == "Microsoft Hv") Report(S_INFO, L"HYPERVISOR", L"Hypervisor Microsoft (Hyper-V / VBS) presente");
        else if (v == "VMwareVMware" || v == "VBoxVBoxVBox" || v == "KVMKVMKVM" || v == "TCGTCGTCGTCG" || v == "XenVMMXenVMM" || v.find("prl") == 0)
            Report(S_MEDIUM, L"HYPERVISOR", F(L"Il sistema gira in una macchina virtuale (%S)", vendor), L"Una VM permette di leggere la memoria del gioco dall'host senza alcuna traccia nel guest");
        else Report(S_HIGH, L"HYPERVISOR", F(L"Hypervisor sconosciuto/custom presente: \"%S\"", vendor), L"Possibile hypervisor da cheat (EPT hook, memory hiding)");
    }
}

static void CheckEfiFileOnDisk(const std::wstring& full, const std::wstring& shown);

static void ScanEfiDir(const std::wstring& dir, int depth, int& count) {
    if (depth > 6) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring full = dir + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { ScanEfiDir(full + L"\\", depth + 1, count); continue; }
        std::wstring ln = Lower(fd.cFileName);
        if (ln.size() < 4 || ln.compare(ln.size() - 4, 4, L".efi") != 0) continue;
        count++;
        size_t cut = full.find(L"}\\");
        std::wstring shown = cut == std::wstring::npos ? full : L"ESP:" + full.substr(cut + 1);
        CheckEfiFileOnDisk(full, shown);
        SigState s = FileSig(full);
        FILETIME lt; SYSTEMTIME st; FileTimeToLocalFileTime(&fd.ftLastWriteTime, &lt); FileTimeToSystemTime(&lt, &st);
        std::wstring when = F(L"modificato %04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
        if (s == SIG_NONE) Report(g_secureBoot ? S_MEDIUM : S_HIGH, L"EFI", F(L"Binario EFI NON firmato nella partizione di avvio: %s", fd.cFileName),
            shown + L" | " + when + L" | può essere un loader/mapper EFI (o un bootloader alternativo tipo GRUB/rEFInd)");
        else if (s == SIG_UNTRUSTED) Report(S_LOW, L"EFI", F(L"Binario EFI con firma non verificabile da Windows: %s", fd.cFileName), shown + L" | " + when + L" | normale per shim/GRUB firmati con la UEFI CA di terze parti");
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
static void CheckEsp() {
    if (!g_elevated) { Report(S_INFO, L"EFI", L"Scansione della partizione EFI saltata (servono privilegi di amministratore)"); return; }
    static const GUID espGuid = { 0xc12a7328, 0xf81f, 0x11d2, { 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b } };
    wchar_t vol[MAX_PATH];
    HANDLE fv = FindFirstVolumeW(vol, MAX_PATH);
    if (fv == INVALID_HANDLE_VALUE) return;
    int esps = 0, files = 0;
    do {
        std::wstring v = vol;                       // percorso GUID del volume, con backslash finale
        std::wstring dev = v.substr(0, v.size() - 1);
        HANDLE h = CreateFileW(dev.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        PARTITION_INFORMATION_EX pi{}; DWORD ret = 0;
        bool isEsp = DeviceIoControl(h, IOCTL_DISK_GET_PARTITION_INFO_EX, nullptr, 0, &pi, sizeof(pi), &ret, nullptr) &&
            pi.PartitionStyle == PARTITION_STYLE_GPT && IsEqualGUID(pi.Gpt.PartitionType, espGuid);
        CloseHandle(h);
        if (!isEsp) continue;
        esps++;
        ScanEfiDir(v, 0, files);
    } while (FindNextVolumeW(fv, vol, MAX_PATH));
    FindVolumeClose(fv);
    Report(S_INFO, L"EFI", F(L"%d partizione/i EFI analizzate, %d file .efi verificati", esps, files));
}

// ───────────────────────────── 9. pre-boot dal log TPM (measured boot) ─────────────────────────────

static u64 NowFt() { FILETIME f; GetSystemTimeAsFileTime(&f); return ((u64)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static u64 BootFt() { return NowFt() - GetTickCount64() * 10000ull; }
static std::wstring FtText(u64 ft) {
    FILETIME f{ (DWORD)ft, (DWORD)(ft >> 32) }, l; SYSTEMTIME s;
    if (!FileTimeToLocalFileTime(&f, &l) || !FileTimeToSystemTime(&l, &s)) return L"?";
    return F(L"%04d-%02d-%02d %02d:%02d:%02d", s.wYear, s.wMonth, s.wDay, s.wHour, s.wMinute, s.wSecond);
}

static bool GetTcgLog(std::vector<BYTE>& log, std::wstring& source) {
    TBS_CONTEXT_PARAMS2 p{}; p.version = TBS_CONTEXT_VERSION_TWO; p.includeTpm12 = 1; p.includeTpm20 = 1;
    TBS_HCONTEXT ctx = 0;
    if (Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&p, &ctx) == TBS_SUCCESS) {
        UINT32 sz = 0;
        Tbsi_Get_TCG_Log(ctx, nullptr, &sz);
        if (sz) { log.resize(sz); if (Tbsi_Get_TCG_Log(ctx, log.data(), &sz) != TBS_SUCCESS) log.clear(); else log.resize(sz); }
        Tbsip_Context_Close(ctx);
        if (!log.empty()) { source = L"TPM (avvio corrente)"; return true; }
    }
    // ripiego: file più recente in Logs\MeasuredBoot
    std::wstring dir = WinDir() + L"\\Logs\\MeasuredBoot\\", best; u64 bestT = 0;
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((dir + L"*.log").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    do { u64 tm = ((u64)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime; if (tm > bestT) { bestT = tm; best = dir + fd.cFileName; } } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (best.empty() || !ReadFileAll(best, log)) return false;
    source = BaseName(best);
    return true;
}

struct EfiPath { std::wstring file; bool usb = false, firmware = false, net = false, cdrom = false; int partition = -1; };
static EfiPath ParseDevicePath(const BYTE* p, size_t len) {
    EfiPath r; size_t o = 0;
    while (o + 4 <= len) {
        BYTE type = p[o], sub = p[o + 1]; WORD n = *(WORD*)(p + o + 2);
        if (n < 4 || o + n > len || type == 0x7F) break;
        if (type == 4 && sub == 4) { std::wstring s((const wchar_t*)(p + o + 4), (n - 4) / 2); r.file += s.c_str(); }
        else if (type == 4 && sub == 1 && n >= 8) r.partition = *(int*)(p + o + 4);
        else if (type == 4 && sub == 2) r.cdrom = true;
        else if (type == 4 && (sub == 6 || sub == 7)) r.firmware = true;
        else if (type == 3 && (sub == 5 || sub == 0x0F || sub == 0x10)) r.usb = true;
        else if (type == 3 && (sub == 0x0B || sub == 0x0C || sub == 0x0D || sub == 0x18)) r.net = true;
        o += n;
    }
    return r;
}

static std::string BytesToHex(const BYTE* p, size_t n);

// Binari EFI noti, riconosciuti dall'hash Authenticode SHA-256 che il firmware misura nel log TPM (PCR4).
// L'hash non dipende dal nome né dalla posizione del file: rinominarlo o spostarlo non serve a nasconderlo.
struct KnownEfi { const char* sha256; Sev sev; const wchar_t* title; const wchar_t* name; };
static const KnownEfi kKnownEfi[] = {
    { "ae8b2a05eee456f853b3c0645f9f3ace6c0e11ddcbdf86dbf22692d699063b8c", S_HIGH,
      L"Linux PreLoader nella catena di avvio: bypass di Secure Boot che fa partire codice EFI non firmato", L"Linux PreLoader" },
    { "3c736406d0519632ff6fe82694a06455eef9674d7df9a0efb5e5eb8d4af05253", S_HIGH,
      L"HashTool (kit PreLoader) eseguito all'avvio: è stato registrato a mano l'hash di un binario EFI non firmato", L"HashTool del kit PreLoader" },
    { "905138422ac9b8c18f13189c30b06d3be77c097b59058a63c7fe7204f7a33b5e", S_CRITICAL,
      L"EFI Loader di cheat noto (Xenora) eseguito prima di Windows", L"EFI Loader del cheat Xenora" },
};
static const KnownEfi* FindKnownEfi(const std::string& sha256) {
    for (auto& k : kKnownEfi) if (sha256 == k.sha256) return &k;
    return nullptr;
}

// Analizza un log TCG e segnala le anomalie; restituisce quante ne ha trovate.
static int AnalyzeTcgLog(const std::vector<BYTE>& log, const std::wstring& source) {
    if (log.size() < 64) return 0;
    const BYTE* d = log.data(); size_t n = log.size(), off = 0;
    std::map<WORD, WORD> algSize = { {0x0004, 20}, {0x000B, 32}, {0x000C, 48}, {0x000D, 64}, {0x0012, 32} };
    bool agile = false;
    {   // primo evento: formato SHA1 classico; se è "Spec ID Event03" il resto è crypto-agile
        DWORD type = *(DWORD*)(d + 4), sz = *(DWORD*)(d + 28);
        if (32ull + sz > n) return 0;
        if (type == 3 && sz >= 28 && memcmp(d + 32, "Spec ID Event03", 15) == 0) {
            agile = true;
            DWORD cnt = *(DWORD*)(d + 32 + 24);
            for (DWORD i = 0; i < cnt && 32 + 28 + (i + 1) * 4ull <= 32ull + sz; i++) {
                const BYTE* a = d + 32 + 28 + i * 4; algSize[*(WORD*)a] = *(WORD*)(a + 2);
            }
            off = 32 + sz;
        }
    }
    int apps = 0, flagged = 0, events = 0;
    while (off + 16 <= n) {
        DWORD type = *(DWORD*)(d + off + 4), sz; size_t data;
        std::string sha256;         // digest SHA-256 dell'evento: per le immagini EFI è il loro hash Authenticode
        if (agile) {
            DWORD cnt = *(DWORD*)(d + off + 8); size_t o = off + 12;
            if (cnt > 16) break;
            bool ok = true;
            for (DWORD i = 0; i < cnt; i++) {
                if (o + 2 > n) { ok = false; break; }
                auto it = algSize.find(*(WORD*)(d + o));
                if (it == algSize.end()) { ok = false; break; }
                if (it->first == 0x000B && o + 2 + 32 <= n) sha256 = BytesToHex(d + o + 2, 32);
                o += 2 + it->second;
            }
            if (!ok || o + 4 > n) break;
            sz = *(DWORD*)(d + o); data = o + 4;
        } else {
            if (off + 32 > n) break;
            sz = *(DWORD*)(d + off + 28); data = off + 32;
        }
        if (data + sz > n) break;
        events++;
        if ((type == 0x80000003 || type == 0x80000004 || type == 0x80000005) && sz >= 32) {
            u64 plen = *(u64*)(d + data + 24);
            if (plen <= sz - 32) {
                EfiPath ep = ParseDevicePath(d + data + 32, (size_t)plen);
                std::wstring lf = Lower(ep.file);
                std::wstring origin = ep.usb ? L"USB" : ep.net ? L"rete (PXE)" : ep.cdrom ? L"CD/DVD" : ep.partition >= 0 ? F(L"disco, partizione %d", ep.partition) : ep.firmware ? L"firmware" : L"origine non indicata";
                if (type == 0x80000003) {
                    apps++;
                    if (!sha256.empty()) origin += L" | sha256 " + Wide(sha256.c_str());
                    auto ends = [&](const wchar_t* s) { size_t l = wcslen(s); return lf.size() >= l && lf.compare(lf.size() - l, l, s) == 0; };
                    bool ms = ends(L"\\efi\\microsoft\\boot\\bootmgfw.efi") || ends(L"\\efi\\boot\\bootx64.efi") || ends(L"\\windows\\system32\\winload.efi") || ends(L"\\windows\\system32\\winresume.efi") || ends(L"\\efi\\microsoft\\boot\\memtest.efi");
                    std::wstring shown = ep.file.empty() ? L"<senza percorso>" : ep.file;
                    if (const KnownEfi* k = FindKnownEfi(sha256)) { flagged++; Report(k->sev, L"PREBOOT", k->title, shown + L" | " + origin); }
                    else if (ends(L"\\hashtool.efi") || ends(L"\\preloader.efi") || ends(L"\\loader.efi")) {
                        flagged++;
                        Report(S_HIGH, L"PREBOOT", F(L"File con nome tipico del kit PreLoader nella catena di avvio: %s", shown.c_str()),
                            origin + L" | PreLoader avvia sempre un file chiamato loader.efi dopo che il suo hash è stato registrato con HashTool");
                    }
                    if (ep.usb || ep.net || ep.cdrom) { flagged++; Report(S_HIGH, L"PREBOOT", F(L"Applicazione EFI avviata da supporto esterno prima di Windows: %s", ep.file.empty() ? L"<senza percorso>" : ep.file.c_str()), origin + L" | tipico dei cheat/mapper EFI lanciati da chiavetta (ma anche di un installer o di un live USB)"); }
                    else if (!ep.file.empty() && !ms) { flagged++; Report(S_HIGH, L"PREBOOT", F(L"Applicazione EFI non Microsoft nella catena di boot: %s", ep.file.c_str()), origin + L" | loader EFI di terze parti (cheat, oppure GRUB/shim/rEFInd in dual boot)"); }
                    else Report(S_INFO, L"PREBOOT", F(L"Boot app: %s", ep.file.empty() ? L"<interna al firmware>" : ep.file.c_str()), origin);
                } else if (!ep.file.empty() || ep.usb) {
                    flagged++;
                    Report(S_HIGH, L"PREBOOT", F(L"Driver EFI caricato da file prima di Windows: %s", ep.file.empty() ? L"<senza percorso>" : ep.file.c_str()),
                        origin + (type == 0x80000005 ? L" | driver RUNTIME (resta attivo sotto Windows)" : L" | driver boot-services"));
                }
            }
        }
        off = data + sz;
    }
    Report(S_INFO, L"PREBOOT", F(L"Log TPM analizzato (%s): %d eventi, %d applicazioni EFI, %d anomalie", source.c_str(), events, apps, flagged));
    return flagged;
}

static void CheckMeasuredBoot() {
    std::vector<BYTE> log; std::wstring source;
    if (!GetTcgLog(log, source) || log.size() < 64) {
        Report(S_LOW, L"PREBOOT", L"Nessun log TPM di measured boot disponibile: la catena di pre-boot (EFI) non è verificabile", L"TPM assente/disattivato oppure servono privilegi di amministratore");
        return;
    }
    AnalyzeTcgLog(log, source);
}

// ───────────────────────────── 10. tracce forensi / anti-forensics ─────────────────────────────

static const wchar_t* kTraceNames[] = { L"cheatengine", L"cheat engine", L"kdmapper", L"x64dbg", L"processhacker", L"systeminformer", L"extreme injector",
    L"extremeinjector", L"xenos", L"ksdumper", L"reclass", L"injector", L"dnspy", L"httpdebugger", L"scylla", L"kdu.exe", L"drvmap", L"efimapper", L"dsefix", L"gdrv-loader", L"mapper", L"spoofer", L"cheat", L"aimbot", L"wallhack" };
static bool IsTraceName(const std::wstring& lower) {
    for (auto b : kTraceNames) if (Contains(lower, b)) return true;
    return false;
}

static void CheckServices() {
    struct Svc { const wchar_t* name; const wchar_t* what; Sev stopped; };
    static const Svc svcs[] = {
        { L"SysMain", L"Prefetch/Superfetch", S_HIGH }, { L"EventLog", L"registro eventi", S_HIGH }, { L"PcaSvc", L"Program Compatibility Assistant", S_HIGH },
        { L"DPS", L"Diagnostic Policy Service", S_MEDIUM }, { L"Schedule", L"Utilità di pianificazione", S_MEDIUM }, { L"bam", L"Background Activity Moderator", S_HIGH },
        { L"Appinfo", L"Application Information", S_MEDIUM }, { L"DiagTrack", L"telemetria", S_LOW },
    };
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    u64 boot = BootFt();
    for (auto& sv : svcs) {
        SC_HANDLE s = OpenServiceW(scm, sv.name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if (!s) { if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) Report(sv.stopped, L"SERVIZI", F(L"Servizio %s (%s) rimosso dal sistema", sv.name, sv.what)); continue; }
        SERVICE_STATUS_PROCESS sp{}; DWORD need = 0;
        BYTE cfgBuf[8192]; auto cfg = (QUERY_SERVICE_CONFIGW*)cfgBuf;
        bool disabled = QueryServiceConfigW(s, cfg, sizeof(cfgBuf), &need) && cfg->dwStartType == SERVICE_DISABLED;
        if (QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE*)&sp, sizeof(sp), &need)) {
            if (sp.dwCurrentState != SERVICE_RUNNING)
                Report(sv.stopped, L"SERVIZI", F(L"Servizio %s (%s) NON in esecuzione%s", sv.name, sv.what, disabled ? L" e DISABILITATO" : L""), L"Fermare questi servizi impedisce a Windows di registrare cosa è stato eseguito");
            else if (sp.dwProcessId) {
                HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, sp.dwProcessId);
                FILETIME c, e, k, u;
                if (p && GetProcessTimes(p, &c, &e, &k, &u)) {
                    u64 ct = ((u64)c.dwHighDateTime << 32) | c.dwLowDateTime;
                    if (ct > boot + 15ull * 60 * 10000000)
                        Report(S_MEDIUM, L"SERVIZI", F(L"Servizio %s (%s) riavviato dopo l'avvio del sistema", sv.name, sv.what), F(L"processo creato %s, sistema avviato %s", FtText(ct).c_str(), FtText(boot).c_str()));
                }
                if (p) CloseHandle(p);
            }
        }
        CloseServiceHandle(s);
    }
    CloseServiceHandle(scm);
}

static void CheckPrefetch() {
    DWORD v = 3, cb = sizeof(v);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", L"EnablePrefetcher", RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS && v == 0)
        Report(S_HIGH, L"PREFETCH", L"Prefetch disabilitato dal registro (EnablePrefetcher=0)");
    std::wstring dir = WinDir() + L"\\Prefetch\\";
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((dir + L"*.pf").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_ACCESS_DENIED || !g_elevated) Report(S_INFO, L"PREFETCH", L"Cartella Prefetch non leggibile (servono privilegi di amministratore)");
        else Report(S_HIGH, L"PREFETCH", L"Cartella Prefetch vuota: tracce di esecuzione cancellate");
        return;
    }
    int count = 0, readOnly = 0, tools = 0;
    do {
        count++;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) readOnly++;
        if (IsTraceName(Lower(fd.cFileName)) && tools++ < 12) {
            u64 tm = ((u64)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
            Report(S_MEDIUM, L"PREFETCH", F(L"Traccia di esecuzione di un tool noto: %s", fd.cFileName), L"ultima esecuzione " + FtText(tm));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (readOnly) Report(S_HIGH, L"PREFETCH", F(L"%d file Prefetch in sola lettura: trucco per impedire l'aggiornamento delle tracce", readOnly));
    if (count < 15) Report(S_MEDIUM, L"PREFETCH", F(L"Solo %d file in Prefetch: probabile pulizia recente", count));
    else Report(S_INFO, L"PREFETCH", F(L"%d file Prefetch presenti", count));
}

static void CheckUsnJournal() {
    std::wstring vol = L"\\\\.\\" + WinDir().substr(0, 2);
    HANDLE h = CreateFileW(vol.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) { Report(S_INFO, L"USN", L"USN journal non interrogabile (servono privilegi di amministratore)"); return; }
    USN_JOURNAL_DATA_V0 jd{}; DWORD ret = 0;
    if (!DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &ret, nullptr)) {
        DWORD e = GetLastError();
        if (e == ERROR_JOURNAL_NOT_ACTIVE || e == ERROR_JOURNAL_DELETE_IN_PROGRESS)
            Report(S_HIGH, L"USN", L"USN journal del disco di sistema ELIMINATO/disattivato: la cronologia dei file è stata cancellata");
    } else {
        u64 created = jd.UsnJournalID, boot = BootFt(), now = NowFt();
        std::wstring when = L"journal creato " + FtText(created);
        if (created > boot && created < now) Report(S_HIGH, L"USN", L"USN journal ricreato in questa sessione: cronologia dei file cancellata dopo l'avvio", when);
        else if (created < now && now - created < 48ull * 3600 * 10000000) Report(S_MEDIUM, L"USN", L"USN journal ricreato nelle ultime 48 ore", when);
        else Report(S_INFO, L"USN", L"USN journal integro", when);
    }
    CloseHandle(h);
}

static std::wstring XmlData(const std::wstring& x, const wchar_t* name) {
    for (wchar_t q : { L'\'', L'"' }) {
        std::wstring k = std::wstring(L"Name=") + q + name + q + L">";
        size_t p = x.find(k);
        if (p != std::wstring::npos) { p += k.size(); size_t e = x.find(L"</Data>", p); if (e != std::wstring::npos) return x.substr(p, e - p); }
    }
    return L"";
}
static std::wstring XmlTime(const std::wstring& x) {
    size_t p = x.find(L"SystemTime=");
    return p == std::wstring::npos || p + 31 > x.size() ? L"?" : x.substr(p + 12, 19) + L" UTC";
}
template <class Fn> static bool QueryEvents(const wchar_t* channel, const std::wstring& query, int max, Fn fn) {
    EVT_HANDLE q = EvtQuery(nullptr, channel, query.c_str(), EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) return false;
    EVT_HANDLE ev[16]; DWORD n = 0; int total = 0;
    while (total < max && EvtNext(q, 16, ev, 3000, 0, &n)) {
        for (DWORD i = 0; i < n; i++) {
            if (total++ < max) {
                DWORD used = 0, props = 0;
                EvtRender(nullptr, ev[i], EvtRenderEventXml, 0, nullptr, &used, &props);
                std::wstring xml(used / 2 + 2, 0);
                if (EvtRender(nullptr, ev[i], EvtRenderEventXml, (DWORD)(xml.size() * 2), &xml[0], &used, &props)) { xml.resize(wcslen(xml.c_str())); fn(xml); }
            }
            EvtClose(ev[i]);
        }
    }
    EvtClose(q);
    return true;
}

static void CheckEventLogs() {
    const wchar_t* week = L"TimeCreated[timediff(@SystemTime) <= 604800000]";
    const wchar_t* month = L"TimeCreated[timediff(@SystemTime) <= 2592000000]";
    QueryEvents(L"System", F(L"*[System[(EventID=104) and %s]]", week), 5, [](const std::wstring& x) {
        Report(S_HIGH, L"EVENTLOG", L"Un registro eventi è stato CANCELLATO negli ultimi 7 giorni", XmlTime(x) + L" | canale: " + XmlData(x, L"Channel")); });
    if (!QueryEvents(L"Security", F(L"*[System[(EventID=1102) and %s]]", week), 5, [](const std::wstring& x) {
        Report(S_HIGH, L"EVENTLOG", L"Registro Security cancellato negli ultimi 7 giorni", XmlTime(x)); }) && g_elevated)
        Report(S_LOW, L"EVENTLOG", L"Registro Security non interrogabile");

    // storico dei driver installati: resta anche dopo che il mapper ha scaricato e cancellato il driver
    int shown = 0; std::set<std::wstring> histSeen;
    QueryEvents(L"System", F(L"*[System[(EventID=7045) and %s]]", month), 400, [&](const std::wstring& x) {
        std::wstring img = XmlData(x, L"ImagePath"), svc = XmlData(x, L"ServiceName"), li = Lower(img);
        if (li.find(L".sys") == std::wstring::npos) return;
        std::wstring path = NormalizeDriverPath(img), bn = Lower(BaseName(path));
        bool vuln = IsVulnDriver(bn) && bn != L"procexp152.sys", risky = RiskyDir(li) || Contains(li, L"\\users\\");
        bool gone = GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
        // un file sparito da Program Files/Windows è quasi sempre un aggiornamento o una disinstallazione
        bool installed = Contains(li, L"\\program files") || Contains(li, L"\\windows\\") || Contains(li, L"\\systemroot\\");
        if (!vuln && !risky && (!gone || installed)) return;
        if (!histSeen.insert(Lower(svc) + L"|" + bn).second) return;      // solo l'evento più recente per driver
        if (shown++ >= 15) return;
        Report(vuln || (risky && gone) ? S_HIGH : S_MEDIUM, L"EVENTLOG", F(L"Storico: driver kernel installato come servizio '%s' (%s)", svc.c_str(), BaseName(path).c_str()),
            XmlTime(x) + L" | " + img + (vuln ? L" | DRIVER VULNERABILE usato dai mapper" : L"") + (risky ? L" | da cartella utente" : L"") + (gone ? L" | file non più presente" : L""));
    });
    int ci = 0;
    QueryEvents(L"Microsoft-Windows-CodeIntegrity/Operational", F(L"*[System[(EventID=3004 or EventID=3077) and %s]]", week), 50, [&](const std::wstring& x) {
        std::wstring f = XmlData(x, L"FileNameBuffer");
        if (f.empty()) f = XmlData(x, L"File Name");
        if (ci++ < 6) Report(S_MEDIUM, L"EVENTLOG", L"Code Integrity ha bloccato il caricamento di un file non firmato", XmlTime(x) + L" | " + DeviceToDos(f));
    });
}

static void CheckBam() {
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", 0, KEY_READ, &root) != ERROR_SUCCESS &&
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings", 0, KEY_READ, &root) != ERROR_SUCCESS) {
        Report(S_INFO, L"BAM", L"Cronologia esecuzioni (BAM) non leggibile (servono privilegi di amministratore)"); return;
    }
    u64 boot = BootFt(); int session = 0, low = 0;
    wchar_t sid[256];
    for (DWORD i = 0;; i++) {
        DWORD n = 256;
        if (RegEnumKeyExW(root, i, sid, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        HKEY k;
        if (RegOpenKeyExW(root, sid, 0, KEY_READ, &k) != ERROR_SUCCESS) continue;
        for (DWORD j = 0;; j++) {
            wchar_t name[1024]; BYTE data[64]; DWORD nn = 1024, dn = sizeof(data), type = 0;
            LONG r = RegEnumValueW(k, j, name, &nn, nullptr, &type, data, &dn);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS || type != REG_BINARY || dn < 8 || _wcsnicmp(name, L"\\Device\\", 8) != 0) continue;
            u64 ft = *(u64*)data;
            if (ft < boot) continue;
            session++;
            std::wstring path = DeviceToDos(name), lp = Lower(path);
            bool tool = IsTraceName(Lower(BaseName(path)));
            if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES)
                Report(tool ? S_HIGH : S_MEDIUM, L"BAM", F(L"Eseguito in questa sessione e poi CANCELLATO: %s", BaseName(path).c_str()), path + L" | ultima esecuzione " + FtText(ft));
            else if (tool) Report(S_MEDIUM, L"BAM", F(L"Tool noto eseguito in questa sessione: %s", BaseName(path).c_str()), path + L" | ultima esecuzione " + FtText(ft));
            else if (RiskyDir(lp) && FileSig(path) != SIG_TRUSTED && low++ < 15)
                Report(S_LOW, L"BAM", F(L"Eseguibile non firmato da cartella utente eseguito in questa sessione: %s", BaseName(path).c_str()), path + L" | ultima esecuzione " + FtText(ft));
        }
        RegCloseKey(k);
    }
    RegCloseKey(root);
    Report(S_INFO, L"BAM", F(L"%d programmi eseguiti dall'avvio registrati nel BAM", session));
}

static void CheckSystemPolicies() {
    DWORD v = 1, cb = sizeof(v);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"EnableLUA", RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS && v == 0)
        Report(S_MEDIUM, L"SISTEMA", L"UAC disabilitato (EnableLUA=0): ogni programma gira già con privilegi elevati");
    v = 0; cb = sizeof(v);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", L"DisableRealtimeMonitoring", RRF_RT_REG_DWORD, nullptr, &v, &cb) == ERROR_SUCCESS && v)
        Report(S_LOW, L"SISTEMA", L"Protezione in tempo reale di Windows Defender disattivata");
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        for (DWORD i = 0; i < 12; i++) {
            wchar_t name[1024]; DWORD nn = 1024;
            if (RegEnumValueW(k, i, name, &nn, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            bool named = IsTraceName(Lower(name));
            Report(named ? S_MEDIUM : S_LOW, L"SISTEMA", named ? L"Esclusione di Windows Defender su una cartella dal nome sospetto" : L"Esclusione di Windows Defender configurata",
                std::wstring(name) + L" | i loader di cheat chiedono spesso di escludere la propria cartella");
        }
        RegCloseKey(k);
    }
    // cestino svuotato durante la sessione
    HANDLE tok;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        BYTE buf[256]; DWORD len = 0; LPWSTR sidStr = nullptr;
        if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &len) && ConvertSidToStringSidW(((TOKEN_USER*)buf)->User.Sid, &sidStr)) {
            std::wstring bin = WinDir().substr(0, 3) + L"$Recycle.Bin\\" + sidStr;
            WIN32_FILE_ATTRIBUTE_DATA fa; SHQUERYRBINFO rb{}; rb.cbSize = sizeof(rb);
            if (GetFileAttributesExW(bin.c_str(), GetFileExInfoStandard, &fa) && SHQueryRecycleBinW(WinDir().substr(0, 3).c_str(), &rb) == S_OK) {
                u64 tm = ((u64)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
                if (rb.i64NumItems == 0 && tm > BootFt()) Report(S_LOW, L"SISTEMA", L"Cestino svuotato durante questa sessione", L"ultima modifica " + FtText(tm));
            }
            LocalFree(sidStr);
        }
        CloseHandle(tok);
    }
}

// ───────────────────────────── 11. hardware: dispositivi DMA ─────────────────────────────

// Una scheda DMA è un chip programmabile (FPGA) infilato in uno slot PCIe che legge la memoria del PC e la passa a
// un secondo computer. Il firmware la fa passare per un dispositivo qualunque (scheda di rete, porta parallela...),
// spesso con un driver vero che si carica. Non può però cambiare la fisica: il chip ha un suo tipo di collegamento
// PCIe e di solito non implementa davvero le risorse del dispositivo che imita. È lì che lo si riconosce.
struct PciInfo {
    std::wstring hwLower, desc;
    bool hasClass = false; UINT32 baseClass = 0, subClass = 0;
    UINT32 maxSpeed = 0, maxWidth = 0, problem = 0;     // velocità: 1 = prima generazione (2,5 GT/s), 2 = seconda, 3 = terza
    int ioRanges = -1, memRanges = -1;                  // -1 = non rilevabile
};
// dispositivi che i firmware DMA imitano spesso, con la generazione PCIe dell'hardware vero
static const struct { const wchar_t* id; UINT32 maxSpeed; const wchar_t* name; } kOftenEmulated[] = {
    { L"ven_10ec&dev_8168", 1, L"scheda di rete Realtek RTL8111/8168" }, { L"ven_8086&dev_1533", 1, L"scheda di rete Intel I210" }, { L"ven_8086&dev_1539", 1, L"scheda di rete Intel I211" },
    { L"ven_9710&dev_9900", 1, L"scheda seriale/parallela MosChip MCS9900" }, { L"ven_9710&dev_9912", 1, L"scheda seriale/parallela MosChip MCS9912" },
    { L"ven_1c00&dev_3250", 1, L"scheda seriale/parallela WCH CH382" }, { L"ven_125b&dev_9100", 1, L"scheda seriale/parallela ASIX AX99100" },
};
// punteggio di sospetto DMA: 0 = normale. Il perché finisce in `why`.
static int ScoreDmaSuspect(const PciInfo& d, std::wstring& why) {
    int score = 0;
    auto add = [&](int pts, const std::wstring& w) { score += pts; why += (why.empty() ? L"" : L"; ") + w; };
    if (Contains(d.hwLower, L"ven_10ee")) {
        if (Contains(d.hwLower, L"dev_0666")) add(6, L"identificativo di default dei firmware DMA (pcileech)");
        else add(3, L"produttore Xilinx: sono i chip FPGA delle schede DMA");
    } else if (Contains(d.hwLower, L"ven_1172") || Contains(d.hwLower, L"ven_1204")) add(2, L"produttore di chip FPGA (Altera/Lattice)");
    // classe 07 = porte di comunicazione. Quelle integrate nella scheda madre non sono dispositivi PCI; Intel ne usa una per la gestione remota
    bool comm = d.hasClass && d.baseClass == 7 && !Contains(d.hwLower, L"ven_8086");
    if (comm) add(2, d.subClass == 1 ? L"scheda porta parallela aggiuntiva: rarissima su un PC da gioco ed è uno dei dispositivi più imitati dai firmware DMA"
                                     : L"scheda seriale/di comunicazione aggiuntiva: rara su un PC da gioco e spesso imitata dai firmware DMA");
    bool mismatch = false;
    for (auto& k : kOftenEmulated)
        if (Contains(d.hwLower, k.id) && d.maxSpeed > k.maxSpeed) {
            mismatch = true;
            add(3, F(L"dichiara di essere una %s, che è PCIe di prima generazione, ma il suo collegamento è di generazione %u: l'hardware non è quello dichiarato", k.name, d.maxSpeed));
        }
    if (comm && !mismatch && d.maxSpeed >= 2) add(2, F(L"collegamento PCIe di generazione %u: le vere schede seriali e parallele sono di prima generazione", d.maxSpeed));
    if (comm && d.subClass == 1 && d.ioRanges == 0 && d.memRanges >= 0) add(3, L"nessuna porta di I/O assegnata: una vera porta parallela funziona solo attraverso quelle");
    if (score > 0 && d.problem) add(1, F(L"il driver non funziona (codice %u)", d.problem));
    return score;
}
static Sev DmaSeverity(int score) { return score >= 6 ? S_CRITICAL : score >= 4 ? S_HIGH : score == 3 ? S_MEDIUM : S_LOW; }

static bool DevPropU32(HDEVINFO di, SP_DEVINFO_DATA& dd, const DEVPROPKEY& key, UINT32& v) {
    DEVPROPTYPE type = 0; BYTE b[16] = {}; DWORD sz = 0;
    if (!SetupDiGetDevicePropertyW(di, &dd, &key, &type, b, sizeof(b), &sz, 0)) return false;
    if (type == DEVPROP_TYPE_UINT32) v = *(UINT32*)b; else if (type == DEVPROP_TYPE_UINT16) v = *(UINT16*)b; else if (type == DEVPROP_TYPE_BYTE) v = b[0]; else return false;
    return true;
}
static u64 DevPropTime(HDEVINFO di, SP_DEVINFO_DATA& dd, const DEVPROPKEY& key) {
    DEVPROPTYPE type = 0; FILETIME ft{}; DWORD sz = 0;
    if (!SetupDiGetDevicePropertyW(di, &dd, &key, &type, (BYTE*)&ft, sizeof(ft), &sz, 0) || type != DEVPROP_TYPE_FILETIME) return 0;
    return ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}
static PciInfo ReadPciInfo(HDEVINFO di, SP_DEVINFO_DATA& dd, bool present) {
    PciInfo d;
    wchar_t hw[1024] = L"", desc[256] = L"", compat[2048] = {};
    SetupDiGetDeviceRegistryPropertyW(di, &dd, SPDRP_HARDWAREID, nullptr, (BYTE*)hw, sizeof(hw) - 4, nullptr);
    SetupDiGetDeviceRegistryPropertyW(di, &dd, SPDRP_DEVICEDESC, nullptr, (BYTE*)desc, sizeof(desc) - 2, nullptr);
    SetupDiGetDeviceRegistryPropertyW(di, &dd, SPDRP_COMPATIBLEIDS, nullptr, (BYTE*)compat, sizeof(compat) - 4, nullptr);
    d.hwLower = Lower(hw); d.desc = desc;
    // la classe è scritta anche negli identificativi compatibili (CC_0701 = classe 07, sottoclasse 01): resta lì anche per i dispositivi rimossi
    for (const wchar_t* c = compat; *c && !d.hasClass; c += wcslen(c) + 1) {
        std::wstring lc = Lower(c); size_t p = lc.find(L"&cc_");
        if (p != std::wstring::npos && lc.size() >= p + 8) { UINT32 v = wcstoul(lc.substr(p + 4, 4).c_str(), nullptr, 16); d.baseClass = v >> 8; d.subClass = v & 0xFF; d.hasClass = true; }
    }
    DevPropU32(di, dd, DEVPKEY_PciDevice_MaxLinkSpeed, d.maxSpeed);
    DevPropU32(di, dd, DEVPKEY_PciDevice_MaxLinkWidth, d.maxWidth);
    DevPropU32(di, dd, DEVPKEY_Device_ProblemCode, d.problem);
    if (present) {      // risorse hardware effettivamente assegnate al dispositivo
        LOG_CONF lc = 0;
        if (CM_Get_First_Log_Conf(&lc, dd.DevInst, ALLOC_LOG_CONF) == CR_SUCCESS) {
            d.ioRanges = d.memRanges = 0;
            RES_DES rd = (RES_DES)lc, next = 0; RESOURCEID type = 0;
            while (CM_Get_Next_Res_Des(&next, rd, ResType_All, &type, 0) == CR_SUCCESS) {
                if (type == ResType_IO) d.ioRanges++; else if (type == ResType_Mem || type == ResType_MemLarge) d.memRanges++;
                if (rd != (RES_DES)lc) CM_Free_Res_Des_Handle(rd);
                rd = next;
            }
            if (rd != (RES_DES)lc) CM_Free_Res_Des_Handle(rd);
            CM_Free_Log_Conf_Handle(lc);
        }
    }
    return d;
}

static void CheckDmaDevices() {
    // 1) dispositivi collegati adesso
    std::set<std::wstring> presentIds; int total = 0, flagged = 0;
    HDEVINFO di = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (di != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dd{}; dd.cbSize = sizeof(dd);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(di, i, &dd); i++) {
            wchar_t inst[512] = L""; SetupDiGetDeviceInstanceIdW(di, &dd, inst, 512, nullptr); presentIds.insert(Lower(inst));
            total++;
            PciInfo d = ReadPciInfo(di, dd, true); std::wstring why;
            int score = ScoreDmaSuspect(d, why);
            if (score < 2) continue;
            flagged++;
            Report(DmaSeverity(score), L"DMA", F(L"Possibile scheda DMA: %s", d.desc.empty() ? L"dispositivo PCI senza nome" : d.desc.c_str()),
                F(L"%s | PCIe generazione %u x%u, porte I/O %d, aree di memoria %d | %s", d.hwLower.c_str(), d.maxSpeed, d.maxWidth, d.ioRanges, d.memRanges, why.c_str()));
        }
        SetupDiDestroyDeviceInfoList(di);
    }
    // 2) dispositivi visti in passato e ora assenti: Windows ricorda ogni scheda PCI mai collegata, con le date.
    //    Una scheda DMA tolta prima del controllo resta scritta qui.
    int gone = 0, recent = 0; u64 now = NowFt();
    di = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_ALLCLASSES);
    if (di != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA dd{}; dd.cbSize = sizeof(dd);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(di, i, &dd); i++) {
            wchar_t inst[512] = L""; SetupDiGetDeviceInstanceIdW(di, &dd, inst, 512, nullptr);
            if (presentIds.count(Lower(inst))) continue;
            gone++;
            PciInfo d = ReadPciInfo(di, dd, false); std::wstring why;
            int score = ScoreDmaSuspect(d, why);
            u64 arrived = DevPropTime(di, dd, DEVPKEY_Device_LastArrivalDate), removed = DevPropTime(di, dd, DEVPKEY_Device_LastRemovalDate), first = DevPropTime(di, dd, DEVPKEY_Device_FirstInstallDate);
            std::wstring dates = F(L"prima installazione %s, ultimo collegamento %s, rimozione %s", first ? FtText(first).c_str() : L"?", arrived ? FtText(arrived).c_str() : L"?", removed ? FtText(removed).c_str() : L"?");
            std::wstring name = d.desc.empty() ? L"dispositivo PCI senza nome" : d.desc;
            if (score >= 2) Report(DmaSeverity(score), L"DMA", F(L"Possibile scheda DMA collegata in passato e ora rimossa: %s", name.c_str()), d.hwLower + L" | " + dates + L" | " + why);
            else if (removed && now > removed && now - removed < 14ull * 24 * 3600 * 10000000 && recent++ < 6)
                Report(S_LOW, L"DMA", F(L"Scheda PCI rimossa dal PC negli ultimi 14 giorni: %s", name.c_str()), d.hwLower + L" | " + dates);
        }
        SetupDiDestroyDeviceInfoList(di);
    }
    Report(S_INFO, L"DMA", F(L"%d dispositivi PCI collegati e %d rimossi in passato analizzati, %d sospetti", total, gone, flagged),
        L"Un firmware fatto bene, con collegamento e risorse identici al dispositivo imitato, da Windows non è distinguibile");
}


// ───────────────────────────── 12. DLL scaricate dal processo ─────────────────────────────

static void CheckUnloadedModules(Target& t) {
    if (t.is32) return;
    typedef void (NTAPI* GetTrace)(PULONG*, PULONG*, PVOID*);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = (GetTrace)GetProcAddress(ntdll, "RtlGetUnloadEventTraceEx");
    if (!fn) return;
    bool sameNtdll = false;       // stesso indirizzo di ntdll nei due processi: le variabili stanno agli stessi indirizzi
    for (auto& m : t.mods) if (m.base == (u64)ntdll && _wcsicmp(m.name.c_str(), L"ntdll.dll") == 0) sameNtdll = true;
    if (!sameNtdll) return;
    PULONG pSize = nullptr, pCount = nullptr; PVOID pTrace = nullptr;
    fn(&pSize, &pCount, &pTrace);
    ULONG elemSize = 0, count = 0; u64 arr = 0;
    if (!t.Read((u64)pSize, &elemSize, 4) || !t.Read((u64)pCount, &count, 4) || !t.Read((u64)pTrace, &arr, 8)) return;
    if (!arr || elemSize < 0x5C || elemSize > 0x100 || count == 0 || count > 256) return;
    std::vector<BYTE> buf((size_t)elemSize * count);
    if (!t.Read(arr, buf.data(), buf.size())) return;
    std::wstring sys = WinDir() + L"\\System32\\";
    std::set<std::wstring> seen; int shown = 0;
    for (ULONG i = 0; i < count; i++) {
        const BYTE* e = buf.data() + (size_t)i * elemSize;
        u64 base = *(u64*)e, size = *(u64*)(e + 8);
        if (!base) continue;
        wchar_t nm[33] = {}; memcpy(nm, e + 0x1C, 64);
        std::wstring name = nm, ln = Lower(name);
        if (name.empty() || !seen.insert(ln).second) continue;
        bool loaded = false;
        for (auto& m : t.mods) if (Lower(m.name) == ln) loaded = true;
        if (loaded) continue;
        if (GetFileAttributesW((sys + name).c_str()) != INVALID_FILE_ATTRIBUTES) continue;
        std::wstring inGame = t.dir + L"\\" + name;
        if (GetFileAttributesW(inGame.c_str()) != INVALID_FILE_ATTRIBUTES && FileSig(inGame) == SIG_TRUSTED) continue;
        if (shown++ < 15) Report(S_MEDIUM, L"UNLOAD", F(L"DLL caricata e poi scaricata dal processo: %s", name.c_str()),
            F(L"base=0x%llX size=0x%llX | non è una DLL di System32 né un file firmato del gioco: tipico di un loader che si rimuove dopo l'iniezione", base, size));
    }
}

// ───────────────────────────── 13. streamproof e host overlay (NVIDIA / AMD / Discord...) ─────────────────────────────

static const wchar_t* kOverlayHosts[] = {
    L"nvidia share.exe", L"nvidia overlay.exe", L"nvidia app.exe", L"nvcontainer.exe", L"nvsphelper64.exe", L"nvidia web helper.exe",
    L"amdrsserv.exe", L"amdrssrcext.exe", L"radeonsoftware.exe", L"amdow.exe", L"amddvr.exe",
    L"discord.exe", L"discordptb.exe", L"discordcanary.exe", L"medal.exe", L"medalencoder.exe", L"obs64.exe", L"obs32.exe",
    L"gameoverlayui.exe", L"gameoverlayui64.exe", L"overwolf.exe", L"rtss.exe", L"msiafterburner.exe", L"gamebar.exe", L"gamebarftserver.exe",
};
static bool IsOverlayHost(const std::wstring& lowerName) {
    for (auto h : kOverlayHosts) if (lowerName == h) return true;
    return false;
}

struct SpCtx { std::map<DWORD, std::wstring>* procs; };
static BOOL CALLBACK FindStreamproof(HWND w, LPARAM lp) {
    SpCtx* c = (SpCtx*)lp; DWORD pid = 0;
    GetWindowThreadProcessId(w, &pid);
    if (pid == GetCurrentProcessId() || !IsWindowVisible(w)) return TRUE;
    wchar_t title[128] = L"", cls[128] = L"";
    GetWindowTextW(w, title, 128); GetClassNameW(w, cls, 128);
    DWORD aff = 0;
    bool excluded = GetWindowDisplayAffinity(w, &aff) && aff != WDA_NONE;
    bool looksNvidia = Contains(Lower(title), L"nvidia geforce overlay") || _wcsicmp(cls, L"CEF-OSC-WIDGET") == 0;
    if (!excluded && !looksNvidia) return TRUE;
    std::wstring path = ProcPath(pid), name = c->procs->count(pid) ? (*c->procs)[pid] : L"?";
    SigState s = path.empty() ? SIG_ERROR : FileSig(path);
    bool host = IsOverlayHost(Lower(name));
    LONG ex = GetWindowLongW(w, GWL_EXSTYLE);
    std::wstring det = F(L"titolo=\"%s\" classe=\"%s\" affinity=0x%X%s%s%s | %s", title, cls, aff, (ex & WS_EX_LAYERED) ? L" LAYERED" : L"",
        (ex & WS_EX_TOPMOST) ? L" TOPMOST" : L"", (ex & WS_EX_TRANSPARENT) ? L" CLICK-THROUGH" : L"", path.empty() ? L"<percorso non leggibile>" : path.c_str());
    if (looksNvidia && !path.empty() && (s != SIG_TRUSTED || !host))
        Report(S_HIGH, L"STREAMPROOF", F(L"Finestra che imita l'overlay NVIDIA ma appartiene a %s (pid %lu, %s)", name.c_str(), pid, SigText(s)), det);
    if (!excluded) return TRUE;
    if (s == SIG_TRUSTED && Lower(path).compare(0, WinDir().size(), Lower(WinDir())) == 0) return TRUE;     // componenti di Windows
    Sev sev; const wchar_t* why;
    if (path.empty()) { sev = S_MEDIUM; why = L"processo non ispezionabile"; }
    else if (s != SIG_TRUSTED) { sev = S_HIGH; why = L"processo non firmato: tipico overlay di cheat invisibile a OBS/Discord/screenshot"; }
    else if (host) { sev = S_MEDIUM; why = L"host overlay legittimo che di norma NON si nasconde dalla cattura: possibile finestra dirottata (hijack)"; }
    else { sev = S_LOW; why = L"programma firmato (può essere legittimo, es. password manager)"; }
    Report(sev, L"STREAMPROOF", F(L"Finestra esclusa dalla cattura schermo (streamproof) di %s (pid %lu, %s)", name.c_str(), pid, SigText(s)), det + L" | " + why);
    return TRUE;
}
static void CheckStreamproofWindows() {
    auto procs = ProcessList();
    SpCtx c{ &procs };
    EnumWindows(FindStreamproof, (LPARAM)&c);
}

static bool OpenTarget(Target& t);
// i cheat "streamproof" disegnano dentro un processo overlay legittimo: si cercano codice iniettato e handle esterni su quei processi
static void CheckOverlayHosts(DWORD gamePid) {
    int scanned = 0, denied = 0;
    for (auto& [pid, name] : ProcessList()) {
        if (!IsOverlayHost(Lower(name)) || pid == gamePid || scanned >= 30) continue;
        std::wstring path = ProcPath(pid);
        if (path.empty()) { denied++; continue; }
        SigState s = FileSig(path);
        if (s != SIG_TRUSTED) Report(S_HIGH, L"OVERLAYHOST", F(L"Processo con nome di host overlay ma %s: %s (pid %lu)", SigText(s), name.c_str(), pid), path);
        Target t; t.pid = pid;
        if (!OpenTarget(t)) { denied++; continue; }
        scanned++;
        LoadModules(t); LoadRegions(t);
        g_ctx = F(L"[%s pid %lu] ", name.c_str(), pid);
        g_minSev = S_HIGH;
        std::wstring hostDir = Lower(t.dir) + L"\\";
        for (auto& m : t.mods) {
            // le librerie non firmate nella cartella di installazione dell'host (es. Qt di AMD) sono normali
            if (Lower(m.path).compare(0, hostDir.size(), hostDir) == 0) continue;
            SigState ms = FileSig(m.path);
            if (ms != SIG_TRUSTED) Report(S_HIGH, L"OVERLAYHOST", F(L"Modulo %s caricato nell'host overlay: %s", SigText(ms), m.name.c_str()), m.path);
        }
        CheckMemory(t);
        CheckImageStomping(t);
        CheckThreads(t);
        CheckHandles(t);
        g_ctx.clear(); g_minSev = S_INFO;
        CloseHandle(t.h);
    }
    Report(S_INFO, L"OVERLAYHOST", F(L"%d processi host overlay analizzati, %d non accessibili", scanned, denied),
        denied && !g_elevated ? L"riesegui come amministratore per analizzarli tutti" : L"");
}

// ───────────────────────────── 14. invio cifrato del report ─────────────────────────────
// Schema: ECDH P-256 effimero verso la chiave pubblica del server + AES-256-GCM.
// Nel client non c'è nessun segreto: solo il server (chiave privata) può decifrare.

static bool HexToBytes(const char* hex, std::vector<BYTE>& out) {
    size_t n = strlen(hex);
    if (n % 2) return false;
    out.resize(n / 2);
    for (size_t i = 0; i < n / 2; i++) { unsigned v; if (sscanf_s(hex + i * 2, "%2x", &v) != 1) return false; out[i] = (BYTE)v; }
    return true;
}
static std::string BytesToHex(const BYTE* p, size_t n) {
    std::string s; char b[4];
    for (size_t i = 0; i < n; i++) { sprintf_s(b, "%02x", p[i]); s += b; }
    return s;
}
static std::string SelfSha256() {
    wchar_t me[1024]; GetModuleFileNameW(nullptr, me, 1024);
    std::vector<BYTE> data; BYTE hash[32];
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!ReadFileAll(me, data) || BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return "";
    NTSTATUS st = BCryptHash(alg, nullptr, 0, data.data(), (ULONG)data.size(), hash, 32);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st >= 0 ? BytesToHex(hash, 32) : "";
}

static bool EncryptForServer(const std::string& plain, std::vector<BYTE>& out) {
    std::vector<BYTE> spub;
    if (!HexToBytes(ACS_SERVER_PUBKEY_HEX, spub) || spub.size() != 65 || spub[0] != 4) return false;
    BCRYPT_ALG_HANDLE ecdh = nullptr, aes = nullptr; BCRYPT_KEY_HANDLE eph = nullptr, srv = nullptr, ak = nullptr; BCRYPT_SECRET_HANDLE sec = nullptr;
    bool ok = false; ULONG cb = 0;
    BYTE blob[72], sblob[72], key[32], iv[12], tag[16];
    do {
        if (BCryptOpenAlgorithmProvider(&ecdh, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0) < 0) break;
        if (BCryptGenerateKeyPair(ecdh, &eph, 256, 0) < 0 || BCryptFinalizeKeyPair(eph, 0) < 0) break;
        if (BCryptExportKey(eph, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &cb, 0) < 0 || cb != 72) break;
        BCRYPT_ECCKEY_BLOB hdr{ BCRYPT_ECDH_PUBLIC_P256_MAGIC, 32 };
        memcpy(sblob, &hdr, 8); memcpy(sblob + 8, spub.data() + 1, 64);
        if (BCryptImportKeyPair(ecdh, nullptr, BCRYPT_ECCPUBLIC_BLOB, &srv, sblob, 72, 0) < 0) break;
        if (BCryptSecretAgreement(eph, srv, &sec, 0) < 0) break;

        out.assign({ 'A', 'C', 'S', '1', 4 });                 // intestazione + chiave pubblica effimera (non compressa)
        out.insert(out.end(), blob + 8, blob + 72);
        BYTE info[130]; memcpy(info, out.data() + 4, 65); memcpy(info + 65, spub.data(), 65);
        BCryptBuffer kb[2] = { { (ULONG)sizeof(BCRYPT_SHA256_ALGORITHM), KDF_HASH_ALGORITHM, (PVOID)BCRYPT_SHA256_ALGORITHM }, { sizeof(info), KDF_SECRET_APPEND, info } };
        BCryptBufferDesc kd{ BCRYPTBUFFER_VERSION, 2, kb };
        if (BCryptDeriveKey(sec, BCRYPT_KDF_HASH, &kd, key, 32, &cb, 0) < 0 || cb != 32) break;   // SHA256(Z || ephPub || srvPub)

        if (BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, nullptr, 0) < 0) break;
        if (BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0) < 0) break;
        if (BCryptGenerateSymmetricKey(aes, &ak, nullptr, 0, key, 32, 0) < 0) break;
        if (BCryptGenRandom(nullptr, iv, sizeof(iv), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) break;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai; BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce = iv; ai.cbNonce = sizeof(iv); ai.pbTag = tag; ai.cbTag = sizeof(tag);
        std::vector<BYTE> aad(out.begin(), out.end());
        ai.pbAuthData = aad.data(); ai.cbAuthData = (ULONG)aad.size();
        std::vector<BYTE> ct(plain.size());
        if (BCryptEncrypt(ak, (PUCHAR)plain.data(), (ULONG)plain.size(), &ai, nullptr, 0, ct.data(), (ULONG)ct.size(), &cb, 0) < 0) break;
        out.insert(out.end(), iv, iv + sizeof(iv));
        out.insert(out.end(), tag, tag + sizeof(tag));
        out.insert(out.end(), ct.begin(), ct.begin() + cb);
        ok = true;
    } while (false);
    SecureZeroMemory(key, sizeof(key));
    if (ak) BCryptDestroyKey(ak);
    if (sec) BCryptDestroySecret(sec);
    if (srv) BCryptDestroyKey(srv);
    if (eph) BCryptDestroyKey(eph);
    if (aes) BCryptCloseAlgorithmProvider(aes, 0);
    if (ecdh) BCryptCloseAlgorithmProvider(ecdh, 0);
    return ok;
}

static bool Http(const std::wstring& url, const wchar_t* verb, const BYTE* body, DWORD len, std::string& resp, DWORD& status, std::wstring& err) {
    wchar_t host[256] = L"", path[1024] = L"";
    URL_COMPONENTS uc{}; uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host; uc.dwHostNameLength = 256; uc.lpszUrlPath = path; uc.dwUrlPathLength = 1024;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) { err = L"URL non valido"; return false; }
    bool https = uc.nScheme == INTERNET_SCHEME_HTTPS;
    std::wstring h = Lower(host);
    if (!https && h != L"localhost" && h != L"127.0.0.1") { err = L"HTTP in chiaro è consentito solo verso localhost: usa https://"; return false; }
    HINTERNET s = WinHttpOpen(L"xyre.ac/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0), c = nullptr, r = nullptr;
    bool ok = false; status = 0; resp.clear();
    if (s) {
        WinHttpSetTimeouts(s, 8000, 8000, 15000, 15000);
        c = WinHttpConnect(s, host, uc.nPort, 0);
        if (c) r = WinHttpOpenRequest(c, verb, path, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, https ? WINHTTP_FLAG_SECURE : 0);
        if (r && WinHttpSendRequest(r, L"Content-Type: application/octet-stream\r\n", (DWORD)-1, (LPVOID)body, len, len, 0) && WinHttpReceiveResponse(r, nullptr)) {
            DWORD sz = sizeof(status);
            WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr, &status, &sz, nullptr);
            char buf[4096]; DWORD got = 0;
            while (resp.size() < 65536 && WinHttpReadData(r, buf, sizeof(buf), &got) && got) resp.append(buf, got);
            ok = true;
        } else err = F(L"connessione fallita (errore %lu)", GetLastError());
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);
    return ok;
}

// ───────────────────────────── 15. driver minifilter ─────────────────────────────
// I filtri del file system vedono e possono nascondere ogni accesso ai file: un filtro non firmato o senza
// driver su disco è un forte indizio di un driver che nasconde qualcosa.

static void CheckMinifilters() {
    BYTE buf[4096]; DWORD ret = 0; HANDLE find = INVALID_HANDLE_VALUE;
    HRESULT hr = FilterFindFirst(FilterAggregateBasicInformation, buf, sizeof(buf), &ret, &find);
    if (FAILED(hr)) {
        Report(S_INFO, L"MINIFILTER", g_elevated ? F(L"Impossibile elencare i minifilter (0x%08X)", hr) : L"Elenco dei minifilter saltato (servono privilegi di amministratore)");
        return;
    }
    int total = 0, bad = 0;
    do {
        for (auto info = (FILTER_AGGREGATE_BASIC_INFORMATION*)buf;;) {
            if (info->Flags & FLTFL_AGGREGATE_INFO_IS_MINIFILTER) {
                auto& mf = info->Type.MiniFilter;
                std::wstring name((const wchar_t*)((BYTE*)info + mf.FilterNameBufferOffset), mf.FilterNameLength / 2);
                std::wstring alt((const wchar_t*)((BYTE*)info + mf.FilterAltitudeBufferOffset), mf.FilterAltitudeLength / 2);
                total++;
                wchar_t img[1024] = L""; DWORD cb = sizeof(img);
                std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + name;
                bool hasSvc = RegGetValueW(HKEY_LOCAL_MACHINE, key.c_str(), L"ImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, img, &cb) == ERROR_SUCCESS && img[0];
                std::wstring path = NormalizeDriverPath(hasSvc ? std::wstring(img) : name + L".sys");
                SigState s = FileSig(path);
                std::wstring det = F(L"altitude %s | istanze %lu | %s", alt.c_str(), mf.NumberOfInstances, path.c_str());
                if (!hasSvc && s == SIG_ERROR) { bad++; Report(S_HIGH, L"MINIFILTER", F(L"Minifilter attivo senza servizio né driver su disco: %s", name.c_str()), det); }
                else if (s == SIG_ERROR) { bad++; Report(S_HIGH, L"MINIFILTER", F(L"Minifilter attivo ma il file del driver non esiste più: %s", name.c_str()), det); }
                else if (s != SIG_TRUSTED) { bad++; Report(S_HIGH, L"MINIFILTER", F(L"Minifilter %s: %s", SigText(s), name.c_str()), det); }
                else if (RiskyDir(Lower(path)) || Contains(Lower(path), L"\\users\\")) { bad++; Report(S_HIGH, L"MINIFILTER", F(L"Minifilter caricato da una cartella utente: %s", name.c_str()), det); }
            }
            if (!info->NextEntryOffset) break;
            info = (FILTER_AGGREGATE_BASIC_INFORMATION*)((BYTE*)info + info->NextEntryOffset);
        }
    } while (SUCCEEDED(FilterFindNext(find, FilterAggregateBasicInformation, buf, sizeof(buf), &ret)));
    FilterFindClose(find);
    Report(S_INFO, L"MINIFILTER", F(L"%d minifilter attivi analizzati, %d anomali", total, bad));
}

// ───────────────────────────── 16. identità hardware ─────────────────────────────
// Impronte del PC per riconoscere lo stesso giocatore dopo un ban. Nel report finiscono solo gli hash SHA-256.

static std::string Sha256Hex(const BYTE* p, size_t n) {
    BCRYPT_ALG_HANDLE alg = nullptr; BYTE hash[32];
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return "";
    NTSTATUS st = BCryptHash(alg, nullptr, 0, (PUCHAR)p, (ULONG)n, hash, 32);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st >= 0 ? BytesToHex(hash, 32) : "";
}

struct Hwid { std::string tpm, smbios, machine; std::wstring vendor; bool genericSerials = false; };
static Hwid g_hwid;

static void CollectHwid() {
    // 1) chiave di endorsement del TPM: unica per chip, non modificabile via software
    NCRYPT_PROV_HANDLE prov = 0;
    if (NCryptOpenStorageProvider(&prov, L"Microsoft Platform Crypto Provider", 0) == ERROR_SUCCESS) {
        BYTE ek[2048]; DWORD cb = 0;
        if (NCryptGetProperty(prov, L"PCP_EKPUB", ek, sizeof(ek), &cb, 0) == ERROR_SUCCESS && cb) g_hwid.tpm = Sha256Hex(ek, cb);
        NCryptFreeObject(prov);
    }
    // 2) SMBIOS: UUID di sistema e seriale della scheda madre
    DWORD sz = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    std::vector<BYTE> tbl(sz);
    std::string boardSerial; bool uuidGeneric = true, haveUuid = false;
    if (sz > 8 && GetSystemFirmwareTable('RSMB', 0, tbl.data(), sz) == sz) {
        const BYTE* p = tbl.data() + 8; const BYTE* end = p + std::min<DWORD>(*(DWORD*)(tbl.data() + 4), sz - 8);
        while (p + 4 <= end) {
            BYTE type = p[0], len = p[1];
            if (len < 4 || p + len > end) break;
            const BYTE* strs = p + len;
            auto str = [&](BYTE idx) -> std::string {
                const char* s = (const char*)strs;
                for (BYTE i = 1; i < idx && s < (const char*)end && *s; i++) s += strnlen(s, (const char*)end - s) + 1;
                return idx && s < (const char*)end ? std::string(s, strnlen(s, (const char*)end - s)) : std::string();
            };
            if (type == 1 && len >= 0x19) {
                haveUuid = true;
                g_hwid.vendor = Lower(Wide(str(p[4]).c_str()));     // produttore del PC (serve per confrontarlo con le tabelle ACPI)
                for (int i = 0; i < 16; i++) if (p[8 + i] != 0x00 && p[8 + i] != 0xFF) uuidGeneric = false;
                if (!uuidGeneric) g_hwid.smbios = Sha256Hex(p + 8, 16);
            } else if (type == 2 && len >= 8) boardSerial = str(p[7]);
            if (type == 127) break;
            const BYTE* q = strs;
            while (q + 1 < end && (q[0] || q[1])) q++;
            p = q + 2;
        }
    }
    // 3) MachineGuid di Windows (cambia reinstallando: utile solo insieme agli altri)
    wchar_t guid[128] = L""; DWORD cb = sizeof(guid);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", L"MachineGuid", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, guid, &cb) == ERROR_SUCCESS)
        g_hwid.machine = Sha256Hex((const BYTE*)guid, wcslen(guid) * sizeof(wchar_t));

    std::wstring ls = Lower(Wide(boardSerial.c_str()));
    static const wchar_t* generic[] = { L"", L"default string", L"to be filled by o.e.m.", L"none", L"not specified", L"system serial number", L"123456789", L"0", L"n/a" };
    bool serialGeneric = false; for (auto g : generic) if (ls == g) serialGeneric = true;
    g_hwid.genericSerials = (haveUuid && uuidGeneric) || serialGeneric;

    auto shortId = [](const std::string& h) { return h.empty() ? std::wstring(L"non disponibile") : Wide(h.substr(0, 16).c_str()) + L"…"; };
    Report(S_INFO, L"HWID", L"Impronte hardware calcolate (nel report solo gli hash)",
        L"TPM " + shortId(g_hwid.tpm) + L" | SMBIOS " + shortId(g_hwid.smbios) + L" | MachineGuid " + shortId(g_hwid.machine));
    if (g_hwid.tpm.empty()) Report(S_LOW, L"HWID", L"Nessuna chiave TPM leggibile: l'identità del PC si basa solo su valori falsificabili via software", L"TPM assente o disattivato nel BIOS");
    if (g_hwid.genericSerials) Report(S_LOW, L"HWID", L"Seriali di scheda madre generici o azzerati", L"Normale su alcune schede economiche, ma è anche l'effetto tipico di uno spoofer HWID");
}

// ───────────────────────────── 17. cheat EFI: tracce visibili da Windows ─────────────────────────────
// Un cheat EFI gira prima di Windows e non lascia un driver su disco, ma lascia tracce: da dove è partito il PC,
// tabelle ACPI aggiunte, il kit di avvio su chiavetta, e ciò che il suo driver inietta nei processi.

// Hash Authenticode SHA-256 di un PE: lo stesso valore che il firmware misura nel log TPM.
static std::string AuthenticodeSha256(const std::wstring& path) {
    std::vector<BYTE> d;
    if (!ReadFileAll(path, d) || d.size() < 0x200 || d[0] != 'M' || d[1] != 'Z') return "";
    DWORD pe = *(DWORD*)(d.data() + 0x3C);
    if ((size_t)pe + 0x118 > d.size() || *(DWORD*)(d.data() + pe) != IMAGE_NT_SIGNATURE) return "";
    WORD magic = *(WORD*)(d.data() + pe + 24);
    size_t checksum = (size_t)pe + 24 + 64, certdir = (size_t)pe + 24 + (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? 112 : 96) + 4 * 8;
    if (certdir + 8 > d.size()) return "";
    DWORD certOff = *(DWORD*)(d.data() + certdir);
    size_t end = certOff && certOff <= d.size() ? certOff : d.size();
    if (end < certdir + 8) return "";
    std::vector<BYTE> h; h.reserve(end);
    h.insert(h.end(), d.begin(), d.begin() + checksum);                 // tutto tranne: campo checksum,
    h.insert(h.end(), d.begin() + checksum + 4, d.begin() + certdir);   // voce della tabella certificati,
    h.insert(h.end(), d.begin() + certdir + 8, d.begin() + end);        // e la firma stessa
    return Sha256Hex(h.data(), h.size());
}

// Analisi del contenuto di un binario EFI non Microsoft: cosa porta dentro. Restituisce true se è anomalo.
// Un loader EFI di cheat deve portare con sé il driver da mappare e conoscere i nomi delle funzioni del kernel:
// vale per qualunque cheat di questo tipo, anche ricompilato o mai visto prima.
static bool ClassifyEfiContent(const std::vector<BYTE>& d, Sev& sev, std::wstring& why) {
    int drivers = 0, userMods = 0;
    for (size_t o = 1; o + 0x200 < d.size(); o++) {
        if (d[o] != 'M' || d[o + 1] != 'Z') continue;
        DWORD lf = *(DWORD*)&d[o + 0x3C];
        if (lf < 0x40 || lf >= 0x400 || o + lf + 0x60 >= d.size() || *(DWORD*)&d[o + lf] != IMAGE_NT_SIGNATURE) continue;
        WORD sub = *(WORD*)&d[o + lf + 24 + 68];
        if (sub == IMAGE_SUBSYSTEM_NATIVE) drivers++; else if (sub == IMAGE_SUBSYSTEM_WINDOWS_GUI || sub == IMAGE_SUBSYSTEM_WINDOWS_CUI) userMods++;
    }
    static const char* ksyms[] = { "PsLoadedModuleList", "MmMapLockedPages", "MmAllocatePagesForMdl", "ExAllocatePoolWithTag", "ExAllocatePool2", "PsCreateSystemThread",
        "KeStackAttachProcess", "ZwAllocateVirtualMemory", "PsLookupProcessByProcessId", "MmCopyVirtualMemory", "KeInsertQueueApc", "ObReferenceObjectByName",
        "PsSetLoadImageNotifyRoutine", "PsSetCreateProcessNotifyRoutine", "IoCreateDriver", "KeBugCheckEx", "ntoskrnl.exe" };
    int hits = 0; std::wstring names;
    for (auto s : ksyms) {
        size_t l = strlen(s);
        if (std::search(d.begin(), d.end(), (const BYTE*)s, (const BYTE*)s + l) != d.end()) { hits++; if (hits <= 4) names += (names.empty() ? L"" : L", ") + Wide(s); }
    }
    if (drivers) {
        sev = S_CRITICAL;
        why = F(L"contiene %d driver kernel di Windows incorporato/i%s e %d nomi di funzioni del kernel (%s): è un mapper EFI, carica un driver prima di Windows", drivers,
            userMods ? F(L" più %d modulo/i user-mode", userMods).c_str() : L"", hits, names.c_str());
        return true;
    }
    if (hits >= 2) { sev = S_HIGH; why = F(L"fa riferimento a %d funzioni del kernel di Windows (%s): un'applicazione EFI normale non ne ha bisogno", hits, names.c_str()); return true; }
    return false;
}

static void CheckEfiFileOnDisk(const std::wstring& full, const std::wstring& shown) {
    if (const KnownEfi* k = FindKnownEfi(AuthenticodeSha256(full)))
        Report(k->sev, L"EFI", F(L"Binario EFI noto su disco: %s", k->name), shown + L" | riconosciuto dall'hash, indipendentemente dal nome del file");
    if (FileSig(full) == SIG_TRUSTED) return;        // i loader firmati (boot manager di Windows) citano il kernel per mestiere
    std::vector<BYTE> d; Sev sev; std::wstring why;
    if (ReadFileAll(full, d) && d.size() <= (64u << 20) && ClassifyEfiContent(d, sev, why))
        Report(sev, L"EFI", F(L"Binario EFI con contenuto da cheat: %s", BaseName(full).c_str()), shown + L" | " + why);
}

// Thread di sistema il cui punto di partenza non appartiene a nessun driver caricato: è la firma di un driver
// mappato a mano (da EFI o da un driver vulnerabile), che esiste in memoria ma non nell'elenco dei driver.
static void CheckSystemThreads() {
    std::vector<BYTE> mods, procs;
    // classe 57: come l'elenco normale dei processi, ma per ogni thread riporta DUE indirizzi di partenza
    if (!QuerySystem(SysModuleInformation, mods) || !QuerySystem((SYSTEM_INFORMATION_CLASS)57, procs)) { Report(S_INFO, L"KTHREAD", L"Thread di sistema non interrogabili"); return; }
    const size_t kThr = 0x88;       // dimensione di una voce thread estesa
    KMODULES* km = (KMODULES*)mods.data();
    bool haveBases = false;
    for (ULONG i = 0; i < km->Count; i++) if (km->Modules[i].ImageBase) haveBases = true;
    if (!haveBases) { Report(S_INFO, L"KTHREAD", L"Controllo dei thread di sistema saltato (servono privilegi di amministratore)"); return; }
    std::set<ULONG> owners;         // quanti driver diversi possiedono almeno un thread: conferma che gli indirizzi letti sono quelli reali
    auto inModule = [&](u64 a) { for (ULONG i = 0; i < km->Count; i++) { u64 b = (u64)km->Modules[i].ImageBase; if (a >= b && a < b + km->Modules[i].ImageSize) { owners.insert(i); return true; } } return false; };
    int total = 0, bad = 0, spoofed = 0;
    for (size_t off = 0; off + 0x100 <= procs.size();) {
        const BYTE* p = procs.data() + off;
        ULONG next = *(ULONG*)p, threads = *(ULONG*)(p + 4);
        if (*(u64*)(p + 0x50) == 4 && off + 0x100 + (size_t)threads * kThr <= procs.size()) {       // processo System
            for (ULONG i = 0; i < threads; i++) {
                const BYTE* th = p + 0x100 + (size_t)i * kThr;
                u64 start = *(u64*)(th + 0x20), tid = *(u64*)(th + 0x30), created = *(u64*)(th + 0x10), win32 = *(u64*)(th + 0x60);
                if (!start) continue;
                total++;
                bool startOk = inModule(start);
                if (!startOk && bad++ < 10)
                    Report(S_CRITICAL, L"KTHREAD", F(L"Thread di sistema %llu parte da codice che non appartiene a nessun driver caricato", tid),
                        F(L"indirizzo 0x%llX | creato %s | un driver mappato a mano (da EFI o tramite driver vulnerabile) lascia esattamente questa traccia", start, FtText(created).c_str()));
                // Il kernel tiene due copie dell'indirizzo di partenza. I cheat che lo falsificano per farlo cadere dentro un
                // driver legittimo spesso ne correggono una sola: l'altra indica ancora il loro codice.
                else if (startOk && win32 >= 0xFFFF800000000000ull && !inModule(win32) && spoofed++ < 10)
                    Report(S_CRITICAL, L"KTHREAD", F(L"Thread di sistema %llu con indirizzo di partenza falsificato", tid),
                        F(L"dichiarato 0x%llX (dentro un driver), reale 0x%llX (fuori da ogni driver) | creato %s", start, win32, FtText(created).c_str()));
            }
        }
        if (!next) break;
        off += next;
    }
    Report(S_INFO, L"KTHREAD", F(L"%d thread di sistema confrontati con i driver caricati, %d fuori da ogni driver, %d con indirizzo falsificato", total, bad, spoofed), F(L"i thread appartengono a %zu driver diversi", owners.size()));
}

// cerca kit di avvio EFI (chiavette, cartelle dell'utente)
static void ScanForEfiKits(const std::wstring& dir, int depth, int& visited, int& efiFiles, const wchar_t* where) {
    const int kMaxEntries = 80000;      // tetto per cartelle enormi (progetti, librerie di giochi)
    if (depth > 4 || visited > kMaxEntries) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dir + L"*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    bool hashTool = false, loader = false;
    std::vector<std::wstring> subdirs;  // prima i file di questa cartella, poi le sottocartelle: così una cartella enorme non nasconde le altre
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..") || ++visited > kMaxEntries) continue;
        std::wstring full = dir + fd.cFileName, ln = Lower(fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && ln != L"node_modules" && ln != L".git") subdirs.push_back(full + L"\\");
            continue;
        }
        if (ln.size() < 4 || ln.compare(ln.size() - 4, 4, L".efi") != 0) continue;
        efiFiles++;
        if (ln == L"hashtool.efi") hashTool = true;
        if (ln == L"loader.efi") loader = true;
        CheckEfiFileOnDisk(full, full);
        if (FileSig(full) == SIG_NONE)
            Report(S_MEDIUM, L"EFI", F(L"Binario EFI non firmato %s: %s", where, fd.cFileName), full + L" | un PC da gioco non ha motivo di avere applicazioni EFI non firmate fuori dalla partizione di avvio");
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    if (hashTool && loader)
        Report(S_HIGH, L"EFI", F(L"Kit PreLoader completo %s (HashTool.efi + loader.efi)", where), dir + L" | serve ad avviare un loader EFI non firmato aggirando Secure Boot");
    for (auto& s : subdirs) ScanForEfiKits(s, depth + 1, visited, efiFiles, where);
}
static void CheckEfiKits() {
    int visited = 0, files = 0;
    wchar_t drives[512];
    if (GetLogicalDriveStringsW(511, drives))
        for (wchar_t* d = drives; *d; d += wcslen(d) + 1)
            if (GetDriveTypeW(d) == DRIVE_REMOVABLE) ScanForEfiKits(d, 0, visited, files, L"su un'unità rimovibile");
    wchar_t prof[MAX_PATH];
    if (GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH))
        for (auto sub : { L"\\Desktop\\", L"\\Downloads\\", L"\\Documents\\" }) { visited = 0; ScanForEfiKits(std::wstring(prof) + sub, 0, visited, files, L"in una cartella dell'utente"); }
    Report(S_INFO, L"EFI", F(L"%d file .efi trovati tra unità rimovibili e cartelle dell'utente", files));
}

// voce di avvio UEFI: descrizione + percorso del loader
static bool ParseBootOption(const BYTE* opt, size_t n, std::wstring& desc, EfiPath& ep) {
    if (n < 8) return false;
    WORD pathLen = *(WORD*)(opt + 4);
    size_t o = 6; desc.clear();
    while (o + 2 <= n && *(wchar_t*)(opt + o)) { desc += *(wchar_t*)(opt + o); o += 2; }
    o += 2;
    if (o + pathLen > n) return false;
    ep = ParseDevicePath(opt + o, pathLen);
    return true;
}
static bool IsWindowsBootManager(const EfiPath& ep) {
    std::wstring lf = Lower(ep.file); const wchar_t* w = L"\\efi\\microsoft\\boot\\bootmgfw.efi"; size_t l = wcslen(w);
    return !ep.usb && !ep.net && !ep.cdrom && lf.size() >= l && lf.compare(lf.size() - l, l, w) == 0;
}
// Da quale voce di boot è partito il PC: funziona anche senza TPM. Un loader EFI su chiavetta lascia BootCurrent
// sulla voce della chiavetta anche se poi avvia Windows normalmente.
static void CheckBootEntries() {
    EnablePrivilege(L"SeSystemEnvironmentPrivilege");
    const wchar_t* guid = L"{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}";
    WORD cur = 0;
    if (GetFirmwareEnvironmentVariableW(L"BootCurrent", guid, &cur, sizeof(cur)) != sizeof(cur)) {
        Report(S_INFO, L"BOOT", g_elevated ? L"Voce di avvio corrente non leggibile (firmware legacy o variabile assente)" : L"Voce di avvio corrente non leggibile (servono privilegi di amministratore)");
        return;
    }
    BYTE buf[4096]; std::wstring desc; EfiPath ep;
    DWORD n = GetFirmwareEnvironmentVariableW(F(L"Boot%04X", cur).c_str(), guid, buf, sizeof(buf));
    if (n && ParseBootOption(buf, n, desc, ep)) {
        std::wstring det = F(L"Boot%04X \"%s\" | %s%s", cur, desc.c_str(), ep.file.empty() ? L"<nessun file: avvio dal dispositivo>" : ep.file.c_str(), ep.usb ? L" | USB" : ep.net ? L" | rete" : ep.cdrom ? L" | CD/DVD" : L"");
        if (IsWindowsBootManager(ep)) Report(S_INFO, L"BOOT", L"PC avviato dalla voce Windows Boot Manager", det);
        else Report(S_HIGH, L"BOOT", L"Windows è stato avviato da una voce di boot che NON è Windows Boot Manager", det + L" | tipico di un loader EFI su chiavetta che poi lancia Windows (o di un dual boot)");
    }
    WORD order[128]; DWORD on = GetFirmwareEnvironmentVariableW(L"BootOrder", guid, order, sizeof(order));
    for (DWORD i = 0; i < on / 2; i++) {
        n = GetFirmwareEnvironmentVariableW(F(L"Boot%04X", order[i]).c_str(), guid, buf, sizeof(buf));
        if (!n || !ParseBootOption(buf, n, desc, ep) || ep.file.empty() || IsWindowsBootManager(ep)) continue;
        Report(S_LOW, L"BOOT", F(L"Voce di avvio aggiuntiva con un loader non Microsoft: \"%s\"", desc.c_str()), F(L"Boot%04X | %s", order[i], ep.file.c_str()));
    }
}

// Tabelle ACPI: un loader EFI può aggiungerne (es. un dispositivo TPM finto). Restituisce true se la tabella è anomala.
static bool ClassifyAcpiTable(const BYTE* t, size_t n, const std::wstring& sysVendorLower, Sev& sev, std::wstring& why) {
    if (n < 36) return false;
    auto field = [&](size_t off, size_t len) { std::string s((const char*)t + off, len); while (!s.empty() && (s.back() == ' ' || s.back() == 0)) s.pop_back(); return s; };
    std::string oem = field(10, 6), tid = field(16, 8);
    auto has = [&](const char* needle) { size_t l = strlen(needle); for (size_t i = 36; i + l <= n; i++) if (!memcmp(t + i, needle, l)) return true; return false; };
    bool tpmDevice = has("MSFT0101") || has("PNP0C31");
    if (tid == "TPM2SSDT" && tpmDevice && n < 256) { sev = S_CRITICAL; why = L"corrisponde alla tabella TPM finta installata dal loader EFI Xenora"; return true; }
    if (tpmDevice && n < 256) { sev = S_HIGH; why = L"tabella minuscola che dichiara un dispositivo TPM: quelle vere contengono anche i metodi di controllo e sono molto più grandi (TPM finto)"; return true; }
    static const struct { const char* oem; const wchar_t* vendor; } brands[] = { { "DELL", L"dell" }, { "LENOVO", L"lenovo" }, { "HPQOEM", L"hp" }, { "_ASUS_", L"asus" }, { "ACRSYS", L"acer" } };
    for (auto& b : brands)
        if (oem == b.oem && !sysVendorLower.empty() && !Contains(sysVendorLower, b.vendor) && !(oem == "HPQOEM" && Contains(sysVendorLower, L"hewlett"))) {
            sev = S_MEDIUM; why = F(L"tabella marcata %S su un PC di un altro produttore (%s): aggiunta da qualcosa che non è il firmware originale", b.oem, sysVendorLower.c_str()); return true;
        }
    return false;
}
static void CheckAcpiTables() {
    HKEY root;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\ACPI", 0, KEY_READ, &root) != ERROR_SUCCESS) { Report(S_INFO, L"ACPI", L"Tabelle ACPI non leggibili dal registro"); return; }
    auto subkeys = [](HKEY k) { std::vector<std::wstring> v; wchar_t nm[256]; for (DWORD i = 0;; i++) { DWORD n = 256; if (RegEnumKeyExW(k, i, nm, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break; v.push_back(nm); } return v; };
    int total = 0, bad = 0;
    for (auto& tbl : subkeys(root)) {
        if (_wcsnicmp(tbl.c_str(), L"SSD", 3) != 0) continue;       // SSDT, SSD1, SSD2...: una chiave per ogni tabella aggiuntiva
        HKEY k1; if (RegOpenKeyExW(root, tbl.c_str(), 0, KEY_READ, &k1) != ERROR_SUCCESS) continue;
        for (auto& oem : subkeys(k1)) {
            HKEY k2; if (RegOpenKeyExW(k1, oem.c_str(), 0, KEY_READ, &k2) != ERROR_SUCCESS) continue;
            for (auto& tid : subkeys(k2)) {
                HKEY k3; if (RegOpenKeyExW(k2, tid.c_str(), 0, KEY_READ, &k3) != ERROR_SUCCESS) continue;
                for (auto& rev : subkeys(k3)) {
                    std::vector<BYTE> data(1 << 16); DWORD cb = (DWORD)data.size();
                    if (RegGetValueW(k3, rev.c_str(), L"00000000", RRF_RT_REG_BINARY, nullptr, data.data(), &cb) != ERROR_SUCCESS) continue;
                    total++;
                    Sev sev; std::wstring why;
                    if (ClassifyAcpiTable(data.data(), cb, g_hwid.vendor, sev, why)) {
                        bad++;
                        Report(sev, L"ACPI", F(L"Tabella ACPI anomala: %s / %s", oem.c_str(), tid.c_str()),
                            F(L"%lu byte | %s | TPM realmente funzionante: %s", cb, why.c_str(), g_hwid.tpm.empty() ? L"NO" : L"sì"));
                    }
                }
                RegCloseKey(k3);
            }
            RegCloseKey(k2);
        }
        RegCloseKey(k1);
    }
    RegCloseKey(root);
    Report(S_INFO, L"ACPI", F(L"%d tabelle ACPI aggiuntive (SSDT) analizzate, %d anomale", total, bad));
}

// ───────────────────────────── 18. firme di cheat noti (fragili: valgono per una build precisa) ─────────────────────────────

struct PoolTagRow { UCHAR Tag[4]; ULONG PagedAllocs, PagedFrees; SIZE_T PagedUsed; ULONG NonPagedAllocs, NonPagedFrees; SIZE_T NonPagedUsed; };
static const struct { const char* tag; const wchar_t* what; } kBadPoolTags[] = { { "MyTg", L"driver kernel mappato dal loader EFI Xenora" } };
static const struct { const wchar_t* name; const wchar_t* what; } kBadMutexes[] = { { L"Global\\Windows.UI.Xaml.Hosting.SiteBridge.v4", L"DLL iniettata da Xenora (finto nome di Windows)" } };
static const struct { const wchar_t* name; const wchar_t* what; } kBadAtoms[] = { { L"Windows.UI.Input.PointerDevice.Cache.v7", L"DLL iniettata da Xenora (finto nome di Windows)" } };
static const struct { const wchar_t* domain; const wchar_t* what; } kBadDomains[] = { { L"xenora.cc", L"server del cheat Xenora" } };

static bool DomainMatches(const std::wstring& nameLower, const wchar_t* domain) {
    size_t l = wcslen(domain);
    if (nameLower.size() < l || nameLower.compare(nameLower.size() - l, l, domain) != 0) return false;
    return nameLower.size() == l || nameLower[nameLower.size() - l - 1] == L'.';
}

static void CheckKnownCheatSignatures() {
    // tag delle allocazioni kernel: restano nel conteggio anche dopo che la memoria è stata liberata
    std::vector<BYTE> buf;
    if (QuerySystem((SYSTEM_INFORMATION_CLASS)22, buf) && buf.size() >= 8) {
        ULONG count = *(ULONG*)buf.data();
        auto rows = (PoolTagRow*)(buf.data() + 8);
        if (8 + (size_t)count * sizeof(PoolTagRow) <= buf.size())
            for (ULONG i = 0; i < count; i++)
                for (auto& b : kBadPoolTags)
                    if (!memcmp(rows[i].Tag, b.tag, 4) && (rows[i].PagedAllocs || rows[i].NonPagedAllocs))
                        Report(S_HIGH, L"FIRMA", F(L"Tag di memoria kernel '%S' presente: %s", b.tag, b.what),
                            F(L"allocazioni non paginate %lu (liberate %lu), paginate %lu (liberate %lu)", rows[i].NonPagedAllocs, rows[i].NonPagedFrees, rows[i].PagedAllocs, rows[i].PagedFrees));
    } else Report(S_INFO, L"FIRMA", L"Tag di memoria kernel non interrogabili");

    for (auto& m : kBadMutexes) {
        HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, m.name);
        if (h || GetLastError() == ERROR_ACCESS_DENIED) Report(S_HIGH, L"FIRMA", F(L"Oggetto di sistema usato come marcatore di iniezione: %s", m.name), m.what);
        if (h) CloseHandle(h);
    }
    for (auto& a : kBadAtoms)
        if (GlobalFindAtomW(a.name)) Report(S_HIGH, L"FIRMA", F(L"Atom globale usato come marcatore di iniezione: %s", a.name), a.what);

    // cache DNS: quali nomi ha risolto di recente questo PC
    struct DnsEntry { DnsEntry* next; PWSTR name; WORD type; WORD dataLen; DWORD flags; };
    HMODULE dns = LoadLibraryW(L"dnsapi.dll");
    auto getTable = dns ? (BOOL(WINAPI*)(DnsEntry**))GetProcAddress(dns, "DnsGetCacheDataTable") : nullptr;
    DnsEntry* e = nullptr; int names = 0;
    if (getTable && getTable(&e)) {
        for (; e; e = e->next) {
            if (!e->name) continue;
            names++;
            std::wstring ln = Lower(e->name);
            for (auto& d : kBadDomains) if (DomainMatches(ln, d.domain)) Report(S_HIGH, L"FIRMA", F(L"Il PC ha risolto di recente un dominio di cheat: %s", e->name), d.what);
        }
        Report(S_INFO, L"FIRMA", F(L"%d nomi nella cache DNS confrontati con i domini noti", names));
    } else Report(S_INFO, L"FIRMA", L"Cache DNS non leggibile");
}

// ───────────────────────────── 19. Generic Injection: tutti i processi ─────────────────────────────
// Un driver (anche mappato da EFI) deve comunque iniettare codice in un processo user-mode per fare qualcosa di utile.
// Si cercano in OGNI processo PE mappati a mano e thread che partono fuori dai moduli.

static void CheckAllProcessesInjection(DWORD gamePid) {
    // processi di sistema sempre presenti: i bersagli preferiti per nascondere una DLL. Qui la soglia è più bassa.
    static const wchar_t* watch[] = { L"onedrive.exe", L"explorer.exe", L"svchost.exe", L"runtimebroker.exe", L"dllhost.exe", L"sihost.exe", L"taskhostw.exe",
        L"ctfmon.exe", L"spoolsv.exe", L"winlogon.exe", L"lsass.exe", L"fontdrvhost.exe", L"dwm.exe", L"conhost.exe", L"smartscreen.exe", L"securityhealthsystray.exe",
        L"textinputhost.exe", L"audiodg.exe", L"services.exe", L"wmiprvse.exe", L"searchindexer.exe", L"notepad.exe" };
    int scanned = 0, denied = 0; size_t before = g_findings.size();
    for (auto& [pid, name] : ProcessList()) {
        std::wstring ln = Lower(name);
        if (pid == 0 || pid == 4 || pid == GetCurrentProcessId() || pid == gamePid || IsOverlayHost(ln)) continue;
        Target t; t.pid = pid;
        if (!OpenTarget(t)) { denied++; continue; }
        scanned++;
        LoadModules(t); LoadRegions(t);
        bool watched = false; for (auto w : watch) if (ln == w) watched = true;
        g_ctx = F(L"[%s pid %lu] ", name.c_str(), pid);
        g_minSev = watched ? S_HIGH : S_CRITICAL;      // negli altri processi solo i segnali certi, per non annegare nel rumore
        g_strictRwx = watched;
        CheckMemory(t);
        CheckImageStomping(t);
        CheckThreads(t);
        g_ctx.clear(); g_minSev = S_INFO; g_strictRwx = false;
        CloseHandle(t.h);
    }
    Report(S_INFO, L"INJECTION", F(L"%d processi analizzati, %d non accessibili, %zu segnalazioni", scanned, denied, g_findings.size() - before),
        denied && !g_elevated ? L"riesegui come amministratore per analizzare anche i processi di sistema" : L"");
}

// ───────────────────────────── 20. handle sospetti in tutto il sistema ─────────────────────────────
// Un cheat external che non apre il gioco direttamente passa da altrove: dalla memoria fisica, oppure da un driver
// vulnerabile a cui manda comandi. In entrambi i casi deve tenere aperto un handle, e quello si vede.

// nome di un oggetto del kernel, letto in un thread a parte: su certe pipe la richiesta non ritorna mai
static struct { HANDLE thread, go, done, h; BYTE buf[2048]; bool ok; } g_nameWorker;
static DWORD WINAPI NameWorkerProc(LPVOID) {
    for (;;) {
        WaitForSingleObject(g_nameWorker.go, INFINITE);
        ULONG ret = 0;
        g_nameWorker.ok = NtQueryObject(g_nameWorker.h, (OBJECT_INFORMATION_CLASS)1, g_nameWorker.buf, sizeof(g_nameWorker.buf) - 2, &ret) >= 0;
        SetEvent(g_nameWorker.done);
    }
}
static std::wstring ObjectNameTimed(HANDLE h) {
    if (!g_nameWorker.go) { g_nameWorker.go = CreateEventW(nullptr, FALSE, FALSE, nullptr); g_nameWorker.done = CreateEventW(nullptr, FALSE, FALSE, nullptr); }
    if (!g_nameWorker.thread) g_nameWorker.thread = CreateThread(nullptr, 0, NameWorkerProc, nullptr, 0, nullptr);
    g_nameWorker.h = h; SetEvent(g_nameWorker.go);
    if (WaitForSingleObject(g_nameWorker.done, 150) != WAIT_OBJECT_0) {      // bloccato: si abbandona il thread e se ne crea uno nuovo alla prossima richiesta
        TerminateThread(g_nameWorker.thread, 0); CloseHandle(g_nameWorker.thread); g_nameWorker.thread = nullptr;
        return L"";
    }
    if (!g_nameWorker.ok) return L"";
    auto us = (UNICODE_STRING*)g_nameWorker.buf;
    return us->Buffer ? std::wstring(us->Buffer, us->Length / 2) : L"";
}

// dispositivi creati dai driver vulnerabili più usati per leggere/scrivere memoria: restituisce il driver, o nullptr
static const wchar_t* MatchVulnDevice(const std::wstring& nameLower) {
    static const struct { const wchar_t* dev; const wchar_t* what; } devs[] = {
        { L"\\device\\nal", L"iqvw64e.sys (Intel, usato da kdmapper)" }, { L"\\device\\rtcore64", L"RTCore64.sys (MSI Afterburner)" }, { L"\\device\\gio", L"gdrv.sys (Gigabyte)" },
        { L"\\device\\winring0", L"WinRing0" }, { L"\\device\\dbutil", L"dbutil (Dell)" }, { L"\\device\\asio", L"AsIO (Asus)" }, { L"\\device\\asusgio", L"AsusGIO" },
        { L"\\device\\eneio", L"EneIo" }, { L"\\device\\enetechio", L"EneTechIo" }, { L"\\device\\inpoutx64", L"inpoutx64" }, { L"\\device\\physmem", L"physmem" },
        { L"\\device\\phymem", L"phymem" }, { L"\\device\\kprocesshacker", L"KProcessHacker" }, { L"\\device\\cpuz", L"cpuz" }, { L"\\device\\mhyprot", L"mhyprot2 (anti-cheat abusabile)" },
        { L"\\device\\cedriver", L"dbk64.sys (Cheat Engine)" }, { L"\\device\\dbk", L"dbk64.sys (Cheat Engine)" }, { L"\\device\\msio", L"MsIo" }, { L"\\device\\glckio", L"GLCKIo" },
        { L"\\device\\atillk", L"atillk64 (ATI)" }, { L"\\device\\speedfan", L"speedfan" }, { L"\\device\\htsysm", L"capcom.sys" }, { L"\\device\\echodrv", L"echo_driver" },
        { L"\\device\\amifldrv", L"amifldrv (AMI)" }, { L"\\device\\directio", L"DirectIo" }, { L"\\device\\zemana", L"zam64 (Zemana)" }, { L"\\device\\blackbone", L"BlackBone" },
    };
    for (auto& d : devs) if (nameLower.compare(0, wcslen(d.dev), d.dev) == 0) return d.what;
    return nullptr;
}

static void CheckSuspiciousHandles() {
    // un handle di ciascun tipo, nostro, per sapere che numero ha quel tipo in questa versione di Windows
    HANDLE mySec = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 4096, nullptr);
    HANDLE myFile = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    std::vector<BYTE> buf;
    if (!mySec || myFile == INVALID_HANDLE_VALUE || !QuerySystem(SysExtendedHandleInfo, buf)) { Report(S_INFO, L"HANDLE", L"Audit degli handle di sistema non disponibile"); return; }
    HINFO* hi = (HINFO*)buf.data();
    DWORD self = GetCurrentProcessId(); USHORT secType = 0, fileType = 0;
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        if (e.Pid != self) continue;
        if (e.Handle == (ULONG_PTR)mySec) secType = e.TypeIndex;
        if (e.Handle == (ULONG_PTR)myFile) fileType = e.TypeIndex;
    }
    CloseHandle(mySec); CloseHandle(myFile);

    auto procs = ProcessList();
    std::wstring win = Lower(WinDir()) + L"\\";
    struct Owner { int audit = -1; HANDLE src = nullptr; std::wstring path; };     // audit: -1 da decidere, 0 attendibile, 1 da controllare
    std::map<DWORD, Owner> owners; std::set<std::wstring> reported;
    int audited = 0, examined = 0;
    for (ULONG_PTR i = 0; i < hi->Count && examined < 40000; i++) {
        HENTRY& e = hi->Handles[i];
        DWORD pid = (DWORD)e.Pid;
        if ((e.TypeIndex != secType && e.TypeIndex != fileType) || pid == self || pid == 4 || pid == 0) continue;
        Owner& o = owners[pid];
        if (o.audit < 0) {
            o.path = ProcPath(pid);
            std::wstring lp = Lower(o.path);
            // i programmi firmati installati in Windows o in Program Files non si controllano: sono migliaia di handle legittimi
            bool trusted = o.path.empty() || (FileSig(o.path) == SIG_TRUSTED && (lp.compare(0, win.size(), win) == 0 || Contains(lp, L"\\program files")));
            o.audit = trusted ? 0 : 1;
            if (o.audit) { o.src = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid); audited++; }
        }
        if (o.audit != 1 || !o.src) continue;
        // combinazioni di diritti tipiche delle pipe su cui la lettura del nome si blocca
        if (e.TypeIndex == fileType && (e.Access == 0x0012019F || e.Access == 0x001A019F || e.Access == 0x00120189 || e.Access == 0x00100000)) continue;
        HANDLE dup = nullptr;
        if (!DuplicateHandle(o.src, (HANDLE)e.Handle, GetCurrentProcess(), &dup, 0, FALSE, 0)) continue;
        examined++;
        std::wstring name = Lower(ObjectNameTimed(dup));
        CloseHandle(dup);
        if (name.empty()) continue;
        std::wstring pname = procs.count(pid) ? procs[pid] : L"?";
        if (e.TypeIndex == secType && name == L"\\device\\physicalmemory") {
            if (reported.insert(F(L"%lu|pm", pid)).second)
                Report(S_CRITICAL, L"HANDLE", F(L"%s (pid %lu) ha un handle sulla memoria fisica del PC", pname.c_str(), pid), o.path + L" | \\Device\\PhysicalMemory: legge e scrive la memoria di qualsiasi processo senza aprirlo");
        } else if (e.TypeIndex == fileType) {
            if (const wchar_t* drv = MatchVulnDevice(name))
                if (reported.insert(F(L"%lu|%s", pid, drv)).second)
                    Report(S_CRITICAL, L"HANDLE", F(L"%s (pid %lu) tiene aperto un driver vulnerabile: %s", pname.c_str(), pid, drv), o.path + L" | dispositivo " + name + L" | è il canale con cui un programma non firmato ottiene accesso al kernel");
        }
    }
    for (auto& [pid, o] : owners) if (o.src) CloseHandle(o.src);
    Report(S_INFO, L"HANDLE", F(L"Audit degli handle: %d processi non attendibili, %d handle di file e sezioni esaminati", audited, examined));
}

// ───────────────────────────── 21. processi camuffati (spoofing) ─────────────────────────────

static const wchar_t* kSystemNames[] = { L"svchost.exe", L"csrss.exe", L"lsass.exe", L"explorer.exe", L"dwm.exe", L"conhost.exe", L"runtimebroker.exe", L"services.exe",
    L"winlogon.exe", L"taskhostw.exe", L"sihost.exe", L"ctfmon.exe", L"smss.exe", L"wininit.exe", L"spoolsv.exe", L"fontdrvhost.exe", L"dllhost.exe", L"audiodg.exe",
    L"searchindexer.exe", L"taskmgr.exe", L"rundll32.exe", L"wmiprvse.exe", L"lsaiso.exe" };     // solo processi che stanno SEMPRE nella cartella di Windows (Defender no: sta in ProgramData)

// 0 = nome qualsiasi, 1 = identico a un componente di Windows, 2 = quasi identico (una lettera di differenza)
static int SystemNameMatch(const std::wstring& nameLower, std::wstring* which = nullptr) {
    for (auto s : kSystemNames) {
        std::wstring sys = s;
        if (nameLower == sys) { if (which) *which = sys; return 1; }
        size_t a = nameLower.size(), b = sys.size();
        if (a + 1 < b || b + 1 < a || a < 8) continue;
        // distanza di modifica <= 1: una lettera cambiata, aggiunta o tolta (svch0st.exe, lsasss.exe, scvhost.exe non conta: sono due scambi)
        size_t i = 0; while (i < a && i < b && nameLower[i] == sys[i]) i++;
        size_t ra = a, rb = b; while (ra > i && rb > i && nameLower[ra - 1] == sys[rb - 1]) { ra--; rb--; }
        if (ra - i <= 1 && rb - i <= 1) { if (which) *which = sys; return 2; }
    }
    return 0;
}
// processi che non lanciano mai programmi dell'utente: averli come padre significa che il padre è stato falsificato
static bool IsImpossibleParent(const std::wstring& parentLower) {
    static const wchar_t* never[] = { L"lsass.exe", L"csrss.exe", L"smss.exe", L"wininit.exe", L"lsaiso.exe", L"fontdrvhost.exe", L"dwm.exe", L"audiodg.exe", L"winlogon.exe" };
    for (auto n : never) if (parentLower == n) return true;
    return false;
}
static std::wstring VersionString(const std::wstring& path, const wchar_t* field) {
    DWORD dummy, size = GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (!size) return L"";
    std::vector<BYTE> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data())) return L"";
    struct { WORD lang, cp; }* tr = nullptr; UINT len = 0;
    if (!VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", (void**)&tr, &len) || len < 4) return L"";
    wchar_t* val = nullptr;
    if (!VerQueryValueW(data.data(), F(L"\\StringFileInfo\\%04x%04x\\%s", tr->lang, tr->cp, field).c_str(), (void**)&val, &len) || !val) return L"";
    return val;
}

static void CheckProcessSpoofing() {
    std::wstring win = Lower(WinDir()) + L"\\";
    struct P { DWORD pid, ppid; std::wstring name; };
    std::vector<P> list; std::map<DWORD, std::wstring> names;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{ sizeof(pe) };
    if (Process32FirstW(snap, &pe)) do { list.push_back({ pe.th32ProcessID, pe.th32ParentProcessID, pe.szExeFile }); names[pe.th32ProcessID] = pe.szExeFile; } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    auto created = [](DWORD pid) -> u64 {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid); FILETIME c{}, e, k, u;
        if (!h) return 0;
        GetProcessTimes(h, &c, &e, &k, &u); CloseHandle(h);
        return ((u64)c.dwHighDateTime << 32) | c.dwLowDateTime;
    };
    int checked = 0;
    for (auto& p : list) {
        if (p.pid == 0 || p.pid == 4 || p.pid == GetCurrentProcessId()) continue;
        std::wstring path = ProcPath(p.pid), ln = Lower(p.name), lp = Lower(path);
        if (path.empty()) continue;
        checked++;
        SigState sig = FileSig(path);
        bool inWin = lp.compare(0, win.size(), win) == 0, windowsOwn = inWin && sig == SIG_TRUSTED;
        std::wstring tag = F(L"%s (pid %lu)", p.name.c_str(), p.pid);

        // 1) nome di un componente di Windows, ma non è lui
        std::wstring which;
        int nm = SystemNameMatch(ln, &which);
        if (nm == 1 && !windowsOwn)
            Report(S_CRITICAL, L"SPOOF", F(L"%s si spaccia per un componente di Windows", tag.c_str()), F(L"%s | %s | il vero %s sta nella cartella di Windows ed è firmato Microsoft", path.c_str(), SigText(sig), which.c_str()));
        else if (nm == 2 && sig != SIG_TRUSTED)      // un programma firmato può chiamarsi "service.exe" legittimamente
            Report(S_HIGH, L"SPOOF", F(L"%s ha un nome quasi identico a %s", tag.c_str(), which.c_str()), path + L" | " + SigText(sig) + L" | nome scelto per confondersi nell'elenco dei processi");

        // 2) il file dell'eseguibile non esiste più
        if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND)
            Report(S_HIGH, L"SPOOF", F(L"%s è in esecuzione ma il suo file non esiste più su disco", tag.c_str()), path + L" | cancellato o rinominato dopo l'avvio per non lasciare tracce");

        // 3) processo padre impossibile
        if (!windowsOwn && names.count(p.ppid) && IsImpossibleParent(Lower(names[p.ppid]))) {
            u64 pc = created(p.ppid), cc = created(p.pid);
            if (!pc || !cc || pc <= cc)      // se il "padre" è nato dopo il figlio, quel PID è stato semplicemente riutilizzato
                Report(S_HIGH, L"SPOOF", F(L"%s risulta figlio di %s, che non avvia mai programmi", tag.c_str(), names[p.ppid].c_str()), path + L" | processo padre falsificato (PPID spoofing) per sembrare parte del sistema");
        }

        // 4) tool noto rinominato: il nome originale resta scritto dentro il file
        if (!inWin) {
            std::wstring orig = Lower(VersionString(path, L"OriginalFilename")), prod = Lower(VersionString(path, L"ProductName")), inner = Lower(VersionString(path, L"InternalName"));
            for (auto f : { &orig, &prod, &inner })
                if (!f->empty() && IsTraceName(*f) && !IsTraceName(ln)) {
                    Report(S_HIGH, L"SPOOF", F(L"%s è un tool noto rinominato: in origine \"%s\"", tag.c_str(), f->c_str()), path);
                    break;
                }
        }

        // 5) identità dichiarata dal processo (PEB) contro quella reale, e immagine principale sostituita (hollowing)
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, p.pid);
        if (!h) continue;
        BOOL wow = FALSE; IsWow64Process(h, &wow);
        PROCESS_BASIC_INFORMATION pbi{}; ULONG ret = 0;
        auto rd = [&](u64 a, void* b, SIZE_T n) { SIZE_T got = 0; return ReadProcessMemory(h, (LPCVOID)a, b, n, &got) && got == n; };
        u64 peb = 0, imageBase = 0, params = 0;
        if (!wow && NtQueryInformationProcess(h, ProcessBasicInformation, &pbi, sizeof(pbi), &ret) >= 0 && (peb = (u64)pbi.PebBaseAddress) && rd(peb + 0x10, &imageBase, 8) && rd(peb + 0x20, &params, 8)) {
            struct { USHORT len, max; ULONG pad; u64 buf; } us{};
            wchar_t decl[600] = {};
            if (params && rd(params + 0x60, &us, sizeof(us)) && us.buf && us.len && us.len < sizeof(decl) - 2 && rd(us.buf, decl, us.len)) {
                std::wstring declared = Lower(BaseName(decl));
                if (!declared.empty() && declared != Lower(BaseName(path)))
                    Report(S_HIGH, L"SPOOF", F(L"%s dichiara di essere \"%s\"", tag.c_str(), BaseName(decl).c_str()), F(L"reale: %s | dichiarato: %s | il processo ha riscritto la propria identità in memoria (PEB spoofing)", path.c_str(), decl));
            }
            MEMORY_BASIC_INFORMATION mbi{};
            if (imageBase && VirtualQueryEx(h, (LPCVOID)imageBase, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                wchar_t mapped[1024] = L"";
                if (mbi.Type != MEM_IMAGE)
                    Report(S_CRITICAL, L"SPOOF", F(L"%s: l'eseguibile in memoria non è più il file da cui è partito (process hollowing)", tag.c_str()), F(L"%s | l'immagine principale a 0x%llX è memoria %s", path.c_str(), imageBase, mbi.Type == MEM_PRIVATE ? L"privata" : L"mappata"));
                else if (GetMappedFileNameW(h, (LPVOID)imageBase, mapped, 1024) && Lower(BaseName(DeviceToDos(mapped))) != Lower(BaseName(path)))
                    Report(S_HIGH, L"SPOOF", F(L"%s: l'immagine principale in memoria appartiene a un altro file", tag.c_str()), F(L"dichiarato: %s | mappato: %s", path.c_str(), DeviceToDos(mapped).c_str()));
            }
        }
        // 6) programma non firmato che gira come SYSTEM nella sessione dell'utente
        HANDLE tok; DWORD session = 0;
        if (sig != SIG_TRUSTED && ProcessIdToSessionId(p.pid, &session) && session != 0 && OpenProcessToken(h, TOKEN_QUERY, &tok)) {
            BYTE tb[128]; DWORD cb = 0;
            if (GetTokenInformation(tok, TokenUser, tb, sizeof(tb), &cb) && IsWellKnownSid(((TOKEN_USER*)tb)->User.Sid, WinLocalSystemSid))
                Report(S_HIGH, L"SPOOF", F(L"%s gira come SYSTEM nella sessione dell'utente ed è %s", tag.c_str(), SigText(sig)), path + L" | privilegi di sistema ottenuti rubando un token: tipico dei loader di driver");
            CloseHandle(tok);
        }
        CloseHandle(h);
    }
    Report(S_INFO, L"SPOOF", F(L"%d processi controllati per identità falsificata", checked));
}

// ═════════════════════════════ STORICO DELLA SESSIONE ═════════════════════════════
// Lo scanner si lancia dopo la partita, a cheat già chiuso e scaricato. Tutto ciò che segue non guarda cosa c'è
// adesso, ma cosa è successo dall'avvio del PC: Windows lo annota in molti posti che un "unload" non ripulisce.

static bool HasExt(const std::wstring& lowerName, std::initializer_list<const wchar_t*> exts) {
    for (auto e : exts) { size_t l = wcslen(e); if (lowerName.size() > l && lowerName.compare(lowerName.size() - l, l, e) == 0) return true; }
    return false;
}
static bool InUserWorkDir(const std::wstring& lowerPath) {      // dove un giocatore tiene un cheat: non le cartelle di sistema né quelle dei programmi installati
    return Contains(lowerPath, L"\\desktop\\") || Contains(lowerPath, L"\\downloads\\") || Contains(lowerPath, L"\\documents\\") || Contains(lowerPath, L"\\temp\\") ||
           Contains(lowerPath, L"\\users\\public\\") || (lowerPath.size() > 3 && lowerPath.find(L'\\', 3) == std::wstring::npos);
}

// ───────────────────────────── 22. journal del disco (USN): file creati, cancellati e rinominati ─────────────────────────────
// NTFS annota ogni creazione, cancellazione e rinomina. Un file cancellato sparisce dal disco, non dal journal.

static void CheckUsnHistory() {
    std::wstring vol = L"\\\\.\\" + WinDir().substr(0, 2);
    HANDLE hv = CreateFileW(vol.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hv == INVALID_HANDLE_VALUE) { Report(S_INFO, L"STORICO", L"Storico dei file non leggibile (servono privilegi di amministratore)"); return; }
    USN_JOURNAL_DATA_V0 jd{}; DWORD ret = 0;
    if (!DeviceIoControl(hv, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &ret, nullptr)) { CloseHandle(hv); return; }

    struct Rec { std::wstring name, oldName; u64 parent = 0, created = 0, deleted = 0, renamed = 0; };
    std::map<u64, Rec> files;                    // per numero di file NTFS
    std::map<u64, std::pair<std::wstring, u64>> dirsSeen;    // cartelle toccate nella sessione: servono a ricostruire il percorso di quelle poi cancellate
    std::vector<std::pair<std::wstring, u64>> pfDeleted;
    u64 boot = BootFt(), records = 0, inSession = 0;
    READ_USN_JOURNAL_DATA_V0 rd{}; rd.StartUsn = jd.FirstUsn; rd.ReasonMask = 0xFFFFFFFF; rd.UsnJournalID = jd.UsnJournalID;
    std::vector<BYTE> buf(1 << 20);
    for (;;) {
        if (!DeviceIoControl(hv, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd), buf.data(), (DWORD)buf.size(), &ret, nullptr) || ret <= sizeof(USN)) break;
        USN next = *(USN*)buf.data();
        for (DWORD off = sizeof(USN); off + sizeof(USN_RECORD_V2) <= ret;) {
            auto r = (USN_RECORD_V2*)(buf.data() + off);
            if (r->RecordLength < sizeof(USN_RECORD_V2) || off + r->RecordLength > ret) break;
            records++;
            if (r->MajorVersion == 2 && (u64)r->TimeStamp.QuadPart >= boot && (r->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(r->Reason & USN_REASON_RENAME_OLD_NAME))
                dirsSeen[r->FileReferenceNumber] = { std::wstring((const wchar_t*)((BYTE*)r + r->FileNameOffset), r->FileNameLength / 2), r->ParentFileReferenceNumber };
            if (r->MajorVersion == 2 && (u64)r->TimeStamp.QuadPart >= boot && !(r->FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                inSession++;
                std::wstring name((const wchar_t*)((BYTE*)r + r->FileNameOffset), r->FileNameLength / 2), ln = Lower(name);
                u64 ts = (u64)r->TimeStamp.QuadPart;
                if (HasExt(ln, { L".pf" })) { if ((r->Reason & USN_REASON_FILE_DELETE) && (r->Reason & USN_REASON_CLOSE)) pfDeleted.push_back({ name, ts }); }
                else if (HasExt(ln, { L".exe", L".dll", L".sys", L".efi" }) || IsTraceName(ln) || (r->Reason & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME))) {
                    Rec& f = files[r->FileReferenceNumber];
                    if (r->Reason & USN_REASON_RENAME_OLD_NAME) { if (f.oldName.empty()) f.oldName = name; }
                    else f.name = name;
                    f.parent = r->ParentFileReferenceNumber;
                    if (r->Reason & USN_REASON_FILE_CREATE) f.created = ts;
                    if (r->Reason & USN_REASON_FILE_DELETE) f.deleted = ts;
                    if (r->Reason & USN_REASON_RENAME_NEW_NAME) f.renamed = ts;
                }
            }
            off += r->RecordLength;
        }
        if (next <= rd.StartUsn || next >= jd.NextUsn) break;
        rd.StartUsn = next;
    }
    // cartella di un file, anche se il file non c'è più (se è sparita pure la cartella, non si risolve)
    std::map<u64, std::wstring> dirCache;
    std::function<std::wstring(u64, int)> dirOfDepth = [&](u64 ref, int depth) -> std::wstring {
        auto it = dirCache.find(ref);
        if (it != dirCache.end()) return it->second;
        std::wstring out = L"<cartella non più esistente>";
        FILE_ID_DESCRIPTOR id{}; id.dwSize = sizeof(id); id.Type = FileIdType; id.FileId.QuadPart = (LONGLONG)ref;
        HANDLE h = OpenFileById(hv, &id, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, FILE_FLAG_BACKUP_SEMANTICS);
        if (h != INVALID_HANDLE_VALUE) {
            wchar_t p[1024];
            if (GetFinalPathNameByHandleW(h, p, 1024, FILE_NAME_NORMALIZED)) { out = p; if (out.compare(0, 4, L"\\\\?\\") == 0) out = out.substr(4); }
            CloseHandle(h);
        } else if (depth < 12 && dirsSeen.count(ref)) {
            // la cartella è stata cancellata, ma il journal ne ricorda nome e posizione: si risale finché si trova una cartella viva
            std::wstring parent = dirOfDepth(dirsSeen[ref].second, depth + 1);
            if (parent[0] != L'<') out = parent + L"\\" + dirsSeen[ref].first;
        }
        return dirCache[ref] = out;
    };
    auto dirOf = [&](u64 ref) { return dirOfDepth(ref, 0); };
    int nSys = 0, nBin = 0, nRen = 0, nTool = 0;
    for (auto& [ref, f] : files) {
        if (f.name.empty() && f.oldName.empty()) continue;
        std::wstring name = f.name.empty() ? f.oldName : f.name, ln = Lower(name);
        bool exec = HasExt(ln, { L".exe", L".dll", L".sys", L".efi" });
        // 1) eseguibile rinominato con un'estensione innocua (cheat.exe -> foto.png)
        // (gli aggiornamenti dei programmi rinominano i vecchi file in nomi temporanei senza estensione: quelli non contano)
        if (f.renamed && !f.oldName.empty() && HasExt(Lower(f.oldName), { L".exe", L".dll", L".sys" }) && !exec) {
            std::wstring rdir = dirOf(f.parent), lrdir = Lower(rdir) + L"\\";
            bool innocuous = HasExt(ln, { L".png", L".jpg", L".jpeg", L".gif", L".bmp", L".txt", L".log", L".dat", L".bin", L".ini", L".cfg", L".mp3", L".mp4", L".pdf", L".doc", L".docx", L".ico", L".db" });
            bool userDir = rdir[0] != L'<' && InUserWorkDir(lrdir) && !Contains(lrdir, L"\\appdata\\");
            if ((innocuous || userDir) && nRen++ < 10) {
                Report(S_HIGH, L"STORICO", F(L"Eseguibile rinominato per camuffarlo: %s -> %s", f.oldName.c_str(), name.c_str()), rdir + L" | " + FtText(f.renamed));
                continue;
            }
        }
        if (!f.created && !f.deleted) { if (!(IsTraceName(ln) && f.renamed)) continue; }
        std::wstring dir = dirOf(f.parent), ldir = Lower(dir) + L"\\";
        std::wstring when = (f.created ? L"creato " + FtText(f.created) : std::wstring(L"esisteva già")) + (f.deleted ? L", cancellato " + FtText(f.deleted) : L"");
        bool tool = IsTraceName(ln);
        // 2) driver comparso e sparito nella stessa sessione: è il modo in cui un mapper deposita e ripulisce il suo driver
        if (HasExt(ln, { L".sys" }) && f.deleted && nSys < 12) {
            bool user = InUserWorkDir(ldir) || Contains(ldir, L"\\users\\") || dir[0] == L'<';
            if (f.created || user) { nSys++; Report(user ? S_CRITICAL : S_HIGH, L"STORICO", F(L"Driver %s durante questa sessione: %s", f.created ? L"creato e cancellato" : L"cancellato", name.c_str()), dir + L" | " + when); continue; }
        }
        // 3) file con il nome di un tool o cheat noto, anche se ora non c'è più
        if (tool && nTool++ < 15) { Report(f.deleted ? S_HIGH : S_MEDIUM, L"STORICO", F(L"File con nome di tool noto %s: %s", f.deleted ? L"cancellato in questa sessione" : L"comparso in questa sessione", name.c_str()), dir + L" | " + when); continue; }
        // 4) programma o DLL creato e cancellato nella sessione, in una cartella di lavoro dell'utente (gli installer in Temp non contano)
        if (exec && f.created && f.deleted && dir[0] != L'<' && !Contains(ldir, L"\\temp\\") && !Contains(ldir, L"\\appdata\\") && InUserWorkDir(ldir) && nBin++ < 15)
            Report(S_MEDIUM, L"STORICO", F(L"Eseguibile creato e cancellato durante questa sessione: %s", name.c_str()), dir + L" | " + when);
    }
    // 5) Prefetch cancellato a mano: Windows da solo non lo fa quasi mai
    if (!pfDeleted.empty()) {
        std::wstring list; int tools = 0;
        for (size_t i = 0; i < pfDeleted.size(); i++) { if (i < 8) list += (i ? L", " : L"") + pfDeleted[i].first; if (IsTraceName(Lower(pfDeleted[i].first))) tools++; }
        Report(pfDeleted.size() >= 3 || tools ? S_HIGH : S_MEDIUM, L"STORICO", F(L"%zu file Prefetch cancellati durante questa sessione: tracce di esecuzione rimosse a mano", pfDeleted.size()),
            list + (pfDeleted.size() > 8 ? L", ..." : L"") + L" | primo alle " + FtText(pfDeleted.front().second));
    }
    Report(S_INFO, L"STORICO", F(L"Journal del disco: %llu operazioni su file dall'avvio del PC (%s) analizzate", inSession, FtText(boot).c_str()), F(L"%llu record totali nel journal", records));
    CloseHandle(hv);
}

// ───────────────────────────── 23. processi già terminati ─────────────────────────────
// Un processo chiuso non compare più nell'elenco, ma Windows ne conserva l'oggetto finché qualcuno ne tiene un handle
// (chi lo ha lanciato, Explorer, i servizi di sistema). Da lì si recuperano percorso, ora di avvio e ora di chiusura.

static void CheckTerminatedProcesses() {
    HANDLE me = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    std::vector<BYTE> buf;
    if (!me || !QuerySystem(SysExtendedHandleInfo, buf)) { if (me) CloseHandle(me); return; }
    HINFO* hi = (HINFO*)buf.data();
    DWORD self = GetCurrentProcessId(); USHORT type = 0;
    for (ULONG_PTR i = 0; i < hi->Count; i++) if (hi->Handles[i].Pid == self && hi->Handles[i].Handle == (ULONG_PTR)me) type = hi->Handles[i].TypeIndex;
    CloseHandle(me);
    if (!type) return;
    auto procs = ProcessList();
    std::map<DWORD, HANDLE> src; std::set<PVOID> seenObj; std::set<std::wstring> seen;
    u64 boot = BootFt(); int dead = 0, shownLow = 0, denied = 0, examinedDead = 0;
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        DWORD holder = (DWORD)e.Pid;
        if (e.TypeIndex != type || holder == self || holder == 0) continue;
        if (e.Object && !seenObj.insert(e.Object).second) continue;        // stesso processo già esaminato tramite un altro handle
        auto it = src.find(holder);
        if (it == src.end()) { it = src.insert({ holder, OpenProcess(PROCESS_DUP_HANDLE, FALSE, holder) }).first; if (!it->second) denied++; }
        HANDLE dup = nullptr;
        if (!it->second || !DuplicateHandle(it->second, (HANDLE)e.Handle, GetCurrentProcess(), &dup, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) continue;
        DWORD code = STILL_ACTIVE; FILETIME c{}, x{}, k, u;
        if (GetExitCodeProcess(dup, &code) && code != STILL_ACTIVE && GetProcessTimes(dup, &c, &x, &k, &u)) {
            u64 ct = ((u64)c.dwHighDateTime << 32) | c.dwLowDateTime, xt = ((u64)x.dwHighDateTime << 32) | x.dwLowDateTime;
            wchar_t p[1024] = L""; DWORD n = 1024;
            std::wstring path;
            // per un processo già terminato il percorso in formato normale spesso non è più disponibile: resta quello nativo del kernel
            if (QueryFullProcessImageNameW(dup, 0, p, &n)) path = p;
            else { n = 1024; if (QueryFullProcessImageNameW(dup, PROCESS_NAME_NATIVE, p, &n) || K32GetProcessImageFileNameW(dup, p, 1024)) path = DeviceToDos(p); }
            examinedDead++;
            if (xt >= boot && !path.empty()) {
                std::wstring lp = Lower(path), name = BaseName(path);
                if (seen.insert(F(L"%s|%llu", lp.c_str(), ct)).second) {
                    dead++;
                    bool gone = GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES, tool = IsTraceName(Lower(name));
                    SigState s = gone ? SIG_ERROR : FileSig(path);
                    std::wstring det = F(L"%s | avviato %s, chiuso %s | l'oggetto è ancora tenuto da %s", path.c_str(), FtText(ct).c_str(), FtText(xt).c_str(), procs.count(holder) ? procs[holder].c_str() : L"un processo di sistema");
                    if (e.Object && g_systemHeldObjects.count(e.Object)) det += L" | ANCHE IL KERNEL (System) ne tiene un handle: lo aveva aperto un driver";
                    if (gone) Report(tool ? S_CRITICAL : S_HIGH, L"STORICO", F(L"Programma eseguito, chiuso e poi cancellato dal disco: %s", name.c_str()), det);
                    else if (tool) Report(S_HIGH, L"STORICO", F(L"Tool noto eseguito e chiuso in questa sessione: %s", name.c_str()), det);
                    else if (s != SIG_TRUSTED && InUserWorkDir(lp) && !Contains(lp, L"\\appdata\\")) Report(S_MEDIUM, L"STORICO", F(L"Programma %s eseguito e chiuso in questa sessione: %s", SigText(s), name.c_str()), det);
                    else if (s != SIG_TRUSTED && shownLow++ < 10) Report(S_LOW, L"STORICO", F(L"Programma %s eseguito e chiuso in questa sessione: %s", SigText(s), name.c_str()), det);
                }
            }
        }
        CloseHandle(dup);
    }
    for (auto& [pid, h] : src) if (h) CloseHandle(h);
    Report(S_INFO, L"STORICO", F(L"%d processi già terminati ancora rintracciabili (%d handle su processi chiusi esaminati)", dead, examinedDead), denied && !g_elevated ? L"come amministratore se ne recuperano molti di più" : L"");
}

// ───────────────────────────── 24. stringhe rimaste nella memoria dei processi di sistema ─────────────────────────────
// Explorer e alcuni servizi di Windows (assistente di compatibilità, diagnostica, cache DNS) tengono in memoria i
// percorsi dei programmi che hanno visto avviare e i nomi di rete risolti, e li tengono a lungo dopo la chiusura.

static DWORD ServicePid(const wchar_t* svc) {
    DWORD pid = 0; SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    if (SC_HANDLE s = OpenServiceW(scm, svc, SERVICE_QUERY_STATUS)) {
        SERVICE_STATUS_PROCESS sp{}; DWORD need = 0;
        if (QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE*)&sp, sizeof(sp), &need) && sp.dwCurrentState == SERVICE_RUNNING) pid = sp.dwProcessId;
        CloseServiceHandle(s);
    }
    CloseServiceHandle(scm);
    return pid;
}
// estrae da un blocco di memoria i percorsi UTF-16 che finiscono con una delle estensioni cercate
static void ExtractPaths(const BYTE* b, size_t n, std::set<std::wstring>& out) {
    static const wchar_t* exts[] = { L".exe", L".sys" };
    for (size_t i = 0; i + 8 <= n; i++) {
        if (b[i] != '.' || b[i + 1] != 0) continue;
        const wchar_t* w = (const wchar_t*)(b + i);
        bool hit = false;
        for (auto e : exts) if (_wcsnicmp(w, e, 4) == 0) hit = true;
        if (!hit) continue;
        size_t start = i;                                    // si torna indietro finché ci sono caratteri validi per un percorso
        while (start >= 2 && i - start < 520) {
            wchar_t c = *(const wchar_t*)(b + start - 2);
            if (c < 0x20 || c > 0x7E || wcschr(L"<>\"|?*", c)) break;
            start -= 2;
        }
        std::wstring s((const wchar_t*)(b + start), (i - start) / 2 + 4);
        // se dopo l'estensione il nome continua (prova.exe.config, PROVA.EXE-1A2B3C4D.pf) non è il percorso di un programma
        wchar_t after = i + 10 <= n ? *(const wchar_t*)(b + i + 8) : 0;
        if (iswalnum(after) || after == L'.' || after == L'_') continue;
        size_t colon = s.rfind(L":\\");                      // si tiene solo la parte che inizia dalla lettera di unità
        if (colon == std::wstring::npos || colon == 0 || !iswalpha(s[colon - 1])) continue;
        s = s.substr(colon - 1);
        if (after == L'-') {                                 // nome di un file Prefetch: prova che il programma è stato eseguito, ma il percorso non è il suo
            size_t slash = s.find_last_of(L'\\');
            s = L"<prefetch>\\" + s.substr(slash == std::wstring::npos ? 0 : slash + 1);
        }
        if (s.size() >= 12 && out.size() < 60000) out.insert(Lower(s));
    }
}
static bool MemoryHasText(const BYTE* b, size_t n, const std::wstring& text) {
    std::string a = Utf8(text);
    const BYTE* w = (const BYTE*)text.data(); size_t wl = text.size() * 2;
    return std::search(b, b + n, (const BYTE*)a.data(), (const BYTE*)a.data() + a.size()) != b + n || std::search(b, b + n, w, w + wl) != b + n;
}
static void ScanProcessMemoryStrings(DWORD pid, const wchar_t* label, bool wantPaths) {
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return;
    std::set<std::wstring> paths; std::set<const wchar_t*> domains;
    std::vector<BYTE> buf(1 << 20);
    u64 addr = 0, budget = 1500ull << 20, scanned = 0;      // al massimo 1,5 GB per processo
    MEMORY_BASIC_INFORMATION mbi;
    while (budget && VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        u64 base = (u64)mbi.BaseAddress, size = mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && (mbi.Protect & (PAGE_READWRITE | PAGE_READONLY)) && !(mbi.Protect & PAGE_GUARD)) {
            for (u64 o = 0; o < size && budget; o += buf.size() - 1024) {      // i blocchi si sovrappongono di 1 KB: una stringa a cavallo non si perde
                SIZE_T n = (SIZE_T)std::min<u64>(buf.size(), size - o), got = 0;
                if (!ReadProcessMemory(h, (LPCVOID)(base + o), buf.data(), n, &got) || !got) { if (n < buf.size()) break; continue; }
                budget -= std::min<u64>(budget, got); scanned += got;
                if (wantPaths) ExtractPaths(buf.data(), got, paths);
                else for (auto& d : kBadDomains) if (!domains.count(d.domain) && MemoryHasText(buf.data(), got, d.domain)) domains.insert(d.domain);
                if (n < buf.size()) break;
            }
        }
        if (base + size <= addr) break;
        addr = base + size;
    }
    CloseHandle(h);
    for (auto d : domains)
        Report(S_HIGH, L"MEMORIA-SIS", F(L"Dominio di cheat ancora presente nella memoria di %s: %s", label, d), L"resta anche dopo aver svuotato la cache DNS: il PC si è collegato a quel server in questa sessione");
    int tools = 0, gone = 0;
    for (auto& p : paths) {
        std::wstring name = BaseName(p);
        bool tool = IsTraceName(name);
        if (p[0] == L'<') {      // traccia di esecuzione (Prefetch) vista in memoria
            if (tool && tools++ < 12) Report(S_HIGH, L"MEMORIA-SIS", F(L"Esecuzione di un tool noto registrata nella memoria di %s: %s", label, name.c_str()), L"il servizio ricorda di averlo visto partire in questa sessione, anche se file e Prefetch sono stati cancellati");
            continue;
        }
        bool missing = GetFileAttributesW(p.c_str()) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND;
        if (tool && tools++ < 12)
            Report(missing ? S_HIGH : S_MEDIUM, L"MEMORIA-SIS", F(L"Tool noto citato nella memoria di %s: %s", label, name.c_str()), p + (missing ? L" | il file non esiste più" : L""));
        else if (!tool && missing && InUserWorkDir(p) && !Contains(p, L"\\appdata\\") && (!Contains(p, L"\\temp\\") || HasExt(p, { L".sys" })) && gone++ < 12)
            Report(HasExt(p, { L".sys" }) ? S_HIGH : S_MEDIUM, L"MEMORIA-SIS", F(L"Programma non più esistente citato nella memoria di %s: %s", label, name.c_str()), p + L" | eseguito o aperto in questa sessione e poi cancellato");
    }
    if (wantPaths) Report(S_INFO, L"MEMORIA-SIS", F(L"%s: %llu MB di memoria letti, %zu percorsi di programmi trovati", label, scanned >> 20, paths.size()));
}
static void CheckMemoryStrings() {
    for (auto& [pid, name] : ProcessList()) if (_wcsicmp(name.c_str(), L"explorer.exe") == 0) ScanProcessMemoryStrings(pid, L"Explorer", true);
    struct { const wchar_t* svc; const wchar_t* label; bool paths; } svcs[] = {
        { L"PcaSvc", L"Assistente compatibilità programmi", true }, { L"DPS", L"Servizio criteri di diagnostica", true }, { L"Dnscache", L"Client DNS", false } };
    std::set<DWORD> done; int unavailable = 0;
    for (auto& s : svcs) {
        DWORD pid = ServicePid(s.svc);
        if (!pid) { unavailable++; continue; }
        if (s.paths && !done.insert(pid).second) continue;
        ScanProcessMemoryStrings(pid, s.label, s.paths);
    }
    if (!g_elevated) Report(S_INFO, L"MEMORIA-SIS", L"Memoria dei servizi di sistema non leggibile senza privilegi di amministratore: letto solo Explorer");
}

// ───────────────────────────── 25. altre tracce lasciate dall'utente ─────────────────────────────

static std::wstring ReadTextFile(const std::wstring& path) {
    std::vector<BYTE> d;
    if (!ReadFileAll(path, d)) return L"";
    if (d.size() >= 2 && d[0] == 0xFF && d[1] == 0xFE) return std::wstring((const wchar_t*)(d.data() + 2), (d.size() - 2) / 2);
    if (d.size() >= 4 && d[1] == 0 && d[3] == 0) return std::wstring((const wchar_t*)d.data(), d.size() / 2);
    int n = MultiByteToWideChar(CP_UTF8, 0, (const char*)d.data(), (int)d.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, (const char*)d.data(), (int)d.size(), &w[0], n);
    return w;
}
// comandi che servono a preparare un cheat o a cancellarne le tracce
static const wchar_t* SuspiciousCommand(const std::wstring& lineLower) {
    static const struct { const wchar_t* a; const wchar_t* b; const wchar_t* why; } pats[] = {
        { L"add-mppreference", L"exclusion", L"aggiunge un'esclusione a Windows Defender" }, { L"set-mppreference", L"disable", L"disattiva una protezione di Windows Defender" },
        { L"bcdedit", L"testsigning", L"attiva il test signing (driver non firmati)" }, { L"bcdedit", L"nointegritychecks", L"disattiva il controllo delle firme dei driver" },
        { L"bcdedit", L"hypervisorlaunchtype", L"cambia l'avvio dell'hypervisor (toglie le protezioni basate su virtualizzazione)" },
        { L"fsutil", L"deletejournal", L"cancella il journal del disco" }, { L"wevtutil", L" cl ", L"cancella un registro eventi" }, { L"clear-eventlog", L"", L"cancella un registro eventi" },
        { L"sc", L"type= kernel", L"registra un driver kernel" }, { L"sc", L"type=kernel", L"registra un driver kernel" }, { L"new-service", L".sys", L"registra un driver kernel" },
        { L"\\prefetch", L"", L"tocca la cartella Prefetch" }, { L"vssadmin", L"delete", L"cancella le copie shadow" }, { L"reg", L"\\bam\\", L"modifica la cronologia delle esecuzioni (BAM)" },
        { L"cipher", L"/w", L"sovrascrive lo spazio libero del disco" }, { L"sdelete", L"", L"cancellazione sicura dei file" }, { L"mountvol", L"/s", L"monta la partizione EFI" },
        { L"bcdedit", L"/set {bootmgr} path", L"cambia il loader di avvio" }, { L"stop-service", L"sysmain", L"ferma il servizio Prefetch" }, { L"sc", L"stop sysmain", L"ferma il servizio Prefetch" },
    };
    for (auto& p : pats) if (Contains(lineLower, p.a) && (!*p.b || Contains(lineLower, p.b))) return p.why;
    return IsTraceName(lineLower) ? L"cita un tool o cheat noto" : nullptr;
}
static void CheckUserTraces() {
    u64 boot = BootFt();
    wchar_t appdata[MAX_PATH] = L"";
    // 1) cronologia dei comandi di PowerShell: resta su file anche dopo aver chiuso la finestra
    if (GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH)) {
        std::wstring hist = std::wstring(appdata) + L"\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
        std::wstring text = ReadTextFile(hist);
        WIN32_FILE_ATTRIBUTE_DATA fa{}; GetFileAttributesExW(hist.c_str(), GetFileExInfoStandard, &fa);
        u64 mt = ((u64)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
        std::vector<std::wstring> lines; size_t p = 0;
        while (p < text.size()) { size_t e = text.find(L'\n', p); if (e == std::wstring::npos) e = text.size(); std::wstring l = text.substr(p, e - p); while (!l.empty() && (l.back() == L'\r' || l.back() == L' ')) l.pop_back(); if (!l.empty()) lines.push_back(l); p = e + 1; }
        int shown = 0; size_t from = lines.size() > 4000 ? lines.size() - 4000 : 0;
        for (size_t i = lines.size(); i-- > from && shown < 12;)
            if (const wchar_t* why = SuspiciousCommand(Lower(lines[i]))) { shown++; Report(S_HIGH, L"TRACCE", F(L"Comando PowerShell in cronologia: %s", why), lines[i].substr(0, 220) + L" | cronologia modificata l'ultima volta " + FtText(mt)); }
        if (!text.empty()) Report(S_INFO, L"TRACCE", F(L"Cronologia PowerShell: %zu comandi letti", lines.size()));
        else if (mt && mt >= boot) Report(S_MEDIUM, L"TRACCE", L"Cronologia PowerShell svuotata durante questa sessione", FtText(mt));
    }
    // 2) cestino: per ogni file cancellato Windows scrive un file $I con il percorso originale e l'ora
    std::wstring bin = WinDir().substr(0, 3) + L"$Recycle.Bin\\";
    WIN32_FIND_DATAW sd; HANDLE hs = FindFirstFileW((bin + L"*").c_str(), &sd); int binShown = 0;
    if (hs != INVALID_HANDLE_VALUE) {
        do {
            if (sd.cFileName[0] != L'S') continue;
            WIN32_FIND_DATAW fd; HANDLE hf = FindFirstFileW((bin + sd.cFileName + L"\\$I*").c_str(), &fd);
            if (hf == INVALID_HANDLE_VALUE) continue;
            do {
                std::vector<BYTE> d;
                if (!ReadFileAll(bin + sd.cFileName + L"\\" + fd.cFileName, d) || d.size() < 28) continue;
                u64 ver = *(u64*)d.data(), when = *(u64*)(d.data() + 16);
                size_t po = ver >= 2 ? 28 : 24;
                if (d.size() <= po + 2) continue;
                std::wstring orig((const wchar_t*)(d.data() + po), (d.size() - po) / 2); orig = orig.c_str();
                std::wstring lo = Lower(orig); bool tool = IsTraceName(Lower(BaseName(orig)));
                if (!(HasExt(lo, { L".exe", L".dll", L".sys", L".efi", L".zip", L".rar", L".7z" }) || tool)) continue;
                if (when >= boot && binShown++ < 12) Report(tool || HasExt(lo, { L".sys", L".efi" }) ? S_HIGH : S_MEDIUM, L"TRACCE", F(L"Cestinato durante questa sessione: %s", BaseName(orig).c_str()), orig + L" | " + FtText(when));
                else if (tool && binShown++ < 12) Report(S_LOW, L"TRACCE", F(L"Tool noto nel cestino: %s", BaseName(orig).c_str()), orig + L" | cestinato " + FtText(when));
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        } while (FindNextFileW(hs, &sd));
        FindClose(hs);
    }
    // 3) UserAssist: i programmi avviati da Esplora risorse, con l'ora dell'ultimo avvio (nomi cifrati in ROT13)
    HKEY ua; int uaShown = 0, uaSession = 0;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", 0, KEY_READ, &ua) == ERROR_SUCCESS) {
        wchar_t guid[128];
        for (DWORD i = 0;; i++) {
            DWORD gn = 128; HKEY cnt;
            if (RegEnumKeyExW(ua, i, guid, &gn, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            if (RegOpenKeyExW(ua, (std::wstring(guid) + L"\\Count").c_str(), 0, KEY_READ, &cnt) != ERROR_SUCCESS) continue;
            for (DWORD j = 0;; j++) {
                wchar_t nm[1024]; BYTE data[128]; DWORD nn = 1024, dn = sizeof(data), type = 0;
                LONG r = RegEnumValueW(cnt, j, nm, &nn, nullptr, &type, data, &dn);
                if (r == ERROR_NO_MORE_ITEMS) break;
                if (r != ERROR_SUCCESS || dn < 68) continue;
                u64 last = *(u64*)(data + 60);
                if (last < boot) continue;
                std::wstring name = nm;
                for (auto& c : name) { if ((c >= L'a' && c <= L'z')) c = (wchar_t)((c - L'a' + 13) % 26 + L'a'); else if (c >= L'A' && c <= L'Z') c = (wchar_t)((c - L'A' + 13) % 26 + L'A'); }
                std::wstring ln = Lower(name);
                if (!HasExt(ln, { L".exe" })) continue;
                uaSession++;
                bool tool = IsTraceName(Lower(BaseName(name)));
                bool missing = name.size() > 3 && name[1] == L':' && GetFileAttributesW(name.c_str()) == INVALID_FILE_ATTRIBUTES;
                if ((tool || missing) && uaShown++ < 12)
                    Report(tool && missing ? S_HIGH : S_MEDIUM, L"TRACCE", F(L"Avviato da Esplora risorse in questa sessione%s: %s", missing ? L" e poi cancellato" : L"", BaseName(name).c_str()), name + L" | ultimo avvio " + FtText(last));
            }
            RegCloseKey(cnt);
        }
        RegCloseKey(ua);
        Report(S_INFO, L"TRACCE", F(L"UserAssist: %d programmi avviati da Esplora risorse in questa sessione", uaSession));
    }
    // 4) Windows 11: elenco dei programmi avviati tenuto dall'assistente di compatibilità
    std::wstring pca = ReadTextFile(WinDir() + L"\\appcompat\\pca\\PcaAppLaunchDic.txt"); int pcaShown = 0;
    for (size_t p = 0; p < pca.size();) {
        size_t e = pca.find(L'\n', p); if (e == std::wstring::npos) e = pca.size();
        std::wstring line = pca.substr(p, e - p); p = e + 1;
        size_t bar = line.find(L'|'); if (bar == std::wstring::npos) continue;
        std::wstring path = line.substr(0, bar), when = line.substr(bar + 1); while (!when.empty() && when.back() < 0x20) when.pop_back();
        bool tool = IsTraceName(Lower(BaseName(path))), missing = GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
        if ((tool || (missing && InUserWorkDir(Lower(path)))) && pcaShown++ < 12)
            Report(tool ? S_HIGH : S_MEDIUM, L"TRACCE", F(L"Programma registrato dall'assistente di compatibilità%s: %s", missing ? L" e non più esistente" : L"", BaseName(path).c_str()), path + L" | avviato " + when + L" UTC");
    }
}

static void CheckDefenderAndUsbHistory() {
    std::wstring since = F(L"TimeCreated[timediff(@SystemTime) <= %llu]", GetTickCount64() + 60000);
    const wchar_t* week = L"TimeCreated[timediff(@SystemTime) <= 604800000]";
    const wchar_t* def = L"Microsoft-Windows-Windows Defender/Operational";
    int n = 0; std::set<std::wstring> threats;
    QueryEvents(def, F(L"*[System[(EventID=1116 or EventID=1117) and %s]]", week), 40, [&](const std::wstring& x) {
        std::wstring threat = XmlData(x, L"Threat Name"), path = XmlData(x, L"Path"), lt = Lower(threat);
        if (!threats.insert(lt + L"|" + Lower(path)).second) return;        // rilevamento e azione sono due eventi per la stessa minaccia
        bool cheat = Contains(lt, L"hacktool") || Contains(lt, L"cheat") || Contains(lt, L"gamehack") || Contains(lt, L"injector") || Contains(lt, L"vulnerabledriver");
        if (n++ < 10) Report(cheat ? S_HIGH : S_MEDIUM, L"TRACCE", F(L"Windows Defender ha rilevato: %s", threat.c_str()), XmlTime(x) + L" | " + path.substr(0, 260));
    });
    n = 0;
    QueryEvents(def, F(L"*[System[(EventID=5001) and %s]]", since.c_str()), 5, [&](const std::wstring& x) {
        if (n++ < 3) Report(S_HIGH, L"TRACCE", L"Protezione in tempo reale di Defender disattivata durante questa sessione", XmlTime(x)); });
    n = 0;
    QueryEvents(def, F(L"*[System[(EventID=5007) and %s]]", since.c_str()), 60, [&](const std::wstring& x) {
        std::wstring nv = XmlData(x, L"New Value");
        if (Contains(Lower(nv), L"exclusions") && n++ < 8) Report(S_HIGH, L"TRACCE", L"Esclusione di Defender aggiunta durante questa sessione", XmlTime(x) + L" | " + nv.substr(0, 260)); });
    // chiavette e dischi USB collegati dall'avvio: un cheat può stare su una chiavetta poi staccata
    std::set<std::wstring> usb;
    QueryEvents(L"Microsoft-Windows-Partition/Diagnostic", F(L"*[System[(EventID=1006) and %s]]", since.c_str()), 200, [&](const std::wstring& x) {
        if (XmlData(x, L"BusType") != L"7") return;                       // 7 = USB
        std::wstring id = XmlData(x, L"Manufacturer") + L" " + XmlData(x, L"Model") + L" (seriale " + XmlData(x, L"SerialNumber") + L")";
        if (usb.insert(id).second && usb.size() <= 6) Report(S_LOW, L"TRACCE", L"Unità USB collegata durante questa sessione", id + L" | " + XmlTime(x));
    });
}

// ───────────────────────────── 26. SRUM: consumo di rete e storico delle esecuzioni ─────────────────────────────
// Windows registra, per ogni programma, quanti dati ha inviato e ricevuto e quando è stato in esecuzione, e lo tiene
// per circa un mese: sopravvive ai riavvii e alla cancellazione del file. Serve a due cose:
//  - un programma che non usa MAI la rete (Blocco note, Paint, la console...) e che invece ha trasmesso dati ha quasi
//    certamente ospitato codice iniettato che parlava con il proprio server;
//  - si vede cosa è stato eseguito nei giorni scorsi, anche se il giocatore ha riavviato prima del controllo.

// nome del programma da una voce SRUM: percorso del kernel (\Device\HarddiskVolume3\...\x.exe) oppure "!!x.exe!data!hash!"
static std::wstring SrumAppName(const std::wstring& raw) {
    std::wstring l = Lower(raw);
    if (l.compare(0, 2, L"!!") == 0) { size_t e = l.find(L'!', 2); return e == std::wstring::npos ? l.substr(2) : l.substr(2, e - 2); }
    return BaseName(l);
}
// programmi di Windows che non hanno alcun motivo di aprire una connessione
static bool NeverUsesNetwork(const std::wstring& nameLower) {
    static const wchar_t* list[] = { L"notepad.exe", L"mspaint.exe", L"wordpad.exe", L"write.exe", L"charmap.exe", L"osk.exe", L"magnify.exe", L"snippingtool.exe", L"calc.exe",
        L"conhost.exe", L"ctfmon.exe", L"fontdrvhost.exe", L"dwm.exe", L"csrss.exe", L"winlogon.exe", L"smss.exe", L"wininit.exe", L"audiodg.exe", L"regedit.exe", L"cmd.exe",
        L"taskmgr.exe", L"lsaiso.exe", L"sihost.exe", L"dllhost.exe", L"notepad++.exe", L"winver.exe", L"cleanmgr.exe", L"dxdiag.exe", L"perfmon.exe", L"resmon.exe", L"textinputhost.exe" };
    for (auto n : list) if (nameLower == n) return true;
    return false;
}
static std::wstring BytesText(u64 b) { return b >= (1ull << 20) ? F(L"%.1f MB", b / 1048576.0) : F(L"%llu KB", (b + 1023) / 1024); }

static bool RunHidden(std::wstring cmd, DWORD timeoutMs) {
    STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) return false;
    DWORD code = 1;
    if (WaitForSingleObject(pi.hProcess, timeoutMs) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code); else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code == 0;
}

struct SrumApp { std::wstring raw; u64 sent = 0, recv = 0, lastNet = 0, lastRun = 0; };

// legge dal database copiato: nomi delle applicazioni, traffico di rete e momenti di esecuzione degli ultimi `days` giorni
static bool ReadSrum(const std::wstring& db, const std::wstring& workDir, int days, std::map<long, SrumApp>& apps, u64& oldest, std::wstring& err) {
    unsigned long pageSize = 0;
    if (JetGetDatabaseFileInfoW(db.c_str(), &pageSize, sizeof(pageSize), JET_DbInfoPageSize) < 0 || !pageSize) { err = L"file non riconosciuto come database"; return false; }
    JetSetSystemParameterW(nullptr, 0, JET_paramDatabasePageSize, pageSize, nullptr);
    JET_INSTANCE inst = 0; JET_SESID ses = 0; JET_DBID dbid = 0; bool ok = false;
    if (JetCreateInstanceW(&inst, L"xyre_srum") < 0) { err = L"motore del database non disponibile"; return false; }
    std::wstring dir = workDir + L"\\";
    JetSetSystemParameterW(&inst, 0, JET_paramRecovery, 0, L"Off");
    JetSetSystemParameterW(&inst, 0, JET_paramTempPath, 0, dir.c_str());
    JetSetSystemParameterW(&inst, 0, JET_paramSystemPath, 0, dir.c_str());
    JetSetSystemParameterW(&inst, 0, JET_paramLogFilePath, 0, dir.c_str());
    JetSetSystemParameterW(&inst, 0, JET_paramNoInformationEvent, 1, nullptr);
    JetSetSystemParameterW(&inst, 0, JET_paramMaxTemporaryTables, 0, nullptr);
    JET_ERR e = JetInit(&inst);
    if (e < 0) { err = F(L"avvio del motore fallito (%ld)", e); return false; }
    do {
        if ((e = JetBeginSessionW(inst, &ses, nullptr, nullptr)) < 0) break;
        if ((e = JetAttachDatabaseW(ses, db.c_str(), JET_bitDbReadOnly)) < 0) break;
        if ((e = JetOpenDatabaseW(ses, db.c_str(), nullptr, &dbid, JET_bitDbReadOnly)) < 0) break;
        auto col = [&](JET_TABLEID t, const wchar_t* name) { JET_COLUMNDEF d{}; d.cbStruct = sizeof(d); return JetGetTableColumnInfoW(ses, t, name, &d, sizeof(d), JET_ColInfo) >= 0 ? d.columnid : (JET_COLUMNID)0; };
        auto getLL = [&](JET_TABLEID t, JET_COLUMNID c) { long long v = 0; unsigned long got = 0; JetRetrieveColumn(ses, t, c, &v, sizeof(v), &got, 0, nullptr); return v; };
        // SRUM salva data e ora come numero di giorni dal 30 dicembre 1899; 109205 sono i giorni tra il 1601 e quella data
        auto getTime = [&](JET_TABLEID t, JET_COLUMNID c) -> u64 { double d = 0; unsigned long got = 0; if (JetRetrieveColumn(ses, t, c, &d, sizeof(d), &got, 0, nullptr) < 0 || d < 1.0) return 0; return (u64)((d + 109205.0) * 864000000000.0); };
        u64 since = NowFt() - (u64)days * 24 * 3600 * 10000000ull;

        JET_TABLEID tm = 0;         // tabella che associa un numero a ogni applicazione
        if ((e = JetOpenTableW(ses, dbid, L"SruDbIdMapTable", nullptr, 0, JET_bitTableReadOnly, &tm)) < 0) break;
        JET_COLUMNID cType = col(tm, L"IdType"), cIdx = col(tm, L"IdIndex"), cBlob = col(tm, L"IdBlob");
        for (JET_ERR m = JetMove(ses, tm, JET_MoveFirst, 0); m >= 0; m = JetMove(ses, tm, JET_MoveNext, 0)) {
            BYTE type = 0xFF; long idx = 0; unsigned long got = 0; BYTE blob[2048];
            JetRetrieveColumn(ses, tm, cType, &type, sizeof(type), &got, 0, nullptr);
            JetRetrieveColumn(ses, tm, cIdx, &idx, sizeof(idx), &got, 0, nullptr);
            if (type == 3) continue;                                         // 3 = utente (SID), non un programma
            if (JetRetrieveColumn(ses, tm, cBlob, blob, sizeof(blob) - 2, &got, 0, nullptr) < 0 || got < 4) continue;
            std::wstring s((const wchar_t*)blob, got / 2); s = s.c_str();
            apps[idx].raw = s;
        }
        JetCloseTable(ses, tm);

        JET_TABLEID tn = 0;         // traffico di rete per applicazione
        if (JetOpenTableW(ses, dbid, L"{973F5D5C-1D90-4944-BE8E-24B94231A174}", nullptr, 0, JET_bitTableReadOnly, &tn) >= 0) {
            JET_COLUMNID cApp = col(tn, L"AppId"), cTs = col(tn, L"TimeStamp"), cS = col(tn, L"BytesSent"), cR = col(tn, L"BytesRecvd");
            for (JET_ERR m = JetMove(ses, tn, JET_MoveFirst, 0); m >= 0; m = JetMove(ses, tn, JET_MoveNext, 0)) {
                u64 ts = getTime(tn, cTs);
                if (ts && (!oldest || ts < oldest)) oldest = ts;
                if (ts < since) continue;
                long app = 0; unsigned long got = 0; JetRetrieveColumn(ses, tn, cApp, &app, sizeof(app), &got, 0, nullptr);
                auto it = apps.find(app); if (it == apps.end()) continue;
                it->second.sent += (u64)getLL(tn, cS); it->second.recv += (u64)getLL(tn, cR);
                if (ts > it->second.lastNet) it->second.lastNet = ts;
            }
            JetCloseTable(ses, tn);
        }
        JET_TABLEID ta = 0;         // utilizzo delle risorse: una riga per ogni ora in cui il programma era in esecuzione
        if (JetOpenTableW(ses, dbid, L"{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}", nullptr, 0, JET_bitTableReadOnly, &ta) >= 0) {
            JET_COLUMNID cApp = col(ta, L"AppId"), cTs = col(ta, L"TimeStamp");
            for (JET_ERR m = JetMove(ses, ta, JET_MoveFirst, 0); m >= 0; m = JetMove(ses, ta, JET_MoveNext, 0)) {
                u64 ts = getTime(ta, cTs);
                if (ts && (!oldest || ts < oldest)) oldest = ts;
                if (ts < since) continue;
                long app = 0; unsigned long got = 0; JetRetrieveColumn(ses, ta, cApp, &app, sizeof(app), &got, 0, nullptr);
                auto it = apps.find(app);
                if (it != apps.end() && ts > it->second.lastRun) it->second.lastRun = ts;
            }
            JetCloseTable(ses, ta);
        }
        ok = true;
    } while (false);
    if (!ok) err = F(L"lettura fallita (codice %ld)", e);
    if (dbid) JetCloseDatabase(ses, dbid, 0);
    if (ses) { JetDetachDatabaseW(ses, db.c_str()); JetEndSession(ses, 0); }
    JetTerm(inst);
    return ok;
}

static void CheckSrum() {
    if (!g_elevated) { Report(S_INFO, L"SRUM", L"Storico di rete ed esecuzioni (SRUM) non leggibile senza privilegi di amministratore"); return; }
    wchar_t tmp[MAX_PATH]; GetTempPathW(MAX_PATH, tmp);
    std::wstring work = std::wstring(tmp) + F(L"xyre_srum_%lu", GetCurrentProcessId());
    CreateDirectoryW(work.c_str(), nullptr);
    std::wstring sru = WinDir() + L"\\System32\\sru", src = sru + L"\\SRUDB.dat", dst = work + L"\\srudb.dat", tool = WinDir() + L"\\System32\\esentutl.exe";
    // il database è tenuto aperto da Windows: lo si copia da una copia shadow del disco, con i registri applicati
    bool copied = RunHidden(F(L"\"%s\" /y \"%s\" /vss /vssrec sru \"%s\" /d \"%s\"", tool.c_str(), src.c_str(), sru.c_str(), dst.c_str()), 120000) && GetFileAttributesW(dst.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (!copied) { DeleteFileW(dst.c_str()); copied = RunHidden(F(L"\"%s\" /y \"%s\" /vss /d \"%s\"", tool.c_str(), src.c_str(), dst.c_str()), 120000) && GetFileAttributesW(dst.c_str()) != INVALID_FILE_ATTRIBUTES; }
    auto cleanup = [&]() {
        WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW((work + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) { do { DeleteFileW((work + L"\\" + fd.cFileName).c_str()); } while (FindNextFileW(h, &fd)); FindClose(h); }
        RemoveDirectoryW(work.c_str());
    };
    if (!copied) { Report(S_INFO, L"SRUM", L"Database SRUM non copiabile (copia shadow non disponibile)"); cleanup(); return; }
    const int days = 7;
    std::map<long, SrumApp> apps; u64 oldest = 0; std::wstring err;
    bool ok = ReadSrum(dst, work, days, apps, oldest, err);
    if (!ok) {      // copia rimasta in stato incoerente: la si ripara e si riprova
        RunHidden(F(L"\"%s\" /p \"%s\" /o", tool.c_str(), dst.c_str()), 180000);
        apps.clear(); oldest = 0; ok = ReadSrum(dst, work, days, apps, oldest, err);
    }
    cleanup();
    if (!ok) { Report(S_INFO, L"SRUM", L"Database SRUM non leggibile: " + err); return; }

    std::wstring win = Lower(WinDir()) + L"\\";
    int withNet = 0, nGone = 0, nTool = 0, nUnsigned = 0; u64 day = 24ull * 3600 * 10000000, now = NowFt();
    // lo stesso programma compare più volte (percorso scritto con maiuscole diverse): si sommano le voci
    std::map<std::wstring, SrumApp> merged;
    for (auto& [id, a] : apps) {
        if (!a.lastNet && !a.lastRun) continue;
        SrumApp& m = merged[Lower(a.raw)];
        if (m.raw.empty()) m.raw = a.raw;
        m.sent += a.sent; m.recv += a.recv; m.lastNet = std::max(m.lastNet, a.lastNet); m.lastRun = std::max(m.lastRun, a.lastRun);
    }
    for (auto& [key, a] : merged) {
        std::wstring name = SrumAppName(a.raw), path = a.raw.compare(0, 8, L"\\Device\\") == 0 || a.raw.compare(0, 8, L"\\device\\") == 0 ? DeviceToDos(a.raw) : L"", lp = Lower(path);
        u64 total = a.sent + a.recv; if (total) withNet++;
        bool isExe = HasExt(name, { L".exe" });
        std::wstring net = total ? F(L"inviati %s, ricevuti %s negli ultimi %d giorni, ultima attività di rete %s", BytesText(a.sent).c_str(), BytesText(a.recv).c_str(), days, FtText(a.lastNet).c_str()) : L"";
        std::wstring run = a.lastRun ? L"ultima esecuzione registrata " + FtText(a.lastRun) : L"";
        // 1) programma che non usa mai la rete e che invece ha trasmesso
        if (isExe && NeverUsesNetwork(name) && total >= 4096) {
            bool real = path.empty() || lp.compare(0, win.size(), win) == 0;
            bool recent = now - a.lastNet < day;
            Report(recent || total >= (1u << 20) ? S_CRITICAL : S_HIGH, L"SRUM", F(L"%s ha usato la rete: è un programma che non si collega mai a nulla", name.c_str()),
                (path.empty() ? a.raw : path) + L" | " + net + (real ? L" | segno di codice iniettato che comunicava con un server" : L" | e non è nemmeno il vero programma di Windows: sta in un'altra cartella"));
            continue;
        }
        if (!isExe) continue;
        bool tool = IsTraceName(name);
        bool gone = !path.empty() && GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
        // 2) tool o cheat noto eseguito nei giorni scorsi
        if (tool && nTool++ < 12) { Report(gone ? S_HIGH : S_MEDIUM, L"SRUM", F(L"Tool noto eseguito negli ultimi %d giorni%s: %s", days, gone ? L" e non più presente" : L"", name.c_str()), (path.empty() ? a.raw : path) + (run.empty() ? L"" : L" | " + run) + (total ? L" | " + net : L"")); continue; }
        // 3) programma che ha usato la rete e poi è sparito dal disco
        if (gone && total && InUserWorkDir(lp) && !Contains(lp, L"\\appdata\\") && nGone++ < 12) { Report(S_HIGH, L"SRUM", F(L"Programma che ha usato la rete e poi è stato cancellato: %s", name.c_str()), path + L" | " + net); continue; }
        if (gone && InUserWorkDir(lp) && !Contains(lp, L"\\appdata\\") && !Contains(lp, L"\\temp\\") && nGone++ < 12) { Report(S_MEDIUM, L"SRUM", F(L"Programma eseguito negli ultimi %d giorni e poi cancellato: %s", days, name.c_str()), path + L" | " + run); continue; }
        // 4) programma non firmato in una cartella dell'utente che ha usato la rete (loader con licenza online)
        if (total >= 65536 && !gone && !path.empty() && InUserWorkDir(lp) && !Contains(lp, L"\\appdata\\") && FileSig(path) != SIG_TRUSTED && nUnsigned++ < 10)
            Report(S_LOW, L"SRUM", F(L"Programma non firmato in una cartella dell'utente che ha usato la rete: %s", name.c_str()), path + L" | " + net);
    }
    Report(S_INFO, L"SRUM", F(L"Storico SRUM letto: %zu programmi conosciuti, %d con traffico di rete negli ultimi %d giorni", apps.size(), withNet, days),
        (oldest ? L"dati disponibili dal " + FtText(oldest) : std::wstring(L"")) + L" | Windows aggiorna questo archivio circa una volta l'ora: l'ultima ora può mancare");
}

// ───────────────────────────── 27. il processo System (PID 4) ─────────────────────────────
// Un driver non ha un processo suo: lavora dentro "System". Quando un driver di cheat apre il gioco, crea thread o
// riserva memoria, lo fa da lì, e molti non ripuliscono: l'handle resta nella tabella di System fino al riavvio,
// anche dopo che il driver è stato scaricato. Qui si guarda cosa c'è dentro System che non dovrebbe esserci.

// Su un PC normale System tiene già aperto quasi ogni processo, spesso con diritti di modifica: quello da solo non dice
// nulla. Misurando un sistema pulito si vede però che lo fa sempre allo stesso modo: poche combinazioni di diritti,
// pochi handle per processo, e mai handle sui thread degli altri processi. Un driver di cheat esce da questo schema.
static bool UsualKernelProcessMask(ULONG a) {
    static const ULONG usual[] = { 0x102A, 0x1FFFFF, 0x1028, 0x40, 0x0, 0x1478, 0x1000, 0x1400, 0x100000, 0x101000, 0x1FFFFB };
    for (auto u : usual) if (a == u) return true;
    return false;
}
// soglia oltre la quale gli handle di System verso un solo processo sono troppi (misurato: mediana 4, massimo 33 sui servizi)
static bool TooManySystemHandles(int count, DWORD session) { return session != 0 ? count > 25 : count > 80; }

static void CheckSystemProcess(bool verbose) {
    if (!g_elevated) { Report(S_INFO, L"PID4", L"Ispezione del processo System saltata (servono privilegi di amministratore)"); return; }
    // Gli handle di System non si possono duplicare. Ma ogni handle punta a un oggetto del kernel che ha un indirizzo:
    // aprendo noi tutti i processi e i thread scopriamo l'indirizzo di ciascuno, e così capiamo a chi puntano quelli di System.
    auto procs = ProcessList();
    std::map<ULONG_PTR, DWORD> myProc; std::map<ULONG_PTR, std::pair<DWORD, DWORD>> myThr; std::vector<HANDLE> opened;
    for (auto& [pid, name] : procs) if (pid) if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) { myProc[(ULONG_PTR)h] = pid; opened.push_back(h); }
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te{ sizeof(te) };
        if (Thread32First(snap, &te)) do {
            if (te.th32OwnerProcessID == 0 || opened.size() > 30000) continue;
            if (HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID)) { myThr[(ULONG_PTR)h] = { te.th32OwnerProcessID, te.th32ThreadID }; opened.push_back(h); }
        } while (Thread32Next(snap, &te));
        CloseHandle(snap);
    }
    std::vector<BYTE> buf;
    if (!QuerySystem(SysExtendedHandleInfo, buf)) { for (auto h : opened) CloseHandle(h); return; }
    HINFO* hi = (HINFO*)buf.data();
    DWORD self = GetCurrentProcessId(); USHORT procType = 0, thrType = 0;
    std::map<PVOID, DWORD> objProc; std::map<PVOID, std::pair<DWORD, DWORD>> objThr;
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        if (e.Pid != self || !e.Object) continue;
        auto p = myProc.find(e.Handle); if (p != myProc.end()) { objProc[e.Object] = p->second; procType = e.TypeIndex; }
        auto t = myThr.find(e.Handle); if (t != myThr.end()) { objThr[e.Object] = t->second; thrType = e.TypeIndex; }
    }
    int total = 0, toProc = 0, toThread = 0, deadProc = 0;
    struct PerProc { int count = 0; std::set<ULONG> oddMasks; ULONG threadAccess = 0; int threads = 0; };
    std::map<DWORD, PerProc> per;
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HENTRY& e = hi->Handles[i];
        if (e.Pid != 4) continue;
        total++;
        if (e.TypeIndex == procType) {
            g_systemHeldObjects.insert(e.Object);
            auto it = objProc.find(e.Object);
            if (it == objProc.end()) { deadProc++; continue; }
            toProc++;
            if (it->second == 4 || it->second == self) continue;
            PerProc& pp = per[it->second]; pp.count++;
            if (!UsualKernelProcessMask(e.Access)) pp.oddMasks.insert(e.Access);
        } else if (e.TypeIndex == thrType) {
            auto it = objThr.find(e.Object);
            if (it == objThr.end()) continue;
            toThread++;
            if (it->second.first == 4 || it->second.first == self) continue;
            PerProc& pp = per[it->second.first]; pp.threads++; pp.threadAccess |= e.Access;
        }
    }
    for (auto h : opened) CloseHandle(h);

    int flagged = 0;
    for (auto& [pid, pp] : per) {
        std::wstring name = procs.count(pid) ? procs[pid] : L"?", path = ProcPath(pid);
        DWORD session = 0; ProcessIdToSessionId(pid, &session);
        if (verbose) Out(F(L"    %-34s pid %-6lu sessione %lu: %d handle, %d sui thread\n", name.c_str(), pid, session, pp.count, pp.threads));
        std::wstring tail = L" | lo ha fatto un driver, e resta così fino al riavvio anche se il driver è stato scaricato";
        // 1) System non tiene mai handle sui thread degli altri processi
        if (pp.threads) {
            flagged++;
            Report(session != 0 ? S_HIGH : S_MEDIUM, L"PID4", F(L"System tiene %d handle sui thread di %s (pid %lu): su un sistema normale non ne tiene nessuno", pp.threads, name.c_str(), pid),
                F(L"%s | diritti 0x%X%s", path.c_str(), pp.threadAccess, tail.c_str()));
        }
        // 2) troppi handle sullo stesso processo: un driver che lo riapre a ogni operazione senza richiuderlo
        if (TooManySystemHandles(pp.count, session)) {
            flagged++;
            Report(S_HIGH, L"PID4", F(L"System tiene %d handle aperti su %s (pid %lu): normalmente sono una manciata", pp.count, name.c_str(), pid), path + tail);
        }
        // 3) diritti richiesti in una combinazione che il kernel di Windows non usa
        if (!pp.oddMasks.empty() && session != 0) {
            flagged++;
            std::wstring masks; for (auto m : pp.oddMasks) masks += F(L"0x%X ", m);
            Report(S_MEDIUM, L"PID4", F(L"System ha aperto %s (pid %lu) con una combinazione di diritti insolita", name.c_str(), pid),
                F(L"%s | diritti %s| il kernel usa sempre le stesse poche combinazioni: questa viene da un driver di terze parti", path.c_str(), masks.c_str()));
        }
    }
    // 4) handle su processi che non esistono più
    if (deadProc) Report(deadProc >= 3 ? S_HIGH : S_MEDIUM, L"PID4", F(L"System tiene ancora %d handle su processi già terminati", deadProc),
        L"un driver ha aperto quei processi e non li ha mai richiusi: tra i programmi già chiusi, più sotto, è indicato quali");
    Report(S_INFO, L"PID4", F(L"Processo System: %d handle, %d verso processi e %d verso thread, %d verso processi terminati; %d anomalie", total, toProc, toThread, deadProc, flagged));
}


// ───────────────────────────── main ─────────────────────────────

static DWORD FindTarget(const std::wstring& arg) {
    wchar_t* end = nullptr;
    unsigned long pid = wcstoul(arg.c_str(), &end, 10);
    if (end && *end == 0 && pid) return pid;
    std::wstring want = Lower(arg);
    if (want.size() < 4 || want.compare(want.size() - 4, 4, L".exe") != 0) want += L".exe";
    for (auto& [id, name] : ProcessList()) if (Lower(name) == want) return id;
    return 0;
}

static bool OpenTarget(Target& t) {
    t.h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, t.pid);
    if (!t.h) return false;
    BOOL wow = FALSE; IsWow64Process(t.h, &wow); t.is32 = wow != 0;
    t.path = ProcPath(t.pid); t.dir = DirName(t.path);
    return true;
}

static void ScanTarget(Target& t, bool quiet) {
    if (!quiet) Section(L"Processo: moduli caricati");
    LoadModules(t); LoadRegions(t);
    CheckModules(t);
    CheckUnloadedModules(t);
    if (!quiet) Section(L"Processo: memoria (manual map / shellcode)");
    CheckMemory(t);
    CheckImageStomping(t);
    if (!quiet) Section(L"Processo: thread");
    CheckThreads(t);
    if (!quiet) Section(L"Processo: integrità del codice (hook / patch)");
    CheckIntegrity(t);
    if (!quiet) Section(L"Handle esterni sul processo");
    CheckHandles(t);
    CheckThreadHandles(t);
    if (!quiet) Section(L"Overlay / debugger / tool");
    CheckOverlays(t); CheckDebugger(t); CheckTools(); CheckStreamproofWindows();
}

static std::string JsonEsc(const std::wstring& w) {
    std::string s = Utf8(w), o;
    for (unsigned char c : s) {
        if (c == '"') o += "\\\""; else if (c == '\\') o += "\\\\";
        else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20) { char b[8]; sprintf_s(b, "\\u%04x", c); o += b; }
        else o += (char)c;
    }
    return o;
}
static std::string BuildJson(const Target* t, const char* verdict, int score, const std::wstring& player, const std::string& nonce) {
    wchar_t host[256] = L""; DWORD n = 256; GetComputerNameW(host, &n);
    std::string j = "{\n  \"scanner\": \"xyre.ac 1.0\",\n  \"scanner_sha256\": \"" + SelfSha256() + "\",\n";
    j += "  \"timestamp\": " + std::to_string((long long)time(nullptr)) + ",\n";
    if (!nonce.empty()) j += "  \"nonce\": \"" + nonce + "\",\n";
    j += "  \"player\": \"" + JsonEsc(player) + "\",\n  \"host\": \"" + JsonEsc(host) + "\",\n";
    j += std::string("  \"elevated\": ") + (g_elevated ? "true" : "false") + ",\n";
    j += "  \"hwid\": { \"tpm_ek\": \"" + g_hwid.tpm + "\", \"smbios_uuid\": \"" + g_hwid.smbios + "\", \"machine_guid\": \"" + g_hwid.machine +
        "\", \"generic_serials\": " + (g_hwid.genericSerials ? "true" : "false") + " },\n";
    if (t) j += "  \"target\": { \"pid\": " + std::to_string(t->pid) + ", \"path\": \"" + JsonEsc(t->path) + "\" },\n";
    j += std::string("  \"verdict\": \"") + verdict + "\",\n  \"score\": " + std::to_string(score) + ",\n  \"findings\": [\n";
    for (size_t i = 0; i < g_findings.size(); i++) {
        auto& x = g_findings[i];
        j += "    { \"severity\": \"" + JsonEsc(kSevName[x.sev]) + "\", \"category\": \"" + JsonEsc(x.cat) + "\", \"title\": \"" + JsonEsc(x.title) +
            "\", \"detail\": \"" + JsonEsc(x.detail) + "\" }" + (i + 1 < g_findings.size() ? ",\n" : "\n");
    }
    return j + "  ]\n}\n";
}
static void WriteJson(const std::wstring& file, const std::string& json) {
    FILE* f = nullptr;
    if (_wfopen_s(&f, file.c_str(), L"wb") || !f) { Out(L"Impossibile scrivere il report JSON\n"); return; }
    fwrite(json.data(), 1, json.size(), f);
    fclose(f);
}

// chiede un nonce al server (anti-replay), cifra il report e lo invia
static bool SendReport(std::wstring api, const Target* t, const char* verdict, int score, const std::wstring& player) {
    while (!api.empty() && api.back() == L'/') api.pop_back();
    std::string resp; DWORD status = 0; std::wstring err;
    if (!Http(api + L"/v1/challenge", L"GET", nullptr, 0, resp, status, err) || status != 200) {
        Out(L"Invio report FALLITO (challenge): " + (err.empty() ? F(L"HTTP %lu", status) : err) + L"\n"); return false;
    }
    std::string nonce; size_t p = resp.find("\"nonce\":\"");
    if (p != std::string::npos) { p += 9; size_t e = resp.find('"', p); if (e != std::string::npos) nonce = resp.substr(p, e - p); }
    if (nonce.size() < 16 || nonce.size() > 128 || nonce.find_first_not_of("0123456789abcdef") != std::string::npos) { Out(L"Invio report FALLITO: risposta del server non valida\n"); return false; }
    std::vector<BYTE> packet;
    if (!EncryptForServer(BuildJson(t, verdict, score, player, nonce), packet)) { Out(L"Invio report FALLITO: errore di cifratura\n"); return false; }
    if (!Http(api + L"/v1/report", L"POST", packet.data(), (DWORD)packet.size(), resp, status, err) || status != 200) {
        Out(L"Invio report FALLITO: " + (err.empty() ? F(L"HTTP %lu", status) : err) + L"\n"); return false;
    }
    Out(F(L"Report cifrato inviato al server (%zu byte)\n", packet.size()));
    return true;
}

// verifica della logica che non si può provare senza l'hardware/il boot reale (dati sintetici)
static int RunLogicTests() {
    int fails = 0;
    auto check = [&](bool ok, const wchar_t* what) { Out(F(L"  [%s] %s\n", ok ? L"PASS" : L"FAIL", what)); if (!ok) fails++; };
    auto pci = [](const wchar_t* hw, int cls, int sub, UINT32 speed, int io, int mem, UINT32 problem = 0) {
        PciInfo d; d.hwLower = Lower(hw); d.hasClass = cls >= 0; d.baseClass = cls < 0 ? 0 : cls; d.subClass = sub; d.maxSpeed = speed; d.maxWidth = 1; d.ioRanges = io; d.memRanges = mem; d.problem = problem; return d;
    };
    std::wstring dw;
    check(DmaSeverity(ScoreDmaSuspect(pci(L"PCI\\VEN_10EE&DEV_0666&SUBSYS_000710EE", 0xFF, 0, 2, 0, 1), dw)) == S_CRITICAL, L"DMA: ID di default pcileech -> critico");
    dw.clear(); check(DmaSeverity(ScoreDmaSuspect(pci(L"PCI\\VEN_10EE&DEV_7024", 0xFF, 0, 2, 0, 1), dw)) == S_MEDIUM, L"DMA: altro dispositivo Xilinx -> sospetto");
    dw.clear(); check(ScoreDmaSuspect(pci(L"PCI\\VEN_8086&DEV_A0F0", 2, 0x80, 2, 0, 2), dw) == 0 && ScoreDmaSuspect(pci(L"PCI\\VEN_10DE&DEV_2684", 3, 0, 4, 1, 3), dw) == 0, L"DMA: Wi-Fi Intel e GPU NVIDIA -> ignorati");
    // il caso del firmware studiato: FPGA di seconda generazione che si presenta come porta parallela, con driver funzionante
    dw.clear(); check(DmaSeverity(ScoreDmaSuspect(pci(L"PCI\\VEN_1C00&DEV_3250", 7, 1, 2, 0, 1), dw)) == S_CRITICAL, L"DMA: finta porta parallela (seconda generazione, senza porte I/O) -> critico");
    dw.clear(); check(DmaSeverity(ScoreDmaSuspect(pci(L"PCI\\VEN_AAAA&DEV_BBBB", 7, 1, 1, 0, 1), dw)) == S_HIGH, L"DMA: porta parallela sconosciuta senza porte I/O -> grave");
    dw.clear(); check(DmaSeverity(ScoreDmaSuspect(pci(L"PCI\\VEN_1C00&DEV_3250", 7, 1, 1, 2, 0), dw)) == S_LOW, L"DMA: vera scheda parallela (prima generazione, con porte I/O) -> solo nota");
    dw.clear(); check(DmaSeverity(ScoreDmaSuspect(pci(L"PCI\\VEN_10EC&DEV_8168", 2, 0, 2, 1, 2), dw)) == S_MEDIUM, L"DMA: finta Realtek 8168 con collegamento di seconda generazione -> sospetta");
    dw.clear(); check(ScoreDmaSuspect(pci(L"PCI\\VEN_10EC&DEV_8168", 2, 0, 1, 1, 2), dw) == 0 && ScoreDmaSuspect(pci(L"PCI\\VEN_8086&DEV_A0E3", 7, 0x80, 0, 0, 1), dw) == 0, L"DMA: vera Realtek 8168 e gestione remota Intel -> ignorate");
    dw.clear(); check(ScoreDmaSuspect(pci(L"PCI\\VEN_1022&DEV_15DF", 0x10, 0x80, 3, 0, 2, 28), dw) == 0, L"DMA: dispositivo normale senza driver -> ignorato");

    std::vector<BYTE> dp;
    auto node = [&](BYTE type, BYTE sub, const void* data, size_t n) { dp.push_back(type); dp.push_back(sub); WORD len = (WORD)(n + 4); dp.insert(dp.end(), (BYTE*)&len, (BYTE*)&len + 2); dp.insert(dp.end(), (const BYTE*)data, (const BYTE*)data + n); };
    BYTE usb[2] = { 3, 0 };
    const wchar_t file[] = L"\\EFI\\BOOT\\loader.efi";
    node(3, 5, usb, 2); node(4, 4, file, sizeof(file)); node(0x7F, 0xFF, nullptr, 0);
    EfiPath ep = ParseDevicePath(dp.data(), dp.size());
    check(ep.usb && ep.file == L"\\EFI\\BOOT\\loader.efi", L"Pre-boot: device path USB + file riconosciuto");
    dp.clear();
    BYTE hd[38] = {}; *(int*)hd = 1;
    const wchar_t ms[] = L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi";
    node(4, 1, hd, sizeof(hd)); node(4, 4, ms, sizeof(ms)); node(0x7F, 0xFF, nullptr, 0);
    ep = ParseDevicePath(dp.data(), dp.size());
    check(!ep.usb && ep.partition == 1 && ep.file == ms, L"Pre-boot: boot manager Microsoft da disco riconosciuto");
    BYTE bad[6] = { 4, 4, 0xFF, 0xFF, 0x41, 0 };
    ep = ParseDevicePath(bad, sizeof(bad));
    check(ep.file.empty(), L"Pre-boot: device path corrotto non causa letture fuori buffer");

    // log di avvio sintetico: intestazione crypto-agile (solo SHA-256) + un'applicazione EFI con hash e percorso scelti
    auto makeLog = [&](const char* shaHex, const wchar_t* filePath, size_t pathBytes) {
        std::vector<BYTE> log, digest, path;
        auto put = [&](const void* p, size_t n) { log.insert(log.end(), (const BYTE*)p, (const BYTE*)p + n); };
        auto put32 = [&](DWORD v) { put(&v, 4); };
        BYTE spec[33] = {}; memcpy(spec, "Spec ID Event03", 15); *(DWORD*)(spec + 24) = 1; *(WORD*)(spec + 28) = 0x000B; *(WORD*)(spec + 30) = 32;
        BYTE zero[20] = {};
        put32(0); put32(3); put(zero, 20); put32(sizeof(spec)); put(spec, sizeof(spec));
        HexToBytes(shaHex, digest);
        auto pnode = [&](BYTE type, BYTE sub, const void* data, size_t n) { path.push_back(type); path.push_back(sub); WORD len = (WORD)(n + 4); path.insert(path.end(), (BYTE*)&len, (BYTE*)&len + 2); path.insert(path.end(), (const BYTE*)data, (const BYTE*)data + n); };
        BYTE hdNode[38] = {}; *(int*)hdNode = 1;
        pnode(4, 1, hdNode, sizeof(hdNode)); pnode(4, 4, filePath, pathBytes); pnode(0x7F, 0xFF, nullptr, 0);
        BYTE img[32] = {}; *(u64*)(img + 24) = path.size();
        put32(4); put32(0x80000003); put32(1); WORD alg = 0x000B; put(&alg, 2); put(digest.data(), 32);
        put32((DWORD)(sizeof(img) + path.size())); put(img, sizeof(img)); put(path.data(), path.size());
        return log;
    };
    Sev savedMin = g_minSev; g_minSev = (Sev)(S_CRITICAL + 1);        // i test non devono stampare né registrare rilevamenti
    const wchar_t bootmgr[] = L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi", renamed[] = L"\\EFI\\Microsoft\\Boot\\bootmgfw.efi", ldr[] = L"\\EFI\\BOOT\\loader.efi";
    const char* clean = "1111111111111111111111111111111111111111111111111111111111111111";
    check(AnalyzeTcgLog(makeLog(clean, bootmgr, sizeof(bootmgr)), L"test") == 0, L"Pre-boot: catena pulita (solo boot manager Microsoft) -> nessuna anomalia");
    check(AnalyzeTcgLog(makeLog("ae8b2a05eee456f853b3c0645f9f3ace6c0e11ddcbdf86dbf22692d699063b8c", renamed, sizeof(renamed)), L"test") == 1, L"Pre-boot: PreLoader rinominato in bootmgfw.efi -> riconosciuto dall'hash");
    check(AnalyzeTcgLog(makeLog("905138422ac9b8c18f13189c30b06d3be77c097b59058a63c7fe7204f7a33b5e", renamed, sizeof(renamed)), L"test") == 1, L"Pre-boot: loader Xenora rinominato -> riconosciuto dall'hash");
    check(AnalyzeTcgLog(makeLog(clean, ldr, sizeof(ldr)), L"test") >= 1, L"Pre-boot: loader.efi ricompilato (hash sconosciuto) -> riconosciuto dal nome");
    g_minSev = savedMin;

    // tabella ACPI: la SSDT con il TPM finto così com'è dentro il loader di Xenora, e casi legittimi
    std::vector<BYTE> fakeTpm;
    HexToBytes("535344544e000000022144454c4c202054504d325353445401000000494e544c2003202010245f53425f5b821b54504d5f085f4849440d4d534654303130310008"
               "5f5354410a0f085f43725311110a0e860900010000d4fe0000050000007900", fakeTpm);
    Sev sv = S_INFO; std::wstring why;
    check(fakeTpm.size() == 96 && ClassifyAcpiTable(fakeTpm.data(), fakeTpm.size(), L"hp", sv, why) && sv == S_CRITICAL, L"ACPI: tabella TPM finta di Xenora -> riconosciuta");
    std::vector<BYTE> renamedTbl = fakeTpm; memcpy(renamedTbl.data() + 10, "ALASKA", 6); memcpy(renamedTbl.data() + 16, "A M I   ", 8);
    check(ClassifyAcpiTable(renamedTbl.data(), renamedTbl.size(), L"hp", sv, why) && sv == S_HIGH, L"ACPI: stessa tabella con nomi cambiati -> riconosciuta come TPM finto generico");
    std::vector<BYTE> cpuTbl(600, 0); memcpy(cpuTbl.data(), "SSDT", 4); memcpy(cpuTbl.data() + 10, "PmRef ", 6); memcpy(cpuTbl.data() + 16, "Cpu0Ist ", 8);
    check(!ClassifyAcpiTable(cpuTbl.data(), cpuTbl.size(), L"hp", sv, why), L"ACPI: tabella normale del processore -> ignorata");
    std::vector<BYTE> dellTbl = cpuTbl; memcpy(dellTbl.data() + 10, "DELL  ", 6);
    check(ClassifyAcpiTable(dellTbl.data(), dellTbl.size(), L"hp", sv, why) && sv == S_MEDIUM && !ClassifyAcpiTable(dellTbl.data(), dellTbl.size(), L"dell inc.", sv, why),
        L"ACPI: tabella Dell su PC HP -> sospetta; su PC Dell -> ignorata");

    // contenuto di un binario EFI: driver incorporato, soli nomi del kernel, applicazione innocua
    auto makeEfi = [](WORD embeddedSubsystem, std::initializer_list<const char*> strs) {
        std::vector<BYTE> f(0x1000, 0); f[0] = 'M'; f[1] = 'Z'; *(DWORD*)&f[0x3C] = 0x80; *(DWORD*)&f[0x80] = IMAGE_NT_SIGNATURE; *(WORD*)&f[0x80 + 24 + 68] = 10;
        if (embeddedSubsystem) { size_t o = 0x400; f[o] = 'M'; f[o + 1] = 'Z'; *(DWORD*)&f[o + 0x3C] = 0x80; *(DWORD*)&f[o + 0x80] = IMAGE_NT_SIGNATURE; *(WORD*)&f[o + 0x80 + 24 + 68] = embeddedSubsystem; }
        size_t at = 0x800; for (auto s : strs) { memcpy(&f[at], s, strlen(s)); at += strlen(s) + 1; }
        return f;
    };
    Sev es = S_INFO; std::wstring ew;
    check(ClassifyEfiContent(makeEfi(IMAGE_SUBSYSTEM_NATIVE, { "PsLoadedModuleList" }), es, ew) && es == S_CRITICAL, L"EFI: applicazione con driver kernel incorporato -> mapper EFI");
    check(ClassifyEfiContent(makeEfi(0, { "PsLoadedModuleList", "MmMapLockedPages" }), es, ew) && es == S_HIGH, L"EFI: solo nomi di funzioni del kernel -> sospetta");
    check(!ClassifyEfiContent(makeEfi(0, { "Hello from EFI shell" }), es, ew), L"EFI: applicazione innocua -> ignorata");

    // voce di avvio UEFI
    auto makeOption = [&](const wchar_t* desc, size_t descBytes, bool usbDev, const wchar_t* file, size_t fileBytes) {
        std::vector<BYTE> path, opt;
        auto pnode = [&](BYTE type, BYTE sub, const void* data, size_t n) { path.push_back(type); path.push_back(sub); WORD len = (WORD)(n + 4); path.insert(path.end(), (BYTE*)&len, (BYTE*)&len + 2); path.insert(path.end(), (const BYTE*)data, (const BYTE*)data + n); };
        BYTE usbNode[2] = { 1, 0 }, hdNode[38] = {};
        if (usbDev) pnode(3, 5, usbNode, 2); else pnode(4, 1, hdNode, sizeof(hdNode));
        if (file) pnode(4, 4, file, fileBytes);
        pnode(0x7F, 0xFF, nullptr, 0);
        DWORD attr = 1; WORD plen = (WORD)path.size();
        opt.insert(opt.end(), (BYTE*)&attr, (BYTE*)&attr + 4); opt.insert(opt.end(), (BYTE*)&plen, (BYTE*)&plen + 2);
        opt.insert(opt.end(), (const BYTE*)desc, (const BYTE*)desc + descBytes); opt.insert(opt.end(), path.begin(), path.end());
        return opt;
    };
    std::wstring bd; EfiPath bp;
    const wchar_t wbm[] = L"Windows Boot Manager", usbd[] = L"UEFI: USB Flash Disk", grub[] = L"ubuntu", shim[] = L"\\EFI\\ubuntu\\shimx64.efi";
    auto o1 = makeOption(wbm, sizeof(wbm), false, bootmgr, sizeof(bootmgr));
    check(ParseBootOption(o1.data(), o1.size(), bd, bp) && bd == wbm && IsWindowsBootManager(bp), L"Boot: voce Windows Boot Manager -> normale");
    auto o2 = makeOption(usbd, sizeof(usbd), true, nullptr, 0);
    check(ParseBootOption(o2.data(), o2.size(), bd, bp) && bp.usb && !IsWindowsBootManager(bp), L"Boot: avvio da chiavetta USB -> segnalato");
    auto o3 = makeOption(wbm, sizeof(wbm), true, bootmgr, sizeof(bootmgr));
    check(ParseBootOption(o3.data(), o3.size(), bd, bp) && !IsWindowsBootManager(bp), L"Boot: bootmgfw.efi ma su USB -> segnalato");
    auto o4 = makeOption(grub, sizeof(grub), false, shim, sizeof(shim));
    check(ParseBootOption(o4.data(), o4.size(), bd, bp) && !IsWindowsBootManager(bp), L"Boot: loader non Microsoft su disco -> segnalato");
    BYTE junk[5] = { 1, 0, 0, 0, 0xFF };
    check(!ParseBootOption(junk, sizeof(junk), bd, bp), L"Boot: voce corrotta -> scartata senza letture fuori buffer");

    // processo System: cosa è normale e cosa no (valori misurati su un sistema pulito)
    check(UsualKernelProcessMask(0x102A) && UsualKernelProcessMask(0x1FFFFF) && !UsualKernelProcessMask(0x1F0FFF) && !UsualKernelProcessMask(0x410) && !UsualKernelProcessMask(0x38),
        L"PID4: combinazioni di diritti usate dal kernel contro quelle tipiche di un driver esterno");
    check(!TooManySystemHandles(9, 1) && TooManySystemHandles(40, 1) && !TooManySystemHandles(33, 0) && TooManySystemHandles(200, 0),
        L"PID4: soglia degli handle per processo (utente e servizi)");

    // SRUM: nomi delle applicazioni e programmi che non usano mai la rete
    check(SrumAppName(L"\\Device\\HarddiskVolume3\\Windows\\System32\\notepad.exe") == L"notepad.exe" && SrumAppName(L"!!mspaint.exe!2026/11/01:10:00:00!1a2b!") == L"mspaint.exe",
        L"SRUM: nome del programma dai due formati delle voci");
    check(NeverUsesNetwork(L"notepad.exe") && NeverUsesNetwork(L"conhost.exe") && !NeverUsesNetwork(L"onedrive.exe") && !NeverUsesNetwork(L"svchost.exe") && !NeverUsesNetwork(L"chrome.exe"),
        L"SRUM: programmi che non usano mai la rete");

    // processi camuffati e dispositivi di driver vulnerabili
    std::wstring wh;
    check(SystemNameMatch(L"svchost.exe") == 1 && SystemNameMatch(L"svch0st.exe", &wh) == 2 && wh == L"svchost.exe" && SystemNameMatch(L"lsasss.exe") == 2 && SystemNameMatch(L"expiorer.exe") == 2,
        L"Spoof: nomi identici o quasi identici a componenti di Windows -> riconosciuti");
    check(SystemNameMatch(L"chrome.exe") == 0 && SystemNameMatch(L"fivem.exe") == 0 && SystemNameMatch(L"host.exe") == 0 && SystemNameMatch(L"gtaservice.exe") == 0,
        L"Spoof: nomi normali -> ignorati");
    check(IsImpossibleParent(L"lsass.exe") && IsImpossibleParent(L"csrss.exe") && !IsImpossibleParent(L"explorer.exe") && !IsImpossibleParent(L"svchost.exe") && !IsImpossibleParent(L"services.exe"),
        L"Spoof: processi padre impossibili");
    check(MatchVulnDevice(L"\\device\\nal") && MatchVulnDevice(L"\\device\\rtcore64") && MatchVulnDevice(L"\\device\\winring0_1_2_0") && !MatchVulnDevice(L"\\device\\harddiskvolume3\\windows") && !MatchVulnDevice(L"\\device\\namedpipe\\x"),
        L"Handle: dispositivi dei driver vulnerabili");

    check(DomainMatches(L"sync.xenora.cc", L"xenora.cc") && DomainMatches(L"xenora.cc", L"xenora.cc") && !DomainMatches(L"notxenora.cc", L"xenora.cc") && !DomainMatches(L"xenora.cc.example.com", L"xenora.cc"),
        L"Firme: confronto dei domini (sottodomini sì, nomi simili no)");

    check(IsVulnDriver(L"iqvw64e.sys") && !IsVulnDriver(L"ntfs.sys"), L"Driver: lista dei driver vulnerabili");
    check(RiskyDir(L"c:\\users\\x\\appdata\\local\\temp\\a.sys") && !RiskyDir(L"c:\\windows\\system32\\drivers\\a.sys"), L"Percorsi: cartelle a rischio");
    Out(F(L"%d test falliti\n", fails));
    return fails ? 1 : 0;
}

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    g_con = GetStdHandle(STD_OUTPUT_HANDLE);
    std::wstring targetArg, jsonFile, api = Wide(ACS_DEFAULT_API), player; bool help = false;
    for (int i = 1; i < argc; i++) {
        std::wstring a = argv[i];
        if (a == L"--json" && i + 1 < argc) jsonFile = argv[++i];
        else if (a == L"--api" && i + 1 < argc) api = argv[++i];
        else if (a == L"--player" && i + 1 < argc) player = argv[++i];
        else if (a == L"-h" || a == L"--help" || a == L"/?") help = true;
        else if (a == L"--selftest") return RunLogicTests();
        else if (a == L"--pid4") {      // elenco completo di ciò che il processo System tiene aperto: serve per confrontare un PC con un altro
            g_elevated = IsElevated(); EnablePrivilege(L"SeDebugPrivilege");
            CheckSystemProcess(true);
            return 0;
        }
        else if (a == L"--efi-scan" && i + 1 < argc) {      // controlla solo una cartella (es. una chiavetta) alla ricerca di binari EFI
            std::wstring dir = argv[++i]; if (!dir.empty() && dir.back() != L'\\') dir += L'\\';
            int visited = 0, files = 0;
            ScanForEfiKits(dir, 0, visited, files, L"nella cartella indicata");
            Out(F(L"%d file .efi esaminati, %zu segnalazioni\n", files, g_findings.size()));
            return g_findings.empty() ? 0 : 2;
        }
        else targetArg = a;
    }
    SetConsoleTextAttribute(g_con, 11);
    Out(L"xyre.ac 1.0 - scanner anti-cheat (user-mode)\n");
    SetConsoleTextAttribute(g_con, 7);
    if (help) {
        Out(L"\nUso:  xyre.exe [processo.exe | PID] [--json report.json]\n\n"
            L"Si lancia DOPO la partita, quando il giocatore viene chiamato a controllo: cerca le tracce\n"
            L"che restano sul PC anche se il cheat è già stato chiuso e scaricato.\n\n"
            L"  senza processo    controlla il sistema e lo storico della sessione\n"
            L"  processo.exe/PID  in più analizza il processo di gioco, se è ancora aperto\n"
            L"  --json file       salva il report in JSON\n"
            L"  --api URL         invia il report cifrato al tuo server (es. https://ac.tuodominio.it)\n"
            L"  --player ID       identificativo del giocatore incluso nel report (es. licenza/Discord ID)\n"
            L"  --efi-scan DIR    controlla solo una cartella o una chiavetta alla ricerca di binari EFI sospetti\n\n"
            L"Codice di uscita: 0 = pulito, 1 = sospetto, 2 = rilevamento grave\n"
            L"Va eseguito come amministratore per avere tutti i controlli.\n");
        return 0;
    }
    g_elevated = IsElevated();
    EnablePrivilege(L"SeDebugPrivilege");
    if (!g_elevated) {
        SetConsoleTextAttribute(g_con, 14);
        Out(L"ATTENZIONE: non in esecuzione come amministratore, alcuni controlli saranno limitati o saltati.\n");
        SetConsoleTextAttribute(g_con, 7);
    }

    Section(L"Kernel: integrità del codice");
    CheckKernelPosture();
    Section(L"Kernel: driver caricati");
    CheckDrivers();
    CheckMinifilters();
    CheckSystemThreads();
    Section(L"Kernel: il processo System (PID 4)");
    CheckSystemProcess(false);
    Section(L"Identità hardware");
    CollectHwid();
    Section(L"Boot / EFI / hypervisor");
    CheckBoot();
    CheckEsp();
    Section(L"Pre-boot: catena EFI dal log TPM");
    CheckMeasuredBoot();
    Section(L"Cheat EFI: voce di avvio, tabelle ACPI, kit su disco");
    CheckBootEntries();
    CheckAcpiTables();
    CheckEfiKits();
    Section(L"Firme di cheat noti");
    CheckKnownCheatSignatures();
    Section(L"Hardware: dispositivi DMA");
    CheckDmaDevices();
    Section(L"Tracce forensi / anti-forensics");
    CheckServices();
    CheckPrefetch();
    CheckUsnJournal();
    CheckEventLogs();
    CheckBam();
    CheckSystemPolicies();
    Section(L"Storico della sessione: file creati, cancellati e rinominati");
    CheckUsnHistory();
    Section(L"Storico della sessione: programmi già chiusi");
    CheckTerminatedProcesses();
    Section(L"Storico della sessione: memoria dei processi di sistema");
    CheckMemoryStrings();
    Section(L"Storico della sessione: altre tracce");
    CheckUserTraces();
    CheckDefenderAndUsbHistory();
    Section(L"Storico degli ultimi giorni: rete ed esecuzioni (SRUM)");
    CheckSrum();

    Target t; bool haveTarget = false;
    if (!targetArg.empty()) {
        t.pid = FindTarget(targetArg);
        if (!t.pid) Report(S_INFO, L"TARGET", L"Processo non in esecuzione: " + targetArg, L"Normale se il gioco è già stato chiuso: contano le tracce della sessione, più sotto");
        else if (!OpenTarget(t)) Report(S_MEDIUM, L"TARGET", F(L"Impossibile aprire il processo %lu (errore %lu)", t.pid, GetLastError()), L"Esegui come amministratore; se il processo è protetto da un altro anti-cheat non è leggibile da user-mode");
        else {
            haveTarget = true;
            Out(F(L"\nTarget: %s (pid %lu, %s)\n", t.path.c_str(), t.pid, t.is32 ? L"32 bit" : L"64 bit"));
            ScanTarget(t, false);
        }
    } else {
        Section(L"Tool noti");
        CheckTools();
    }
    Section(L"Streamproof / host overlay (NVIDIA, AMD, Discord...)");
    CheckStreamproofWindows();
    CheckOverlayHosts(haveTarget ? t.pid : 0);
    Section(L"Generic Injection: tutti i processi");
    CheckAllProcessesInjection(haveTarget ? t.pid : 0);
    Section(L"Handle sospetti e processi camuffati");
    CheckSuspiciousHandles();
    CheckProcessSpoofing();

    int counts[5] = {}, score = 0;
    static const int weight[] = { 0, 1, 5, 25, 100 };
    for (auto& f : g_findings) { counts[f.sev]++; score += weight[f.sev]; }
    const char* verdict = counts[S_CRITICAL] ? "DETECTED" : counts[S_HIGH] ? "HIGH_RISK" : counts[S_MEDIUM] ? "SUSPICIOUS" : "CLEAN";
    Section(L"Riepilogo");
    Out(F(L"CRITICAL=%d  HIGH=%d  MEDIUM=%d  LOW=%d  INFO=%d   punteggio=%d\n", counts[4], counts[3], counts[2], counts[1], counts[0], score));
    SetConsoleTextAttribute(g_con, counts[S_CRITICAL] ? 13 : counts[S_HIGH] ? 12 : counts[S_MEDIUM] ? 14 : 10);
    Out(F(L"VERDETTO: %S\n", verdict));
    SetConsoleTextAttribute(g_con, 7);
    if (!jsonFile.empty()) { WriteJson(jsonFile, BuildJson(haveTarget ? &t : nullptr, verdict, score, player, "")); Out(L"Report JSON: " + jsonFile + L"\n"); }
    if (!api.empty()) SendReport(api, haveTarget ? &t : nullptr, verdict, score, player);
    if (t.h) CloseHandle(t.h);
    return counts[S_CRITICAL] || counts[S_HIGH] ? 2 : counts[S_MEDIUM] ? 1 : 0;
}
