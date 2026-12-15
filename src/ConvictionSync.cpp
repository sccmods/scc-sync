// Conviction.Sync - live mod settings, and co-op guests use the host's mod settings.
//
// Live settings: every loaded plugin that exports ConvictionReload has its INI watched; when the file
// changes while the game runs (SCC Mod Manager saves it), the export is called on the game thread.
// scripts\.sync\Status.txt tells the menu whether that works right now and what is locked (a
// co-op match, or the host's values as a guest).
//
// Co-op is lockstep (Quazal SyncSim): both PCs run the whole simulation, so every mod that changes it
// (the INIs flagged `;@mod ... server`) must have the same settings on both PCs. This plugin:
//
//   * Finds the other player: the game's own UDP traffic to port 9103 (sendto / WSASendTo in the exe's
//     import table) gives the peer's address. Whether we are the host is the game's own flag
//     (byte 0x142DB26, read by 0x7C0C25 = the menu's GetIsHost; retail 1.04 addresses, the table
//     below also has the Ubisoft Connect 2015 ones).
//   * Talks to the peer's copy of this plugin over its own UDP port (default 9113). The host sends a
//     list of its server mods (name, ASI hash) with every synced setting; the guest answers with the
//     digest it has applied, so the host stops resending.
//   * Applies the host's values on the guest without touching the guest's INI files: kernel32's
//     GetPrivateProfile*A are hot-patched, and a mod's reads of its own INI are redirected to an overlay
//     copy (scripts\.sync\<Mod>.ini) with the host's synced values. Local settings (`local`, key
//     bindings) still come from the guest's own file. Each changed mod's exported ConvictionReload() is
//     then called on the game thread, outside a match. Keys marked `restart` (or every key of a mod
//     without the export) need a game restart; they are saved to scripts\.sync\HostSettings.txt and
//     applied from the next start, until you host a session yourself.
//   * Locks the synced settings for the whole networked session (on host and guest), so an INI edit
//     can't make the two PCs diverge. Before the first match the host's edits still reach the guest:
//     the host keeps running what the guest last confirmed and moves on only after the guest has
//     applied the new values. From the first match on, edits wait until the session ends.
//
// Mods whose ASI differs from the host's are never forced (code can't be synced); the log says so.
// Everything from the other player is untrusted: packets only count from the address the game
// itself talks to, a settings set is at most 256 KB, and a host value only lands if this PC's INI
// has that key as a shared setting and the value fits its `;@` line (0/1, a listed choice, range).
// This plugin's file name starts with "Conviction." so the ASI loader loads it before the other mods
// and the saved restart-only values are in place before they read their INIs.

#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <share.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <algorithm>
#include <map>
#include <string>
#include <vector>

#include "scc.h"
#include "SessionState.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

EXTERN_C IMAGE_DOS_HEADER __ImageBase;

namespace {

// ---------------------------------------------------------------------------------------------
// Game addresses (Conviction_game.exe, base 0x400000): retail 1.04, Ubisoft Connect 2015; 0 on any
// other build. Retail values in the comments.
// ---------------------------------------------------------------------------------------------
const DWORD VA_IsHostFn = scc::VA(0x007C0C25, 0x007C1097);    // movzx eax, byte [0x142DB26]; ret
const DWORD VA_IsHost = scc::VA(0x0142DB26, 0x0142EBE6);      // 1 after creating a session, 0 after leaving it
const DWORD VA_SyncSimFn = scc::VA(0x007C0B5F, 0x007C0FD1);   // IsSyncSimRunning
const DWORD VA_SyncSim = scc::VA(0x0142DBA0, 0x0142EC60);     // g_SyncSim; running = [+0x7C] == 3
const DWORD VA_NetCheck = scc::VA(0x007975B5, 0x0079783B);    // cmp [0x142DFC4], 0
const DWORD VA_Networked = scc::VA(0x0142DFC4, 0x0142F084);   // nonzero in a networked session
const DWORD VT_GameEngine = scc::VA(0x010B7FEC, 0x010B8044);
constexpr DWORD SLOT_Tick = 0x5C;               // void __thiscall(engine, float dt), ret 4
const DWORD FN_Tick = scc::VA(0x0079F0D9, 0x0079F601);
const DWORD IAT_sendto = scc::VA(0x00F29ADC, 0x00F29AC0);
const DWORD IAT_WSASendTo = scc::VA(0x00F29AAC, 0x00F29AAC);
DWORD g_sessionFlag = 0;  // native lobby/session, including the blocking level load

struct Sig {
    DWORD va;
    const char* hex;
    const char* what;
};
const bool kUbi = scc::UbiLayout();
const Sig kSigs[] = {
    {VA_IsHostFn, kUbi ? "0F B6 05 E6 EB 42 01 C3" : "0F B6 05 26 DB 42 01 C3", "IsHost"},
    {VA_SyncSimFn, kUbi ? "A1 60 EC 42 01 85 C0 74 0C 33 C9 83 78 7C 03" : "A1 A0 DB 42 01 85 C0 74 0C 33 C9 83 78 7C 03",
     "IsSyncSimRunning"},
    {VA_NetCheck, kUbi ? "83 3D 84 F0 42 01 00" : "83 3D C4 DF 42 01 00", "networked-session check"},
    {FN_Tick, "55 8D 6C 24 8C 81 EC 0C", "UGameEngine::Tick"},
};

// ---------------------------------------------------------------------------------------------
// Config and log
// ---------------------------------------------------------------------------------------------
struct Config {
    bool enabled = true;
    bool useHost = true;   // as a guest, use the host's settings
    bool share = true;     // as host, send my settings to guests
    bool keep = true;      // save restart-only host values for the next start
    bool live = true;      // reload a mod when its INI changes while the game runs
    int port = 9113;
    std::vector<int> gamePorts{9103};
    bool log = true;
};
Config g_cfg;

char g_dir[MAX_PATH];      // scripts folder
char g_syncDir[MAX_PATH];  // scripts\.sync
FILE* g_log = nullptr;
CRITICAL_SECTION g_logLock;

void Log(const char* fmt, ...) {
    if (!g_log) return;
    EnterCriticalSection(&g_logLock);
    SYSTEMTIME t;
    GetLocalTime(&t);
    fprintf(g_log, "[%02d:%02d:%02d.%03d] ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
    LeaveCriticalSection(&g_logLock);
}

// ---------------------------------------------------------------------------------------------
// kernel32 GetPrivateProfile*A hot patch
// ---------------------------------------------------------------------------------------------
using StrFn = DWORD(WINAPI*)(LPCSTR, LPCSTR, LPCSTR, LPSTR, DWORD, LPCSTR);
using IntFn = UINT(WINAPI*)(LPCSTR, LPCSTR, INT, LPCSTR);
using SecFn = DWORD(WINAPI*)(LPCSTR, LPSTR, DWORD, LPCSTR);
using NamesFn = DWORD(WINAPI*)(LPSTR, DWORD, LPCSTR);
StrFn g_realStr = nullptr;
IntFn g_realInt = nullptr;
SecFn g_realSec = nullptr;
NamesFn g_realNames = nullptr;

void ReadConfig() {
    char ini[MAX_PATH], buf[128];
    snprintf(ini, sizeof(ini), "%s\\Conviction.Sync.ini", g_dir);
    g_cfg.enabled = GetPrivateProfileIntA("Sync", "Enabled", 1, ini) != 0;
    g_cfg.useHost = GetPrivateProfileIntA("Sync", "UseHostSettings", 1, ini) != 0;
    g_cfg.share = GetPrivateProfileIntA("Sync", "ShareSettings", 1, ini) != 0;
    g_cfg.keep = GetPrivateProfileIntA("Sync", "KeepForRestart", 1, ini) != 0;
    g_cfg.port = (int)GetPrivateProfileIntA("Sync", "Port", 9113, ini);
    if (g_cfg.port < 1024 || g_cfg.port > 65535) g_cfg.port = 9113;
    GetPrivateProfileStringA("Sync", "GamePorts", "9103", buf, sizeof(buf), ini);
    g_cfg.gamePorts.clear();
    for (char* p = buf; *p;) {
        long v = strtol(p, &p, 10);
        if (v > 0 && v < 65536) g_cfg.gamePorts.push_back((int)v);
        while (*p && !isdigit((unsigned char)*p)) ++p;
    }
    if (g_cfg.gamePorts.empty()) g_cfg.gamePorts.push_back(9103);
    g_cfg.log = GetPrivateProfileIntA("Sync", "Log", 1, ini) != 0;
    g_cfg.live = GetPrivateProfileIntA("Live", "Enabled", 1, ini) != 0;
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------
std::string Lower(std::string s) {
    for (char& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

std::string Trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
    return s.substr(a, b - a);
}

bool ReadFile(const char* path, std::string& out) {
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER n;
    bool ok = GetFileSizeEx(h, &n) && n.QuadPart < 64 * 1024 * 1024;
    if (ok) {
        out.resize((size_t)n.QuadPart);
        DWORD got = 0;
        ok = out.empty() || (::ReadFile(h, &out[0], (DWORD)out.size(), &got, nullptr) && got == out.size());
    }
    CloseHandle(h);
    return ok;
}

bool WriteFileAtomic(const std::string& path, const std::string& data) {
    std::string tmp = path + ".tmp";
    HANDLE h = CreateFileA(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    bool ok = ::WriteFile(h, data.data(), (DWORD)data.size(), &put, nullptr) && put == data.size();
    CloseHandle(h);
    // Another process (a scanner, the manager) may have the target open for a moment.
    for (int i = 0; ok && i < 10; ++i) {
        if (MoveFileExA(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) break;
        if (i == 9) ok = false;
        else Sleep(1 + i);
    }
    if (!ok) DeleteFileA(tmp.c_str());
    return ok;
}

bool FileStamp(const char* path, ULONGLONG& stamp) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &a)) return false;
    stamp = ((ULONGLONG)a.ftLastWriteTime.dwHighDateTime << 32 | a.ftLastWriteTime.dwLowDateTime) ^
            ((ULONGLONG)a.nFileSizeLow << 1);
    return true;
}

bool Sha256(const void* data, size_t n, BYTE out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    bool ok = BCryptHash(alg, nullptr, 0, (PUCHAR)data, (ULONG)n, out, 32) == 0;
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

std::string Hex(const BYTE* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

using Digest = unsigned long long;  // first 8 bytes of SHA-256

Digest DigestOf(const std::string& s) {
    BYTE h[32] = {};
    Sha256(s.data(), s.size(), h);
    Digest d;
    memcpy(&d, h, 8);
    return d;
}

std::string FullLower(const char* path) {
    char full[MAX_PATH * 2];
    DWORD n = GetFullPathNameA(path, sizeof(full), full, nullptr);
    if (!n || n >= sizeof(full)) return Lower(path);
    for (char* c = full; *c; ++c)
        if (*c == '/') *c = '\\';
    return Lower(full);
}

// ---------------------------------------------------------------------------------------------
// INI files: the same rules as the mod manager (ConvictionModManager src/ini.rs + schema.rs)
// ---------------------------------------------------------------------------------------------
// Is `word` a bare flag (not name=value) in annotation text?
bool HasFlag(const std::string& text, const char* word) {
    size_t i = 0, n = text.size();
    while (i < n) {
        while (i < n && isspace((unsigned char)text[i])) ++i;
        size_t s = i;
        while (i < n && (isalnum((unsigned char)text[i]) || text[i] == '-' || text[i] == '_')) ++i;
        if (i == s) {  // stray character
            ++i;
            continue;
        }
        std::string name = text.substr(s, i - s);
        if (i < n && text[i] == '=') {
            ++i;
            if (i < n && text[i] == '"') {
                ++i;
                while (i < n && text[i] != '"') i += (text[i] == '\\' && i + 1 < n) ? 2 : 1;
                ++i;
            } else {
                while (i < n && !isspace((unsigned char)text[i])) ++i;
            }
            continue;
        }
        if (name == word) return true;
    }
    return false;
}

bool AnyFlag(const std::vector<std::string>& lines, const char* word) {
    for (auto& l : lines)
        if (HasFlag(l, word)) return true;
    return false;
}

// The value of `name="..."` (or name=word) in annotation text; empty if absent.
std::string Attr(const std::string& text, const char* name) {
    size_t n = strlen(name);
    for (size_t i = 0; (i = text.find(name, i)) != std::string::npos; i += n) {
        if (i > 0 && !isspace((unsigned char)text[i - 1])) continue;
        size_t v = i + n;
        if (v >= text.size() || text[v] != '=') continue;
        ++v;
        std::string out;
        if (v < text.size() && text[v] == '"') {
            for (++v; v < text.size() && text[v] != '"'; ++v) {
                if (text[v] == '\\' && v + 1 < text.size()) ++v;
                out += text[v];
            }
        } else {
            while (v < text.size() && !isspace((unsigned char)text[v])) out += text[v++];
        }
        return out;
    }
    return std::string();
}

struct Entry {
    std::string sec, key, value;  // value as GetPrivateProfileString sees it (trimmed)
    bool synced = true;
    bool restart = false;
    bool master = false;
    // What the `;@` line allows, used to check values from the other player.
    char ctl = 0;                 // 's' switch, 'c' choice, 'f' field, 'k' key, 0 none
    std::vector<std::string> choices;
    bool ranged = false;
    double lo = 0, hi = 0;
};

struct Ini {
    bool server = false;
    bool duplicateKeys = false;
    std::vector<std::string> lines;  // without line ends
    bool crlf = true;
    std::vector<Entry> entries;      // first occurrence of each section/key only
    std::vector<int> entryLine;      // line index of each entry
};

std::string Id(const std::string& sec, const std::string& key) { return Lower(sec) + '\x01' + Lower(key); }

bool IsComment(const std::string& t) { return t[0] == ';' || t[0] == '#' || (t.size() > 1 && t[0] == '/' && t[1] == '/'); }

Ini ParseIni(const std::string& text) {
    Ini ini;
    ini.crlf = text.find("\r\n") != std::string::npos;
    size_t p = 0;
    while (p <= text.size()) {
        size_t e = text.find('\n', p);
        if (e == std::string::npos) e = text.size();
        std::string l = text.substr(p, e - p);
        if (!l.empty() && l.back() == '\r') l.pop_back();
        ini.lines.push_back(l);
        p = e + 1;
        if (e == text.size()) break;
    }
    if (!ini.lines.empty() && ini.lines.back().empty() && !text.empty() && text.back() == '\n') ini.lines.pop_back();

    std::string sec;
    bool secLocal = false;  // local or solo: never synced
    std::map<std::string, bool> seenSecLocal;
    std::vector<std::string> keyMeta, secMeta;
    std::map<std::string, bool> seen;
    for (int i = 0; i < (int)ini.lines.size(); ++i) {
        std::string t = Trim(ini.lines[i]);
        if (t.empty()) {
            keyMeta.clear();
            secMeta.clear();
            continue;
        }
        if (t.compare(0, 2, ";@") == 0) {
            std::string a = t.substr(2);
            if (a.compare(0, 3, "mod") == 0) {
                if (HasFlag(a.substr(3), "server")) ini.server = true;
            } else if (a.compare(0, 7, "section") == 0) {
                secMeta.push_back(a.substr(7));
            } else {
                keyMeta.push_back(a);
            }
            continue;
        }
        if (IsComment(t)) continue;
        if (t[0] == '[') {
            size_t close = t.find(']');
            if (close != std::string::npos) {
                sec = Trim(t.substr(1, close - 1));
                auto it = seenSecLocal.find(Lower(sec));
                if (it == seenSecLocal.end())
                    it = seenSecLocal.emplace(Lower(sec), AnyFlag(secMeta, "local") || AnyFlag(secMeta, "solo")).first;
                secLocal = it->second;
                keyMeta.clear();
                secMeta.clear();
                continue;
            }
        }
        size_t eq = ini.lines[i].find('=');
        if (eq != std::string::npos && eq > 0) {
            std::string key = Trim(ini.lines[i].substr(0, eq));
            if (!key.empty() && seen[Id(sec, key)]) ini.duplicateKeys = true;
            if (!key.empty() && !seen[Id(sec, key)]) {
                seen[Id(sec, key)] = true;
                Entry en;
                en.sec = sec;
                en.key = key;
                en.value = Trim(ini.lines[i].substr(eq + 1));
                // solo keys are switched off in a session by the mod itself: each player keeps their own.
                en.synced = !secLocal && !AnyFlag(keyMeta, "local") && !AnyFlag(keyMeta, "key") &&
                            !AnyFlag(keyMeta, "solo");
                en.restart = AnyFlag(keyMeta, "restart");
                en.master = AnyFlag(keyMeta, "master");
                for (auto& a : keyMeta) {
                    if (HasFlag(a, "switch")) en.ctl = 's';
                    else if (HasFlag(a, "field")) en.ctl = 'f';
                    else if (HasFlag(a, "key")) en.ctl = 'k';
                    std::string c = Attr(a, "choice");
                    if (!c.empty()) {
                        en.ctl = 'c';
                        for (size_t q = 0; q <= c.size();) {
                            size_t bar = c.find('|', q);
                            if (bar == std::string::npos) bar = c.size();
                            std::string opt = c.substr(q, bar - q);
                            en.choices.push_back(Trim(opt.substr(0, opt.find('='))));
                            q = bar + 1;
                        }
                    }
                    std::string r = Attr(a, "range");
                    size_t dots = r.find("..");
                    if (dots != std::string::npos) {
                        en.lo = atof(r.substr(0, dots).c_str());
                        en.hi = atof(r.substr(dots + 2).c_str());
                        en.ranged = en.lo <= en.hi;
                    }
                }
                ini.entries.push_back(en);
                ini.entryLine.push_back(i);
            }
        }
        keyMeta.clear();
        secMeta.clear();
    }
    return ini;
}

// ---------------------------------------------------------------------------------------------
// Mods
// ---------------------------------------------------------------------------------------------
struct Pin {
    std::string sec, key, value;
};

struct Mod {
    std::string stem;       // e.g. ConvictionWhistle
    std::string asiName;    // ConvictionWhistle.asi
    std::string iniPath;    // as found
    std::string iniLower;   // full, lower case
    std::string overlay;    // scripts\.sync\<stem>.ini
    std::string asiHash;    // full SHA-256, 64 hex digits
    bool hasReload = false;
    bool iniReadable = false;
    // Parsed real file (refreshed when it changes).
    ULONGLONG stamp = 0;
    Ini ini;
    // Pins replace synced values. full = every synced key comes from pins (missing ones are removed,
    // so the mod uses its default, as on the host); otherwise only the pinned keys change.
    std::map<std::string, Pin> pins;
    bool pinned = false;
    bool full = false;
    bool overlayActive = false;
    ULONGLONG overlayStamp = 0;  // real file stamp the overlay was built from (0 = rebuild)
    DWORD overlayFailAt = 0;     // last failed write (retried at most once a second)
    // What the mod runs: synced values at start-up, and as of its last ConvictionReload.
    std::map<std::string, Pin> start, lastReload;
    bool reloaded = false;
};

std::vector<Mod> g_mods;
SRWLOCK g_modLock = SRWLOCK_INIT;
std::vector<std::string> g_localProblems;
bool g_reloadFailed = false;
volatile LONG g_coopReady = 0;
volatile LONG g_peerChanged = 0;
std::string g_compatibility = "Waiting for the other player's co-op sync.";
// Gameplay datagrams the barrier held back in this session (socket threads count, the game thread
// reports and resets). The reason is copied for them: g_compatibility belongs to the game thread.
volatile LONG g_blockedSends = 0;
SRWLOCK g_reasonLock = SRWLOCK_INIT;
char g_blockReason[512] = "Waiting for the other player's co-op sync.";
char g_heldReason[512] = "";  // g_blockReason when the session's first datagram was held back

int KnownServer(const std::string& stem) {
    struct Known { const char* stem; bool server; };
#define SCC_COOP_MOD(stem, server) {stem, server},
    static const Known known[] = {
#include "coop-mods.inc"
    };
#undef SCC_COOP_MOD
    for (const auto& k : known) if (!_stricmp(k.stem, stem.c_str())) return k.server ? 1 : 0;
    return -1;
}

// Pins are layered: host values (guest), the restart-only values saved from the last host, and the
// session lock (which wins while a networked session runs: the values both PCs agreed on).
struct PinSet {
    std::map<std::string, Pin> pins;
    bool full = false;
};
std::map<std::string, PinSet> g_hostPins;     // by lower stem
std::map<std::string, PinSet> g_savedPins;    // from HostSettings.txt
std::map<std::string, PinSet> g_freezePins;
bool g_frozen = false;      // session lock
bool g_matchSeen = false;   // a match ran in this session: nothing changes until it ends

Mod* FindMod(const std::string& stem) {
    for (auto& m : g_mods)
        if (_stricmp(m.stem.c_str(), stem.c_str()) == 0) return &m;
    return nullptr;
}

void RefreshIni(Mod& m) {
    ULONGLONG st = 0;
    if (!FileStamp(m.iniPath.c_str(), st)) { m.iniReadable = false; return; }
    m.iniReadable = true;
    if (st == m.stamp && !m.ini.lines.empty()) return;
    std::string text;
    if (!ReadFile(m.iniPath.c_str(), text)) { m.iniReadable = false; return; }
    m.ini = ParseIni(text);
    m.stamp = st;
}

// The value every synced key has for this mod right now (pins over the real file).
std::map<std::string, Pin> Effective(Mod& m) {
    std::map<std::string, Pin> out;
    if (!(m.pinned && m.full)) {
        for (auto& e : m.ini.entries)
            if (e.synced) out[Id(e.sec, e.key)] = Pin{e.sec, e.key, e.value};
    }
    if (m.pinned)
        for (auto& [id, p] : m.pins) out[id] = p;
    return out;
}

const Entry* FindEntry(const Mod& m, const std::string& id) {
    for (auto& e : m.ini.entries)
        if (Id(e.sec, e.key) == id) return &e;
    return nullptr;
}

// The other player's value for one of our keys, made safe. Only keys this PC's INI has and
// shares count, as plain printable text, and only values the key's `;@` line allows (0/1 for a
// switch, a listed value for a choice, inside range="lo..hi" for a number). Returns false (with
// the reason) to keep our own value.
bool SafeValue(const Mod& m, const Pin& in, Pin& out, const char*& why) {
    const Entry* e = FindEntry(m, Id(in.sec, in.key));
    if (!e) return why = "not in your INI", false;
    if (!e->synced || e->ctl == 'k') return why = "a local or solo setting", false;
    const std::string& v = in.value;
    if (v.size() > 4096) return why = "too long", false;
    for (unsigned char ch : v)
        if (ch < 0x20 || ch == 0x7F) return why = "control characters", false;
    out = Pin{e->sec, e->key, v};  // our own spelling of section and key
    if (e->ctl == 's' && v != "0" && v != "1") return why = "not 0 or 1", false;
    if (e->ctl == 'c') {
        bool ok = false;
        for (auto& c : e->choices)
            if (_stricmp(c.c_str(), v.c_str()) == 0) {
                ok = true;
                out.value = c;
            }
        if (!ok) return why = "not one of the choices", false;
    }
    if (e->ranged) {
        char* end = nullptr;
        double d = strtod(v.c_str(), &end);
        if (v.empty() || end == v.c_str() || *end || d != d) return why = "not a number", false;
        if (d < e->lo || d > e->hi) {
            char b[32];
            snprintf(b, sizeof(b), "%.6g", d < e->lo ? e->lo : e->hi);
            out.value = b;
        }
    }
    return true;
}

// Every host value made safe; a refused one keeps our own value.
std::map<std::string, Pin> SafePins(const Mod& m, const std::map<std::string, Pin>& in, bool logRefused) {
    std::map<std::string, Pin> out;
    for (auto& [id, p] : in) {
        Pin safe;
        const char* why = "";
        if (SafeValue(m, p, safe, why)) {
            if (safe.value != p.value && logRefused)
                Log("  %s [%s] %s: host value %s is out of range, using %s", m.stem.c_str(), safe.sec.c_str(),
                    safe.key.c_str(), p.value.c_str(), safe.value.c_str());
            out[id] = safe;
            continue;
        }
        if (logRefused) Log("  %s [%.64s] %.64s: host value refused (%s)", m.stem.c_str(), p.sec.c_str(), p.key.c_str(), why);
        const Entry* e = FindEntry(m, id);
        if (e && e->synced) out[id] = Pin{e->sec, e->key, e->value};
    }
    return out;
}

bool RestartKey(Mod& m, const std::string& id) {
    if (!m.hasReload) return true;
    for (auto& e : m.ini.entries)
        if (Id(e.sec, e.key) == id) return e.restart;
    return false;
}

// The synced values the mod is running: as of its last reload, restart keys as of start-up.
std::map<std::string, Pin> Running(Mod& m) {
    std::map<std::string, Pin> out = m.reloaded ? m.lastReload : m.start;
    for (auto it = out.begin(); it != out.end();) it = RestartKey(m, it->first) ? out.erase(it) : std::next(it);
    for (auto& [id, p] : m.start)
        if (RestartKey(m, id)) out[id] = p;
    return out;
}

// What the host offers its guests: its own file, but restart keys as it runs them.
std::map<std::string, Pin> Offer(Mod& m) {
    std::map<std::string, Pin> out;
    for (auto& e : m.ini.entries) {
        std::string id = Id(e.sec, e.key);
        if (e.synced && !RestartKey(m, id)) out[id] = Pin{e.sec, e.key, e.value};
    }
    for (auto& [id, p] : m.start)
        if (RestartKey(m, id)) out[id] = p;
    return out;
}

// Writes scripts\.sync\<Mod>.ini: the real file with the pinned synced values.
bool BuildOverlay(Mod& m) {
    if (!m.pinned) {
        m.overlayActive = false;
        m.overlayFailAt = 0;
        return true;
    }
    const Ini& ini = m.ini;
    std::map<std::string, bool> done;
    std::vector<std::string> out;
    std::map<std::string, int> entryAt;  // line index -> entry index
    for (size_t k = 0; k < ini.entries.size(); ++k) entryAt[std::to_string(ini.entryLine[k])] = (int)k;
    std::string sec;
    auto flushMissing = [&](const std::string& s) {
        // Pinned keys of this section that the file doesn't have.
        for (auto& [id, p] : m.pins)
            if (!done[id] && _stricmp(p.sec.c_str(), s.c_str()) == 0) {
                out.push_back(p.key + "=" + p.value);
                done[id] = true;
            }
    };
    for (int i = 0; i < (int)ini.lines.size(); ++i) {
        std::string t = Trim(ini.lines[i]);
        if (!t.empty() && t[0] == '[' && t.find(']') != std::string::npos) {
            // Insert missing keys before trailing blank lines of the previous section.
            size_t blanks = 0;
            while (blanks < out.size() && Trim(out[out.size() - 1 - blanks]).empty()) ++blanks;
            std::vector<std::string> tail(out.end() - blanks, out.end());
            out.resize(out.size() - blanks);
            flushMissing(sec);
            out.insert(out.end(), tail.begin(), tail.end());
            sec = Trim(t.substr(1, t.find(']') - 1));
            out.push_back(ini.lines[i]);
            continue;
        }
        auto it = entryAt.find(std::to_string(i));
        if (it != entryAt.end()) {
            const Entry& e = ini.entries[it->second];
            std::string id = Id(e.sec, e.key);
            if (e.synced) {
                auto p = m.pins.find(id);
                if (p != m.pins.end()) {
                    out.push_back(e.key + "=" + p->second.value);
                    done[id] = true;
                    continue;
                }
                if (m.full) {
                    out.push_back("; [Conviction.Sync] not set on the host: " + ini.lines[i]);
                    continue;
                }
            }
        }
        out.push_back(ini.lines[i]);
    }
    flushMissing(sec);
    // Sections the file doesn't have at all.
    for (auto& [id, p] : m.pins)
        if (!done[id]) {
            out.push_back("[" + p.sec + "]");
            flushMissing(p.sec);
        }
    std::string text;
    const char* eol = ini.crlf ? "\r\n" : "\n";
    for (auto& l : out) text += l + eol;
    if (!WriteFileAtomic(m.overlay, text)) {
        // Keep reading the last overlay (never fall back to the player's own file); retried on the next read.
        static DWORD lastWarn = 0;
        if (!lastWarn || GetTickCount() - lastWarn > 10000) {
            lastWarn = GetTickCount();
            Log("%s: could not write the overlay %s (error %lu)%s", m.stem.c_str(), m.overlay.c_str(), GetLastError(),
                m.overlayActive ? "; the previous one stays in use" : "");
        }
        m.overlayStamp = 0;
        m.overlayFailAt = GetTickCount();
        return false;
    }
    m.overlayActive = true;
    m.overlayStamp = m.stamp;
    m.overlayFailAt = 0;
    return true;
}

// Combines the pin layers into each mod's pins. Caller holds g_modLock exclusively.
void ComposePins(Mod& m) {
    std::string k = Lower(m.stem);
    const std::map<std::string, PinSet>* layers[] = {&g_savedPins, &g_hostPins};
    m.pins.clear();
    m.pinned = false;
    m.full = false;
    if (g_frozen) {
        auto f = g_freezePins.find(k);
        if (f != g_freezePins.end()) {
            m.pins = f->second.pins;
            m.full = f->second.full;
            m.pinned = true;
        }
        return;
    }
    for (auto* layer : layers) {
        auto it = layer->find(k);
        if (it == layer->end()) continue;
        if (it->second.full) {
            m.pins = it->second.pins;
            m.full = true;
        } else {
            for (auto& [id, p] : it->second.pins) m.pins[id] = p;
        }
        m.pinned = true;
    }
}

// ---------------------------------------------------------------------------------------------
// Profile API hooks: a server mod's INI path â†’ its overlay while one is active
// ---------------------------------------------------------------------------------------------
thread_local bool t_inHook = false;

// Returns the overlay path to read instead of `file`, or nullptr. With a path, g_modLock stays held
// (shared) until RedirectEnd, so the overlay can't be swapped in the middle of the read.
const char* Redirect(LPCSTR file) {
    if (!file || t_inHook || g_mods.empty()) return nullptr;
    t_inHook = true;
    std::string low = FullLower(file);
    Mod* hit = nullptr;
    AcquireSRWLockShared(&g_modLock);
    for (auto& m : g_mods)
        if (m.overlayActive && m.iniLower == low) {
            hit = &m;
            break;
        }
    ULONGLONG st = 0;
    if (hit && FileStamp(hit->iniPath.c_str(), st) && st != hit->overlayStamp &&
        (hit->overlayStamp || GetTickCount() - hit->overlayFailAt > 1000)) {
        // The player edited the real file (a local setting, or anything outside a pin): rebuild.
        ReleaseSRWLockShared(&g_modLock);
        AcquireSRWLockExclusive(&g_modLock);
        RefreshIni(*hit);
        if (hit->overlayStamp != hit->stamp) BuildOverlay(*hit);
        ReleaseSRWLockExclusive(&g_modLock);
        AcquireSRWLockShared(&g_modLock);
    }
    t_inHook = false;
    if (hit && hit->overlayActive) return hit->overlay.c_str();
    ReleaseSRWLockShared(&g_modLock);
    return nullptr;
}

void RedirectEnd(const char* r) {
    if (r) ReleaseSRWLockShared(&g_modLock);
}

DWORD WINAPI Hook_Str(LPCSTR app, LPCSTR key, LPCSTR def, LPSTR out, DWORD n, LPCSTR file) {
    const char* r = Redirect(file);
    DWORD v = g_realStr(app, key, def, out, n, r ? r : file);
    RedirectEnd(r);
    return v;
}
UINT WINAPI Hook_Int(LPCSTR app, LPCSTR key, INT def, LPCSTR file) {
    const char* r = Redirect(file);
    UINT v = g_realInt(app, key, def, r ? r : file);
    RedirectEnd(r);
    return v;
}
DWORD WINAPI Hook_Sec(LPCSTR app, LPSTR out, DWORD n, LPCSTR file) {
    const char* r = Redirect(file);
    DWORD v = g_realSec(app, out, n, r ? r : file);
    RedirectEnd(r);
    return v;
}
DWORD WINAPI Hook_Names(LPSTR out, DWORD n, LPCSTR file) {
    const char* r = Redirect(file);
    DWORD v = g_realNames(out, n, r ? r : file);
    RedirectEnd(r);
    return v;
}

// Classic hot patch: `mov edi, edi` â†’ short jump back into the 5 padding bytes, which jump to the hook.
// The original continues at fn + 2.
bool HotPatch(const char* name, void* hook, void** real) {
    BYTE* p = reinterpret_cast<BYTE*>(GetProcAddress(GetModuleHandleA("kernel32.dll"), name));
    if (!p) return false;
    bool pad = true;
    for (int i = 1; i <= 5; ++i) pad &= p[-i] == 0xCC || p[-i] == 0x90;
    if (p[0] != 0x8B || p[1] != 0xFF || !pad) {
        Log("kernel32!%s can't be hot-patched (bytes %02X %02X, padding %s)", name, p[0], p[1], pad ? "ok" : "no");
        return false;
    }
    DWORD old;
    if (!VirtualProtect(p - 5, 7, PAGE_EXECUTE_READWRITE, &old)) return false;
    *real = p + 2;
    p[-5] = 0xE9;
    *reinterpret_cast<DWORD*>(p - 4) = reinterpret_cast<DWORD>(hook) - reinterpret_cast<DWORD>(p);
    *reinterpret_cast<volatile WORD*>(p) = 0xF9EB;  // jmp short -7
    VirtualProtect(p - 5, 7, old, &old);
    FlushInstructionCache(GetCurrentProcess(), p - 5, 7);
    return true;
}

// Wine 9 and Proton Experimental x86 use GCC function entries rather than the
// Windows hot-patch slot. Only these complete, position-independent instructions
// may be replayed. Reject unknown layouts and previously redirected entries.
size_t WineEntrySize(const BYTE* entry) {
    static const BYTE frame[] = {0x55, 0x89, 0xe5, 0x57, 0x56};              // push ebp; mov ebp,esp; push edi; push esi
    static const BYTE teb[] = {0x55, 0x64, 0xa1, 0x18, 0x00, 0x00, 0x00};  // push ebp; mov eax,fs:[18h]
    if (!memcmp(entry, frame, sizeof(frame))) return sizeof(frame);
    if (!memcmp(entry, teb, sizeof(teb))) return sizeof(teb);
    return 0;
}

struct ProfileHook {
    const char* name;
    void* hook;
    void** original;
    BYTE* entry = nullptr;
    DWORD protection = 0;
    LONG64 before = 0, after = 0;
    size_t length = 0;
};

void WriteJump(BYTE* out, const BYTE* site, const void* target) {
    DWORD distance = reinterpret_cast<DWORD>(target) - reinterpret_cast<DWORD>(site) - 5;
    out[0] = 0xE9;
    memcpy(out + 1, &distance, sizeof(distance));
}

bool InstallProfileHooks() {
    ProfileHook hooks[] = {
        {"GetPrivateProfileStringA", reinterpret_cast<void*>(&Hook_Str), reinterpret_cast<void**>(&g_realStr)},
        {"GetPrivateProfileIntA", reinterpret_cast<void*>(&Hook_Int), reinterpret_cast<void**>(&g_realInt)},
        {"GetPrivateProfileSectionA", reinterpret_cast<void*>(&Hook_Sec), reinterpret_cast<void**>(&g_realSec)},
        {"GetPrivateProfileSectionNamesA", reinterpret_cast<void*>(&Hook_Names), reinterpret_cast<void**>(&g_realNames)},
    };
    if (!GetProcAddress(GetModuleHandleA("ntdll.dll"), "wine_get_version")) {
        for (auto& h : hooks)
            if (!HotPatch(h.name, h.hook, h.original)) return false;
        return true;
    }

    // Prepare the entire group before publishing any hook. The original entry
    // points must stay callable for the lifetime of the plugin.
    for (auto& h : hooks) {
        h.entry = reinterpret_cast<BYTE*>(GetProcAddress(GetModuleHandleA("kernel32.dll"), h.name));
        if (h.entry && !(reinterpret_cast<uintptr_t>(h.entry) & 7)) {
            memcpy(&h.before, h.entry, sizeof(h.before));
            h.length = WineEntrySize(reinterpret_cast<const BYTE*>(&h.before));
        }
        if (!h.length) {
            Log("Unsupported Wine profile entry: %s", h.name);
            return false;
        }
        h.after = h.before;
        WriteJump(reinterpret_cast<BYTE*>(&h.after), h.entry, h.hook);
    }
    constexpr size_t stride = 16;
    constexpr size_t size = stride * _countof(hooks);
    auto code = static_cast<BYTE*>(VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!code) return false;
    for (size_t i = 0; i < _countof(hooks); ++i) {
        auto& h = hooks[i];
        BYTE* original = code + stride * i;
        const size_t n = h.length;
        memcpy(original, &h.before, n);
        WriteJump(original + n, original + n, h.entry + n);
    }
    DWORD ignored;
    if (!VirtualProtect(code, size, PAGE_EXECUTE_READ, &ignored) ||
        !FlushInstructionCache(GetCurrentProcess(), code, size)) {
        VirtualFree(code, 0, MEM_RELEASE);
        return false;
    }
    size_t writable = 0, installed = 0;
    for (auto& h : hooks) {
        if (!VirtualProtect(h.entry, sizeof(h.before), PAGE_EXECUTE_READWRITE, &h.protection)) break;
        ++writable;
    }
    if (writable == _countof(hooks)) {
        for (auto& h : hooks) {
            *h.original = code + stride * installed;
            if (InterlockedCompareExchange64(reinterpret_cast<LONG64*>(h.entry), h.after, h.before) != h.before)
                break;
            ++installed;
        }
    }
    const bool success = installed == _countof(hooks);
    if (!success) {
        if (!installed) VirtualFree(code, 0, MEM_RELEASE);
        while (installed) {
            auto& h = hooks[--installed];
            InterlockedCompareExchange64(reinterpret_cast<LONG64*>(h.entry), h.before, h.after);
        }
    }
    // Several functions may occupy the same page. Restore in reverse order.
    while (writable) {
        auto& h = hooks[--writable];
        FlushInstructionCache(GetCurrentProcess(), h.entry, sizeof(h.before));
        VirtualProtect(h.entry, sizeof(h.before), h.protection, &ignored);
    }
    if (success) Log("Wine profile redirects installed");
    return success;
}

// ---------------------------------------------------------------------------------------------
// Peers: the game's own unicast UDP traffic on its game ports
// ---------------------------------------------------------------------------------------------
struct Peer {
    DWORD ip = 0;          // network order
    DWORD lastGame = 0;    // GetTickCount of the last game packet to it
    DWORD firstGame = 0;
    DWORD lastHello = 0;   // last HELLO from it
    bool host = false;     // its last HELLO said it is the host
    Digest ack = 0;        // digest it reported (guest: applied host digest)
    DWORD lastData = 0;    // last time we sent it our settings
    bool self = false;     // our own address (our HELLO came back)
    bool restart = false;  // guest: the host's restart-only values differ from what it runs
    BYTE protocol = 0;
    bool ready = false;
    bool manual = false;
    bool lobbySync = false;
    DWORD nonce = 0, build = 0, image = 0;
    bool inSession = false;
};
std::vector<Peer> g_peers;
SRWLOCK g_peerLock = SRWLOCK_INIT;
constexpr DWORD PEER_TIMEOUT = 20000;
bool ActivePeer(const Peer& peer, DWORD now) {
    // Sync HELLOs must not keep a peer from a different lobby alive.
    return !peer.self && peer.lastGame && now - peer.lastGame < PEER_TIMEOUT;
}

using SendToFn = int(WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
using WSASendToFn = int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int, LPWSAOVERLAPPED,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE);
SendToFn g_realSendTo = nullptr;
WSASendToFn g_realWSASendTo = nullptr;

bool Networked();
bool InSession();
bool AllowGameTrafficForSession(const sockaddr* to, int len, bool networked) {
    // Live settings keep the hooks installed even when co-op sync is disabled.
    // That mode has no negotiation thread and can never set g_coopReady.
    if (!g_cfg.enabled) return true;
    if (!to || len < (int)sizeof(sockaddr_in) || to->sa_family != AF_INET) return true;
    const auto* address = reinterpret_cast<const sockaddr_in*>(to);
    int port = ntohs(address->sin_port);
    if (std::find(g_cfg.gamePorts.begin(), g_cfg.gamePorts.end(), port) == g_cfg.gamePorts.end()) return true;
    DWORD ip = address->sin_addr.s_addr;
    BYTE first = (BYTE)ip, last = (BYTE)(ip >> 24);
    if (!ip || ip == INADDR_BROADCAST || last == 255 || first == 127 || first >= 224) return true;
    // Discovery and session establishment teach both plugins the peer's address.
    // Once the game marks the session networked, no gameplay datagram can pass
    // until both sides have acknowledged the same running setup.
    return !networked || InterlockedCompareExchange(&g_coopReady, 0, 0) != 0;
}
bool AllowGameTraffic(const sockaddr* to, int len) { return AllowGameTrafficForSession(to, len, Networked()); }

// The first held-back datagram of a session says why in the log: the game itself only reports a lost
// connection (or that the other player aborted) once its peer has heard nothing for a while.
void NoteBlocked(const sockaddr* to) {
    if (InterlockedIncrement(&g_blockedSends) != 1) return;
    char ip[32] = "?", reason[sizeof(g_blockReason)];
    inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(to)->sin_addr, ip, sizeof(ip));
    AcquireSRWLockExclusive(&g_reasonLock);
    strcpy_s(reason, g_blockReason);
    strcpy_s(g_heldReason, g_blockReason);
    ReleaseSRWLockExclusive(&g_reasonLock);
    Log("CO-OP BLOCKED: the level started before both PCs confirmed the same setup, so gameplay traffic to %s "
        "is held back and the game will report a lost connection. Reason: %s", ip, reason);
}

void NotePeer(const sockaddr* to, int len) {
    if (!to || len < (int)sizeof(sockaddr_in) || to->sa_family != AF_INET) return;
    const sockaddr_in* a = reinterpret_cast<const sockaddr_in*>(to);
    int port = ntohs(a->sin_port);
    if (std::find(g_cfg.gamePorts.begin(), g_cfg.gamePorts.end(), port) == g_cfg.gamePorts.end()) return;
    DWORD ip = a->sin_addr.s_addr;
    BYTE b0 = (BYTE)(ip & 0xFF), b3 = (BYTE)(ip >> 24);
    if (ip == 0 || ip == 0xFFFFFFFF || b3 == 255 || b0 == 127 || b0 >= 224) return;  // broadcast, loopback, multicast
    DWORD now = GetTickCount();
    AcquireSRWLockExclusive(&g_peerLock);
    Peer* p = nullptr;
    for (auto& q : g_peers)
        if (q.ip == ip) p = &q;
    if (!p && g_peers.size() < 16) {
        g_peers.push_back(Peer{});
        p = &g_peers.back();
        p->ip = ip;
        char s[32];
        inet_ntop(AF_INET, &a->sin_addr, s, sizeof(s));
        ReleaseSRWLockExclusive(&g_peerLock);
        Log("Game traffic to %s:%d: co-op peer", s, port);
        AcquireSRWLockExclusive(&g_peerLock);
        for (auto& q : g_peers)
            if (q.ip == ip) p = &q;
    }
    if (p) { p->lastGame = now; if (!p->firstGame) p->firstGame = now; if (InSession()) p->inSession = true; }
    ReleaseSRWLockExclusive(&g_peerLock);
}

int WSAAPI Hook_sendto(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen) {
    NotePeer(to, tolen);
    if (!AllowGameTraffic(to, tolen)) { NoteBlocked(to); WSASetLastError(WSAEWOULDBLOCK); return SOCKET_ERROR; }
    return g_realSendTo(s, buf, len, flags, to, tolen);
}

int WSAAPI Hook_WSASendTo(SOCKET s, LPWSABUF b, DWORD n, LPDWORD sent, DWORD flags, const sockaddr* to, int tolen,
                          LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr) {
    NotePeer(to, tolen);
    // This operation was not queued: do not fabricate an overlapped completion.
    if (!AllowGameTraffic(to, tolen)) {
        NoteBlocked(to);
        if (sent) *sent = 0;
        WSASetLastError(WSAEWOULDBLOCK);
        return SOCKET_ERROR;
    }
    return g_realWSASendTo(s, b, n, sent, flags, to, tolen, ov, cr);
}

bool PatchIat(DWORD slot, void* hook, void** real) {
    auto p = reinterpret_cast<void**>(slot);
    DWORD old;
    if (!VirtualProtect(p, 4, PAGE_READWRITE, &old)) return false;
    *real = *p;
    *p = hook;
    VirtualProtect(p, 4, old, &old);
    return true;
}

// ---------------------------------------------------------------------------------------------
// Game state
// ---------------------------------------------------------------------------------------------
bool IsHost() {
    if (!VA_IsHost) return false;
    __try {
        return *reinterpret_cast<volatile BYTE*>(VA_IsHost) != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool Networked() {
    if (!VA_Networked) return false;
    __try {
        return *reinterpret_cast<volatile DWORD*>(VA_Networked) != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool InSession() {
    __try {
        // Keep negotiation alive for teardown too, until the send barrier's
        // narrower networked-level flag has cleared.
        return (g_sessionFlag && *reinterpret_cast<volatile DWORD*>(g_sessionFlag) != 0) || Networked();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool SimRunning() {
    if (!VA_SyncSim) return false;
    __try {
        DWORD s = *reinterpret_cast<volatile DWORD*>(VA_SyncSim);
        return s && *reinterpret_cast<volatile DWORD*>(s + 0x7C) == 3;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
bool HavePeer() {
    DWORD now = GetTickCount();
    bool any = false;
    AcquireSRWLockShared(&g_peerLock);
    for (auto& p : g_peers) any |= !p.self && now - p.lastGame < PEER_TIMEOUT;
    ReleaseSRWLockShared(&g_peerLock);
    return any;
}

// ---------------------------------------------------------------------------------------------
// Settings blob: "M\t<stem>\t<asi hash>\n" then "K\t<section>\t<key>\t<value>\n" per synced key
// ---------------------------------------------------------------------------------------------
// offer: what a host sends (Offer); otherwise the values in effect now (Effective).
bool ActiveSettings(const Mod& mod, const std::map<std::string, Pin>& settings) {
    for (const auto& e : mod.ini.entries) if (e.master && e.synced) {
        auto value = settings.find(Id(e.sec, e.key));
        if (value != settings.end() && value->second.value == "0") return false;
    }
    return true;
}

#include "CoopLoose.h"

std::string BuildBlob(bool offer, bool running = false) {
    std::string blob = "L\t" + LooseDigest() + "\n";
    AcquireSRWLockExclusive(&g_modLock);
    std::vector<Mod*> order;
    for (auto& m : g_mods) order.push_back(&m);
    std::sort(order.begin(), order.end(), [](Mod* a, Mod* b) { return Lower(a->stem) < Lower(b->stem); });
    for (Mod* m : order) {
        RefreshIni(*m);
        auto settings = offer ? Offer(*m) : running ? Running(*m) : Effective(*m);
        if (!ActiveSettings(*m, settings)) continue;
        blob += "M\t" + m->stem + "\t" + m->asiHash + "\n";
        for (auto& [id, p] : settings)
            blob += "K\t" + p.sec + "\t" + p.key + "\t" + p.value + "\n";
    }
    ReleaseSRWLockExclusive(&g_modLock);
    return blob;
}

struct HostMod {
    std::string stem, hash;
    std::map<std::string, Pin> keys;
};

std::vector<HostMod> ParseBlob(const std::string& blob) {
    std::vector<HostMod> out;
    size_t p = 0;
    while (p < blob.size()) {
        size_t e = blob.find('\n', p);
        if (e == std::string::npos) e = blob.size();
        std::string l = blob.substr(p, e - p);
        p = e + 1;
        std::vector<std::string> f;
        size_t s = 0;
        for (int i = 0; i < 3; ++i) {
            size_t t = l.find('\t', s);
            if (t == std::string::npos) break;
            f.push_back(l.substr(s, t - s));
            s = t + 1;
        }
        f.push_back(l.substr(s));
        // The blob comes from the other player: keep it to sane sizes (DeniableOpsNPCs has ~530 keys).
        if (f[0] == "M" && f.size() >= 3) {
            if (out.size() >= 64 || f[1].size() > 64 || f[2].size() > 64) break;
            out.push_back(HostMod{f[1], f[2], {}});
        } else if (f[0] == "K" && f.size() == 4 && !out.empty()) {
            if (out.back().keys.size() >= 4096 ||f[1].size() > 64 || f[2].size() > 64 || f[3].size() > 4096) continue;
            out.back().keys[Id(f[1], f[2])] = Pin{f[1], f[2], f[3]};
        }
    }
    return out;
}

// ---------------------------------------------------------------------------------------------
// Applying (game thread)
// ---------------------------------------------------------------------------------------------
std::string g_staged;          // complete host blob waiting for the game thread
DWORD g_stagedFrom = 0;
Digest g_stagedDigest = 0;
SRWLOCK g_stageLock = SRWLOCK_INIT;
bool HexDigest(const std::string& value) {
    return value.size() == 64 && std::all_of(value.begin(), value.end(), [](unsigned char c) { return isxdigit(c) != 0; });
}

bool ValidManifest(const std::string& blob) {
    if (blob.empty() || blob.size() > 256 * 1024) return false;
    size_t at = 0; bool loose = false; std::string mod;
    std::map<std::string, bool> mods, keys;
    unsigned keyCount = 0;
    while (at < blob.size()) {
        size_t end = blob.find('\n', at);
        if (end == std::string::npos) end = blob.size();
        std::string line = blob.substr(at, end - at); at = end + 1;
        if (line.empty() || line.size() > 8192) return false;
        for (unsigned char c : line) if ((c < 0x20 && c != '\t') || c == 0x7F) return false;
        std::vector<std::string> fields;
        size_t from = 0;
        for (;;) {
            size_t tab = line.find('\t', from);
            fields.push_back(line.substr(from, tab == std::string::npos ? tab : tab - from));
            if (tab == std::string::npos) break;
            if (fields.size() >= 4) return false;
            from = tab + 1;
        }
        if (fields[0] == "L" && fields.size() == 2 && !loose && mods.empty()) {
            if (fields[1] != "-" && !HexDigest(fields[1])) return false;
            loose = true;
        } else if (fields[0] == "M" && fields.size() == 3 && loose) {
            const auto& stem = fields[1];
            if (stem.empty() || stem.size() > 64 || !isalnum((unsigned char)stem[0]) || !HexDigest(fields[2]) || mods.size() >= 64) return false;
            for (unsigned char c : stem) if (!(c < 128 && (isalnum(c) || c == '.' || c == '_' || c == '-'))) return false;
            mod = Lower(stem); if (mods[mod]) return false; mods[mod] = true;
            keys.clear(); keyCount = 0;
        } else if (fields[0] == "K" && fields.size() == 4 && !mod.empty()) {
            if (fields[1].empty() || fields[2].empty() || fields[1].size() > 64 || fields[2].size() > 64 || fields[3].size() > 4096 || ++keyCount > 4096) return false;
            std::string id = Id(fields[1], fields[2]); if (keys[id]) return false; keys[id] = true;
        } else return false;
    }
    return loose;
}

std::vector<std::string> CheckCompatibility(const std::string& blob) {
    std::vector<std::string> issues;
    if (!ValidManifest(blob)) { issues.push_back("Invalid host manifest; update LIVE SETTINGS & CO-OP SYNC on both PCs."); return issues; }
    const auto line = blob.find('\n');
    if (blob.substr(2, line - 2) != LooseDigest()) issues.push_back("Gameplay loose files differ; install the same loose-file pack on both PCs.");
    auto host = ParseBlob(blob);
    AcquireSRWLockShared(&g_modLock);
    for (const auto& problem : g_localProblems) issues.push_back(problem);
    for (const auto& mod : g_mods)
        if (!mod.iniReadable || mod.ini.duplicateKeys || !mod.ini.server)
            issues.push_back("Missing, invalid or duplicate INI entries: " + mod.stem + ". Reinstall it and restart.");
    if (g_reloadFailed) issues.push_back("A mod could not reload its settings; restart the game.");
    for (const auto& remote : host) {
        Mod* local = FindMod(remote.stem);
        if (!local) { issues.push_back("Missing mod: " + remote.stem + ". Install it from the manager and restart."); continue; }
        if (_stricmp(local->asiHash.c_str(), remote.hash.c_str())) {
            issues.push_back("Different mod version: " + local->stem + ". Install the same public release on both PCs."); continue;
        }
        bool invalid = false;
        for (const auto& item : remote.keys) {
            Pin safe; const char* why = "";
            if (!SafeValue(*local, item.second, safe, why) || safe.value != item.second.value) { invalid = true; break; }
        }
        for (const auto& entry : local->ini.entries)
            if (entry.synced && !remote.keys.count(Id(entry.sec, entry.key))) invalid = true;
        if (invalid) issues.push_back("Settings schema or value differs: " + local->stem + ". Update its INI on both PCs.");
    }
    for (auto& local : g_mods) {
        if (!ActiveSettings(local, Running(local))) continue;
        if (std::none_of(host.begin(), host.end(), [&](const HostMod& remote) { return !_stricmp(remote.stem.c_str(), local.stem.c_str()); }))
            issues.push_back("Extra gameplay mod: " + local.stem + ". Disable it or install it on the host, then restart.");
    }
    ReleaseSRWLockShared(&g_modLock);
    return issues;
}

std::string JoinProblems(const std::vector<std::string>& issues) {
    std::string out;
    for (const auto& issue : issues) { if (out.size() + issue.size() > 3000) break; out += (out.empty() ? "" : "; ") + issue; }
    return out;
}

volatile LONG64 g_appliedDigest = 0;  // only a fully compatible, running setup is acknowledged
volatile LONG64 g_seenHostDigest = 0;
std::string g_hostManifest, g_setupProblem;
DWORD g_hostIp = 0;            // host whose values are applied
volatile bool g_reportedHost = false;
volatile bool g_restartFlag = false;  // guest: told to the host in HELLO

// 64-bit values shared between the game and network threads.
Digest LoadDigest(volatile LONG64& v) { return (Digest)InterlockedCompareExchange64(&v, 0, 0); }
void StoreDigest(volatile LONG64& v, Digest d) { InterlockedExchange64(&v, (LONG64)d); }

// Host: the settings it offers (built on the game thread, sent by the network thread).
std::string g_offer;
Digest g_offerDigest = 0;
SRWLOCK g_offerLock = SRWLOCK_INIT;
Digest g_agreedDigest = 0;     // offer the host runs (every guest has applied it)

bool CallReload(Mod& m) {
    HMODULE h = GetModuleHandleA(m.asiName.c_str());
    auto fn = h ? reinterpret_cast<int(__cdecl*)()>(GetProcAddress(h, "ConvictionReload")) : nullptr;
    if (!fn) {
#ifdef SYNC_TEST
        return true; // offline tests model a loaded plugin without loading game code
#else
        return false;
#endif
    }
    __try {
        return fn() != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("%s: ConvictionReload crashed (exception %08lX)", m.stem.c_str(), GetExceptionCode());
        return false;
    }
}

void SaveRestartPins(const std::map<std::string, PinSet>& saved) {
    std::string path = std::string(g_syncDir) + "\\HostSettings.txt";
    if (saved.empty()) {
        if (DeleteFileA(path.c_str())) Log("Removed the saved host settings (HostSettings.txt)");
        return;
    }
    std::string blob =
        "# Conviction.Sync: restart-only settings from the last co-op host, used from game start until you\n"
        "# host a session yourself. Delete this file to go back to your own settings.\n";
    AcquireSRWLockShared(&g_modLock);
    for (auto& [k, set] : saved) {
        Mod* m = FindMod(k);
        if (!m) continue;
        blob += "M\t" + m->stem + "\t" + m->asiHash + "\n";
        for (auto& [id, p] : set.pins) blob += "K\t" + p.sec + "\t" + p.key + "\t" + p.value + "\n";
    }
    ReleaseSRWLockShared(&g_modLock);
    WriteFileAtomic(path, blob);
}

// Recomputes every mod's pins and overlay; reloads mods whose effective values changed.
// `reason` goes to the log.
void Recompose(const char* reason) {
    struct Change {
        Mod* m;
        int changed;
    };
    std::vector<Change> changes;
    AcquireSRWLockExclusive(&g_modLock);
    for (auto& m : g_mods) {
        RefreshIni(m);
        auto before = Effective(m);
        ComposePins(m);
        if (!BuildOverlay(m)) { g_reloadFailed = true; continue; }
        auto after = Effective(m);
        if (before.size() == after.size() &&
            std::equal(before.begin(), before.end(), after.begin(), [](auto& a, auto& b) {
                return a.first == b.first && a.second.value == b.second.value;
            }))
            continue;
        Change c{&m, 0};
        std::map<std::string, bool> ids;
        for (auto& [id, p] : before) ids[id] = true;
        for (auto& [id, p] : after) ids[id] = true;
        for (auto& [id, x] : ids) {
            auto a = before.find(id), b = after.find(id);
            std::string va = a == before.end() ? "(default)" : a->second.value;
            std::string vb = b == after.end() ? "(default)" : b->second.value;
            if (va == vb) continue;
            ++c.changed;
            const Pin& any = b != after.end() ? b->second : a->second;
            Log("  %s [%s] %s: %s -> %s%s", m.stem.c_str(), any.sec.c_str(), any.key.c_str(), va.c_str(), vb.c_str(),
                RestartKey(m, id) ? " (from the next start)" : "");
        }
        changes.push_back(c);
    }
    ReleaseSRWLockExclusive(&g_modLock);

    for (auto& c : changes) {
        Log("%s: %d setting(s) changed (%s)%s", c.m->stem.c_str(), c.changed, reason,
            c.m->hasReload ? "; reloading" : "; this mod has no ConvictionReload");
        if (!c.m->hasReload) continue;
        if (!CallReload(*c.m)) { g_reloadFailed = true; continue; }
        AcquireSRWLockExclusive(&g_modLock);
        c.m->lastReload = Effective(*c.m);
        c.m->reloaded = true;
        ReleaseSRWLockExclusive(&g_modLock);
    }
}

std::vector<std::string> g_restartNeeded;  // mods whose host values need a restart (game thread)
std::vector<std::string> g_restoreRestart;
std::string g_restartDetail;               // "Mod [Sec] Key" list for the log

// Game thread, when a match starts or the restart state changes: say loudly that co-op will desync.
void WarnRestart(bool host, bool matchStart) {
    if (host) {
        bool peer = false;
        AcquireSRWLockShared(&g_peerLock);
        for (auto& p : g_peers) peer |= !p.self && !p.host && p.restart;
        ReleaseSRWLockShared(&g_peerLock);
        if (!peer) return;
        Log("%sThe guest must restart the game: your restart-only settings differ from what it runs. This co-op "
            "session is blocked. Leave, let the guest restart, then host again.",
            matchStart ? "CO-OP BLOCKED: " : "");
    } else {
        if (g_restartNeeded.empty()) return;
        Log("%sRestart the game: the host's settings for %s only take effect at the next start. This co-op "
            "session is blocked until you restart%s",
            matchStart ? "CO-OP BLOCKED: " : "", g_restartDetail.c_str(),
            g_cfg.keep ? " (they are saved for the next start)." : ".");
    }
    MessageBeep(MB_ICONWARNING);
}

void ApplyHostBlob(const std::string& blob, DWORD from) {
    char ip[32];
    in_addr a;
    a.s_addr = from;
    inet_ntop(AF_INET, &a, ip, sizeof(ip));
    auto host = ParseBlob(blob);
    Log("Host %s sent settings for %d server mod(s)", ip, (int)host.size());
    std::map<std::string, PinSet> pins;
    std::map<std::string, PinSet> restartOnly;
    std::vector<std::string> restart;
    std::string detail;
    AcquireSRWLockShared(&g_modLock);
    for (auto& h : host) {
        Mod* m = FindMod(h.stem);
        if (!m) {
            Log("  Host runs %.64s; you don't (or it's switched off): co-op may go out of sync", h.stem.c_str());
            continue;
        }
        if (_stricmp(m->asiHash.c_str(), h.hash.c_str()) != 0) {
            Log("  %s: your version differs from the host's (ASI %s vs %.64s): not forced, co-op may go out of sync",
                h.stem.c_str(), m->asiHash.c_str(), h.hash.c_str());
            continue;
        }
        PinSet s{SafePins(*m, h.keys, true), true};
        PinSet r;
        for (auto& [id, p] : s.pins)
            if (RestartKey(*m, id)) r.pins[id] = p;
        // Restart-only keys whose host value isn't what this game runs (a missing key = the default).
        auto run = Running(*m);
        std::map<std::string, bool> ids;
        for (auto& [id, p] : r.pins) ids[id] = true;
        for (auto& [id, p] : run)
            if (RestartKey(*m, id)) ids[id] = true;
        bool differs = false;
        for (auto& [id, x] : ids) {
            auto hv = r.pins.find(id);
            auto yv = run.find(id);
            std::string hs = hv == r.pins.end() ? "(default)" : hv->second.value;
            std::string ys = yv == run.end() ? "(default)" : yv->second.value;
            if (hs == ys) continue;
            const Pin& any = hv != r.pins.end() ? hv->second : yv->second;
            Log("  %s [%s] %s: host %s, you run %s until a restart", m->stem.c_str(), any.sec.c_str(), any.key.c_str(),
                hs.c_str(), ys.c_str());
            detail += (detail.empty() ? "" : ", ") + m->stem + " [" + any.sec + "] " + any.key;
            differs = true;
        }
        if (differs) restart.push_back(m->stem);
        pins[Lower(m->stem)] = s;
        if (!r.pins.empty()) restartOnly[Lower(m->stem)] = r;
    }
    for (auto& m : g_mods) {
        bool found = false;
        for (auto& h : host) found |= _stricmp(h.stem.c_str(), m.stem.c_str()) == 0;
        if (!found && ActiveSettings(m, Running(m))) Log("  You run %s; the host doesn't: co-op is blocked", m.stem.c_str());
    }
    ReleaseSRWLockShared(&g_modLock);

    g_hostPins = pins;
    g_hostIp = from;
    if (g_frozen)  // in a session: the host's values become the locked ones
        for (auto& [k, s] : pins) g_freezePins[k] = s;
    Recompose("host's settings");
    g_restartNeeded = restart;
    g_restartDetail = detail;
    g_restartFlag = !restart.empty();
    if (!restart.empty()) {
        std::string list;
        for (auto& r : restart) list += (list.empty() ? "" : ", ") + r;
        Log("RESTART NEEDED for %s", list.c_str());
        WarnRestart(false, false);
    }
    if (g_cfg.keep) {
        // Restart-only values to use from the next start. Keys that are already in effect stay saved too.
        g_savedPins = restartOnly;
        SaveRestartPins(g_savedPins);
    }
    if (restart.empty()) Log("Using the host's settings");
}

void LoadSavedPins() {
    std::string path = std::string(g_syncDir) + "\\HostSettings.txt", text;
    if (!ReadFile(path.c_str(), text)) return;
    int n = 0;
    for (auto& h : ParseBlob(text)) {
        Mod* m = FindMod(h.stem);
        if (!m || _stricmp(m->asiHash.c_str(), h.hash.c_str()) != 0) {
            Log("Saved host settings for %s don't match your copy of it: ignored", h.stem.c_str());
            continue;
        }
        g_savedPins[Lower(m->stem)] = PinSet{SafePins(*m, h.keys, false), false};
        n += (int)h.keys.size();
    }
    if (n) Log("Using %d restart-only setting(s) saved from the last co-op host (HostSettings.txt)", n);
}

// ---------------------------------------------------------------------------------------------
// Network thread
// ---------------------------------------------------------------------------------------------
#pragma pack(push, 1)
struct Hdr {
    char magic[4];  // "CSYN"
    BYTE ver;       // 1
    BYTE type;      // 1 HELLO, 2 DATA
    BYTE host;      // sender is the host
    BYTE pad;
    DWORD nonce;    // per process, to recognise our own packets
    Digest digest;  // HELLO: host = its settings digest, guest = digest it applied. DATA: blob digest.
    DWORD build, image;
};
struct DataHdr {
    Hdr h;
    WORD index, count;
    DWORD total;
};
#pragma pack(pop)
constexpr int CHUNK = 1024;
DWORD g_nonce = 0;
volatile LONG g_networkFailed = 0;
SOCKET g_sock = INVALID_SOCKET;

struct Assembly {
    Digest digest = 0;
    DWORD from = 0;
    DWORD total = 0;
    std::vector<std::string> parts;
    std::vector<bool> have;
};
Assembly g_asm;

void SendTo(DWORD ip, const void* p, int n) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)g_cfg.port);
    a.sin_addr.s_addr = ip;
    // Straight to ws2_32, not the exe's patched import (which only watches the game's traffic).
    sendto(g_sock, reinterpret_cast<const char*>(p), n, 0, reinterpret_cast<sockaddr*>(&a), sizeof(a));
}

Hdr MakeHdr(BYTE type, bool host, Digest d) {
    Hdr h{};
    memcpy(h.magic, "CSYN", 4);
    h.ver = 2;
    h.type = type;
    h.host = host ? 1 : 0;
    h.nonce = g_nonce;
    h.digest = d;
    h.build = scc::GameBuildStamp();
    h.image = scc::GameBuildImage();
    return h;
}

void SendBlob(DWORD ip, const std::string& blob, Digest d) {
    int count = (int)((blob.size() + CHUNK - 1) / CHUNK);
    if (count == 0) count = 1;
    std::vector<char> pkt(sizeof(DataHdr) + CHUNK);
    for (int i = 0; i < count; ++i) {
        DataHdr dh{};
        dh.h = MakeHdr(2, true, d);
        dh.index = (WORD)i;
        dh.count = (WORD)count;
        dh.total = (DWORD)blob.size();
        size_t off = (size_t)i * CHUNK, n = std::min<size_t>(CHUNK, blob.size() - std::min(blob.size(), off));
        memcpy(pkt.data(), &dh, sizeof(dh));
        if (n) memcpy(pkt.data() + sizeof(dh), blob.data() + off, n);
        SendTo(ip, pkt.data(), (int)(sizeof(dh) + n));
        if (i % 8 == 7) Sleep(2);  // don't burst the whole set into one socket buffer
    }
}

void OnPacket(const char* buf, int n, DWORD from) {
    if (!InSession()) return;
    if (n >= 5 && !memcmp(buf, "CSYN", 4) && (BYTE)buf[4] != 2) {
        AcquireSRWLockExclusive(&g_peerLock);
        if (!InSession()) { ReleaseSRWLockExclusive(&g_peerLock); return; }
        for (auto& peer : g_peers) if (peer.ip == from && ActivePeer(peer, GetTickCount())) {
            peer.protocol = (BYTE)buf[4]; peer.ready = false; peer.lastHello = GetTickCount();
            if (peer.inSession && InterlockedCompareExchange(&g_coopReady, 0, 0)) {
                InterlockedExchange(&g_peerChanged, 1); InterlockedExchange(&g_coopReady, 0);
            }
        }
        ReleaseSRWLockExclusive(&g_peerLock);
        return;
    }
    if (n < (int)sizeof(Hdr)) return;
    Hdr h;
    memcpy(&h, buf, sizeof(h));
    if (memcmp(h.magic, "CSYN", 4) != 0 || h.ver != 2 || h.host > 1 || (h.type != 1 && h.type != 2)) return;
    AcquireSRWLockExclusive(&g_peerLock);
    if (!InSession()) { ReleaseSRWLockExclusive(&g_peerLock); return; }
    Peer* p = nullptr;
    for (auto& q : g_peers)
        if (q.ip == from) p = &q;
    if (p && h.nonce == g_nonce) p->self = true;
    bool known = p && ActivePeer(*p, GetTickCount());
    if (known && h.type == 1) {
        if (p->nonce != h.nonce) {
            if (p->nonce && p->inSession && InterlockedCompareExchange(&g_coopReady, 0, 0)) {
                InterlockedExchange(&g_peerChanged, 1); InterlockedExchange(&g_coopReady, 0);
            }
            p->lastData = 0; p->ready = false;
            if (h.host && g_hostIp == from) {
                StoreDigest(g_seenHostDigest, 0); StoreDigest(g_appliedDigest, 0);
            }
        }
        p->nonce = h.nonce; p->protocol = h.ver; p->build = h.build; p->image = h.image;
        p->ready = (h.pad & 2) != 0; p->manual = (h.pad & 4) != 0;
        p->lobbySync = (h.pad & 8) != 0;
        if (!p->lastHello || p->host != (h.host != 0)) {
            char s[32];
            in_addr a;
            a.s_addr = from;
            inet_ntop(AF_INET, &a, s, sizeof(s));
            ReleaseSRWLockExclusive(&g_peerLock);
            Log("Conviction.Sync answered from %s (%s)", s, h.host ? "host" : "guest");
            AcquireSRWLockExclusive(&g_peerLock);
            for (auto& q : g_peers)
                if (q.ip == from) p = &q;
        }
        p->lastHello = GetTickCount();
        p->host = h.host != 0;
        p->ack = h.digest;
        bool restart = !p->host && (h.pad & 1);
        if (restart != p->restart) {
            p->restart = restart;
            ReleaseSRWLockExclusive(&g_peerLock);
            Log(restart ? "The guest needs a game restart for your restart-only settings: co-op is blocked "
                          "until it restarts"
                        : "The guest runs your restart-only settings now");
            if (restart) MessageBeep(MB_ICONWARNING);
            AcquireSRWLockExclusive(&g_peerLock);
        }
    }
    bool dataPeer = known && p->host && p->nonce == h.nonce && p->protocol == 2 &&
                    p->build == (scc::GameBuildStamp()) && p->image == (scc::GameBuildImage());
    ReleaseSRWLockExclusive(&g_peerLock);
    if (!known || h.type != 2 || !h.host || n < (int)sizeof(DataHdr)) return;
    if (IsHost() || !dataPeer) return;

    DataHdr dh;
    memcpy(&dh, buf, sizeof(dh));
    // Only a well-formed set: at most 256 KB, chunk count matching the size, every chunk but the
    // last one full. Anything else from the other player is dropped before it costs memory.
    DWORD wantCount = dh.total ? (dh.total + CHUNK - 1) / CHUNK : 1;
    if (dh.total > 256 * 1024 || dh.count != wantCount || dh.index >= dh.count) return;
    size_t body = (size_t)n - sizeof(dh);
    size_t wantBody = dh.index + 1 < dh.count ? CHUNK : dh.total - (size_t)dh.index * CHUNK;
    if (body != wantBody) return;
    if (g_asm.digest != h.digest || g_asm.from != from || g_asm.parts.size() != dh.count || g_asm.total != dh.total) {
        g_asm = Assembly{};
        g_asm.digest = h.digest;
        g_asm.from = from;
        g_asm.total = dh.total;
        g_asm.parts.assign(dh.count, std::string());
        g_asm.have.assign(dh.count, false);
    }
    g_asm.parts[dh.index].assign(buf + sizeof(dh), n - sizeof(dh));
    g_asm.have[dh.index] = true;
    if (std::find(g_asm.have.begin(), g_asm.have.end(), false) != g_asm.have.end()) return;
    std::string blob;
    for (auto& s : g_asm.parts) blob += s;
    Digest d = g_asm.digest;
    g_asm = Assembly{};
    if (blob.size() != dh.total || DigestOf(blob) != d) {
        static DWORD lastWarn = 0;
        if (GetTickCount() - lastWarn > 10000) {
            lastWarn = GetTickCount();
            Log("Host settings arrived damaged; waiting for the next copy");
        }
        return;
    }
    if (!ValidManifest(blob) || d == LoadDigest(g_appliedDigest)) return;
    AcquireSRWLockExclusive(&g_stageLock);
    if (g_stagedDigest != d) {
        g_staged = blob;
        g_stagedFrom = from;
        g_stagedDigest = d;
    }
    ReleaseSRWLockExclusive(&g_stageLock);
}

DWORD WINAPI NetThread(LPVOID) {
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        InterlockedExchange(&g_networkFailed, 1);
        Log("WSAStartup failed: no settings sync");
        return 0;
    }
    g_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)g_cfg.port);
    a.sin_addr.s_addr = INADDR_ANY;
    if (g_sock == INVALID_SOCKET || bind(g_sock, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        InterlockedExchange(&g_networkFailed, 1);
        Log("Can't open UDP port %d (error %d): no settings sync. Another program may use it; change Port "
            "(both players must use the same).",
            g_cfg.port, WSAGetLastError());
        return 0;
    }
    DWORD rcvTimeout = 200;
    setsockopt(g_sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));
    Log("Listening on UDP port %d", g_cfg.port);

    std::string blob;
    Digest blobDigest = 0;
    DWORD lastHello = 0;
    std::vector<char> buf(sizeof(DataHdr) + CHUNK + 64);
    for (;;) {
        sockaddr_in from{};
        int fl = sizeof(from);
        int n = recvfrom(g_sock, buf.data(), (int)buf.size(), 0, reinterpret_cast<sockaddr*>(&from), &fl);
        if (n > 0 && from.sin_family == AF_INET) OnPacket(buf.data(), n, from.sin_addr.s_addr);

        DWORD now = GetTickCount();
        if (now - lastHello < 1000) continue;
        lastHello = now;
        bool host = IsHost();
        if (host != g_reportedHost) {
            g_reportedHost = host;
            Log(host ? "You are the session host" : "You are no longer the session host");
        }
        // Only current game peers; sync packets alone cannot extend membership.
        bool net = InSession();
        if (!net) continue;
        std::vector<Peer> peers;
        AcquireSRWLockShared(&g_peerLock);
        for (auto& p : g_peers)
            if (ActivePeer(p, now))
                peers.push_back(p);
        ReleaseSRWLockShared(&g_peerLock);
        if (peers.empty()) continue;

        if (host) {
            AcquireSRWLockShared(&g_offerLock);
            if (g_offerDigest != blobDigest) {
                blob = g_offer;
                blobDigest = g_offerDigest;
            }
            ReleaseSRWLockShared(&g_offerLock);
        }
        Hdr hello = MakeHdr(1, host, host ? blobDigest : LoadDigest(g_appliedDigest));
        if (!host && g_restartFlag) hello.pad = 1;
        hello.pad |= 8;  // lobby preflight; older protocol-2 peers ignore this bit
        if ((host && InterlockedCompareExchange(&g_coopReady, 0, 0)) || (!host && hello.digest && !g_restartFlag)) hello.pad |= 2;
        if (host && !g_cfg.share) hello.pad |= 4;
        for (auto& p : peers) {
            SendTo(p.ip, &hello, sizeof(hello));
            // Host: resend the settings to a guest that answered but hasn't got this digest yet.
            if (host && blobDigest && !p.host && p.protocol == 2 && p.lastHello && now - p.lastHello < 5000 &&
                p.ack != blobDigest && now - p.lastData >= 2000) {
                SendBlob(p.ip, blob, blobDigest);
                AcquireSRWLockExclusive(&g_peerLock);
                for (auto& q : g_peers)
                    if (q.ip == p.ip) q.lastData = now;
                ReleaseSRWLockExclusive(&g_peerLock);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Live settings: a mod's INI changed while the game runs -> its ConvictionReload, on the game
// thread. Server mods still read through the overlay, so during a match (or as a guest) only
// their local settings change; the shared ones stay as the match / the host has them.
// ---------------------------------------------------------------------------------------------
using ReloadFn = int(__cdecl*)();
struct LiveMod {
    std::string stem, ini;
    ReloadFn reload = nullptr;
    ULONGLONG stamp = 0;    // file stamp last applied
    ULONGLONG pending = 0;  // a newer stamp waiting for the writes to settle
    DWORD pendingAt = 0;
};
std::vector<LiveMod> g_live;
volatile LONG g_liveReady = 0;  // g_live is filled (by LateInit)
HANDLE g_liveWatch = INVALID_HANDLE_VALUE;
DWORD g_liveScanUntil = 0;
bool g_liveFirst = true;  // look once without a change notification (edits since start-up)
std::map<std::string, ULONGLONG> g_bootStamps;  // lower stem -> INI stamp when this plugin loaded (0 = none)

// DllMain: every plugin's INI stamp, so an edit made before the scan below still counts as a change.
void RecordBootStamps() {
    char pat[MAX_PATH];
    snprintf(pat, sizeof(pat), "%s\\*.asi", g_dir);
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA(pat, &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        std::string name = fd.cFileName;
        if (name.size() < 5 || _stricmp(name.c_str() + name.size() - 4, ".asi") != 0) continue;
        std::string stem = name.substr(0, name.size() - 4);
        ULONGLONG st = 0;
        FileStamp((std::string(g_dir) + "\\" + stem + ".ini").c_str(), st);
        g_bootStamps[Lower(stem)] = st;
    } while (FindNextFileA(f, &fd));
    FindClose(f);
}

// Every loaded plugin in scripts\ that exports ConvictionReload. Runs once, before g_liveReady.
void ScanLive() {
    char pat[MAX_PATH];
    snprintf(pat, sizeof(pat), "%s\\*.asi", g_dir);
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA(pat, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            std::string name = fd.cFileName;
            if (name.size() < 5 || _stricmp(name.c_str() + name.size() - 4, ".asi") != 0) continue;
            HMODULE h = GetModuleHandleA(name.c_str());
            auto fn = h ? reinterpret_cast<ReloadFn>(GetProcAddress(h, "ConvictionReload")) : nullptr;
            if (!fn || h == reinterpret_cast<HMODULE>(&__ImageBase)) continue;
            LiveMod m;
            m.stem = name.substr(0, name.size() - 4);
            m.ini = std::string(g_dir) + "\\" + m.stem + ".ini";
            m.reload = fn;
            auto boot = g_bootStamps.find(Lower(m.stem));
            if (boot != g_bootStamps.end()) m.stamp = boot->second;
            else FileStamp(m.ini.c_str(), m.stamp);
            g_live.push_back(m);
        } while (FindNextFileA(f, &fd));
        FindClose(f);
    }
    g_liveWatch = FindFirstChangeNotificationA(
        g_dir, FALSE, FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE);
    std::string list;
    for (auto& m : g_live) list += (list.empty() ? "" : ", ") + m.stem;
    Log("Live settings: %s", list.empty() ? "(no mod can reload)" : list.c_str());
    InterlockedExchange(&g_liveReady, 1);
}

bool SafeReload(ReloadFn fn, DWORD* code) {
    __try {
        return fn() != 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *code = GetExceptionCode();
        return false;
    }
}

void LiveUpdate(DWORD now) {
    if (!g_cfg.live || !g_liveReady) return;
    if (g_liveWatch != INVALID_HANDLE_VALUE) {
        // Only look at the files for a few seconds after something in scripts\ changed, and for as long
        // as a change is still waiting (the game thread may have stalled in a map load meanwhile).
        if (WaitForSingleObject(g_liveWatch, 0) == WAIT_OBJECT_0) {
            FindNextChangeNotification(g_liveWatch);
            g_liveScanUntil = now + 3000;
        }
        bool pending = false;
        for (auto& m : g_live) pending |= m.pending != 0;
        if ((LONG)(g_liveScanUntil - now) < 0 && !pending && !g_liveFirst) return;
    }
    g_liveFirst = false;
    for (auto& m : g_live) {
        ULONGLONG st = 0;
        if (!FileStamp(m.ini.c_str(), st) || st == m.stamp) {
            m.pending = 0;
            continue;
        }
        if (st != m.pending) {  // still being written: wait until it stops changing
            m.pending = st;
            m.pendingAt = now;
            continue;
        }
        if (now - m.pendingAt < 300) continue;
        m.stamp = st;
        m.pending = 0;
        DWORD code = 0;
        if (SafeReload(m.reload, &code)) Log("%s: settings changed, reloaded", m.stem.c_str());
        else {
            g_reloadFailed = true;
            Log("%s: ConvictionReload failed (exception %08lX); restart required", m.stem.c_str(), code);
            continue;
        }
        // A server mod's synced values as it now runs them (what a session lock must keep).
        AcquireSRWLockExclusive(&g_modLock);
        if (Mod* s = FindMod(m.stem)) {
            RefreshIni(*s);
            if (s->overlayFailAt) g_reloadFailed = true;
            else { s->lastReload = Effective(*s); s->reloaded = true; }
        }
        ReleaseSRWLockExclusive(&g_modLock);
    }
}

// scripts\.sync\Status.txt for SCC Mod Manager: whether settings apply live and which are locked.
std::string g_lastStatus;

// Game thread. Why the last session's gameplay traffic was held back (kept until the next session
// starts, so the manager can still show it after the game dropped the match).
std::string g_lastBlock;
std::string g_publishedCompat, g_loggedCompat;

// Game thread: hand a new verdict to the socket hooks, and log each one a session goes through.
void PublishCompatibility(bool host, bool session) {
    if (g_compatibility != g_publishedCompat) {
        g_publishedCompat = g_compatibility;
        AcquireSRWLockExclusive(&g_reasonLock);
        strncpy_s(g_blockReason, g_compatibility.c_str(), _TRUNCATE);
        ReleaseSRWLockExclusive(&g_reasonLock);
    }
    if (!session) {
        g_loggedCompat.clear();
    } else if (g_compatibility != g_loggedCompat) {
        g_loggedCompat = g_compatibility;
        Log("Co-op check (%s): %s", host ? "host" : "guest", g_compatibility.c_str());
    }
}

void WriteStatus(bool host, bool match, bool session) {
    PublishCompatibility(host, session);
    bool peerRestart = false;
    AcquireSRWLockShared(&g_peerLock);
    for (auto& p : g_peers) peerRestart |= host && !p.self && !p.host && p.restart;
    ReleaseSRWLockShared(&g_peerLock);
    // Locked: edits to shared settings don't apply now. A host before the first match is not locked:
    // its edits reach the guest first, then apply on both.
    bool locked = g_frozen && (!host || g_matchSeen);
    char b[288];
    snprintf(b, sizeof(b),
             "; Conviction.Sync status for SCC Mod Manager (rewritten while the game runs)\r\n"
             "Pid=%lu\r\nLive=%d\r\nSync=%d\r\nRole=%s\r\nMatch=%d\r\nLocked=%d\r\nPeerRestart=%d\r\n",
             GetCurrentProcessId(), g_cfg.live && g_liveReady ? 1 : 0, g_cfg.enabled ? 1 : 0,
             !session ? "solo" : host ? "host" : "guest", match ? 1 : 0, locked ? 1 : 0, peerRestart ? 1 : 0);
    std::string text = b, pinned;
    AcquireSRWLockShared(&g_modLock);
    for (auto& m : g_mods)
        if (m.overlayActive && g_hostPins.count(Lower(m.stem))) pinned += (pinned.empty() ? "" : ",") + m.stem;
    ReleaseSRWLockShared(&g_modLock);
    std::string restart;
    for (auto& r : g_restartNeeded) restart += (restart.empty() ? "" : ",") + r;
    text += "HostSettings=" + pinned + "\r\nRestart=" + restart + "\r\n";
    std::string restore;
    for (const auto& mod : g_restoreRestart) restore += (restore.empty() ? "" : ",") + mod;
    text += "RestoreRestart=" + restore + "\r\n";
    text += "CompatReady=" + std::to_string(InterlockedCompareExchange(&g_coopReady, 0, 0)) +
            "\r\nCompatibility=" + g_compatibility + "\r\n";
    text += std::string("Blocked=") + (InterlockedCompareExchange(&g_blockedSends, 0, 0) ? "1" : "0") +
            "\r\nLastBlock=" + g_lastBlock + "\r\n";
    if (text == g_lastStatus) return;
    if (WriteFileAtomic(std::string(g_syncDir) + "\\Status.txt", text)) g_lastStatus = text;
}

// ---------------------------------------------------------------------------------------------
// Engine tick (game thread)
// ---------------------------------------------------------------------------------------------
using TickFn = void(__fastcall*)(BYTE* eng, void*, float dt);
TickFn g_origTick = reinterpret_cast<TickFn>(FN_Tick);
bool g_wasHost = false;
bool g_tickSeen = false;
DWORD g_lastCheck = 0;
DWORD g_lastOffer = 0;
bool g_lateWarned = false;

// The session lock: taken when a networked session starts, with the values every mod runs right
// now (as of its last reload, not its file: a save still settling is not in effect yet). It holds
// until the session ends; map changes and checkpoint reloads inside the session keep it.
void UpdateLock(bool host, bool session, bool match) {
    if (session && !g_frozen) {
        AcquireSRWLockExclusive(&g_modLock);
        g_freezePins.clear();
        for (auto& m : g_mods) {
            RefreshIni(m);
            g_freezePins[Lower(m.stem)] = PinSet{Running(m), true};
        }
        g_frozen = true;
        g_matchSeen = false;
        g_agreedDigest = 0;
        g_lastBlock.clear();
        InterlockedExchange(&g_blockedSends, 0);
        for (auto& m : g_mods) {
            ComposePins(m);
            BuildOverlay(m);
        }
        ReleaseSRWLockExclusive(&g_modLock);
        Log("Co-op session: synced settings locked until it ends%s",
            host ? " (before the first match your edits apply once the guest has them)" : "");
    }
    if (g_frozen && match && !g_matchSeen) {
        g_matchSeen = true;
        Log("Match started: synced settings fixed until the session ends");
        // The game waited long enough for the confirmation: the hold didn't cost the match.
        if (LONG held = InterlockedExchange(&g_blockedSends, 0))
            Log("(%ld gameplay datagrams were held back until both PCs confirmed)", held);
        WarnRestart(host, true);
    }
    if (g_frozen && !session) {
        if (LONG held = InterlockedExchange(&g_blockedSends, 0)) {
            AcquireSRWLockShared(&g_reasonLock);
            g_lastBlock = g_heldReason;
            ReleaseSRWLockShared(&g_reasonLock);
            if (InterlockedCompareExchange(&g_coopReady, 0, 0))
                g_lastBlock += " (Confirmed later, too late for that match.)";
            Log("Co-op session ended with %ld gameplay datagrams held back. Reason: %s", held, g_lastBlock.c_str());
        }
        g_frozen = false;
        g_matchSeen = false;
        g_freezePins.clear();
        g_hostPins.clear();
        g_hostIp = 0;
        g_agreedDigest = 0;
        StoreDigest(g_appliedDigest, 0);
        StoreDigest(g_seenHostDigest, 0);
        InterlockedExchange(&g_coopReady, 0);
        InterlockedExchange(&g_peerChanged, 0);
        g_hostManifest.clear();
        g_setupProblem.clear();
        g_savedPins.clear();
        SaveRestartPins(g_savedPins);
        AcquireSRWLockExclusive(&g_peerLock);
        for (auto& peer : g_peers) {
            peer.inSession = false;
            peer.firstGame = peer.lastGame = peer.lastHello = 0;
            peer.ack = 0; peer.ready = false; peer.lastData = 0;
        }
        ReleaseSRWLockExclusive(&g_peerLock);
        g_restartNeeded.clear();
        g_restartFlag = false;
        g_lateWarned = false;
        AcquireSRWLockExclusive(&g_stageLock);
        g_staged.clear();
        g_stagedDigest = 0;
        ReleaseSRWLockExclusive(&g_stageLock);
        Log("Co-op session ended: back to your own settings");
        Recompose("session ended");
        g_restoreRestart.clear();
        AcquireSRWLockShared(&g_modLock);
        for (auto& mod : g_mods) {
            auto actual = Running(mod), own = Effective(mod);
            bool differs = false;
            for (const auto& item : own) {
                auto at = actual.find(item.first);
                if (RestartKey(mod, item.first) && (at == actual.end() || at->second.value != item.second.value)) differs = true;
            }
            if (differs) g_restoreRestart.push_back(mod.stem);
        }
        ReleaseSRWLockShared(&g_modLock);
    }
}

// Host: has every current game peer applied this offer? Old lobby peers expire
// without game traffic, even if their sync port still answers.
bool GuestsHave(Digest d, DWORD now) {
    bool ok = true;
    AcquireSRWLockShared(&g_peerLock);
    for (auto& p : g_peers)
        if (ActivePeer(p, now)) {
            ok &= !p.host && p.protocol == 2 && p.lobbySync && p.lastHello && now - p.lastHello < PEER_TIMEOUT &&
                  p.build == (scc::GameBuildStamp()) && p.image == (scc::GameBuildImage()) &&
                  !p.restart && p.ready && p.ack == d;
        }
    ReleaseSRWLockShared(&g_peerLock);
    return ok;  // a host alone can apply its own live edits
}

// Called on the game thread. The guest first acknowledges its running setup;
// the host then acknowledges that every participant runs the offered setup.
std::string CompatibilityProblem(bool host, bool session, DWORD now) {
    if (!g_cfg.enabled) return "Enable LIVE SETTINGS & CO-OP SYNC on both PCs and restart.";
    if (g_networkFailed) return "Cannot open the sync UDP port; check the port setting and restart.";
    if (!g_localProblems.empty()) return JoinProblems(g_localProblems);
    for (const auto& mod : g_mods)
        if (!mod.iniReadable || mod.ini.duplicateKeys || !mod.ini.server)
            return "Missing, invalid or duplicate INI entries: " + mod.stem + ". Reinstall it and restart.";
    if (g_reloadFailed) return "A mod failed to reload; restart the game.";
    if (LooseDigest() == "ERROR") return "Cannot read gameplay loose files; repair the loose-file pack and restart.";
    if (!session) return "Waiting for a co-op session.";
    if (g_peerChanged) return "The peer restarted or changed sync versions. Leave the session and reconnect.";
    if (!g_setupProblem.empty() && !host) return g_setupProblem;
    if (g_restartFlag && !host) return "Host settings need a game restart. Restart, then rejoin the host.";
    Digest wanted = host ? g_offerDigest : LoadDigest(g_appliedDigest);
    bool found = false;
    std::string problem;
    AcquireSRWLockShared(&g_peerLock);
    for (auto& peer : g_peers) {
        if (!ActivePeer(peer, now)) continue;
        found = true;
        if (!peer.lastHello || now - peer.lastHello >= PEER_TIMEOUT) {
            problem = "No co-op sync reply. Install/enable LIVE SETTINGS & CO-OP SYNC on both PCs and allow its UDP port.";
        } else if (peer.protocol != 2 || !peer.lobbySync) {
            problem = "Different sync protocol; update LIVE SETTINGS & CO-OP SYNC on both PCs.";
        } else if (peer.build != (scc::GameBuildStamp()) || peer.image != (scc::GameBuildImage())) {
            problem = "Different game build; use the same Conviction release on both PCs.";
        } else if (peer.host == host) {
            problem = "Waiting for the game to identify the host and guest.";
        } else if (peer.restart) {
            problem = "The guest must restart its game to apply the host's settings.";
        } else if (!wanted || peer.ack != wanted || !peer.ready) {
            problem = host ? "Waiting for the guest to apply your settings. Check its manager for missing mods or a restart."
                           : "Waiting for the host to confirm matching settings.";
        }
        if (!problem.empty()) break;
    }
    ReleaseSRWLockShared(&g_peerLock);
    if (!found) return "Waiting for the other player's co-op sync.";
    if (!problem.empty()) return problem;
    if (DigestOf(BuildBlob(false, true)) != wanted) return "Running mod settings differ; restart the game and rejoin.";
    return "";
}

void ApplyStagedHost(const std::string& blob, DWORD from, Digest digest) {
    StoreDigest(g_appliedDigest, 0);
    g_hostIp = from;
    g_hostManifest = blob;
    auto issues = CheckCompatibility(blob);
    bool manual = !g_cfg.useHost;
    AcquireSRWLockShared(&g_peerLock);
    for (const auto& peer : g_peers) if (peer.ip == from) manual |= peer.manual;
    ReleaseSRWLockShared(&g_peerLock);
    if (issues.empty()) {
        if (!manual) ApplyHostBlob(blob, from);
        if (g_restartFlag) issues.push_back("Host settings need a game restart. Restart, then rejoin the host.");
        if (g_reloadFailed) issues.push_back("A mod failed to reload; restart the game.");
        if (DigestOf(BuildBlob(false, true)) != digest)
            issues.push_back(manual ? "Automatic inheritance is off. Match gameplay mods/settings manually, then restart."
                                    : "Running settings still differ; restart the game before co-op.");
    }
    std::string problem = JoinProblems(issues);
    if (problem != g_setupProblem && !problem.empty()) Log("Co-op blocked: %s", problem.c_str());
    g_setupProblem = problem;
    StoreDigest(g_seenHostDigest, digest);
    if (issues.empty()) StoreDigest(g_appliedDigest, digest);
}

void GameThreadUpdate() {
    DWORD now = GetTickCount();
    if (now - g_lastCheck < 250) return;
    g_lastCheck = now;

    bool host = IsHost();
    // Networked becomes true inside LoadMap, while the game thread waits for
    // peer traffic. Negotiate on the native lobby flag before entering that wait.
    bool session = InSession();
    bool sim = SimRunning();
    bool match = sim && session && InterlockedCompareExchange(&g_coopReady, 0, 0);
    if (g_cfg.enabled) UpdateLock(host, session, match);  // before any live reload of this tick
    LiveUpdate(now);
    if (!g_cfg.enabled) {
        InterlockedExchange(&g_coopReady, 0);
        g_compatibility = CompatibilityProblem(host, session, now);
        WriteStatus(host, match, session);
        return;
    }

    // You host a session: your own settings apply; saved host settings are dropped from the next start.
    if (host && !g_wasHost) {
        if (!g_hostPins.empty() && !g_matchSeen) {
            g_hostPins.clear();
            StoreDigest(g_appliedDigest, 0);
            Recompose("you are hosting");
        }
        if (!g_savedPins.empty()) {
            Log("You are hosting: the saved settings of your last host are dropped (your own from the next "
                "start; restart-only ones may still be the old host's until then)");
            g_savedPins.clear();
            SaveRestartPins(g_savedPins);
        }
    }
    g_wasHost = host;

    // Host: the settings it offers, and moving to them once every guest has applied them.
    if (host && !g_matchSeen && now - g_lastOffer >= 1000) {
        g_lastOffer = now;
        std::string b = BuildBlob(g_cfg.share, !g_cfg.share);
        Digest d = DigestOf(b);
        AcquireSRWLockExclusive(&g_offerLock);
        bool changed = d != g_offerDigest;
        if (changed) {
            g_offer = b;
            g_offerDigest = d;
        }
        ReleaseSRWLockExclusive(&g_offerLock);
        if (changed) Log("Settings to share: %d bytes, digest %016llx", (int)b.size(), d);
    }
    if (host && g_frozen && !g_matchSeen) {
        std::string offer;
        Digest d;
        AcquireSRWLockShared(&g_offerLock);
        d = g_offerDigest;
        if (d && d != g_agreedDigest) offer = g_offer;
        ReleaseSRWLockShared(&g_offerLock);
        if (!offer.empty() && GuestsHave(d, now)) {
            for (auto& h : ParseBlob(offer)) g_freezePins[Lower(h.stem)] = PinSet{h.keys, true};
            g_agreedDigest = d;
            Recompose("your settings, now on every guest");
        }
    }

    // Guest: apply the host's settings in the session, before its first match.
    std::string blob;
    DWORD from = 0;
    Digest d = 0;
    AcquireSRWLockExclusive(&g_stageLock);
    if (g_stagedDigest && g_stagedDigest != LoadDigest(g_appliedDigest)) {
        if (host) {
            g_staged.clear();
            g_stagedDigest = 0;
        } else if (g_matchSeen) {
            InterlockedExchange(&g_peerChanged, 1);
            InterlockedExchange(&g_coopReady, 0);
            if (!g_lateWarned) {
                Log("Host settings changed during a match; leave the session before applying them");
                MessageBeep(MB_ICONWARNING);
                g_lateWarned = true;
            }
        } else if (g_frozen) {
            blob.swap(g_staged);
            from = g_stagedFrom;
            d = g_stagedDigest;
            g_stagedDigest = 0;
        }
    }
    ReleaseSRWLockExclusive(&g_stageLock);
    if (!blob.empty()) {
        ApplyStagedHost(blob, from, d);
    }
    // Once a match starts the negotiated settings stay locked. A lost sync
    // HELLO alone must not interrupt otherwise healthy gameplay.
    if (!g_matchSeen) {
        g_compatibility = CompatibilityProblem(host, session, now);
        InterlockedExchange(&g_coopReady, g_compatibility.empty() ? 1 : 0);
    }
    if (g_matchSeen && g_peerChanged) g_compatibility = "The peer restarted or changed sync versions. Leave the session and reconnect.";
    if (InterlockedCompareExchange(&g_coopReady, 0, 0)) g_compatibility = "Compatible; host settings confirmed.";
    WriteStatus(host, match, session);
}

void __fastcall Hook_Tick(BYTE* eng, void* edx, float dt) {
    if (!g_tickSeen) {
        g_tickSeen = true;
        Log("Engine tick running");
    }
    __try {
        GameThreadUpdate();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        static bool once = false;
        if (!once) Log("Exception %08lX in the tick update", GetExceptionCode());
        once = true;
    }
    g_origTick(eng, edx, dt);
}

// ---------------------------------------------------------------------------------------------
// Install
// ---------------------------------------------------------------------------------------------
bool CheckBytes(DWORD va, const char* hex) {
    hex = scc::SteamPattern(va, hex);
    auto p = reinterpret_cast<const BYTE*>(va);
    __try {
        for (const char* h = hex; *h;) {
            while (*h == ' ') ++h;
            if (!*h) break;
            char b[3] = {h[0], h[1], 0};
            if (*p++ != (BYTE)strtoul(b, nullptr, 16)) return false;
            h += 2;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void ScanMods() {
    char pat[MAX_PATH];
    snprintf(pat, sizeof(pat), "%s\\*.asi", g_dir);
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA(pat, &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        std::string name = fd.cFileName;
        if (name.size() < 5 || _stricmp(name.c_str() + name.size() - 4, ".asi") != 0) continue;
        std::string stem = name.substr(0, name.size() - 4);
        if (_stricmp(stem.c_str(), "Conviction.Sync") == 0) continue;
        Mod m;
        m.stem = stem;
        m.asiName = name;
        m.iniPath = std::string(g_dir) + "\\" + stem + ".ini";
        RefreshIni(m);
        int known = KnownServer(stem);
        if (known == 0) continue;
        if (known == 1 && (!m.ini.server || m.ini.entries.empty())) {
            g_localProblems.push_back("Missing or invalid INI: " + stem + ". Reinstall the mod and restart.");
        }
        if (known != 1 && !m.ini.server) continue;
        if (known != 1 && std::none_of(m.ini.entries.begin(), m.ini.entries.end(), [](const Entry& entry) { return entry.synced; })) continue;
        m.iniLower = FullLower(m.iniPath.c_str());
        m.overlay = std::string(g_syncDir) + "\\" + stem + ".ini";
        std::string bytes;
        BYTE h[32] = {};
        if (!ReadFile((std::string(g_dir) + "\\" + name).c_str(), bytes) || !Sha256(bytes.data(), bytes.size(), h))
            g_localProblems.push_back("Unreadable mod: " + stem + ". Reinstall it and restart.");
        m.asiHash = Hex(h, 32);
        g_mods.push_back(m);
    } while (FindNextFileA(f, &fd));
    FindClose(f);
}

// The synced values each mod starts with: its pins (saved host values) over its file, or just the
// file for a mod that was loaded before this plugin.
void RecordStart() {
    for (auto& m : g_mods) {
        bool pinned = m.pinned;
        if (GetModuleHandleA(m.asiName.c_str())) m.pinned = false;
        m.start = Effective(m);
        m.pinned = pinned;
    }
}

// After all plugins have loaded: which mods can reload, and which were loaded before us.
DWORD WINAPI LateInit(LPVOID) {
    Sleep(3000);
    std::string reload, restart;
    AcquireSRWLockExclusive(&g_modLock);
    for (auto& m : g_mods) {
        HMODULE h = GetModuleHandleA(m.asiName.c_str());
        if (!h && ActiveSettings(m, Running(m)))
            g_localProblems.push_back("Mod failed to load: " + m.stem + ". Reinstall it and restart.");
        m.hasReload = h && GetProcAddress(h, "ConvictionReload");
        (m.hasReload ? reload : restart) += (m.hasReload ? (reload.empty() ? "" : ", ") : (restart.empty() ? "" : ", ")) + m.stem;
    }
    ReleaseSRWLockExclusive(&g_modLock);
    Log("Mods that reload live: %s", reload.empty() ? "(none)" : reload.c_str());
    Log("Mods that need a restart for any change: %s", restart.empty() ? "(none)" : restart.c_str());
    ScanLive();
    return 0;
}

bool Install() {
    if (GetModuleHandleA(nullptr) != reinterpret_cast<HMODULE>(0x400000)) {
        Log("Unexpected image base; disabled");
        return false;
    }
    if (scc::GameBuild() == scc::BUILD_UNKNOWN) {
        Log("Not available on this Conviction_game.exe build (%s); disabled", scc::BuildName(scc::GameBuild()));
        return false;
    }
    for (const Sig& s : kSigs)
        if (!CheckBytes(s.va, s.hex)) {
            Log("Signature mismatch at %08lX (%s)", s.va, s.what);
            return false;
        }
    if (g_cfg.enabled) {
        g_sessionFlag = sync_session::FromImage(reinterpret_cast<BYTE*>(GetModuleHandleA(nullptr)), VA_IsHost);
        if (!g_sessionFlag) {
            Log("Native co-op session writers unavailable; no settings sync");
            return false;
        }
        Log("Native co-op session flag: %08lX", g_sessionFlag);
    }
    const DWORD* vt = reinterpret_cast<const DWORD*>(VT_GameEngine);
    DWORD tick = vt[SLOT_Tick / 4];
    if (tick != FN_Tick) {
        if (tick >= 0x400000 && tick < 0x1600000) {
            Log("UGameEngine::Tick slot holds %08lX, expected %08lX", tick, FN_Tick);
            return false;
        }
        Log("UGameEngine::Tick already wrapped by another plugin (%08lX): chaining", tick);
    }
    g_origTick = reinterpret_cast<TickFn>(tick);

    bool ok = InstallProfileHooks();
    if (!ok) {
        Log("Can't redirect the mods' INI reads: no settings sync");
        return false;
    }
    if (g_cfg.enabled) {
        void* real = nullptr;
        ok = PatchIat(IAT_sendto, reinterpret_cast<void*>(&Hook_sendto), &real);
        g_realSendTo = reinterpret_cast<SendToFn>(real);
        ok = ok && PatchIat(IAT_WSASendTo, reinterpret_cast<void*>(&Hook_WSASendTo), &real);
        g_realWSASendTo = reinterpret_cast<WSASendToFn>(real);
        if (!ok || !g_realSendTo || !g_realWSASendTo) {
            Log("Can't watch the game's network traffic: no settings sync");
            return false;
        }
    }
    auto p = reinterpret_cast<DWORD*>(VT_GameEngine + SLOT_Tick);
    DWORD old;
    if (!VirtualProtect(p, 4, PAGE_READWRITE, &old)) return false;
    *p = reinterpret_cast<DWORD>(&Hook_Tick);
    VirtualProtect(p, 4, old, &old);
    return true;
}

}  // namespace

#ifndef SYNC_TEST
extern "C" __declspec(dllexport) int __cdecl ConvictionSyncProtocol2() { return 2; }
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(module);

    char exe[MAX_PATH];
    GetModuleFileNameA(nullptr, exe, MAX_PATH);
    const char* name = strrchr(exe, '\\');
    name = name ? name + 1 : exe;
    if (_stricmp(name, "Conviction_game.exe") != 0) return TRUE;

    InitializeCriticalSection(&g_logLock);
    GetModuleFileNameA(module, g_dir, MAX_PATH);
    if (char* slash = strrchr(g_dir, '\\')) *slash = '\0';
    ReadConfig();
    if (g_cfg.log) {
        char path[MAX_PATH];
        snprintf(path, sizeof(path), "%s\\.log", g_dir);
        CreateDirectoryA(path, nullptr);
        snprintf(path, sizeof(path), "%s\\.log\\Conviction.Sync.log", g_dir);
        g_log = _fsopen(path, "w", _SH_DENYWR);
    }
    Log("Conviction.Sync 3 loaded: Enabled=%d UseHostSettings=%d ShareSettings=%d KeepForRestart=%d Port=%d Live=%d",
        g_cfg.enabled, g_cfg.useHost, g_cfg.share, g_cfg.keep, g_cfg.port, g_cfg.live);
    Log("Game build: %s", scc::BuildName(scc::GameBuild()));
    if (!g_cfg.enabled && !g_cfg.live) return TRUE;
    if (g_cfg.live) RecordBootStamps();

    snprintf(g_syncDir, sizeof(g_syncDir), "%s\\.sync", g_dir);
    CreateDirectoryA(g_syncDir, nullptr);
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    g_nonce = c.LowPart ^ GetCurrentProcessId() ^ GetTickCount();

    if (g_cfg.enabled) ScanMods();
    std::string list;
    for (auto& m : g_mods) {
        list += (list.empty() ? "" : ", ") + m.stem;
        if (GetModuleHandleA(m.asiName.c_str()))
            Log("%s was loaded before Conviction.Sync: saved host values can't reach it until a restart",
                m.stem.c_str());
    }
    if (g_cfg.enabled) Log("Server mods: %s", list.empty() ? "(none)" : list.c_str());

    if (!Install()) {
        Log("Unsupported setup; nothing was changed");
        return TRUE;
    }
    if (g_cfg.enabled && g_cfg.useHost) {
        LoadSavedPins();
        AcquireSRWLockExclusive(&g_modLock);
        for (auto& m : g_mods) {
            ComposePins(m);
            BuildOverlay(m);
        }
        ReleaseSRWLockExclusive(&g_modLock);
    } else if (g_cfg.enabled) {
        DeleteFileA((std::string(g_syncDir) + "\\HostSettings.txt").c_str());
    }
    AcquireSRWLockExclusive(&g_modLock);
    RecordStart();
    ReleaseSRWLockExclusive(&g_modLock);
    Log("Hooks installed");
    if (g_cfg.enabled) CloseHandle(CreateThread(nullptr, 0, NetThread, nullptr, 0, nullptr));
    CloseHandle(CreateThread(nullptr, 0, LateInit, nullptr, 0, nullptr));
    return TRUE;
}
#endif  // SYNC_TEST
