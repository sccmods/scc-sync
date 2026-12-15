// Offline test of Conviction.Sync's settings logic (no game, no network):
// host and guest folders with copies of the installed mod INIs; the guest applies the host's blob,
// then GetPrivateProfile*A on the guest's real INI paths must return the host's synced values and the
// guest's own local values, and both sides must produce the same settings digest.
#define SYNC_TEST
#include "../src/ConvictionSync.cpp"

static int g_fail = 0;
#define CHECK(c, ...)                         \
    do {                                      \
        if (!(c)) {                           \
            printf("FAIL: " __VA_ARGS__);     \
            printf("\n");                     \
            ++g_fail;                         \
        }                                     \
    } while (0)

static void Context(const char* dir) {
    g_mods.clear();
    g_hostPins.clear();
    g_savedPins.clear();
    g_freezePins.clear();
    g_frozen = false;
    g_matchSeen = false;
    g_restartNeeded.clear();
    g_localProblems.clear();
    g_setupProblem.clear();
    g_reloadFailed = false;
    InterlockedExchange(&g_peerChanged, 0);
    g_restartFlag = false;
    g_peers.clear();
    StoreDigest(g_appliedDigest, 0);
    StoreDigest(g_seenHostDigest, 0);
    InterlockedExchange(&g_coopReady, 0);
    strcpy_s(g_dir, dir);
    snprintf(g_syncDir, sizeof(g_syncDir), "%s\\.sync", dir);
    CreateDirectoryA(g_syncDir, nullptr);
    ScanMods();
    RecordStart();
}

// ConvictionSyncTest: a server mod with every kind of key the cases below need.
static const char kTestIni[] =
    ";@mod title=\"SYNC TEST\" tip=\"Test mod.\" server\r\n"
    "[Keys]\r\n"
    ";@ label=\"WHISTLE KEY\" key tip=\"t\"\r\nWhistle=F1\r\n"
    ";@ label=\"HOLD WITH\" choice=\"None=NONE|Ctrl=CTRL|Alt=ALT\" local tip=\"t\"\r\nModifier=None\r\n"
    "\r\n[Whistle]\r\n"
    ";@ label=\"LOUDNESS\" field range=\"10..1000\" tip=\"t\"\r\nLoudness=100\r\n"
    ";@ label=\"COOLDOWN\" field range=\"0..60000\" tip=\"t\"\r\nCooldownMs=2000\r\n"
    ";@ label=\"SOUND\" switch local tip=\"t\"\r\nSound=1\r\n"
    ";@ label=\"SOLO\" switch solo tip=\"t\"\r\nSolo=0\r\n"
    "\r\n[Senses]\r\n"
    ";@ label=\"SIGHT\" field range=\"-1..500\" restart tip=\"t\"\r\nVisionRange=115\r\n"
    "\r\n[Squad]\r\n"
    ";@ label=\"SQUAD\" switch tip=\"t\"\r\nEnable=1\r\n"
    "\r\n[FOV]\r\n"
    ";@ label=\"FOV\" field local tip=\"t\"\r\nBaseFOV = -1\r\n";

static void WriteTestMod(const char* dir) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\ConvictionSyncTest.ini", dir);
    WriteFileAtomic(path, kTestIni);
    snprintf(path, sizeof(path), "%s\\ConvictionSyncTest.asi", dir);
    WriteFileAtomic(path, "not a plugin");
}

static std::string Get(const char* dir, const char* mod, const char* sec, const char* key) {
    char path[MAX_PATH], buf[512];
    snprintf(path, sizeof(path), "%s\\%s.ini", dir, mod);
    GetPrivateProfileStringA(sec, key, "<missing>", buf, sizeof(buf), path);
    return buf;
}

static void SetLine(const char* dir, const char* mod, const char* from, const char* to) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\%s.ini", dir, mod);
    std::string t;
    ReadFile(path, t);
    size_t p = t.find(from);
    CHECK(p != std::string::npos, "%s: '%s' not found", mod, from);
    if (p != std::string::npos) t.replace(p, strlen(from), to);
    CHECK(WriteFileAtomic(path, t), "%s: edit fixture", mod);
    // Same-size edits can share the runner's clock tick. Make every fixture edit
    // have a distinct stamp so cache invalidation never depends on elapsed time.
    static ULONGLONG nextStamp = 133444736000000000ULL;
    nextStamp += 10000000ULL;
    FILETIME modified = {static_cast<DWORD>(nextStamp), static_cast<DWORD>(nextStamp >> 32)};
    HANDLE file = CreateFileA(path, FILE_WRITE_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(file != INVALID_HANDLE_VALUE, "%s: open fixture timestamp", mod);
    if (file != INVALID_HANDLE_VALUE) {
        CHECK(SetFileTime(file, nullptr, nullptr, &modified), "%s: set fixture timestamp", mod);
        CloseHandle(file);
    }
}

static int __cdecl FailedReload() { return 0; }
static int __cdecl GoodReload() { return 1; }

static void SessionTests(const char* dir) {
    BYTE code[160] = {};
    const BYTE create[] = {0xC6,0x05,0,0,0,0,0,0x89,0x1D,0,0,0,0,0x88,0x1D,0,0,0,0,0xE8,0,0,0,0,0x57,0xE8};
    const BYTE join[] = {0x55,0x8B,0xEC,0x8A,0x4D,0x08,0x33,0xC0,0x40,0x83,0xEC,0x14,0x50,0xA3,0,0,0,0,0x88,0x0D,0,0,0,0};
    memcpy(code, create, sizeof(create));
    memcpy(code + 64, join, sizeof(join));
    auto put = [&](int at, DWORD value) { memcpy(code + at, &value, 4); };
    const DWORD host = 0x142EBE6, flag = 0x142EC18;
    put(2, host - 1); put(9, flag); put(15, host); put(78, flag); put(84, host - 1);
    auto find = [&] { return sync_session::FindFlag(code, sizeof(code), host, 0x400000, 0x1122000); };
    CHECK(find() == flag, "native create and join agree on the lobby flag");
    put(78, flag + 4);
    CHECK(!find(), "disagreeing native writers are refused");
    put(78, flag);
    memcpy(code + 112, code, sizeof(create));
    CHECK(!find(), "ambiguous native session writer is refused");
    memset(code + 112, 0, sizeof(create));
    put(9, 0x2000000); put(78, 0x2000000);
    CHECK(!find(), "native session flag outside the game image is refused");

    Context(dir);
    DWORD nativeSession = 1;
    DWORD oldFlag = g_sessionFlag;
    g_sessionFlag = reinterpret_cast<DWORD>(&nativeSession);
    g_lastCheck = 0;
    GameThreadUpdate();
    CHECK(InSession() && g_frozen, "settings lock starts in the joined lobby before a networked level");
    std::string status;
    ReadFile((std::string(g_syncDir) + "\\Status.txt").c_str(), status);
    CHECK(status.find("Role=guest") != std::string::npos && status.find("Locked=1") != std::string::npos,
          "manager sees the guest and settings lock in the lobby");
    const auto manifest = BuildBlob(false, true);
    const auto digest = DigestOf(manifest);
    ApplyStagedHost(manifest, 0x0200000A, digest);
    Peer peer; peer.ip = 0x0200000A; peer.host = peer.ready = peer.inSession = peer.lobbySync = true;
    peer.lastGame = peer.lastHello = GetTickCount(); peer.protocol = 2; peer.ack = digest;
    Hdr hello = MakeHdr(1, true, digest);
    peer.build = hello.build; peer.image = hello.image;
    g_peers = {peer};
    g_lastCheck = 0;
    GameThreadUpdate();
    sockaddr_in to{}; to.sin_family = AF_INET; to.sin_addr.s_addr = peer.ip;
    to.sin_port = htons((u_short)g_cfg.gamePorts.front());
    CHECK(g_coopReady && AllowGameTrafficForSession(reinterpret_cast<sockaddr*>(&to), sizeof(to), true),
          "lobby negotiation opens the barrier before the game's blocking level load");
    g_peers.front().lastGame = GetTickCount() - PEER_TIMEOUT - 1;
    g_peers.front().nonce = hello.nonce + 1;
    const DWORD priorHello = g_peers.front().lastHello;
    OnPacket(reinterpret_cast<const char*>(&hello), sizeof(hello), peer.ip);
    CHECK(g_peers.front().lastHello == priorHello && !g_peerChanged && g_coopReady,
          "a restarted peer in another lobby cannot invalidate our session");
    NoteBlocked(reinterpret_cast<sockaddr*>(&to));
    NoteBlocked(reinterpret_cast<sockaddr*>(&to));
    CHECK(g_blockedSends == 2, "held-back gameplay datagrams are counted");
    UpdateLock(false, true, true);
    CHECK(g_matchSeen && !g_blockedSends, "a match that runs after a short hold is not a lost match");
    strcpy_s(g_blockReason, "Test verdict.");
    NoteBlocked(reinterpret_cast<sockaddr*>(&to));
    strcpy_s(g_blockReason, "Later verdict.");
    nativeSession = 0;
    g_lastCheck = 0;
    GameThreadUpdate();
    CHECK(!InSession() && !g_frozen && !g_coopReady, "leaving clears the settings lock and readiness");
    ReadFile((std::string(g_syncDir) + "\\Status.txt").c_str(), status);
    CHECK(!g_blockedSends && g_lastBlock.rfind("Test verdict.", 0) == 0 &&
              status.find("Blocked=0\r\nLastBlock=" + g_lastBlock + "\r\n") != std::string::npos,
          "after the session the manager still sees why its gameplay traffic was held back");
    g_lastCheck = 0;
    nativeSession = 1;
    GameThreadUpdate();
    CHECK(g_lastBlock.empty(), "a new session forgets the last one's block");
    nativeSession = 0;
    g_lastCheck = 0;
    GameThreadUpdate();
    OnPacket(reinterpret_cast<const char*>(&hello), sizeof(hello), peer.ip);
    CHECK(!g_peers.front().lastHello, "late sync packets after leaving do not revive the old session");
    g_sessionFlag = oldFlag;
    Context(dir);
}

static void CompatibilityTests(const char* hostDir, const char* guestDir) {
    Context(hostDir);
    const auto manifest = BuildBlob(false, true);
    CHECK(ValidManifest(manifest), "full SHA-256 manifest valid");
    CHECK(CheckCompatibility(manifest).empty(), "identical mod inventory/settings compatible");
    const auto list = ParseBlob(manifest);
    CHECK(!list.empty(), "compatibility fixture has active gameplay mods");
    if (list.empty()) return;
    const std::string tag = "M\t" + list.front().stem + "\t";
    auto tampered = manifest;
    size_t hashAt = tampered.find(tag) + tag.size();
    tampered[hashAt] = tampered[hashAt] == '0' ? '1' : '0';
    CHECK(JoinProblems(CheckCompatibility(tampered)).find("Different mod version") != std::string::npos,
          "different ASI rejected");
    auto saved = g_mods;
    g_mods.erase(std::remove_if(g_mods.begin(), g_mods.end(), [&](const Mod& m) { return m.stem == list.front().stem; }), g_mods.end());
    CHECK(JoinProblems(CheckCompatibility(manifest)).find("Missing mod") != std::string::npos, "missing mod rejected");
    ApplyStagedHost(manifest, 1, DigestOf(manifest));
    CHECK(!LoadDigest(g_appliedDigest), "partial inventory never acknowledged");
    g_mods = saved; g_setupProblem.clear();
    auto less = manifest;
    size_t begin = less.find(tag), end = less.find("M\t", begin + tag.size());
    less.erase(begin, end == std::string::npos ? end : end - begin);
    CHECK(JoinProblems(CheckCompatibility(less)).find("Extra gameplay mod") != std::string::npos, "extra active mod rejected");
    CHECK(!ValidManifest(manifest + "M\t../outside\t" + std::string(64, 'a') + "\n"), "path injection rejected");
    size_t key = manifest.find("K\t"), newline = manifest.find('\n', key);
    auto duplicate = manifest;
    duplicate.insert(newline + 1, manifest.substr(key, newline - key + 1));
    CHECK(!ValidManifest(duplicate), "duplicate settings rejected");
    CHECK(!ValidManifest("L\t-\nM\tTest\tshort-hash\n"), "truncated hashes rejected");
    CHECK(!ValidManifest("L\t-\nK\tA\tB\tbad\rvalue\n"), "control characters rejected");
    CHECK(JoinProblems(CheckCompatibility("L\t" + std::string(64, '0') + manifest.substr(manifest.find('\n')))).find("loose files differ") != std::string::npos,
          "gameplay loose-file mismatch rejected");
    DWORD code = 0;
    CHECK(!SafeReload(FailedReload, &code) && SafeReload(GoodReload, &code), "reload return value respected");
    const DWORD now = GetTickCount();
    Peer peer; peer.ip = 0x0200000A; peer.lastGame = peer.lastHello = now; peer.inSession = true;
    peer.protocol = 2; peer.ready = peer.lobbySync = true; peer.host = false;
    Hdr header = MakeHdr(1, false, DigestOf(manifest));
    peer.build = header.build; peer.image = header.image; peer.ack = header.digest;
    g_offerDigest = header.digest; g_peers = {peer};
    CHECK(CompatibilityProblem(true, true, now).empty(), "host ready only for matching guest");
    CHECK(GuestsHave(header.digest, now), "present matching guest acknowledges the offer");
    Peer old = peer; old.ip += 1;
    old.lastGame = old.lastHello = now - PEER_TIMEOUT - 1;
    old.ready = false;
    g_peers.push_back(old);
    CHECK(CompatibilityProblem(true, true, now).empty() && GuestsHave(header.digest, now),
          "an expired guest does not block its replacement");
    old.lastHello = now;
    g_peers = {old};
    CHECK(!ActivePeer(old, now) && GuestsHave(header.digest, now),
          "a fresh HELLO from an old lobby cannot keep its departed guest active");
    CHECK(GuestsHave(header.digest, now), "host alone can apply its own live edits after the guest expires");
    g_peers = {peer};
    g_peers[0].lobbySync = false;
    CHECK(CompatibilityProblem(true, true, now).find("update") != std::string::npos && !GuestsHave(header.digest, now),
          "older peers get an update message instead of an endless lobby wait");
    g_peers[0].lobbySync = true;
    g_peers[0].restart = true;
    CHECK(CompatibilityProblem(true, true, now).find("restart") != std::string::npos, "guest restart blocks readiness");
    g_peers[0].restart = false; g_peers[0].ack ^= 1;
    CHECK(!CompatibilityProblem(true, true, now).empty(), "wrong acknowledgement blocks readiness");
    g_peers[0].ack = header.digest; g_peers[0].protocol = 1;
    CHECK(CompatibilityProblem(true, true, now).find("protocol") != std::string::npos, "old sync rejected");
    g_peers[0].protocol = 2; g_peers[0].build ^= 1;
    CHECK(CompatibilityProblem(true, true, now).find("game build") != std::string::npos, "different game build rejected");
    g_peers[0].lastHello = 0;
    CHECK(CompatibilityProblem(true, true, now).find("No co-op sync reply") != std::string::npos, "missing Sync / blocked UDP diagnosed");
    sockaddr_in address{}; address.sin_family = AF_INET; address.sin_port = htons((u_short)g_cfg.gamePorts.front()); address.sin_addr.s_addr = peer.ip;
    auto to = reinterpret_cast<sockaddr*>(&address);
    CHECK(AllowGameTrafficForSession(to, sizeof(address), false), "discovery remains available");
    CHECK(!AllowGameTrafficForSession(to, sizeof(address), true), "unverified gameplay blocked");
    InterlockedExchange(&g_coopReady, 1);
    CHECK(AllowGameTrafficForSession(to, sizeof(address), true), "verified gameplay allowed");
    InterlockedExchange(&g_coopReady, 0);
    g_cfg.enabled = false;
    g_cfg.live = true;
    CHECK(AllowGameTrafficForSession(to, sizeof(address), true), "live-only mode does not require a co-op acknowledgement");
    g_cfg.live = false;
    CHECK(AllowGameTrafficForSession(to, sizeof(address), true), "disabled sync leaves networked gameplay available");
    g_cfg.enabled = g_cfg.live = true;
    CHECK(!AllowGameTrafficForSession(to, sizeof(address), true), "enabled sync still blocks unverified gameplay");
    address.sin_port = htons(9113);
    CHECK(AllowGameTrafficForSession(to, sizeof(address), true), "sync/control traffic remains available");
    Context(guestDir);
    g_cfg.useHost = false;
    const auto own = BuildBlob(false, true);
    ApplyStagedHost(own, peer.ip, DigestOf(own));
    CHECK(LoadDigest(g_appliedDigest) == DigestOf(own), "manual mode acknowledges already matching settings");
    g_cfg.useHost = true;
    SetLine(guestDir, "ConvictionSyncTest", "Loudness=100", "Loudness=54");
    Context(guestDir);
    for (auto& mod : g_mods) mod.hasReload = true;
    ApplyStagedHost(manifest, peer.ip, DigestOf(manifest));
    CHECK(LoadDigest(g_appliedDigest) == DigestOf(manifest), "live host settings acknowledged only after application");
    CHECK(DigestOf(BuildBlob(false, true)) == DigestOf(manifest), "actual running setup matches acknowledged digest");
    SetLine(guestDir, "ConvictionSyncTest", "Loudness=54", "Loudness=100");
    SetLine(guestDir, "ConvictionSyncTest", "VisionRange=115", "VisionRange=40");
    Context(guestDir);
    for (auto& mod : g_mods) mod.hasReload = true;
    ApplyStagedHost(manifest, peer.ip, DigestOf(manifest));
    CHECK(g_restartFlag && !LoadDigest(g_appliedDigest), "restart-only mismatch never acknowledged as running");
    SetLine(guestDir, "ConvictionSyncTest", "VisionRange=40", "VisionRange=115");
    Context(hostDir);
}

int main(int argc, char** argv) {
    if (argc < 3) {
        printf("usage: sync_test <host dir> <guest dir>\n");
        return 2;
    }
    const char* hostDir = argv[1];
    const char* guestDir = argv[2];
    InitializeCriticalSection(&g_logLock);
    g_log = stdout;
    WriteTestMod(hostDir);
    WriteTestMod(guestDir);
    SessionTests(guestDir);
    CompatibilityTests(hostDir, guestDir);

    // Guest's own changes: synced keys differ, local keys differ, one synced key deleted.
    SetLine(guestDir, "ConvictionSyncTest", "Loudness=100", "Loudness=55");
    SetLine(guestDir, "ConvictionSyncTest", "Modifier=None", "Modifier=Ctrl");
    SetLine(guestDir, "ConvictionSyncTest", "BaseFOV = -1", "BaseFOV = 70");
    SetLine(guestDir, "ConvictionSyncTest", "VisionRange=115", "VisionRange=40");
    SetLine(guestDir, "ConvictionSyncTest", "Enable=1", "Enable=0");
    SetLine(guestDir, "ConvictionSyncTest", "Solo=0", "Solo=1");
    // A range on the guest's side: the host's value must be clamped into it.
    SetLine(guestDir, "ConvictionSyncTest", "range=\"10..1000\"", "range=\"10..90\"");

    Context(hostDir);
    printf("host: %d server mods\n", (int)g_mods.size());
    CHECK(g_mods.size() >= 20, "expected 20+ server mods");
    std::string hostBlob = BuildBlob(true);
    Digest hostD = DigestOf(hostBlob);

    Context(guestDir);
    std::string guestBefore = BuildBlob(false);
    CHECK(DigestOf(guestBefore) != hostD, "guest should differ before applying");

    const BYTE frame[] = {0x55, 0x89, 0xe5, 0x57, 0x56, 0x53, 0x83};
    const BYTE teb[] = {0x55, 0x64, 0xa1, 0x18, 0, 0, 0};
    BYTE unknown[] = {0x55, 0x89, 0xe5, 0x57, 0x90, 0, 0};
    CHECK(WineEntrySize(frame) == 5 && WineEntrySize(teb) == 7, "Wine profile entry lengths");
    CHECK(!WineEntrySize(unknown), "unknown prologue refused");
    unknown[0] = 0xe9;
    CHECK(!WineEntrySize(unknown), "existing redirect refused");
    if (!InstallProfileHooks()) {
        printf("FAIL: profile hooks\n");
        return 1;
    }
    for (auto& m : g_mods) m.hasReload = true;  // pretend every mod reloads

    ApplyHostBlob(hostBlob, 0x0100007F);
    // VisionRange is restart-only: the guest started with 40, so it must be reported.
    CHECK(std::find(g_restartNeeded.begin(), g_restartNeeded.end(), "ConvictionSyncTest") != g_restartNeeded.end(),
          "restart-only mismatch reported");
    CHECK(g_restartFlag, "restart flag for the host");

    std::string hostLoud = Get(hostDir, "ConvictionSyncTest", "Whistle", "Loudness");
    if (atoi(hostLoud.c_str()) > 90) hostLoud = "90";  // the guest's range="10..90"
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == hostLoud, "Whistle Loudness should be host's %s",
          hostLoud.c_str());
    CHECK(Get(guestDir, "ConvictionSyncTest", "Keys", "Modifier") == "Ctrl", "Whistle Modifier should stay guest's Ctrl");
    CHECK(Get(guestDir, "ConvictionSyncTest", "FOV", "BaseFOV") == "70", "BaseFOV (local) should stay 70, got %s",
          Get(guestDir, "ConvictionSyncTest", "FOV", "BaseFOV").c_str());
    CHECK(Get(guestDir, "ConvictionSyncTest", "Senses", "VisionRange") == "115", "VisionRange should be host's");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Squad", "Enable") == "1", "Squad Enable should be host's");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Solo") == "1", "solo key stays the guest's own");
    {
        char path[MAX_PATH], buf[64];
        snprintf(path, sizeof(path), "%s\\ConvictionSyncTest.ini", guestDir);
        UINT v = GetPrivateProfileIntA("Whistle", "Loudness", -7, path);
        CHECK((int)v == atoi(hostLoud.c_str()), "GetPrivateProfileIntA Loudness = %u", v);
        char section[512];
        GetPrivateProfileSectionA("Whistle", section, sizeof(section), path);
        bool found = false;
        for (const char* key = section; *key; key += strlen(key) + 1)
            if (std::string(key) == "Loudness=" + hostLoud) found = true;
        CHECK(found, "GetPrivateProfileSectionA reads the host overlay");
        DWORD n = GetPrivateProfileSectionNamesA(buf, sizeof(buf), path);
        CHECK(n > 0, "section names");
    }
    // Same synced settings on both sides now (except the clamped Loudness).
    std::string guestAfter = BuildBlob(false);
    {
        std::string h = hostBlob;
        size_t at = h.find("\tLoudness\t");
        if (at != std::string::npos) h.replace(at, h.find('\n', at) - at, "\tLoudness\t" + hostLoud);
        hostD = DigestOf(h);
        hostBlob.swap(h);
    }
    CHECK(DigestOf(guestAfter) == hostD, "guest blob should equal host blob after applying");
    if (DigestOf(guestAfter) != hostD) {
        // Show the first difference.
        size_t i = 0;
        while (i < hostBlob.size() && i < guestAfter.size() && hostBlob[i] == guestAfter[i]) ++i;
        size_t s = hostBlob.rfind('\n', i);
        s = s == std::string::npos ? 0 : s + 1;
        printf("host : %s\n", hostBlob.substr(s, 120).c_str());
        printf("guest: %s\n", guestAfter.substr(s, 120).c_str());
    }

    // Guest edits a local key while pinned: visible right away; synced pin holds.
    SetLine(guestDir, "ConvictionSyncTest", "Modifier=Ctrl", "Modifier=Alt");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Keys", "Modifier") == "Alt", "local edit while pinned");
    SetLine(guestDir, "ConvictionSyncTest", "Loudness=55", "Loudness=56");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == hostLoud, "synced edit while pinned stays host's");

    // Freeze: snapshot, then a host-side style edit doesn't show until unfrozen.
    AcquireSRWLockExclusive(&g_modLock);
    g_freezePins.clear();
    for (auto& m : g_mods) {
        RefreshIni(m);
        g_freezePins[Lower(m.stem)] = PinSet{Effective(m), true};
    }
    g_frozen = true;
    for (auto& m : g_mods) {
        ComposePins(m);
        BuildOverlay(m);
    }
    ReleaseSRWLockExclusive(&g_modLock);
    g_hostPins.clear();  // e.g. a new host blob would change pins; frozen view must not move
    Recompose("test");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == hostLoud, "frozen value holds");
    g_frozen = false;
    g_freezePins.clear();
    Recompose("unfreeze");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == "56", "own value back after leaving: got %s",
          Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness").c_str());
    CHECK(Get(guestDir, "ConvictionSyncTest", "FOV", "BaseFOV") == "70", "local untouched");

    // Saved restart-only values round-trip.
    for (auto& m : g_mods) m.hasReload = false;
    g_hostPins.clear();
    ApplyHostBlob(hostBlob, 0x0100007F);
    g_hostPins.clear();
    g_savedPins.clear();
    LoadSavedPins();
    CHECK(!g_savedPins.empty(), "saved pins loaded");
    Recompose("saved");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == hostLoud, "saved restart-only value used");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Keys", "Modifier") == "Alt", "saved pins don't touch local keys");

    // A hostile host: local keys, unknown keys, bad switch values, injected lines.
    for (auto& m : g_mods) m.hasReload = true;
    g_hostPins.clear();
    g_savedPins.clear();
    Recompose("clean");
    std::string evil = BuildBlob(false);
    auto setVal = [&](const char* sec, const char* key, const char* val) {
        std::string tag = std::string("K\t") + sec + "\t" + key + "\t";
        size_t at = evil.find(tag, evil.find("M\tConvictionSyncTest\t"));
        CHECK(at != std::string::npos, "blob has %s", key);
        if (at != std::string::npos) evil.replace(at + tag.size(), evil.find('\n', at) - at - tag.size(), val);
    };
    setVal("Squad", "Enable", "7");                  // switch: only 0/1
    setVal("Whistle", "CooldownMs", "1\rSound=0");   // control characters
    size_t mAt = evil.find("M\tConvictionSyncTest\t");
    size_t mEnd = evil.find('\n', mAt) + 1;
    evil.insert(mEnd, "K\tWhistle\tSound\t0\nK\tKeys\tWhistle\tF1\nK\tWhistle\tNotAKey\t1\nK\tEvil]\tX\t1\n");
    std::string ownCool = Get(guestDir, "ConvictionSyncTest", "Whistle", "CooldownMs");
    std::string ownSquad = Get(guestDir, "ConvictionSyncTest", "Squad", "Enable");
    std::string ownKey = Get(guestDir, "ConvictionSyncTest", "Keys", "Whistle");
    ApplyHostBlob(evil, 0x0100007F);
    CHECK(Get(guestDir, "ConvictionSyncTest", "Squad", "Enable") == ownSquad, "switch value 7 refused");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "CooldownMs") == ownCool, "control characters refused");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Sound") == "1", "local key not forced");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Keys", "Whistle") == ownKey, "key binding not forced");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "NotAKey") == "<missing>", "unknown key not added");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Evil]", "X") == "<missing>", "unknown section not added");
    {
        std::string ov;
        ReadFile((std::string(g_syncDir) + "\\ConvictionSyncTest.ini").c_str(), ov);
        CHECK(ov.find("NotAKey") == std::string::npos && ov.find("Evil]") == std::string::npos, "overlay clean");
        CHECK(ov.find("Sound=0") == std::string::npos, "no injected line in the overlay");
    }
    // Oversized blobs are cut short instead of growing without bound.
    {
        std::string big;
        for (int i = 0; i < 200; ++i) big += "M\tMod" + std::to_string(i) + "\th\n";
        CHECK(ParseBlob(big).size() == 64, "at most 64 mods per blob");
    }

    // solo keys and solo sections are never synced.
    {
        Ini t = ParseIni(";@mod title=\"T\" tip=\"t\" server\n[A]\n;@ label=\"X\" switch tip=\"t\" solo\nX=1\n"
                         ";@ label=\"Y\" switch tip=\"t\"\nY=1\n;@section solo\n[B]\n;@ label=\"Z\" switch tip=\"t\"\nZ=1\n");
        CHECK(t.entries.size() == 3 && !t.entries[0].synced && t.entries[1].synced && !t.entries[2].synced,
              "solo key / section not synced");
    }

    // Session lock: a host blob applied in the session becomes the locked value; a later edit of the
    // guest's own file doesn't move it; the session end brings the guest's own value back.
    for (auto& m : g_mods) m.hasReload = true;
    g_hostPins.clear();
    g_savedPins.clear();
    Recompose("clean");
    std::string ownLoud = Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness");
    AcquireSRWLockExclusive(&g_modLock);
    g_freezePins.clear();
    for (auto& m : g_mods) g_freezePins[Lower(m.stem)] = PinSet{Running(m), true};
    g_frozen = true;
    for (auto& m : g_mods) {
        ComposePins(m);
        BuildOverlay(m);
    }
    ReleaseSRWLockExclusive(&g_modLock);
    ApplyHostBlob(hostBlob, 0x0100007F);
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == hostLoud, "host value locked in the session");
    SetLine(guestDir, "ConvictionSyncTest", "Loudness=56", "Loudness=57");
    Recompose("edit");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == hostLoud, "own edit waits for the session end");
    g_frozen = false;
    g_freezePins.clear();
    g_hostPins.clear();
    Recompose("session ended");
    CHECK(Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness") == "57", "own value after the session: got %s",
          Get(guestDir, "ConvictionSyncTest", "Whistle", "Loudness").c_str());
    (void)ownLoud;

    // The lock snapshot is what the mod runs (last reload), not a newer file value.
    {
        Mod* w = FindMod("ConvictionSyncTest");
        CHECK(w != nullptr, "whistle mod");
        if (w) {
            AcquireSRWLockExclusive(&g_modLock);
            RefreshIni(*w);
            w->lastReload = Effective(*w);
            w->reloaded = true;
            ReleaseSRWLockExclusive(&g_modLock);
            SetLine(guestDir, "ConvictionSyncTest", "Loudness=57", "Loudness=58");
            AcquireSRWLockExclusive(&g_modLock);
            RefreshIni(*w);
            auto run = Running(*w);
            ReleaseSRWLockExclusive(&g_modLock);
            CHECK(run[Id("Whistle", "Loudness")].value == "57", "running value is the last reload's");
        }
    }

    // Host offer: restart-only keys as the host runs them (start-up), others from its file.
    Context(hostDir);
    for (auto& m : g_mods) m.hasReload = true;
    std::string hostRange = Get(hostDir, "ConvictionSyncTest", "Senses", "VisionRange");
    SetLine(hostDir, "ConvictionSyncTest", "VisionRange=115", "VisionRange=77");
    {
        std::string offer = BuildBlob(true);
        CHECK(offer.find("K\tSenses\tVisionRange\t" + hostRange + "\n") != std::string::npos,
              "offer keeps the restart-only value the host runs");
    }
    SetLine(hostDir, "ConvictionSyncTest", "VisionRange=77", "VisionRange=115");

    printf(g_fail ? "%d FAILED\n" : "ALL OK\n", g_fail);
    return g_fail ? 1 : 0;
}
