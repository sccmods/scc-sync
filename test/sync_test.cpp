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
    strcpy_s(g_dir, dir);
    snprintf(g_syncDir, sizeof(g_syncDir), "%s\\.sync", dir);
    CreateDirectoryA(g_syncDir, nullptr);
    ScanMods();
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
    WriteFileAtomic(path, t);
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

    // Guest's own changes: synced keys differ, local keys differ, one synced key deleted.
    SetLine(guestDir, "ConvictionWhistle", "Loudness=100", "Loudness=55");
    SetLine(guestDir, "ConvictionWhistle", "Modifier=None", "Modifier=Ctrl");
    SetLine(guestDir, "ConvictionSights", "BaseFOV = -1", "BaseFOV = 70");
    SetLine(guestDir, "ConvictionSmartAI", "VisionRange=115", "VisionRange=40");
    SetLine(guestDir, "ConvictionMagazines", "RefuseUselessReload=1", "RefuseUselessReload=0");
    // A range on the guest's side: the host's value must be clamped into it.
    SetLine(guestDir, "ConvictionWhistle", "range=\"10..1000\"", "range=\"10..90\"");

    Context(hostDir);
    printf("host: %d server mods\n", (int)g_mods.size());
    CHECK(g_mods.size() >= 20, "expected 20+ server mods");
    std::string hostBlob = BuildBlob();
    Digest hostD = DigestOf(hostBlob);

    Context(guestDir);
    std::string guestBefore = BuildBlob();
    CHECK(DigestOf(guestBefore) != hostD, "guest should differ before applying");

    bool ok = HotPatch("GetPrivateProfileStringA", reinterpret_cast<void*>(&Hook_Str), reinterpret_cast<void**>(&g_realStr));
    ok = ok && HotPatch("GetPrivateProfileIntA", reinterpret_cast<void*>(&Hook_Int), reinterpret_cast<void**>(&g_realInt));
    ok = ok && HotPatch("GetPrivateProfileSectionA", reinterpret_cast<void*>(&Hook_Sec), reinterpret_cast<void**>(&g_realSec));
    ok = ok && HotPatch("GetPrivateProfileSectionNamesA", reinterpret_cast<void*>(&Hook_Names), reinterpret_cast<void**>(&g_realNames));
    CHECK(ok, "hot patch");
    for (auto& m : g_mods) m.hasReload = true;  // pretend every mod reloads (no restart list noise)

    ApplyHostBlob(hostBlob, 0x0100007F);

    std::string hostLoud = Get(hostDir, "ConvictionWhistle", "Whistle", "Loudness");
    if (atoi(hostLoud.c_str()) > 90) hostLoud = "90";  // the guest's range="10..90"
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "Loudness") == hostLoud, "Whistle Loudness should be host's %s",
          hostLoud.c_str());
    CHECK(Get(guestDir, "ConvictionWhistle", "Keys", "Modifier") == "Ctrl", "Whistle Modifier should stay guest's Ctrl");
    CHECK(Get(guestDir, "ConvictionSights", "FOV", "BaseFOV") == "70", "Sights BaseFOV (local) should stay 70, got %s",
          Get(guestDir, "ConvictionSights", "FOV", "BaseFOV").c_str());
    CHECK(Get(guestDir, "ConvictionSmartAI", "Senses", "VisionRange") == Get(hostDir, "ConvictionSmartAI", "Senses", "VisionRange"),
          "SmartAI VisionRange should be host's");
    CHECK(Get(guestDir, "ConvictionMagazines", "Magazines", "RefuseUselessReload") ==
              Get(hostDir, "ConvictionMagazines", "Magazines", "RefuseUselessReload"),
          "Magazines RefuseUselessReload should be host's");
    {
        char path[MAX_PATH], buf[64];
        snprintf(path, sizeof(path), "%s\\ConvictionWhistle.ini", guestDir);
        UINT v = GetPrivateProfileIntA("Whistle", "Loudness", -7, path);
        CHECK((int)v == atoi(hostLoud.c_str()), "GetPrivateProfileIntA Loudness = %u", v);
        DWORD n = GetPrivateProfileSectionNamesA(buf, sizeof(buf), path);
        CHECK(n > 0, "section names");
    }
    // Same synced settings on both sides now (except the clamped Loudness).
    std::string guestAfter = BuildBlob();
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
    SetLine(guestDir, "ConvictionWhistle", "Modifier=Ctrl", "Modifier=Alt");
    CHECK(Get(guestDir, "ConvictionWhistle", "Keys", "Modifier") == "Alt", "local edit while pinned");
    SetLine(guestDir, "ConvictionWhistle", "Loudness=55", "Loudness=56");
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "Loudness") == hostLoud, "synced edit while pinned stays host's");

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
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "Loudness") == hostLoud, "frozen value holds");
    g_frozen = false;
    g_freezePins.clear();
    Recompose("unfreeze");
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "Loudness") == "56", "own value back after leaving: got %s",
          Get(guestDir, "ConvictionWhistle", "Whistle", "Loudness").c_str());
    CHECK(Get(guestDir, "ConvictionSights", "FOV", "BaseFOV") == "70", "local untouched");

    // Saved restart-only values round-trip.
    for (auto& m : g_mods) m.hasReload = false;
    g_hostPins.clear();
    ApplyHostBlob(hostBlob, 0x0100007F);
    g_hostPins.clear();
    g_savedPins.clear();
    LoadSavedPins();
    CHECK(!g_savedPins.empty(), "saved pins loaded");
    Recompose("saved");
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "Loudness") == hostLoud, "saved restart-only value used");
    CHECK(Get(guestDir, "ConvictionWhistle", "Keys", "Modifier") == "Alt", "saved pins don't touch local keys");

    // A hostile host: local keys, unknown keys, bad switch values, injected lines.
    for (auto& m : g_mods) m.hasReload = true;
    g_hostPins.clear();
    g_savedPins.clear();
    Recompose("clean");
    std::string evil = BuildBlob();
    auto setVal = [&](const char* sec, const char* key, const char* val) {
        std::string tag = std::string("K\t") + sec + "\t" + key + "\t";
        size_t at = evil.find(tag);
        CHECK(at != std::string::npos, "blob has %s", key);
        if (at != std::string::npos) evil.replace(at + tag.size(), evil.find('\n', at) - at - tag.size(), val);
    };
    setVal("Squad", "Enable", "7");                  // switch: only 0/1
    setVal("Whistle", "CooldownMs", "1\rSound=0");   // control characters
    size_t mAt = evil.find("M\tConvictionWhistle\t");
    size_t mEnd = evil.find('\n', mAt) + 1;
    evil.insert(mEnd, "K\tWhistle\tSound\t0\nK\tKeys\tWhistle\tF1\nK\tWhistle\tNotAKey\t1\nK\tEvil]\tX\t1\n");
    std::string ownCool = Get(guestDir, "ConvictionWhistle", "Whistle", "CooldownMs");
    std::string ownSquad = Get(guestDir, "ConvictionSmartAI", "Squad", "Enable");
    std::string ownKey = Get(guestDir, "ConvictionWhistle", "Keys", "Whistle");
    ApplyHostBlob(evil, 0x0100007F);
    CHECK(Get(guestDir, "ConvictionSmartAI", "Squad", "Enable") == ownSquad, "switch value 7 refused");
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "CooldownMs") == ownCool, "control characters refused");
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "Sound") == "1", "local key not forced");
    CHECK(Get(guestDir, "ConvictionWhistle", "Keys", "Whistle") == ownKey, "key binding not forced");
    CHECK(Get(guestDir, "ConvictionWhistle", "Whistle", "NotAKey") == "<missing>", "unknown key not added");
    CHECK(Get(guestDir, "ConvictionWhistle", "Evil]", "X") == "<missing>", "unknown section not added");
    {
        std::string ov;
        ReadFile((std::string(g_syncDir) + "\\ConvictionWhistle.ini").c_str(), ov);
        CHECK(ov.find("NotAKey") == std::string::npos && ov.find("Evil]") == std::string::npos, "overlay clean");
        CHECK(ov.find("Sound=0") == std::string::npos, "no injected line in the overlay");
    }
    // Oversized blobs are cut short instead of growing without bound.
    {
        std::string big;
        for (int i = 0; i < 200; ++i) big += "M\tMod" + std::to_string(i) + "\th\n";
        CHECK(ParseBlob(big).size() == 64, "at most 64 mods per blob");
    }

    printf(g_fail ? "%d FAILED\n" : "ALL OK\n", g_fail);
    return g_fail ? 1 : 0;
}
