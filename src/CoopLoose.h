// Included inside the sync implementation's namespace, after its file/hash helpers.
// Only a digest is sent. Files and code are never downloaded from another player.
struct LooseFileCache { ULONGLONG stamp = 0, size = 0; std::string digest; };
std::map<std::string, LooseFileCache> g_looseFiles;

bool LooseLocal(const std::string& name) {
    auto dot = name.find_last_of('.');
    std::string ext = dot == std::string::npos ? "" : Lower(name.substr(dot + 1));
    for (const char* local : {"gfx", "locinfo", "swf", "dds", "tga", "bmp", "png", "jpg", "jpeg", "bik", "ttf", "otf"})
        if (ext == local) return true;
    return false;
}

bool LooseWalk(const std::string& root, const std::string& relative, int depth,
               std::map<std::string, std::string>& files) {
    WIN32_FIND_DATAA item;
    HANDLE find = FindFirstFileA((root + "\\*").c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
    bool ok = true;
    do {
        if (!strcmp(item.cFileName, ".") || !strcmp(item.cFileName, "..")) continue;
        if (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        std::string key = relative + item.cFileName, path = root + "\\" + item.cFileName;
        if (key.size() >= 400) { ok = false; break; }
        if (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (depth >= 16 || !LooseWalk(path, key + "\\", depth + 1, files)) { ok = false; break; }
        } else if (!LooseLocal(key)) {
            if (files.size() >= 4096) { ok = false; break; }
            const ULONGLONG stamp = ((ULONGLONG)item.ftLastWriteTime.dwHighDateTime << 32) | item.ftLastWriteTime.dwLowDateTime;
            const ULONGLONG size = ((ULONGLONG)item.nFileSizeHigh << 32) | item.nFileSizeLow;
            auto& cached = g_looseFiles[Lower(path)];
            if (cached.digest.empty() || cached.stamp != stamp || cached.size != size) {
                std::string bytes; BYTE hash[32];
                if (!ReadFile(path.c_str(), bytes) || !Sha256(bytes.data(), bytes.size(), hash)) { ok = false; break; }
                cached = {stamp, size, Hex(hash, 32)};
            }
            files[Lower(key)] = cached.digest;
        }
    } while (FindNextFileA(find, &item));
    FindClose(find);
    return ok;
}

std::string LooseDigest() {
    const std::string root = g_dir;
    if (GetFileAttributesA((root + "\\ConvictionLoose.asi").c_str()) == INVALID_FILE_ATTRIBUTES ||
        GetPrivateProfileIntA("Loose", "Enabled", 1, (root + "\\ConvictionLoose.ini").c_str()) == 0) return "-";
    const std::string folder = root + "\\Loose";
    DWORD attributes = GetFileAttributesA(folder.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? "-" : "ERROR";
    }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY) || attributes & FILE_ATTRIBUTE_REPARSE_POINT) return "ERROR";
    std::map<std::string, std::string> files;
    if (!LooseWalk(folder, "", 0, files)) return "ERROR";
    if (files.empty()) return "-";
    std::string manifest;
    for (const auto& file : files) manifest += file.first + "\t" + file.second + "\n";
    BYTE hash[32];
    return Sha256(manifest.data(), manifest.size(), hash) ? Hex(hash, 32) : "ERROR";
}
