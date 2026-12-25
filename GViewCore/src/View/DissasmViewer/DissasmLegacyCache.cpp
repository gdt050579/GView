#include "DissasmLegacyCache.hpp"
#include "DissasmViewer.hpp"

#include <cstdlib>
#include <cstring>

namespace GView::View::DissasmViewer
{
// %LOCALAPPDATA%\GView\DissasmCache, $XDG_CACHE_HOME/gview/dissasm or ~/.cache/gview/dissasm
static std::filesystem::path GetLegacyUserCacheFolder()
{
#ifdef _WIN32
    wchar_t* localAppData = nullptr;
    size_t length         = 0;
    std::filesystem::path folder;
    if (_wdupenv_s(&localAppData, &length, L"LOCALAPPDATA") == 0 && localAppData && *localAppData)
        folder = std::filesystem::path(localAppData) / "GView" / "DissasmCache";
    free(localAppData);
    return folder;
#else
    const char* xdgCache = getenv("XDG_CACHE_HOME");
    if (xdgCache && *xdgCache)
        return std::filesystem::path(xdgCache) / "gview" / "dissasm";
    const char* home = getenv("HOME");
    if (home && *home)
        return std::filesystem::path(home) / ".cache" / "gview" / "dissasm";
    return {};
#endif
}

std::filesystem::path GetLegacyCacheFilePath(std::u16string_view fileLocation, bool sameLocation, const std::filesystem::path& userCacheFolder)
{
    auto analysedFile = GView::Utils::UTF16ToPath(fileLocation);
    const auto folder = sameLocation ? std::filesystem::path{} : (userCacheFolder.empty() ? GetLegacyUserCacheFolder() : userCacheFolder);
    if (folder.empty()) {
        analysedFile += ".dissasm.cache";
        return analysedFile;
    }

    // the file name and a hash (FNV-1a) of the full path
    uint64 hash = 14695981039346656037ull;
    for (const char16 c : fileLocation) {
        hash ^= static_cast<uint64>(c);
        hash *= 1099511628211ull;
    }
    LocalString<32> suffix;
    suffix.SetFormat(".%016llx.dissasm.cache", static_cast<unsigned long long>(hash));
    auto path = folder / analysedFile.filename();
    path += suffix.GetText();
    return path;
}

bool ReadLegacyCacheFile(DissasmCache& cache, const std::filesystem::path& filePath)
{
    cache.fileVersion = 1; // the files written before the version record
    AppCUI::OS::File cacheFile;
    if (!cacheFile.OpenRead(filePath))
        return false;
    const auto fileSize = cacheFile.GetSize();
    if (fileSize == (uint64) -1)
        return false;
    if (fileSize == 0)
        return true;
    if (fileSize < sizeof(uint32) || fileSize > 0xFFFFFFFFull)
        return false;
    std::vector<uint8> buffer;
    buffer.resize((uint32) fileSize);
    const bool readOk = cacheFile.Read(reinterpret_cast<char*>(buffer.data()), (uint32) fileSize);
    cacheFile.Close();
    if (!readOk)
        return false;

    // the cache file is untrusted: every size is checked against the remaining bytes (in size_t, no wrap around)
    const size_t bufferSize = buffer.size();
    size_t offset           = 0;
    uint32 zonesCount       = 0;
    memcpy(&zonesCount, buffer.data() + offset, sizeof(zonesCount));
    offset += sizeof(zonesCount);

    while (offset < bufferSize) {
        if (zonesCount-- == 0)
            return false;
        uint32 entrySize;
        if (bufferSize - offset < sizeof(entrySize))
            return false;
        memcpy(&entrySize, buffer.data() + offset, sizeof(entrySize));
        offset += sizeof(entrySize);
        if (entrySize > bufferSize - offset)
            return false;
        const std::string_view entryName = { reinterpret_cast<const char*>(buffer.data()) + offset, entrySize };
        offset += entrySize;

        if (bufferSize - offset < sizeof(entrySize))
            return false;
        memcpy(&entrySize, buffer.data() + offset, sizeof(entrySize));
        offset += sizeof(entrySize);
        if (entrySize > bufferSize - offset)
            return false;
        const auto entryData = buffer.data() + offset;
        offset += entrySize;

        if (entryName == DISSASM_CACHE_VERSION_RECORD) {
            if (entrySize != sizeof(cache.fileVersion))
                return false;
            memcpy(&cache.fileVersion, entryData, sizeof(cache.fileVersion));
            continue; // not a zone record
        }
        auto newCacheEntry = DissasmCacheEntry{ std::make_unique<std::byte[]>(entrySize), entrySize };
        memcpy(newCacheEntry.data.get(), entryData, entrySize);
        cache.zonesData.emplace(entryName, std::move(newCacheEntry));
    }
    // a file written by a newer version may use a format this version does not know
    return cache.fileVersion >= DISSASM_CACHE_OLDEST_LOADABLE_VERSION && cache.fileVersion <= DISSASM_CACHE_VERSION;
}

bool LoadLegacyDissasmCache(DissasmCache& cache, SettingsData& settings, Reference<GView::Object> obj, bool sameLocation)
{
    if (GView::Security::Learning::Hooks::IsMemoryOnlyObject(obj) || obj->GetPath().empty())
        return false;
    const auto path = GetLegacyCacheFilePath(obj->GetPath(), sameLocation);
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec))
        return false;
    if (!ReadLegacyCacheFile(cache, path) || !settings.ValidateCacheData(cache, obj)) {
        cache.ClearCache();
        return false;
    }
    cache.hasCache = true;
    return true;
}
} // namespace GView::View::DissasmViewer
