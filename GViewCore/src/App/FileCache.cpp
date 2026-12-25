// The persistent cache of an analysed file (GView::App::FileCache): named records grouped by owner, one file per analysed file.
//
// Format (little endian), version 1:
//   [magic "GVFC"][version u32][owners count u32] then for each owner, ordered by name:
//     [name size u32][name][size of the analysed file u64][SHA-256 of its first and last 64 KiB][records count u32] then for each record,
//     ordered by name: [name size u32][name][data size u32][data]
//   nothing follows the last record. The order is strict: a duplicated name is an error and the same records always give the same bytes.
//
// The file is hostile input: it can be next to a malware sample and come with it. Every size is checked against the remaining bytes and
// the limits of FileCache, and nothing is loaded from a file with an error. The hash binds the records of an owner to a content of the
// analysed file (a stale cache is found), it does not authenticate them: who can write the file can compute it.

#include "Internal.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <map>
#include <random>

namespace GView::App
{
namespace fs = std::filesystem;

namespace
{
    constexpr uint32 FILE_CACHE_MAGIC          = 0x43465647; // "GVFC"
    constexpr uint32 FILE_CACHE_VERSION        = 1;
    constexpr uint32 IDENTITY_BLOCK_SIZE       = 0x10000;
    constexpr uint32 DIGEST_SIZE               = 32;
    constexpr std::string_view CACHE_EXTENSION = ".gview.cache";
    constexpr std::string_view LOCATION_KEY    = "Config.CacheSameLocationAsAnalyzedFile";

    struct Identity {
        uint64 size{ 0 };
        std::array<uint8, DIGEST_SIZE> digest{};

        bool operator==(const Identity&) const = default;
    };

    struct Context {
        FileCacheStatus status{ FileCacheStatus::Closed };
        std::string error;
        Reference<GView::Object> object;
        std::string owner;
        fs::path path;
        Identity identity;
        bool keepBackup{ false };
        std::map<std::string, std::vector<uint8>, std::less<>> records;
        // the record of the last GetRecordName: a walk over all of them is not quadratic
        mutable std::optional<std::pair<uint32, std::map<std::string, std::vector<uint8>, std::less<>>::const_iterator>> lastRecord;

        bool IsOpened() const
        {
            return status != FileCacheStatus::Closed && status != FileCacheStatus::Blocked;
        }
        FileCacheStatus Fail(FileCacheStatus newStatus, std::string message)
        {
            error  = std::move(message);
            status = newStatus;
            return status;
        }
    };

    struct LocationSettings {
        bool sameLocation{ true };
        fs::path userFolder; // empty => the default folder of the user
    };
    LocationSettings& Settings()
    {
        static LocationSettings settings;
        return settings;
    }

    // the records of an owner, as they are in the file
    struct OwnerSection {
        std::string_view name;
        Identity identity;
        size_t start{ 0 }, end{ 0 };
        uint32 recordsCount{ 0 };
        size_t recordsStart{ 0 };
    };

    class Reader
    {
        const std::vector<uint8>& data;
        size_t position;

      public:
        explicit Reader(const std::vector<uint8>& data, size_t position = 0) : data(data), position(position)
        {
        }
        size_t Position() const
        {
            return position;
        }
        bool Read(void* value, size_t size)
        {
            if (size > data.size() - position)
                return false;
            memcpy(value, data.data() + position, size);
            position += size;
            return true;
        }
        // [size u32][bytes]
        bool ReadBytes(std::string_view& bytes, uint32 maximumSize)
        {
            uint32 size = 0;
            if (!Read(&size, sizeof(size)) || size > maximumSize || size > data.size() - position)
                return false;
            bytes = { reinterpret_cast<const char*>(data.data()) + position, size };
            position += size;
            return true;
        }
    };

    bool IsValidOwner(std::string_view name)
    {
        return !name.empty() && name.size() <= FileCache::MAX_OWNER_SIZE && std::all_of(name.begin(), name.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        });
    }

    bool IsValidRecordName(std::string_view name)
    {
        return !name.empty() && name.size() <= FileCache::MAX_RECORD_NAME_SIZE &&
               std::all_of(name.begin(), name.end(), [](char c) { return c >= ' ' && c <= '~'; });
    }

    bool ParseFile(const std::vector<uint8>& data, std::vector<OwnerSection>& sections, std::string& error)
    {
        sections.clear();
        error = "The cache file is corrupted";
        Reader reader(data);
        uint32 magic = 0, version = 0, ownersCount = 0;
        if (!reader.Read(&magic, sizeof(magic)) || magic != FILE_CACHE_MAGIC || !reader.Read(&version, sizeof(version)))
            return false;
        if (version != FILE_CACHE_VERSION) {
            error = "The cache file has an unknown version";
            return false;
        }
        if (!reader.Read(&ownersCount, sizeof(ownersCount)) || ownersCount > FileCache::MAX_OWNERS_COUNT)
            return false;
        for (uint32 index = 0; index < ownersCount; index++) {
            OwnerSection section;
            section.start = reader.Position();
            if (!reader.ReadBytes(section.name, FileCache::MAX_OWNER_SIZE) || !IsValidOwner(section.name) ||
                (!sections.empty() && section.name <= sections.back().name))
                return false;
            if (!reader.Read(&section.identity.size, sizeof(section.identity.size)) || !reader.Read(section.identity.digest.data(), DIGEST_SIZE) ||
                !reader.Read(&section.recordsCount, sizeof(section.recordsCount)) || section.recordsCount > FileCache::MAX_RECORDS_COUNT)
                return false;
            section.recordsStart = reader.Position();
            std::string_view previousName;
            for (uint32 record = 0; record < section.recordsCount; record++) {
                std::string_view name, content;
                if (!reader.ReadBytes(name, FileCache::MAX_RECORD_NAME_SIZE) || !IsValidRecordName(name) || name <= previousName ||
                    !reader.ReadBytes(content, FileCache::MAX_RECORD_SIZE))
                    return false;
                previousName = name;
            }
            section.end = reader.Position();
            sections.push_back(section);
        }
        if (reader.Position() != data.size())
            return false;
        error.clear();
        return true;
    }

    enum class ReadResult { Missing, Ok, Rejected, NotAFile };

    ReadResult ReadCacheFile(const fs::path& path, std::vector<uint8>& data, std::vector<OwnerSection>& sections, std::string& error)
    {
        data.clear();
        sections.clear();
        std::error_code ec;
        const auto type = fs::status(path, ec).type();
        if (type == fs::file_type::not_found)
            return ReadResult::Missing;
        // a pipe or a device with the name of the cache is never opened
        if (type != fs::file_type::regular) {
            error = "The cache file can not be read";
            return ReadResult::NotAFile;
        }
        AppCUI::OS::File file;
        if (!file.OpenRead(path)) {
            error = "The cache file can not be read";
            return ReadResult::Rejected;
        }
        const uint64 size = file.GetSize();
        if (size == 0 || size > FileCache::MAX_FILE_SIZE) {
            error = size == 0 ? "The cache file is corrupted" : "The cache file is too big";
            return ReadResult::Rejected;
        }
        data.resize(static_cast<size_t>(size));
        if (!file.Read(data.data(), static_cast<uint32>(size))) {
            error = "The cache file can not be read";
            return ReadResult::Rejected;
        }
        return ParseFile(data, sections, error) ? ReadResult::Ok : ReadResult::Rejected;
    }

    std::optional<Identity> ComputeIdentity(Utils::DataCache& cache)
    {
        Identity identity;
        identity.size = cache.GetSize();
        Hashes::OpenSSLHash hash(Hashes::OpenSSLHashKind::Sha256);
        const auto update = [&cache, &hash](uint64 offset, uint64 end) {
            while (offset < end) {
                const auto toRead = static_cast<uint32>(std::min<uint64>(end - offset, cache.GetCacheSize()));
                const auto buffer = cache.Get(offset, toRead, true);
                if (!buffer.IsValid() || !hash.Update(buffer.GetData(), static_cast<uint32>(buffer.GetLength())))
                    return false;
                offset += buffer.GetLength();
            }
            return true;
        };
        const uint64 headEnd   = std::min<uint64>(identity.size, IDENTITY_BLOCK_SIZE);
        const uint64 tailStart = std::max<uint64>(headEnd, identity.size - headEnd);
        if (!update(0, headEnd) || !update(tailStart, identity.size) || !hash.Final() || hash.GetSize() != DIGEST_SIZE)
            return std::nullopt;
        memcpy(identity.digest.data(), hash.Get(), DIGEST_SIZE);
        return identity;
    }

    // %LOCALAPPDATA%\GView\FileCache, $XDG_CACHE_HOME/gview/files or ~/.cache/gview/files; empty when the user has no such folder
    fs::path GetDefaultUserFolder()
    {
#if defined(BUILD_FOR_WINDOWS)
        wchar_t* localAppData = nullptr;
        size_t length         = 0;
        fs::path folder;
        if (_wdupenv_s(&localAppData, &length, L"LOCALAPPDATA") == 0 && localAppData && *localAppData)
            folder = fs::path(localAppData) / "GView" / "FileCache";
        free(localAppData);
        return folder;
#else
        const char* xdgCache = std::getenv("XDG_CACHE_HOME");
        if (xdgCache && *xdgCache)
            return fs::path(xdgCache) / "gview" / "files";
        const char* home = std::getenv("HOME");
        if (home && *home)
            return fs::path(home) / ".cache" / "gview" / "files";
        return {};
#endif
    }

    // "<sanitized name>.<key>.gview.cache"
    fs::path GetUserFilePath(const fs::path& folder, std::u16string_view name, uint64 key)
    {
        LocalString<64> suffix;
        suffix.SetFormat(".%016llx", static_cast<unsigned long long>(key));
        auto fileName = TemporaryFolderAccess::SanitizeFileName(name);
        fileName += suffix.GetText();
        fileName += CACHE_EXTENSION;
        return folder / fileName;
    }

    uint64 HashPath(const fs::path& path)
    {
        std::error_code ec;
        const auto absolutePath = fs::absolute(path, ec);
        uint64 hash             = 14695981039346656037ull; // FNV-1a
        for (const auto c : (ec ? path : absolutePath).lexically_normal().u8string()) {
            hash ^= static_cast<uint8>(c);
            hash *= 1099511628211ull;
        }
        return hash;
    }

    fs::path GetCachePath(Reference<GView::Object> object, const Identity& identity, bool sameLocation)
    {
        const auto& configured = Settings().userFolder;
        const auto folder      = configured.empty() ? GetDefaultUserFolder() : configured;
        if (object->GetObjectType() == GView::Object::Type::MemoryBuffer) {
            // not a file: its path may come from the file it was extracted from (an archive entry with "../"), it never selects a location.
            // The content is the key: other objects can have the same name
            if (folder.empty())
                return {};
            uint64 key = 0;
            memcpy(&key, identity.digest.data(), sizeof(key));
            return GetUserFilePath(folder, object->GetName(), key ^ identity.size);
        }
        if (object->GetPath().empty())
            return {};
        auto path = Utils::UTF16ToPath(object->GetPath());
        if (!sameLocation && !folder.empty())
            return GetUserFilePath(folder, path.filename().u16string(), HashPath(path));
        path += CACHE_EXTENSION;
        return path;
    }

    // a name that does not exist, in the folder of the cache file (a rename inside a folder is atomic)
    fs::path GetTemporaryPath(const fs::path& path)
    {
        std::random_device rd;
        LocalString<32> suffix;
        suffix.SetFormat(".%08x%08x.tmp", static_cast<uint32>(rd()), static_cast<uint32>(rd()));
        auto result = path;
        result += suffix.GetText();
        return result;
    }

    bool MoveOver(const fs::path& temporaryPath, const fs::path& path)
    {
        std::error_code ec, removeError;
        fs::rename(temporaryPath, path, ec);
        if (ec)
            fs::remove(temporaryPath, removeError);
        return !ec;
    }

    bool BackupFile(const fs::path& path)
    {
        const auto temporaryPath = GetTemporaryPath(path);
        std::error_code ec, removeError;
        fs::copy_file(path, temporaryPath, ec);
        if (ec) {
            fs::remove(temporaryPath, removeError);
            return false;
        }
        auto backupPath = path;
        backupPath += ".bak";
        return MoveOver(temporaryPath, backupPath);
    }

    void Append(std::vector<uint8>& output, const void* data, size_t size)
    {
        const auto bytes = static_cast<const uint8*>(data);
        output.insert(output.end(), bytes, bytes + size);
    }
    void AppendU32(std::vector<uint8>& output, size_t value)
    {
        const auto value32 = static_cast<uint32>(value); // every size is limited
        Append(output, &value32, sizeof(value32));
    }

    void AppendOwner(std::vector<uint8>& output, const Context& cache)
    {
        AppendU32(output, cache.owner.size());
        Append(output, cache.owner.data(), cache.owner.size());
        Append(output, &cache.identity.size, sizeof(cache.identity.size));
        Append(output, cache.identity.digest.data(), cache.identity.digest.size());
        AppendU32(output, cache.records.size());
        for (const auto& [name, data] : cache.records) {
            AppendU32(output, name.size());
            Append(output, name.data(), name.size());
            AppendU32(output, data.size());
            Append(output, data.data(), data.size());
        }
    }

    // nothing about these objects is read from or written to the disk: memory-only content, the windows with the solution of a teacher
    bool IsCacheBlocked(Reference<GView::Object> object)
    {
        return Security::Learning::Hooks::IsMemoryOnlyObject(object) ||
               Security::Learning::Hooks::IsReadOnlyAnnotations(static_cast<const GView::Object*>(object.operator->()));
    }

    Context* ToContext(void* context)
    {
        return static_cast<Context*>(context);
    }
} // namespace

//===============================[FileCacheAccess]==================================
void FileCacheAccess::SetSameLocation(bool value)
{
    Settings().sameLocation = value;
}
bool FileCacheAccess::GetSameLocation()
{
    return Settings().sameLocation;
}
void FileCacheAccess::SetUserFolder(const std::filesystem::path& folder)
{
    Settings().userFolder = folder;
}

bool FileCacheAccess::ReadSameLocation(AppCUI::Utils::IniObject& ini)
{
    // it was a setting of the disassembly view: used until the value of [GView] exists
    for (const auto section : { "GView", "View.Dissasm" })
        if (ini.HasSection(section))
            if (auto sect = ini.GetSection(section); sect.HasValue(LOCATION_KEY))
                return sect.GetValue(LOCATION_KEY).ToBool(true);
    return true;
}
void FileCacheAccess::UpdateSettings(AppCUI::Utils::IniObject& ini)
{
    const bool sameLocation = ReadSameLocation(ini);
    ini["GView"].UpdateValue(LOCATION_KEY, sameLocation, false);
    if (ini.HasSection("View.Dissasm"))
        ini["View.Dissasm"].DeleteValue(LOCATION_KEY);
}

FileCacheStatus FileCacheAccess::Open(FileCache& cache, Reference<GView::Object> object, std::string_view owner, bool acceptChangedFile, bool sameLocation)
{
    auto& data = *ToContext(cache.context);
    data       = Context{};
    if (!object.IsValid() || !IsValidOwner(owner))
        return data.Fail(FileCacheStatus::Closed, "Invalid object or owner");
    if (IsCacheBlocked(object))
        return data.Fail(FileCacheStatus::Blocked, "A cache of this content is not allowed by the Learning and Evaluation Mode policy");
    if (object->GetObjectType() != GView::Object::Type::File && object->GetObjectType() != GView::Object::Type::MemoryBuffer)
        return data.Fail(FileCacheStatus::Closed, "The object has no cache");
    const auto identity = ComputeIdentity(object->GetData());
    if (!identity.has_value())
        return data.Fail(FileCacheStatus::Closed, "Unable to read the content of the object");
    data.path = GetCachePath(object, *identity, sameLocation);
    if (data.path.empty())
        return data.Fail(FileCacheStatus::Closed, "There is no place for the cache file");
    data.object   = object;
    data.owner    = owner;
    data.identity = *identity;

    std::vector<uint8> content;
    std::vector<OwnerSection> sections;
    switch (ReadCacheFile(data.path, content, sections, data.error)) {
    case ReadResult::Missing:
        return data.status = FileCacheStatus::NoRecords;
    case ReadResult::Ok:
        break;
    default:
        data.keepBackup    = true;
        return data.status = FileCacheStatus::Rejected;
    }
    const auto section = std::find_if(sections.begin(), sections.end(), [owner](const auto& entry) { return entry.name == owner; });
    if (section == sections.end())
        return data.status = FileCacheStatus::NoRecords;
    if (section->identity != data.identity && !acceptChangedFile) {
        data.keepBackup = true;
        return data.Fail(FileCacheStatus::OtherFile, "The analysed file changed since its cache was saved");
    }
    // checked by ParseFile
    Reader reader(content, section->recordsStart);
    for (uint32 index = 0; index < section->recordsCount; index++) {
        std::string_view name, bytes;
        if (!reader.ReadBytes(name, FileCache::MAX_RECORD_NAME_SIZE) || !reader.ReadBytes(bytes, FileCache::MAX_RECORD_SIZE))
            break;
        data.records.emplace_hint(data.records.end(), name, std::vector<uint8>(bytes.begin(), bytes.end()));
    }
    return data.status = FileCacheStatus::Loaded;
}

const std::filesystem::path& FileCacheAccess::GetPath(const FileCache& cache)
{
    return ToContext(cache.context)->path;
}

//===============================[FileCache]==================================
FileCache::FileCache() : context(new Context())
{
}
FileCache::~FileCache()
{
    delete ToContext(context);
}
// a moved-from cache is a closed one
FileCache::FileCache(FileCache&& other) noexcept : context(new Context())
{
    std::swap(context, other.context);
}
FileCache& FileCache::operator=(FileCache&& other) noexcept
{
    if (this != &other) {
        std::swap(context, other.context);
        *ToContext(other.context) = Context{};
    }
    return *this;
}

FileCacheStatus FileCache::Open(Reference<GView::Object> object, std::string_view owner, bool acceptChangedFile)
{
    return FileCacheAccess::Open(*this, object, owner, acceptChangedFile, FileCacheAccess::GetSameLocation());
}
FileCacheStatus FileCache::GetStatus() const
{
    return ToContext(context)->status;
}
std::string_view FileCache::GetErrorText() const
{
    return ToContext(context)->error;
}

uint32 FileCache::GetRecordsCount() const
{
    return static_cast<uint32>(ToContext(context)->records.size());
}
std::string_view FileCache::GetRecordName(uint32 index) const
{
    const auto& cache = *ToContext(context);
    if (index >= cache.records.size())
        return {};
    auto& last = cache.lastRecord;
    if (last.has_value() && last->first <= index)
        last.emplace(index, std::next(last->second, index - last->first));
    else
        last.emplace(index, std::next(cache.records.begin(), index));
    return last->second->first;
}
bool FileCache::Contains(std::string_view name) const
{
    return ToContext(context)->records.contains(name);
}
BufferView FileCache::Get(std::string_view name) const
{
    const auto& records = ToContext(context)->records;
    const auto record   = records.find(name);
    return record != records.end() ? BufferView(record->second.data(), record->second.size()) : BufferView();
}

bool FileCache::Set(std::string_view name, BufferView data)
{
    auto& cache = *ToContext(context);
    if (!cache.IsOpened() || !IsValidRecordName(name) || data.GetLength() > MAX_RECORD_SIZE)
        return false;
    // the view can be a part of the record that is replaced
    std::vector<uint8> content;
    if (data.IsValid())
        content.assign(data.begin(), data.end());
    if (const auto record = cache.records.find(name); record != cache.records.end()) {
        record->second = std::move(content);
        return true;
    }
    if (cache.records.size() >= MAX_RECORDS_COUNT)
        return false;
    cache.records.emplace(name, std::move(content));
    cache.lastRecord.reset(); // the indexes change
    return true;
}
bool FileCache::Remove(std::string_view name)
{
    auto& cache       = *ToContext(context);
    const auto record = cache.records.find(name);
    if (record == cache.records.end())
        return false;
    cache.lastRecord.reset();
    cache.records.erase(record);
    return true;
}
void FileCache::Clear()
{
    ToContext(context)->lastRecord.reset();
    ToContext(context)->records.clear();
}
void FileCache::KeepBackupOnSave()
{
    ToContext(context)->keepBackup = true;
}

Utils::GStatus FileCache::Save()
{
    auto& cache = *ToContext(context);
    if (!cache.IsOpened())
        return Utils::GStatus::Error("The cache is not opened");
    // again: a policy can start after the cache was opened. Silent, as DropToTemporaryFile
    if (IsCacheBlocked(cache.object) || IsFeatureRestricted(Security::RestrictedMode::Feature::Export))
        return Utils::GStatus::Error("Writing this content to disk is not allowed by the Learning and Evaluation Mode policy");

    // read again: the other owners may have saved their records since Open
    std::vector<uint8> previous;
    std::vector<OwnerSection> sections;
    std::string error;
    const auto result = ReadCacheFile(cache.path, previous, sections, error);
    if (result == ReadResult::NotAFile)
        return Utils::GStatus::Error("The cache file can not be written");
    std::erase_if(sections, [&cache](const auto& section) { return section.name == cache.owner; });
    if (sections.empty() && cache.records.empty() && result != ReadResult::Ok)
        return Utils::GStatus::Ok(); // nothing to write, a file that can not be used stays as it is

    std::vector<uint8> output;
    uint64 total = 3 * sizeof(uint32);
    for (const auto& section : sections)
        total += section.end - section.start;
    if (!cache.records.empty()) {
        total += sizeof(uint32) + cache.owner.size() + sizeof(uint64) + DIGEST_SIZE + sizeof(uint32);
        for (const auto& [name, data] : cache.records)
            total += 2 * sizeof(uint32) + name.size() + data.size();
    }
    const size_t ownersCount = sections.size() + (cache.records.empty() ? 0u : 1u);
    if (total > MAX_FILE_SIZE || ownersCount > MAX_OWNERS_COUNT)
        return Utils::GStatus::Error("The cache is too big");

    if ((result == ReadResult::Rejected || (result == ReadResult::Ok && cache.keepBackup)) && !BackupFile(cache.path))
        return Utils::GStatus::Error("Unable to keep a copy of the previous cache file"); // never overwritten without its copy

    if (ownersCount == 0) {
        std::error_code ec;
        fs::remove(cache.path, ec);
        if (ec)
            return Utils::GStatus::Error("Unable to remove the cache file");
        cache.keepBackup = false;
        return Utils::GStatus::Ok();
    }

    output.reserve(static_cast<size_t>(total));
    AppendU32(output, FILE_CACHE_MAGIC);
    AppendU32(output, FILE_CACHE_VERSION);
    AppendU32(output, ownersCount);
    bool written = cache.records.empty();
    for (const auto& section : sections) {
        if (!written && section.name > cache.owner) {
            AppendOwner(output, cache);
            written = true;
        }
        Append(output, previous.data() + section.start, section.end - section.start);
    }
    if (!written)
        AppendOwner(output, cache);

    std::error_code ec;
    if (cache.path.has_parent_path() && fs::create_directories(cache.path.parent_path(), ec)) // the cache folder of the user, the first time
        fs::permissions(cache.path.parent_path(), fs::perms::owner_all, ec);
    const auto temporaryPath = GetTemporaryPath(cache.path);
    AppCUI::OS::File file;
    if (!file.Create(temporaryPath, false))
        return Utils::GStatus::Error("Unable to create the cache file");
    const bool complete = file.Write(output.data(), static_cast<uint32>(output.size()));
    file.Close();
    if (!complete) {
        fs::remove(temporaryPath, ec);
        return Utils::GStatus::Error("Unable to write the cache file");
    }
    if (!MoveOver(temporaryPath, cache.path))
        return Utils::GStatus::Error("Unable to replace the cache file");
    cache.keepBackup = false;
    return Utils::GStatus::Ok();
}
} // namespace GView::App
