// Unit tests for the persistent cache of an analysed file (FileCache.cpp). The cache file is hostile input (it can come with the
// analysed file), so most of them are about malformed files, the files that must not be lost and the places nothing is written to.

#include "Internal.hpp"
#include "../Security/Learning/LearningSession.hpp"

#include <catch.hpp>

#include <cstring>
#include <fstream>
#include <memory>
#include <random>
#include <vector>

using namespace GView::App;
using GView::Security::RestrictedMode::Feature;
namespace RestrictedMode = GView::Security::RestrictedMode;
namespace Learning       = GView::Security::Learning;
namespace fs             = std::filesystem;

namespace
{
constexpr size_t DIGEST_SIZE = 32;

struct ScratchFolder {
    fs::path path;
    ScratchFolder()
    {
        std::random_device rd;
        path = fs::temp_directory_path() / ("gview-filecache-test-" + std::to_string(rd()) + std::to_string(rd()));
        fs::create_directories(path);
        FileCacheAccess::SetSameLocation(true);
        FileCacheAccess::SetUserFolder(path / "user");
    }
    ~ScratchFolder()
    {
        FileCacheAccess::SetSameLocation(true);
        FileCacheAccess::SetUserFolder({});
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    size_t FilesCount() const
    {
        size_t count = 0;
        for (const auto& entry : fs::recursive_directory_iterator(path))
            count += entry.is_regular_file() ? 1 : 0;
        return count;
    }
};

std::unique_ptr<GView::Object> MakeObject(
      const std::vector<uint8>& content, const fs::path& path, GView::Object::Type type = GView::Object::Type::File, std::u16string_view name = u"sample.bin")
{
    auto file = std::make_unique<AppCUI::OS::MemoryFile>();
    REQUIRE(file->Create(content.data(), content.size()));
    GView::Utils::DataCache cache;
    REQUIRE(cache.Init(std::move(file), 1)); // 64K cache
    const auto pathText = path.u16string();
    // AppCUI copies an empty UTF-16 text with memcpy into a buffer that is not allocated (UBSan): an empty path is given as ASCII
    if (pathText.empty())
        return std::make_unique<GView::Object>(type, std::move(cache), nullptr, name, std::string_view(""), 0);
    return std::make_unique<GView::Object>(type, std::move(cache), nullptr, name, std::u16string_view(pathText), 0);
}

std::string ReadFile(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void WriteFile(const fs::path& path, std::string_view content)
{
    std::ofstream out(path, std::ios::binary);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    REQUIRE(out.good());
}

fs::path With(fs::path path, std::string_view suffix)
{
    path += suffix;
    return path;
}

std::string U32(uint32 value)
{
    return std::string(reinterpret_cast<const char*>(&value), sizeof(value));
}
std::string Text(std::string_view text)
{
    return U32(static_cast<uint32>(text.size())) + std::string(text);
}
std::string Header(uint32 ownersCount, uint32 version = 1)
{
    return "GVFC" + U32(version) + U32(ownersCount);
}
// an owner with another content of the file as identity
std::string Owner(std::string_view name, const std::vector<std::pair<std::string, std::string>>& records)
{
    std::string result = Text(name) + std::string(sizeof(uint64) + DIGEST_SIZE, '\x11') + U32(static_cast<uint32>(records.size()));
    for (const auto& [recordName, data] : records)
        result += Text(recordName) + Text(data);
    return result;
}

const std::vector<uint8> CONTENT(1000, 0x5A);

struct ActivePolicy {
    explicit ActivePolicy(std::vector<Feature> features)
    {
        RestrictedMode::Policy policy;
        policy.id                      = "filecache_test";
        policy.disabledFeatures        = std::move(features);
        policy.bestEffortScreenProtect = false;
        RestrictedMode::Internal::ActivationReport report;
        REQUIRE(RestrictedMode::Internal::Activate(policy, report).ok);
    }
    ~ActivePolicy()
    {
        RestrictedMode::Internal::Deactivate();
    }
};

// the object is shown by a window of a course
struct CourseWindow {
    const GView::Object* object;
    CourseWindow(const GView::Object* object, Learning::DeliveryMode mode, Learning::WorkspaceRole role) : object(object)
    {
        Learning::ItemBinding binding;
        binding.item = "item";
        binding.mode = mode;
        binding.role = role;
        Learning::GetSession().SetPendingBinding(std::move(binding));
        Learning::Hooks::OnFileWindowCreated(object);
    }
    ~CourseWindow()
    {
        Learning::Hooks::OnFileWindowClosed(object);
    }
};
} // namespace

TEST_CASE("FileCache: round trip and owners", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample    = scratch.path / "sample.bin";
    const auto cachePath = With(sample, ".gview.cache");
    auto object          = MakeObject(CONTENT, sample);

    FileCache closed;
    REQUIRE(closed.GetStatus() == FileCacheStatus::Closed);
    REQUIRE_FALSE(closed.Set("a", std::string_view("1")));
    REQUIRE_FALSE(closed.Save().ok);

    FileCache first;
    REQUIRE(first.Open(object.get(), "First") == FileCacheStatus::NoRecords);
    REQUIRE(first.Set("b", std::string_view("two")));
    REQUIRE(first.Set("a", std::string_view("one")));
    REQUIRE(first.Set("empty", BufferView()));
    REQUIRE_FALSE(fs::exists(cachePath)); // nothing before Save
    REQUIRE(first.Save().ok);
    REQUIRE(scratch.FilesCount() == 1); // no temporary file is left

    // another owner opened before the first one saves again: both keep their records
    FileCache second;
    REQUIRE(second.Open(object.get(), "Second") == FileCacheStatus::NoRecords);
    REQUIRE(second.Set("a", std::string_view("other")));
    REQUIRE(first.Set("a", std::string_view("changed")));
    REQUIRE(first.Remove("b"));
    REQUIRE_FALSE(first.Remove("b"));
    REQUIRE(first.Save().ok);
    REQUIRE(second.Save().ok);

    FileCache loaded;
    REQUIRE(loaded.Open(object.get(), "First") == FileCacheStatus::Loaded);
    REQUIRE(loaded.GetErrorText().empty());
    REQUIRE(loaded.GetRecordsCount() == 2);
    REQUIRE(loaded.GetRecordName(0) == "a");
    REQUIRE(loaded.GetRecordName(1) == "empty");
    REQUIRE(loaded.GetRecordName(2).empty());
    REQUIRE(static_cast<std::string_view>(loaded.Get("a")) == "changed");
    REQUIRE(loaded.Contains("empty"));
    REQUIRE(loaded.Get("empty").Empty());
    REQUIRE_FALSE(loaded.Contains("b"));
    REQUIRE(loaded.Open(object.get(), "Second") == FileCacheStatus::Loaded);
    REQUIRE(static_cast<std::string_view>(loaded.Get("a")) == "other");

    // a move keeps the records, the source is closed
    FileCache moved(std::move(loaded));
    REQUIRE(moved.Contains("a"));
    REQUIRE(loaded.GetStatus() == FileCacheStatus::Closed);

    // the same records give the same file, whatever the order they were saved in
    const auto saved = ReadFile(cachePath);
    REQUIRE(second.Save().ok);
    REQUIRE(first.Save().ok);
    REQUIRE(ReadFile(cachePath) == saved);

    // the last owner without records removes the file
    first.Clear();
    REQUIRE(first.Save().ok);
    REQUIRE(second.Open(object.get(), "First") == FileCacheStatus::NoRecords);
    REQUIRE(second.Open(object.get(), "Second") == FileCacheStatus::Loaded);
    second.Clear();
    REQUIRE(second.Save().ok);
    REQUIRE(scratch.FilesCount() == 0);
}

TEST_CASE("FileCache: format", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample = scratch.path / "sample.bin";
    auto object       = MakeObject(CONTENT, sample);
    FileCache cache;
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::NoRecords);
    REQUIRE(cache.Set("b", std::string_view("xy")));
    REQUIRE(cache.Set("a", std::string_view("z")));
    REQUIRE(cache.Save().ok);

    GView::Hashes::OpenSSLHash hash(GView::Hashes::OpenSSLHashKind::Sha256);
    REQUIRE(hash.Update(CONTENT.data(), static_cast<uint32>(CONTENT.size())));
    REQUIRE(hash.Final());
    const uint64 size   = CONTENT.size();
    const auto expected = Header(1) + Text("PE") + std::string(reinterpret_cast<const char*>(&size), sizeof(size)) +
                          std::string(reinterpret_cast<const char*>(hash.Get()), DIGEST_SIZE) + U32(2) + Text("a") + Text("z") + Text("b") + Text("xy");
    REQUIRE(ReadFile(With(sample, ".gview.cache")) == expected);
}

TEST_CASE("FileCache: limits", "[FileCache]")
{
    ScratchFolder scratch;
    auto object = MakeObject(CONTENT, scratch.path / "sample.bin");
    FileCache cache;
    for (const auto& owner : { std::string(), std::string("a/b"), std::string("a b"), std::string(FileCache::MAX_OWNER_SIZE + 1, 'a') })
        REQUIRE(cache.Open(object.get(), owner) == FileCacheStatus::Closed);
    REQUIRE(cache.Open(nullptr, "PE") == FileCacheStatus::Closed);

    REQUIRE(cache.Open(object.get(), std::string(FileCache::MAX_OWNER_SIZE, 'a')) == FileCacheStatus::NoRecords);
    const std::string_view data = "data";
    REQUIRE_FALSE(cache.Set("", data));
    REQUIRE_FALSE(cache.Set("a\n", data));
    REQUIRE_FALSE(cache.Set("\xC8", data));
    REQUIRE_FALSE(cache.Set(std::string(FileCache::MAX_RECORD_NAME_SIZE + 1, 'n'), data));
    REQUIRE(cache.Set(std::string(FileCache::MAX_RECORD_NAME_SIZE, 'n'), data));
    // only the size is looked at
    REQUIRE_FALSE(cache.Set("big", BufferView(data.data(), static_cast<size_t>(FileCache::MAX_RECORD_SIZE) + 1)));
    REQUIRE_FALSE(cache.Contains("big"));
    REQUIRE(cache.Save().ok);
    REQUIRE(cache.Open(object.get(), std::string(FileCache::MAX_OWNER_SIZE, 'a')) == FileCacheStatus::Loaded);

    // the owners
    for (uint32 index = 1; index < FileCache::MAX_OWNERS_COUNT; index++) {
        REQUIRE(cache.Open(object.get(), "owner" + std::to_string(index)) == FileCacheStatus::NoRecords);
        REQUIRE(cache.Set("record", data));
        REQUIRE(cache.Save().ok);
    }
    REQUIRE(cache.Open(object.get(), "TooMany") == FileCacheStatus::NoRecords);
    REQUIRE(cache.Set("record", data));
    REQUIRE_FALSE(cache.Save().ok);
    REQUIRE(cache.Open(object.get(), "owner1") == FileCacheStatus::Loaded);
}

TEST_CASE("FileCache: malformed files", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample    = scratch.path / "sample.bin";
    const auto cachePath = With(sample, ".gview.cache");
    auto object          = MakeObject(CONTENT, sample);

    const auto rejected = [&](const std::string& content) {
        WriteFile(cachePath, content);
        FileCache cache;
        const auto status = cache.Open(object.get(), "PE", true);
        return status == FileCacheStatus::Rejected && cache.GetRecordsCount() == 0 && !cache.GetErrorText().empty();
    };
    const auto valid = Header(2) + Owner("PE", { { "a", "123" }, { "b", "" } }) + Owner("ZIP", { { "a", "4" } });
    REQUIRE_FALSE(rejected(valid));
    for (size_t size = 0; size < valid.size(); size++) { // truncated anywhere
        CAPTURE(size);
        REQUIRE(rejected(valid.substr(0, size)));
    }
    REQUIRE(rejected(valid + '\0'));
    REQUIRE(rejected("X" + valid.substr(1)));
    REQUIRE(rejected(Header(0, 0)));
    REQUIRE(rejected(Header(0, 2))); // a newer version
    REQUIRE(rejected(Header(1)));
    REQUIRE(rejected(Header(0xFFFFFFFF) + Owner("PE", {})));
    REQUIRE(rejected(Header(FileCache::MAX_OWNERS_COUNT + 1) + Owner("PE", {})));
    // the order and the names
    REQUIRE(rejected(Header(2) + Owner("PE", {}) + Owner("PE", {})));
    REQUIRE(rejected(Header(2) + Owner("ZIP", {}) + Owner("PE", {})));
    REQUIRE(rejected(Header(1) + Owner("", {})));
    REQUIRE(rejected(Header(1) + Owner("../PE", {})));
    REQUIRE(rejected(Header(1) + Owner(std::string(FileCache::MAX_OWNER_SIZE + 1, 'a'), {})));
    REQUIRE(rejected(Header(1) + Owner("PE", { { "a", "1" }, { "a", "2" } })));
    REQUIRE(rejected(Header(1) + Owner("PE", { { "b", "1" }, { "a", "2" } })));
    REQUIRE(rejected(Header(1) + Owner("PE", { { "", "1" } })));
    REQUIRE(rejected(Header(1) + Owner("PE", { { std::string("a\0b", 3), "1" } })));
    REQUIRE(rejected(Header(1) + Owner("PE", { { std::string(FileCache::MAX_RECORD_NAME_SIZE + 1, 'a'), "1" } })));
    // an error in the records of another owner
    REQUIRE(rejected(Header(2) + Owner("PE", { { "a", "1" } }) + Owner("ZIP", { { "", "1" } })));
    // sizes and counts bigger than the file
    const auto identity = std::string(sizeof(uint64) + DIGEST_SIZE, '\0');
    for (const uint32 size : { 5u, FileCache::MAX_RECORD_SIZE, FileCache::MAX_RECORD_SIZE + 1, 0x7FFFFFFFu, 0xFFFFFFFCu, 0xFFFFFFFFu }) {
        CAPTURE(size);
        REQUIRE(rejected(Header(1) + U32(size) + "PE" + identity + U32(0)));
        REQUIRE(rejected(Header(1) + Text("PE") + identity + U32(size) + Text("a") + Text("1")));
        REQUIRE(rejected(Header(1) + Text("PE") + identity + U32(1) + U32(size) + "a" + Text("1")));
        REQUIRE(rejected(Header(1) + Text("PE") + identity + U32(1) + Text("a") + U32(size) + "1"));
    }

    // too big, without its content on the disk where the file system can do it
    WriteFile(cachePath, valid);
    std::error_code ec;
    fs::resize_file(cachePath, static_cast<uintmax_t>(FileCache::MAX_FILE_SIZE) + 1, ec);
    if (!ec) {
        FileCache cache;
        REQUIRE(cache.Open(object.get(), "PE", true) == FileCacheStatus::Rejected);
    }
    // a folder with the name of the cache file
    fs::remove(cachePath);
    fs::create_directory(cachePath);
    FileCache cache;
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Rejected);
    REQUIRE(cache.Set("a", std::string_view("1")));
    REQUIRE_FALSE(cache.Save().ok);
    REQUIRE(fs::is_directory(cachePath));
}

TEST_CASE("FileCache: a file that can not be used is not lost", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample     = scratch.path / "sample.bin";
    const auto cachePath  = With(sample, ".gview.cache");
    const auto backupPath = With(cachePath, ".bak");
    auto object           = MakeObject(CONTENT, sample);
    FileCache cache;

    const auto newer = Header(0, 7) + "something";
    WriteFile(cachePath, newer);
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Rejected);
    REQUIRE(cache.Save().ok); // nothing to write
    REQUIRE(ReadFile(cachePath) == newer);
    REQUIRE_FALSE(fs::exists(backupPath));
    REQUIRE(cache.Set("a", std::string_view("1")));
    REQUIRE(cache.Save().ok);
    REQUIRE(ReadFile(backupPath) == newer);
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Loaded);
    // only once
    REQUIRE(cache.Save().ok);
    REQUIRE(ReadFile(backupPath) == newer);

    // the file was replaced by a bad one after it was opened
    WriteFile(cachePath, "bad");
    REQUIRE(cache.Save().ok);
    REQUIRE(ReadFile(backupPath) == "bad");

    // the owner does not accept its records
    const auto before = ReadFile(cachePath);
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Loaded);
    cache.KeepBackupOnSave();
    cache.Clear();
    REQUIRE(cache.Set("b", std::string_view("2")));
    REQUIRE(cache.Save().ok);
    REQUIRE(ReadFile(backupPath) == before);
    REQUIRE(scratch.FilesCount() == 2);

    // the copy can not be written: the cache file stays
    fs::remove(backupPath);
    fs::create_directory(backupPath);
    WriteFile(backupPath / "file", "x");
    WriteFile(cachePath, "bad");
    REQUIRE_FALSE(cache.Save().ok);
    REQUIRE(ReadFile(cachePath) == "bad");
    REQUIRE(scratch.FilesCount() == 2);
}

TEST_CASE("FileCache: changed file", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample    = scratch.path / "sample.bin";
    const auto cachePath = With(sample, ".gview.cache");
    std::vector<uint8> content(300000);
    for (size_t index = 0; index < content.size(); index++)
        content[index] = static_cast<uint8>(index * 7);
    FileCache cache;
    for (const auto owner : { "PE", "Zones" }) {
        auto object = MakeObject(content, sample);
        REQUIRE(cache.Open(object.get(), owner) == FileCacheStatus::NoRecords);
        REQUIRE(cache.Set("a", std::string_view("1")));
        REQUIRE(cache.Save().ok);
    }
    for (const size_t position : { size_t(0), size_t(0xFFFF), content.size() - 0x10000, content.size() - 1 }) {
        CAPTURE(position);
        auto changed = content;
        changed[position] ^= 1;
        auto object = MakeObject(changed, sample);
        REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::OtherFile);
        REQUIRE(cache.GetRecordsCount() == 0);
        REQUIRE(cache.Open(object.get(), "Zones", true) == FileCacheStatus::Loaded);
    }
    auto longer = content;
    longer.push_back(0);
    auto object = MakeObject(longer, sample);
    // a save for the new content does not make the records of the other owner valid for it
    REQUIRE(cache.Open(object.get(), "Zones", true) == FileCacheStatus::Loaded);
    REQUIRE(cache.Save().ok);
    REQUIRE_FALSE(fs::exists(With(cachePath, ".bak")));
    REQUIRE(cache.Open(object.get(), "Zones") == FileCacheStatus::Loaded);
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::OtherFile);
    REQUIRE(cache.Set("a", std::string_view("2")));
    REQUIRE(cache.Save().ok);
    REQUIRE(fs::exists(With(cachePath, ".bak")));
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Loaded);

    // an empty file has a cache too
    auto empty = MakeObject({}, scratch.path / "empty.bin");
    REQUIRE(cache.Open(empty.get(), "PE") == FileCacheStatus::NoRecords);
}

TEST_CASE("FileCache: location", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample = scratch.path / "sample.bin";
    auto object       = MakeObject(CONTENT, sample);
    FileCache cache;
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::NoRecords);
    REQUIRE(FileCacheAccess::GetPath(cache) == With(sample, ".gview.cache"));

    // the folder of the user: one file per path, the folder is created by the first save
    FileCacheAccess::SetSameLocation(false);
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::NoRecords);
    const auto userPath = FileCacheAccess::GetPath(cache);
    REQUIRE(userPath.parent_path() == scratch.path / "user");
    REQUIRE(userPath.filename().string().starts_with("sample.bin."));
    REQUIRE(userPath.filename().string().ends_with(".gview.cache"));
    REQUIRE(cache.Set("a", std::string_view("1")));
    REQUIRE(cache.Save().ok);
    REQUIRE(fs::exists(userPath));
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Loaded);
    auto other = MakeObject(CONTENT, scratch.path / "folder" / "sample.bin");
    REQUIRE(cache.Open(other.get(), "PE") == FileCacheStatus::NoRecords);
    REQUIRE(FileCacheAccess::GetPath(cache) != userPath);

    // an extracted object: its name and its path come from the archive, they never select the place; the content is the key
    FileCacheAccess::SetSameLocation(true);
    const auto memory = GView::Object::Type::MemoryBuffer;
    auto entry        = MakeObject(CONTENT, scratch.path / ".." / "evil.exe", memory, u"../../evil.exe");
    REQUIRE(cache.Open(entry.get(), "PE") == FileCacheStatus::NoRecords);
    const auto entryPath = FileCacheAccess::GetPath(cache);
    REQUIRE(entryPath.parent_path() == scratch.path / "user");
    REQUIRE(entryPath.filename().string().starts_with("evil.exe."));
    auto sameContent = MakeObject(CONTENT, "", memory, u"evil.exe");
    REQUIRE(cache.Open(sameContent.get(), "PE") == FileCacheStatus::NoRecords);
    REQUIRE(FileCacheAccess::GetPath(cache) == entryPath);
    auto otherContent = MakeObject({ 1, 2, 3 }, "", memory, u"evil.exe");
    REQUIRE(cache.Open(otherContent.get(), "PE") == FileCacheStatus::NoRecords);
    REQUIRE(FileCacheAccess::GetPath(cache) != entryPath);

    auto noPath = MakeObject(CONTENT, "");
    REQUIRE(cache.Open(noPath.get(), "PE") == FileCacheStatus::Closed);
    auto folder = MakeObject(CONTENT, sample, GView::Object::Type::Folder);
    REQUIRE(cache.Open(folder.get(), "PE") == FileCacheStatus::Closed);
}

TEST_CASE("FileCache: a failed save keeps the previous file", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample    = scratch.path / "sample.bin";
    const auto cachePath = With(sample, ".gview.cache");
    auto object          = MakeObject(CONTENT, sample);
    FileCache cache;
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::NoRecords);
    REQUIRE(cache.Set("a", std::string_view("1")));
    REQUIRE(cache.Save().ok);
    const auto before = ReadFile(cachePath);

    // too big: three records of 100 MiB
    const std::vector<uint8> big(100 * 1024 * 1024);
    for (const auto name : { "x", "y", "z" })
        REQUIRE(cache.Set(name, BufferView(big.data(), big.size())));
    REQUIRE_FALSE(cache.Save().ok);
    REQUIRE(ReadFile(cachePath) == before);
    REQUIRE(scratch.FilesCount() == 1);
    for (const auto name : { "x", "y", "z" })
        REQUIRE(cache.Remove(name));

#if defined(BUILD_FOR_WINDOWS)
    // it can not be replaced: opened by somebody else without FILE_SHARE_DELETE
    REQUIRE(cache.Set("a", std::string_view("2")));
    {
        AppCUI::OS::File locked;
        REQUIRE(locked.OpenRead(cachePath));
        REQUIRE_FALSE(cache.Save().ok);
        REQUIRE(scratch.FilesCount() == 1); // without the temporary file
    }
    REQUIRE(ReadFile(cachePath) == before);
    REQUIRE(cache.Save().ok);
    REQUIRE(ReadFile(cachePath) != before);
#endif
}

TEST_CASE("FileCache: policy", "[FileCache]")
{
    ScratchFolder scratch;
    const auto sample = scratch.path / "sample.bin";
    auto object       = MakeObject(CONTENT, sample);
    FileCache cache;
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::NoRecords);
    REQUIRE(cache.Set("a", std::string_view("1")));
    {
        // Export restricted, also when the policy starts after Open: the cache can be read, not written
        ActivePolicy policy({ Feature::Export });
        REQUIRE_FALSE(cache.Save().ok);
        REQUIRE(scratch.FilesCount() == 0);
        REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::NoRecords);
        REQUIRE(cache.Set("a", std::string_view("1")));
        REQUIRE_FALSE(cache.Save().ok);
        REQUIRE(scratch.FilesCount() == 0);
    }
    REQUIRE(cache.Save().ok);
    const auto before = ReadFile(With(sample, ".gview.cache"));
    {
        ActivePolicy policy({ Feature::Export });
        cache.Clear(); // a removal is a write too
        REQUIRE_FALSE(cache.Save().ok);
        REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Loaded);
    }
    REQUIRE(cache.Set("a", std::string_view("2")));

    const auto blocked = [&](Learning::DeliveryMode mode, Learning::WorkspaceRole role) {
        CourseWindow window(object.get(), mode, role);
        REQUIRE_FALSE(cache.Save().ok); // opened before
        FileCache other;
        REQUIRE(other.Open(object.get(), "PE") == FileCacheStatus::Blocked);
        REQUIRE(other.GetRecordsCount() == 0);
        REQUIRE_FALSE(other.Set("a", std::string_view("3")));
        REQUIRE_FALSE(other.Save().ok);
        REQUIRE(ReadFile(With(sample, ".gview.cache")) == before);
    };
    blocked(Learning::DeliveryMode::Memory, Learning::WorkspaceRole::Student);
    blocked(Learning::DeliveryMode::File, Learning::WorkspaceRole::Solution);
    blocked(Learning::DeliveryMode::File, Learning::WorkspaceRole::Replay);
    {
        // an object extracted while memory-only content is opened
        CourseWindow window(object.get(), Learning::DeliveryMode::Memory, Learning::WorkspaceRole::Student);
        auto extracted = MakeObject(CONTENT, "", GView::Object::Type::MemoryBuffer);
        Learning::Hooks::OnFileWindowCreated(extracted.get());
        REQUIRE(cache.Open(extracted.get(), "PE") == FileCacheStatus::Blocked);
        Learning::Hooks::OnFileWindowClosed(extracted.get());
    }
    // the task of a student in file mode
    CourseWindow window(object.get(), Learning::DeliveryMode::File, Learning::WorkspaceRole::Student);
    REQUIRE(cache.Open(object.get(), "PE") == FileCacheStatus::Loaded);
    REQUIRE(cache.Save().ok);
}

TEST_CASE("FileCache: setting", "[FileCache]")
{
    static constexpr std::string_view KEY = "Config.CacheSameLocationAsAnalyzedFile";
    const auto read                       = [](std::string_view text) {
        AppCUI::Utils::IniObject ini;
        REQUIRE(ini.CreateFromString(text));
        const bool value = FileCacheAccess::ReadSameLocation(ini);
        // "GView reset" keeps the value, under the new key only
        FileCacheAccess::UpdateSettings(ini);
        REQUIRE(ini.GetSection("GView").GetValue(KEY).ToBool(!value) == value);
        REQUIRE_FALSE(ini.GetSection("View.Dissasm").HasValue(KEY));
        REQUIRE(FileCacheAccess::ReadSameLocation(ini) == value);
        return value;
    };
    REQUIRE(read("[GView]\nConfig.CacheSize = 1\n"));
    REQUIRE_FALSE(read("[View.Dissasm]\nConfig.CacheSameLocationAsAnalyzedFile = false\n"));
    REQUIRE_FALSE(read("[GView]\nConfig.CacheSameLocationAsAnalyzedFile = false\n[View.Dissasm]\nConfig.CacheSameLocationAsAnalyzedFile = true\n"));
    REQUIRE(read("[GView]\nConfig.CacheSameLocationAsAnalyzedFile = true\n[View.Dissasm]\nConfig.CacheSameLocationAsAnalyzedFile = false\n"));
}
