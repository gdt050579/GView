// The records of the disassembly view in the cache of the file (GView::App::FileCache) and the old .dissasm.cache files that are still
// read (DissasmLegacyCache.hpp)
#include "tests_dissasm_fixture.hpp"
#include "DissasmAnalysisExport.hpp"

#include <fstream>
#include <random>

using GView::App::FileCache;
using GView::App::FileCacheAccess;
using GView::App::FileCacheStatus;

namespace
{
// an empty folder for the analysed file, the cache folder of the user is inside it
struct CacheTestFolder {
    std::filesystem::path path;
    CacheTestFolder()
    {
        std::random_device rd;
        path = std::filesystem::temp_directory_path() / ("gview_dissasm_cache_" + std::to_string(rd()) + std::to_string(rd()));
        std::filesystem::create_directories(path);
        FileCacheAccess::SetUserFolder(path / "user");
    }
    ~CacheTestFolder()
    {
        FileCacheAccess::SetUserFolder({});
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::filesystem::path File(std::string_view suffix = "") const
    {
        auto file = path / "sample.bin";
        file += suffix;
        return file;
    }
};

std::string ReadWholeFile(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void WriteWholeFile(const std::filesystem::path& path, std::string_view content)
{
    std::ofstream out(path, std::ios::binary);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    REQUIRE(out.good());
}

std::vector<unsigned char> SampleCode()
{
    std::vector<unsigned char> file = {
        0x48, 0x83, 0xEC, 0x28,       // 0x00: sub rsp, 0x28
        0xE8, 0x17, 0x00, 0x00, 0x00, // 0x04: call 0x20
        0x48, 0x83, 0xC4, 0x28,       // 0x09: add rsp, 0x28
        0xC3,                         // 0x0D: ret
    };
    file.resize(0x20, 0xCC);
    file.insert(file.end(), { 0x31, 0xC0, 0xFF, 0xC0, 0xC3 }); // 0x20: xor eax, eax; inc eax; ret
    file.resize(0x40, 0xCC);
    file.resize(0x60, 0x11); // not in the zone
    return file;
}
constexpr uint64 CODE_SIZE = 0x40;

struct CacheTestView : DissasmTestView {
    CacheTestView(const CacheTestFolder& folder, std::vector<unsigned char> file = SampleCode())
        : DissasmTestView(std::move(file), { { 0, CODE_SIZE } }, folder.File().u16string())
    {
    }
    DissasmCodeZone& CodeZone()
    {
        for (auto& zone : DissasmTestInstance::GetParseZones(*view))
            if (zone->zoneType == DissasmParseZoneType::DissasmCodeParseZone)
                return static_cast<DissasmCodeZone&>(*zone);
        FAIL("no code zone");
        return static_cast<DissasmCodeZone&>(*DissasmTestInstance::GetParseZones(*view)[0]);
    }
    void Load()
    {
        DissasmTestInstance::LoadCache(*view);
        Paint();
        REQUIRE(Settle());
    }
    void Rename(const std::string& name)
    {
        const auto line = CodeZone().GetLabelDisplayLine(0x20);
        REQUIRE(line.has_value());
        REQUIRE(CodeZone().RenameLabel(line.value(), CodeZone().GetLabelNameAt(0x20), name));
    }
    std::string Name()
    {
        return CodeZone().GetLabelNameAt(0x20);
    }
    void Save()
    {
        DissasmTestInstance::SaveCache(*view);
    }
    DissasmCache& Cache()
    {
        return DissasmTestInstance::GetCacheData(*view);
    }
};

// the records of the view, as an older version wrote them
std::vector<std::pair<std::string, std::vector<uint8>>> LegacyRecords(const DissasmCache& cache)
{
    std::vector<std::pair<std::string, std::vector<uint8>>> records;
    for (const auto& [name, entry] : cache.zonesData) {
        const auto data = reinterpret_cast<const uint8*>(entry.data.get());
        records.emplace_back(name, std::vector<uint8>(data, data + entry.size));
    }
    return records;
}

// saves `name` for the function at 0x20 in an old file only
void WriteLegacyFile(const CacheTestFolder& folder, const std::string& name)
{
    CacheTestView view(folder);
    view.Paint();
    REQUIRE(view.Settle());
    view.Rename(name);
    view.Save();
    REQUIRE(WriteLegacyCacheFile(folder.File(".dissasm.cache"), DISSASM_CACHE_VERSION, LegacyRecords(view.Cache())));
    REQUIRE(std::filesystem::remove(folder.File(".gview.cache")));
}

std::string Analyze(const CacheTestFolder& folder)
{
    auto file       = SampleCode();
    auto memoryFile = std::make_unique<AppCUI::OS::MemoryFile>();
    REQUIRE(memoryFile->Create(file.data(), file.size()));
    GView::Utils::DataCache cache;
    REQUIRE(cache.Init(std::move(memoryFile), 0x10000));
    DummyType type;
    const auto path = folder.File().u16string();
    GView::Object object(GView::Object::Type::File, std::move(cache), &type, "sample.bin", std::u16string_view(path), 0);
    Settings settings;
    settings.AddDisassemblyZone(0, CODE_SIZE, 0, DisassemblyLanguage::x64);
    std::string json, error;
    REQUIRE(BuildAnalysisJson(&object, settings, json, error));
    return json;
}
} // namespace

TEST_CASE("DissasmLegacyCacheFilePath", "[Dissasm]Cache")
{
    // next to the analysed file
    REQUIRE(GetLegacyCacheFilePath(u"/samples/a.exe", true) == std::filesystem::path(u"/samples/a.exe.dissasm.cache"));

    // in the old cache folder of the user: one file per analysed file
    const std::filesystem::path folder = u"/cache";
    const auto first                   = GetLegacyCacheFilePath(u"/samples/a.exe", false, folder);
    const auto second                  = GetLegacyCacheFilePath(u"/other/a.exe", false, folder);
    REQUIRE(first.parent_path() == folder);
    REQUIRE(first.filename().u8string().starts_with(u8"a.exe."));
    REQUIRE(first.filename().u8string().ends_with(u8".dissasm.cache"));
    REQUIRE(first != second);
    REQUIRE(first == GetLegacyCacheFilePath(u"/samples/a.exe", false, folder)); // the same file every time
}

TEST_CASE("DissasmLegacyCacheFileVersions", "[Dissasm]Cache")
{
    static_assert(DISSASM_CACHE_OLDEST_LOADABLE_VERSION <= DISSASM_CACHE_VERSION);
    CacheTestFolder folder;
    const auto path = folder.File(".dissasm.cache");

    // the files written before the version record are version 1
    REQUIRE(WriteLegacyCacheFile(path, 0, { { "zone", { 1, 2, 3 } } }));
    {
        DissasmCache cache;
        REQUIRE(ReadLegacyCacheFile(cache, path));
        REQUIRE(cache.fileVersion == 1);
        REQUIRE(cache.zonesData.size() == 1);
    }
    // the last version: the version record is not a zone record
    REQUIRE(WriteLegacyCacheFile(path, DISSASM_CACHE_VERSION, { { "zone", { 1, 2, 3 } } }));
    {
        DissasmCache cache;
        REQUIRE(ReadLegacyCacheFile(cache, path));
        REQUIRE(cache.fileVersion == DISSASM_CACHE_VERSION);
        REQUIRE(cache.zonesData.size() == 1);
        REQUIRE(!cache.zonesData.contains(std::string(DISSASM_CACHE_VERSION_RECORD)));
    }
    // a newer version is not loaded
    REQUIRE(WriteLegacyCacheFile(path, DISSASM_CACHE_VERSION + 1, { { "zone", { 1, 2, 3 } } }));
    {
        DissasmCache cache;
        REQUIRE(!ReadLegacyCacheFile(cache, path));
    }
    // a version record that is not a 32 bit number
    REQUIRE(WriteLegacyCacheFile(path, 0, { { std::string(DISSASM_CACHE_VERSION_RECORD), { 2, 0 } } }));
    {
        DissasmCache cache;
        REQUIRE(!ReadLegacyCacheFile(cache, path));
    }
    // sizes bigger than the file
    for (const std::string_view content :
         { std::string_view("\1\0\0\0\xFF\xFF\xFF\xFFzone", 12), std::string_view("\1\0\0\0\1\0\0\0z\xFC\xFF\xFF\xFF", 13), std::string_view("\1\0", 2) }) {
        WriteWholeFile(path, content);
        DissasmCache cache;
        REQUIRE(!ReadLegacyCacheFile(cache, path));
    }
}

TEST_CASE("DissasmCacheRecords", "[Dissasm]Cache")
{
    CacheTestFolder folder;
    CacheTestView view(folder);
    const auto obj = DissasmTestInstance::GetViewedObject(*view.view);

    DissasmCache cache;
    FileCache file;
    REQUIRE(file.Open(obj, DISSASM_CACHE_OWNER) == FileCacheStatus::NoRecords);
    REQUIRE(!cache.WriteRecords(file)); // nothing to save
    const std::byte data[] = { std::byte{ 1 }, std::byte{ 2 }, std::byte{ 3 } };
    REQUIRE(cache.AddRegion("zone", data, sizeof(data)));
    REQUIRE(cache.AddRegion("empty", data, 0));
    REQUIRE(cache.AddRegion("DissasmParseZoneType." + std::string(500, '1'), data, 1)); // from a crafted old file: left out
    REQUIRE(file.Set("old", std::string_view("replaced")));
    REQUIRE(cache.WriteRecords(file));
    REQUIRE(file.GetRecordsCount() == 3); // with the version

    DissasmCache loaded;
    REQUIRE(loaded.ReadRecords(file));
    REQUIRE(loaded.fileVersion == DISSASM_CACHE_VERSION);
    REQUIRE(loaded.zonesData.size() == 2);
    REQUIRE(loaded.zonesData.at("zone").size == sizeof(data));
    REQUIRE(memcmp(loaded.zonesData.at("zone").data.get(), data, sizeof(data)) == 0);
    REQUIRE(loaded.zonesData.at("empty").size == 0);

    const uint32 newer = DISSASM_CACHE_VERSION + 1;
    REQUIRE(file.Set(DISSASM_CACHE_VERSION_RECORD, BufferView(&newer, sizeof(newer))));
    REQUIRE(!DissasmCache{}.ReadRecords(file));
    REQUIRE(file.Set(DISSASM_CACHE_VERSION_RECORD, BufferView(&newer, 2)));
    REQUIRE(!DissasmCache{}.ReadRecords(file));
    REQUIRE(file.Remove(DISSASM_CACHE_VERSION_RECORD));
    REQUIRE(!DissasmCache{}.ReadRecords(file));
}

TEST_CASE("DissasmCacheMigration", "[Dissasm]Cache")
{
    CacheTestFolder folder;
    const auto newPath = folder.File(".gview.cache");
    const auto oldPath = folder.File(".dissasm.cache");

    SECTION("only an old file: loaded, the next save writes the new one")
    {
        WriteLegacyFile(folder, "from_old");
        const auto oldContent = ReadWholeFile(oldPath);
        DissasmCache old;
        REQUIRE(ReadLegacyCacheFile(old, oldPath));
        {
            CacheTestView view(folder);
            view.Load();
            REQUIRE(view.Cache().hasCache);
            REQUIRE(view.Name() == "from_old");
            REQUIRE(!std::filesystem::exists(newPath));
            view.Save();
        }
        REQUIRE(ReadWholeFile(oldPath) == oldContent); // not changed, not deleted
        REQUIRE(std::filesystem::exists(newPath));
        REQUIRE(!std::filesystem::exists(folder.File(".gview.cache.bak")));

        // the content of the records is the same
        CacheTestView view(folder);
        FileCache file;
        REQUIRE(file.Open(DissasmTestInstance::GetViewedObject(*view.view), DISSASM_CACHE_OWNER) == FileCacheStatus::Loaded);
        REQUIRE(file.GetRecordsCount() == old.zonesData.size() + 1);
        for (const auto& [name, entry] : old.zonesData) {
            CAPTURE(name);
            const auto record = file.Get(name);
            REQUIRE(record.GetLength() == entry.size);
            REQUIRE(memcmp(record.GetData(), entry.data.get(), entry.size) == 0);
        }
        // the old file is not needed any more
        REQUIRE(std::filesystem::remove(oldPath));
        view.Load();
        REQUIRE(view.Name() == "from_old");
    }

    SECTION("both: the new one is used")
    {
        WriteLegacyFile(folder, "from_old");
        {
            CacheTestView view(folder);
            view.Load();
            view.Rename("from_new");
            view.Save();
        }
        CacheTestView view(folder);
        view.Load();
        REQUIRE(view.Name() == "from_new");
    }

    SECTION("a new one with the records of somebody else only: the old one is loaded, the other records stay")
    {
        WriteLegacyFile(folder, "from_old");
        CacheTestView view(folder);
        FileCache file;
        REQUIRE(file.Open(DissasmTestInstance::GetViewedObject(*view.view), "PE") == FileCacheStatus::NoRecords);
        REQUIRE(file.Set("record", std::string_view("data")));
        REQUIRE(file.Save().ok);
        view.Load();
        REQUIRE(view.Name() == "from_old");
        view.Save();
        REQUIRE(file.Open(DissasmTestInstance::GetViewedObject(*view.view), "PE") == FileCacheStatus::Loaded);
        REQUIRE(file.Contains("record"));
        REQUIRE(file.Open(DissasmTestInstance::GetViewedObject(*view.view), DISSASM_CACHE_OWNER) == FileCacheStatus::Loaded);
    }

    SECTION("a corrupted old file: ignored and kept")
    {
        WriteLegacyFile(folder, "from_old");
        const auto content = ReadWholeFile(oldPath);
        const auto corrupt = content.substr(0, content.size() - 1);
        WriteWholeFile(oldPath, corrupt);
        CacheTestView view(folder);
        view.Load();
        REQUIRE(!view.Cache().hasCache);
        REQUIRE(view.Name() != "from_old");
        view.Save();
        REQUIRE(ReadWholeFile(oldPath) == corrupt);
        REQUIRE(std::filesystem::exists(newPath));
    }

    SECTION("an old file of another version of the code: ignored")
    {
        WriteLegacyFile(folder, "from_old");
        auto code = SampleCode();
        code[0x21] ^= 0x08; // xor eax, eax -> xor eax, ecx
        CacheTestView view(folder, code);
        view.Load();
        REQUIRE(!view.Cache().hasCache);
    }

    SECTION("a corrupted new file: the older annotations do not come back, it is kept in a copy")
    {
        WriteLegacyFile(folder, "from_old");
        WriteWholeFile(newPath, "corrupted");
        CacheTestView view(folder);
        view.Load();
        REQUIRE(!view.Cache().hasCache);
        REQUIRE(view.Cache().keepBackupOnSave);
        view.Save();
        REQUIRE(!view.Cache().keepBackupOnSave);
        REQUIRE(ReadWholeFile(folder.File(".gview.cache.bak")) == "corrupted");
    }

    SECTION("a change of the file outside of the zones keeps the annotations, one inside does not")
    {
        {
            CacheTestView view(folder);
            view.Paint();
            REQUIRE(view.Settle());
            view.Rename("mine");
            view.Save();
        }
        auto file  = SampleCode();
        file[0x50] = 0x22;
        {
            CacheTestView same(folder, file);
            same.Load();
            REQUIRE(same.Name() == "mine");
        }
        file[0x21] ^= 0x08;
        CacheTestView other(folder, file);
        other.Load();
        REQUIRE(!other.Cache().hasCache);
        const auto before = ReadWholeFile(newPath);
        other.Save();
        REQUIRE(ReadWholeFile(folder.File(".gview.cache.bak")) == before);
    }
}

TEST_CASE("DissasmCacheAnalyze", "[Dissasm]Cache")
{
    // GView analyze: the same output from the old file and from the new one
    CacheTestFolder folder;
    const auto plain = Analyze(folder);
    WriteLegacyFile(folder, "my_function");
    const auto fromOld = Analyze(folder);
    REQUIRE(fromOld != plain);
    REQUIRE(fromOld.find("my_function") != std::string::npos);
    REQUIRE(!std::filesystem::exists(folder.File(".gview.cache"))); // read only
    {
        CacheTestView view(folder);
        view.Load();
        view.Save();
    }
    REQUIRE(std::filesystem::remove(folder.File(".dissasm.cache")));
    REQUIRE(Analyze(folder) == fromOld);

    // in the folder of the user
    FileCacheAccess::SetSameLocation(false);
    std::filesystem::create_directories(folder.path / "user");
    {
        CacheTestView view(folder);
        FileCache file;
        REQUIRE(file.Open(DissasmTestInstance::GetViewedObject(*view.view), DISSASM_CACHE_OWNER) == FileCacheStatus::NoRecords);
        std::filesystem::rename(folder.File(".gview.cache"), FileCacheAccess::GetPath(file));
    }
    FileCacheAccess::SetSameLocation(true);
    REQUIRE(Analyze(folder) == fromOld);
}
