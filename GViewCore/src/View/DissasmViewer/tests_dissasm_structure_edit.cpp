#include "tests_dissasm_fixture.hpp"
#include "DissasmStructureEdit.hpp"
#include "DissasmZoneEdit.hpp"
#include "DissasmIOHelpers.hpp"

// The structures edited by the user (New / Edit / Delete structure): the rules, the layout, the overlaps with the edited zones, the cache

namespace
{
constexpr uint32 STRUCTURE_FILE_SIZE = 0x1000;

struct StructureEditFile {
    std::vector<GView::Object> objects;

    explicit StructureEditFile(uint32 size = STRUCTURE_FILE_SIZE)
    {
        std::vector<uint8> bytes(size, 0x41); // a text without an end, but for the strings below
        if (size > 0x210) {
            bytes[0x105] = 0; // "AAAAA" at 0x100
            bytes[0x20F] = 0;
        }
        GView::Utils::DataCache cache;
        auto file = std::make_unique<OS::MemoryFile>();
        REQUIRE(file->Create(bytes.data(), bytes.size()));
        REQUIRE(cache.Init(std::move(file), 0x10000));
        objects.push_back(GView::Object(GView::Object::Type::MemoryBuffer, std::move(cache), nullptr, "dummy", "loc", 1));
    }
    Reference<GView::Object> Get()
    {
        return &objects[0];
    }
};

// a view takes the ownership of the data of the settings
struct StructureEditSettings {
    Settings settings;
    std::unique_ptr<SettingsData> data;

    // the plugin: a structure of 8 bytes at 0, an array of 4 bytes at 0x10, code at 0x400, data at 0x800, a collapsible zone at 0xC00
    StructureEditSettings() : data(static_cast<SettingsData*>(settings.data))
    {
        settings.AddVariable(0, "Header", settings.AddType("Header", "UInt16 magic;\nUInt16 res[3];"));
        settings.AddArray(0x10, "table", VariableType::UInt16, 2);
        settings.AddDisassemblyZone(0x400, 0x200, NO_ENTRY_POINT, DisassemblyLanguage::x86, ".text");
        settings.AddDataZone(0x800, 0x100, DisassemblyLanguage::x86, ".data");
        settings.AddCollapsibleZone(0xC00, 0x100);
    }
    SettingsData& operator*()
    {
        return *data;
    }
    SettingsData* operator->()
    {
        return data.get();
    }
};

DissasmZonesLayoutParams MakeStructureParams(Reference<GView::Object> obj, bool showFileContent = true)
{
    DissasmZonesLayoutParams params{};
    params.textSize        = 16;
    params.fileSize        = obj->GetData().GetSize();
    params.showFileContent = showFileContent;
    params.obj             = obj;
    return params;
}

const DissasmParseStructureZone* FindStructureZone(const SettingsData& settings, uint64 offset)
{
    for (const auto& zone : settings.parseZones)
        if (zone->zoneType == DissasmParseZoneType::StructureParseZone && static_cast<const DissasmParseStructureZone&>(*zone).textFileOffset == offset)
            return static_cast<const DissasmParseStructureZone*>(zone.get());
    return nullptr;
}

// the text zones: start, size
std::vector<std::pair<uint64, uint64>> TextZones(const SettingsData& settings)
{
    std::vector<std::pair<uint64, uint64>> result;
    for (const auto& zone : settings.parseZones)
        if (zone->zoneType == DissasmParseZoneType::CollapsibleAndTextZone) {
            const auto& data = static_cast<const CollapsibleAndTextZone&>(*zone).data;
            if (!data.canBeCollapsed)
                result.emplace_back(data.startingOffset, data.size);
        }
    return result;
}

bool HasPart(const std::string& text, std::string_view part)
{
    return text.find(part) != std::string::npos;
}

void ChangeZone(SettingsData& settings, uint64 start, uint64 newStart, uint64 newSize, bool isValid = true)
{
    auto zone              = settings.disassemblyZones.at(start);
    zone.startingZonePoint = newStart;
    zone.size              = newSize;
    DissasmZoneChangePlan plan;
    REQUIRE(PlanDissasmZoneChange(settings, { start, { zone } }, STRUCTURE_FILE_SIZE, plan).ok == isValid);
    if (isValid)
        ApplyDissasmZoneChange(settings, plan, []() {}, [](DissasmCodeZone&, DissasmZoneUserData&) {});
}

struct TestRecordEdit {
    uint64 offset;
    uint8 kind;
    uint32 alignment = 1;
    std::string name{}, definition{};
};

std::vector<std::byte> MakeRecord(const std::vector<TestRecordEdit>& edits, uint64 fileSize = STRUCTURE_FILE_SIZE)
{
    std::vector<std::byte> bytes;
    append_bytes(bytes, static_cast<uint32>(0x45534447));
    append_bytes(bytes, static_cast<uint32>(1));
    append_bytes(bytes, fileSize);
    append_bytes(bytes, static_cast<uint32>(edits.size()));
    for (const auto& edit : edits) {
        append_bytes(bytes, edit.offset);
        append_bytes(bytes, edit.kind);
        if (edit.kind == 0)
            continue;
        append_bytes(bytes, edit.alignment);
        append_string(bytes, edit.name);
        append_string(bytes, edit.definition);
    }
    return bytes;
}

DissasmCachedEdits LoadRecords(
      SettingsData& settings, Reference<GView::Object> obj, const std::vector<std::byte>& structures, const std::vector<std::byte>& zones = {})
{
    DissasmCache cache;
    if (!structures.empty())
        REQUIRE(cache.AddRegion(std::string(DISSASM_USER_STRUCTURES_RECORD), structures.data(), static_cast<uint32>(structures.size())));
    if (!zones.empty())
        REQUIRE(cache.AddRegion(std::string(DISSASM_ZONE_EDITS_RECORD), zones.data(), static_cast<uint32>(zones.size())));
    return ApplyCachedUserEdits(settings, cache, obj);
}

// as the plugin gave them
bool IsUntouched(const SettingsData& settings)
{
    return settings.structureEdits.empty() && settings.dissasmTypeMapped.size() == 2 && settings.dissasmTypeMapped.contains(0) &&
           settings.dissasmTypeMapped.at(0).name == "Header" && settings.dissasmTypeMapped.contains(0x10);
}
} // namespace

TEST_CASE("StructureEditValidation", "[Dissasm]StructureEdit")
{
    StructureEditFile file;
    StructureEditSettings settings;
    const auto add =
          [&](uint64 offset, const std::string& definition, const std::string& name = "Test", StructureAlignment alignment = StructureAlignment::Packed) {
              const size_t before = settings->structureEdits.size();
              const auto status   = AddStructure(*settings, offset, { name, definition, alignment }, file.Get());
              REQUIRE(status.ok == status.message.empty());
              REQUIRE(settings->structureEdits.size() == before + (status.ok ? 1 : 0));
              REQUIRE(settings->dissasmTypeMapped.size() == 2 + settings->structureEdits.size());
              return status.message;
          };

    SECTION("name")
    {
        REQUIRE(HasPart(add(0x100, "UInt8 a;", ""), "name"));
        REQUIRE(HasPart(add(0x100, "UInt8 a;", "   "), "name"));
        for (const char* name : { "a\nb", "a\x7F", "\xC3\xA9", "\x01" })
            REQUIRE(HasPart(add(0x100, "UInt8 a;", name), "name"));
        REQUIRE(HasPart(add(0x100, "UInt8 a;", std::string("a\0b", 3)), "name"));
        REQUIRE(HasPart(add(0x100, "UInt8 a;", std::string(DISSASM_MAX_STRUCTURE_NAME_SIZE + 1, 'a')), "name"));
        REQUIRE(add(0x100, "UInt8 a;", std::string(DISSASM_MAX_STRUCTURE_NAME_SIZE, 'a')).empty());
    }

    SECTION("definition")
    {
        REQUIRE(HasPart(add(0x100, ""), "no fields"));
        REQUIRE(HasPart(add(0x100, "UInt8 a"), "missing"));
        REQUIRE(HasPart(add(0x100, "Float a;"), "unknown type"));
        REQUIRE(HasPart(add(0x100, "UInt8 a;", "Test", static_cast<StructureAlignment>(3)), "alignment"));
        std::string fields;
        for (uint32 index = 0; index < DISSASM_MAX_STRUCTURE_FIELDS; index++)
            fields += "UInt8 a;";
        REQUIRE(HasPart(add(0x100, fields + "UInt8 b;"), "fields"));
        REQUIRE(HasPart(add(0x100, "UInt8 a;" + std::string(DISSASM_MAX_STRUCTURE_DEFINITION_SIZE, ' ')), "definition"));
        REQUIRE(add(0x100, fields).empty());
    }

    SECTION("lines, all the structures together")
    {
        // refused before the cells are built
        const size_t names = settings->structureNames.size();
        REQUIRE(HasPart(add(0x100, "AsciiZ a[16384];AsciiZ b[4294967295];AsciiZ c[1][16384];AsciiZ d[4294967295][4294967295];"), "too many lines"));
        REQUIRE(settings->structureNames.size() == names);
        std::string error;
        for (const char* definition :
             { "UInt8 a[5];", "UInt8 a[0];UInt8 b;", "UInt8 a[3][7];", "UInt8 a[0][3];", "UInt8 a[3][0];", "UInt8 a[99999];", "UInt8 a[9][9999];" }) {
            const auto type = settings->ParseStructureDefinition("t", definition, StructureAlignment::Packed, error);
            REQUIRE(type.has_value());
            REQUIRE(settings->ParseStructureDefinition("t", definition, StructureAlignment::Packed, error, 2, type->GetExpandedSize()).has_value());
            REQUIRE(!settings->ParseStructureDefinition("t", definition, StructureAlignment::Packed, error, 2, type->GetExpandedSize() - 1).has_value());
        }
    }

    SECTION("inside the file")
    {
        REQUIRE(add(0xFFC, "UInt32 a;").empty()); // up to the last byte
        REQUIRE(HasPart(add(0xFF0, "UInt8 a[13];"), "overlap"));
        REQUIRE(HasPart(add(0xFFE, "UInt32 a;"), "past the end"));
        REQUIRE(HasPart(add(0x1000, "UInt8 a;"), "inside the file"));
        REQUIRE(HasPart(add(UINT64_MAX, "UInt8 a;"), "inside the file"));
        REQUIRE(HasPart(add(0xD00, "UInt64 a[4294967295][4294967295];"), "past the end"));
    }

    SECTION("overlap")
    {
        REQUIRE(HasPart(add(0, "UInt8 a;"), "already"));
        REQUIRE(HasPart(add(7, "UInt8 a;"), "structure"));
        REQUIRE(HasPart(add(8, "UInt8 a[9];"), "structure"));
        REQUIRE(HasPart(add(0x3FF, "UInt16 a;"), ".text"));
        REQUIRE(HasPart(add(0x400, "UInt8 a[0];"), ".text")); // at least a byte
        REQUIRE(HasPart(add(0x5FF, "UInt8 a;"), ".text"));
        REQUIRE(HasPart(add(0x300, "UInt8 a[2048];"), ".text"));
        REQUIRE(HasPart(add(0x8FF, "UInt8 a;"), "data zone"));
        REQUIRE(HasPart(add(0xCFF, "UInt8 a;"), "collapsible"));
        REQUIRE(add(8, "UInt8 a[8];").empty()); // between two structures
        REQUIRE(add(0x3FE, "UInt16 a;").empty());
        REQUIRE(add(0x600, "UInt8 a[512];").empty());
        // with the bytes of the strings: 0x100 - 0x106
        REQUIRE(add(0x100, "AsciiZ s;").empty());
        REQUIRE(HasPart(add(0x105, "UInt8 a;"), "structure"));
        REQUIRE(add(0x106, "UInt8 a;").empty());
        REQUIRE(HasPart(add(0x3F0, "AsciiZ s;"), "overlap"));
    }

    SECTION("count")
    {
        for (uint32 index = 0; index < DISSASM_MAX_STRUCTURE_EDITS; index++)
            settings->structureEdits[0x100000 + index] = {};
        REQUIRE(HasPart(AddStructure(*settings, 0x100, { "a", "UInt8 a;" }, file.Get()).message, "too many"));
        REQUIRE(HasPart(DeleteStructure(*settings, 0, file.Get()).message, "too many"));
        REQUIRE(settings->dissasmTypeMapped.size() == 2);
    }
}

TEST_CASE("StructureEditLayout", "[Dissasm]StructureEdit")
{
    StructureEditFile file;
    StructureEditSettings settings;
    using Texts         = std::vector<std::pair<uint64, uint64>>;
    const auto relayout = [&](bool showFileContent) { UpdateDissasmParseZones(*settings, MakeStructureParams(file.Get(), showFileContent)); };
    // every line of every structure is formatted: the names must still be there
    const auto readLines = [&]() {
        std::string text;
        for (const auto& zone : settings->parseZones)
            if (zone->zoneType == DissasmParseZoneType::StructureParseZone)
                for (const auto& line : static_cast<const DissasmParseStructureZone&>(*zone).lines) {
                    text += std::string(line.type->name) + "@" + std::to_string(line.offset);
                    text += FormatStructureString(line, file.Get(), 40) + ";";
                }
        return text;
    };
    relayout(true);
    const auto* code = settings->parseZones[4].get();
    REQUIRE(code->zoneType == DissasmParseZoneType::DissasmCodeParseZone);
    const std::string pluginLines = readLines();

    REQUIRE(AddStructure(*settings, 0x100, { "First", "AsciiZ s;UInt8 a[2];" }, file.Get()).ok);
    relayout(true);
    REQUIRE(FindStructureZone(*settings, 0x100) != nullptr);
    REQUIRE(FindStructureZone(*settings, 0x100)->lines.size() == 5);
    REQUIRE(TextZones(*settings) == Texts{ { 8, 8 }, { 0x14, 0xEC }, { 0x108, 0x2F8 }, { 0x600, 0x200 }, { 0x900, 0x300 }, { 0xD00, 0x300 } });
    REQUIRE(HasPart(readLines(), "First@256;s@256\"AAAAA\";a@262;[0]@262;[1]@263;"));

    REQUIRE(ReplaceStructure(*settings, 0x100, { "Second", "UInt8 a;UInt32 b;", StructureAlignment::Natural }, file.Get()).ok);
    relayout(false);
    REQUIRE(TextZones(*settings).empty());
    REQUIRE(HasPart(readLines(), "Second@256;a@256;b@260;"));
    relayout(true);
    REQUIRE(TextZones(*settings)[2] == std::pair<uint64, uint64>{ 0x108, 0x2F8 });
    // a refused change changes nothing
    REQUIRE(!ReplaceStructure(*settings, 0x100, { "Third", "UInt8 a[1000];" }, file.Get()).ok);
    REQUIRE(settings->dissasmTypeMapped.at(0x100).name == "Second");

    REQUIRE(DeleteStructure(*settings, 0x100, file.Get()).ok);
    REQUIRE(IsUntouched(*settings));
    REQUIRE(!DeleteStructure(*settings, 0x100, file.Get()).ok);
    REQUIRE(!ReplaceStructure(*settings, 0x100, { "a", "UInt8 a;" }, file.Get()).ok);
    REQUIRE(!RestoreStructure(*settings, 0x100, file.Get()).ok);
    for (const bool showFileContent : { false, true }) {
        relayout(showFileContent);
        REQUIRE(FindStructureZone(*settings, 0x100) == nullptr);
        REQUIRE(readLines() == pluginLines);
    }
    REQUIRE(TextZones(*settings)[1] == std::pair<uint64, uint64>{ 0x14, 0x3EC });
    REQUIRE(settings->parseZones[4].get() == code); // the code zone was kept

    // everything deleted: only the zones that are not structures
    REQUIRE(DeleteStructure(*settings, 0, file.Get()).ok);
    REQUIRE(DeleteStructure(*settings, 0x10, file.Get()).ok);
    relayout(true);
    REQUIRE(readLines().empty());
    REQUIRE(TextZones(*settings)[0] == std::pair<uint64, uint64>{ 0, 0x400 });
}

TEST_CASE("StructureEditPlugin", "[Dissasm]StructureEdit")
{
    StructureEditFile file;
    StructureEditSettings settings;
    const auto header = DescribeStructure(settings->dissasmTypeMapped.at(0));
    REQUIRE(header.definition == "UInt16 magic;UInt16 res[3];");
    // a variable of the plugin is a structure with a field
    const auto table = DescribeStructure(settings->dissasmTypeMapped.at(0x10));
    REQUIRE(table.name == "table");
    REQUIRE(table.definition == "UInt16 table[2];");

    // the same texts: no edit
    REQUIRE(ReplaceStructure(*settings, 0, header, file.Get()).ok);
    REQUIRE(ReplaceStructure(*settings, 0x10, table, file.Get()).ok);
    REQUIRE(IsUntouched(*settings));
    REQUIRE(!CanRestoreStructure(*settings, 0));

    REQUIRE(ReplaceStructure(*settings, 0, { "Changed", "UInt8 a;" }, file.Get()).ok);
    REQUIRE(CanRestoreStructure(*settings, 0));
    REQUIRE(DeleteStructure(*settings, 0, file.Get()).ok);
    REQUIRE(settings->structureEdits.size() == 1);
    REQUIRE(!settings->dissasmTypeMapped.contains(0));
    REQUIRE(RestoreStructure(*settings, 0, file.Get()).ok);
    REQUIRE(IsUntouched(*settings));

    // deleted, then written again
    REQUIRE(DeleteStructure(*settings, 0, file.Get()).ok);
    REQUIRE(AddStructure(*settings, 0, header, file.Get()).ok);
    REQUIRE(IsUntouched(*settings));

    // its bytes are taken: it can not come back
    REQUIRE(DeleteStructure(*settings, 0, file.Get()).ok);
    REQUIRE(AddStructure(*settings, 4, { "Other", "UInt8 a;" }, file.Get()).ok);
    REQUIRE(HasPart(RestoreStructure(*settings, 0, file.Get()).message, "overlap"));
    REQUIRE(!AddStructure(*settings, 0, header, file.Get()).ok);
    REQUIRE(DeleteStructure(*settings, 4, file.Get()).ok);
    REQUIRE(RestoreStructure(*settings, 0, file.Get()).ok);

    // what the plugin already did is accepted, no more: past the end of the file, over a zone
    settings.settings.data = settings.data.get();
    settings.settings.AddArray(0xFFE, "end", VariableType::UInt8, 8);
    settings.settings.AddArray(0x3FC, "over", VariableType::UInt8, 8);
    REQUIRE(ReplaceStructure(*settings, 0xFFE, { "renamed", "UInt32 a[2];" }, file.Get()).ok);
    REQUIRE(HasPart(ReplaceStructure(*settings, 0xFFE, { "longer", "UInt8 a[9];" }, file.Get()).message, "past the end"));
    REQUIRE(ReplaceStructure(*settings, 0x3FC, { "renamed", "UInt32 a[2];" }, file.Get()).ok);
    REQUIRE(HasPart(ReplaceStructure(*settings, 0x3FC, { "longer", "UInt8 a[9];" }, file.Get()).message, ".text"));
}

TEST_CASE("StructureEditZones", "[Dissasm]StructureEdit")
{
    StructureEditFile file;
    StructureEditSettings settings;
    // the zone gives up its first bytes, a structure takes them: the zone can not have them again
    ChangeZone(*settings, 0x400, 0x500, 0x100);
    REQUIRE(AddStructure(*settings, 0x480, { "Taken", "UInt32 a;" }, file.Get()).ok);
    REQUIRE(HasPart(AddStructure(*settings, 0x4FF, { "Over", "UInt16 a;" }, file.Get()).message, ".text"));
    ChangeZone(*settings, 0x500, 0x400, 0x200, false);
    ChangeZone(*settings, 0x500, 0x483, 0x100, false);
    // a deleted structure of the plugin gives its bytes to the zone
    REQUIRE(DeleteStructure(*settings, 0x10, file.Get()).ok);
    ChangeZone(*settings, 0x500, 0x10, 0x100);
    REQUIRE(HasPart(RestoreStructure(*settings, 0x10, file.Get()).message, ".text"));
    // the strings count: "A...A" from 0x200 to 0x210
    REQUIRE(AddStructure(*settings, 0x200, { "Text", "AsciiZ s;" }, file.Get()).ok);
    ChangeZone(*settings, 0x10, 0x20F, 0x10, false);
    ChangeZone(*settings, 0x10, 0x210, 0x10);

    // each record needs the other one
    ChangeZone(*settings, 0x210, 0x10, 0x100);
    std::vector<std::byte> structures, zones;
    StructureEditsToBuffer(settings->structureEdits, STRUCTURE_FILE_SIZE, structures);
    ZoneEditsToBuffer(settings->zoneEdits, zones);
    {
        StructureEditSettings loaded;
        const auto result = LoadRecords(*loaded, file.Get(), structures, zones);
        REQUIRE(result.applied);
        REQUIRE(!result.rejected);
        REQUIRE(loaded->dissasmTypeMapped.size() == 3);
        REQUIRE(loaded->dissasmTypeMapped.at(0x480).name == "Taken");
        REQUIRE(loaded->disassemblyZones.contains(0x10));
    }
    {
        StructureEditSettings loaded; // without the zones the structure is over the code
        const auto result = LoadRecords(*loaded, file.Get(), structures);
        REQUIRE(!result.applied);
        REQUIRE(result.rejected);
        REQUIRE(IsUntouched(*loaded));
    }
    {
        StructureEditSettings loaded; // without the structures the zone is over the one of the plugin
        const auto result = LoadRecords(*loaded, file.Get(), {}, zones);
        REQUIRE(!result.applied);
        REQUIRE(result.rejected);
        REQUIRE(loaded->zoneEdits.empty());
    }
    {
        // the zone needs the bytes of the deleted structure, the other structure is over a zone that was not edited: once the structures are
        // rejected the zone is too
        StructureEditSettings loaded;
        const auto result = LoadRecords(*loaded, file.Get(), MakeRecord({ { 0x10, 0 }, { 0x800, 1, 1, "a", "UInt8 a;" } }), zones);
        REQUIRE(!result.applied);
        REQUIRE(result.rejected);
        REQUIRE(IsUntouched(*loaded));
        REQUIRE(loaded->zoneEdits.empty());
        REQUIRE(loaded->disassemblyZones.at(0x400).size == 0x200);
    }
    {
        StructureEditSettings other;
        ChangeZone(*other, 0x400, 0x300, 0x100);
        ZoneEditsToBuffer(other->zoneEdits, zones);
        // a zone that does not need the structures stays
        StructureEditSettings loaded;
        auto result = LoadRecords(*loaded, file.Get(), MakeRecord({ { 0x800, 1, 1, "a", "UInt8 a;" } }), zones);
        REQUIRE(result.applied);
        REQUIRE(result.rejected);
        REQUIRE(IsUntouched(*loaded));
        REQUIRE(loaded->disassemblyZones.contains(0x300));
        // the two records do not agree: the structures are applied first
        StructureEditSettings conflict;
        result = LoadRecords(*conflict, file.Get(), MakeRecord({ { 0x300, 1, 1, "a", "UInt8 a[0];" } }), zones);
        REQUIRE(result.applied);
        REQUIRE(result.rejected);
        REQUIRE(conflict->dissasmTypeMapped.contains(0x300));
        REQUIRE(conflict->disassemblyZones.contains(0x400));
    }
}

TEST_CASE("StructureEditCache", "[Dissasm]StructureEdit")
{
    StructureEditFile file;
    StructureEditSettings settings;
    REQUIRE(AddStructure(*settings, 0x100, { "Mine", "AsciiZ s;UInt16 m[2][3];Int32 x;", StructureAlignment::Natural }, file.Get()).ok);
    REQUIRE(ReplaceStructure(*settings, 0x10, { "Changed", "UInt8 a;" }, file.Get()).ok);
    REQUIRE(DeleteStructure(*settings, 0, file.Get()).ok);

    SECTION("saved and opened again")
    {
        DissasmCache cache;
        REQUIRE(settings->SaveToCache(cache, file.Get()));
        StructureEditSettings loaded;
        REQUIRE(loaded->ValidateCacheData(cache, file.Get()));
        const auto result = ApplyCachedUserEdits(*loaded, cache, file.Get());
        REQUIRE(result.applied);
        REQUIRE(!result.rejected);
        REQUIRE(loaded->dissasmTypeMapped.size() == 2);
        REQUIRE(!loaded->dissasmTypeMapped.contains(0)); // still deleted
        REQUIRE(loaded->dissasmTypeMapped.at(0x10).name == "Changed");
        const auto text = DescribeStructure(loaded->dissasmTypeMapped.at(0x100));
        REQUIRE(text.name == "Mine");
        REQUIRE(text.definition == "AsciiZ s;UInt16 m[2][3];Int32 x;");
        REQUIRE(text.alignment == StructureAlignment::Natural);
        std::vector<std::byte> before, after;
        StructureEditsToBuffer(settings->structureEdits, STRUCTURE_FILE_SIZE, before);
        StructureEditsToBuffer(loaded->structureEdits, STRUCTURE_FILE_SIZE, after);
        REQUIRE(before == after);
        // the ones of the plugin can still be restored
        REQUIRE(RestoreStructure(*loaded, 0, file.Get()).ok);
        REQUIRE(RestoreStructure(*loaded, 0x10, file.Get()).ok);
        REQUIRE(DeleteStructure(*loaded, 0x100, file.Get()).ok);
        REQUIRE(IsUntouched(*loaded));
        // no record without edits
        DissasmCache empty;
        REQUIRE(loaded->SaveToCache(empty, file.Get()));
        REQUIRE(!empty.zonesData.contains(std::string(DISSASM_USER_STRUCTURES_RECORD)));
        const auto nothing = ApplyCachedUserEdits(*loaded, empty, file.Get());
        REQUIRE(!nothing.applied);
        REQUIRE(!nothing.rejected);
    }

    const auto isRejected = [&](const std::vector<std::byte>& bytes) {
        StructureEditSettings loaded;
        const auto result = LoadRecords(*loaded, file.Get(), bytes);
        return result.rejected && !result.applied && IsUntouched(*loaded);
    };

    SECTION("damaged")
    {
        std::vector<std::byte> record;
        StructureEditsToBuffer(settings->structureEdits, STRUCTURE_FILE_SIZE, record);
        for (size_t size = 1; size < record.size(); size++)
            REQUIRE(isRejected({ record.begin(), record.begin() + static_cast<std::ptrdiff_t>(size) }));
        auto longer = record;
        longer.push_back(std::byte{ 0 });
        REQUIRE(isRejected(longer));
        for (const size_t offset : { 0, 4, 8, 16, 19 }) { // the magic, the version, the file size, the count
            auto damaged = record;
            damaged[offset] ^= std::byte{ 0x80 };
            REQUIRE(isRejected(damaged));
        }
        // any damaged byte: rejected, or structures inside the file
        for (size_t offset = 0; offset < record.size(); offset++) {
            auto damaged = record;
            damaged[offset] ^= std::byte{ 0x01 };
            StructureEditSettings loaded;
            const auto result = LoadRecords(*loaded, file.Get(), damaged);
            REQUIRE(result.applied != result.rejected);
            for (const auto& [start, edit] : loaded->structureEdits)
                REQUIRE((start < STRUCTURE_FILE_SIZE && edit.size <= STRUCTURE_FILE_SIZE - start));
        }
    }

    SECTION("structures that an edit could not give")
    {
        const TestRecordEdit good{ 0x200, 1, 1, "good", "UInt8 a;" };
        REQUIRE(!isRejected(MakeRecord({ good })));
        REQUIRE(isRejected(MakeRecord({})));
        REQUIRE(isRejected(MakeRecord({ good }, STRUCTURE_FILE_SIZE + 1)));                        // another file
        REQUIRE(isRejected(MakeRecord({ good, good })));                                           // the same offset
        REQUIRE(isRejected(MakeRecord({ good, { 0x100, 1, 1, "a", "UInt8 a;" } })));               // the order
        REQUIRE(isRejected(MakeRecord({ { 0x100, 1, 1, "a", "UInt8 a[257];" }, good })));          // over the next one
        REQUIRE(isRejected(MakeRecord({ { 0, 1, 1, "a", "UInt8 a[17];" }, good })));               // over the next one of the plugin
        REQUIRE(isRejected(MakeRecord({ good, { 0x400, 1, 1, "a", "UInt8 a;" } })));               // over the code
        REQUIRE(isRejected(MakeRecord({ good, { 0xC00, 1, 1, "a", "UInt8 a;" } })));               // over the collapsible zone
        REQUIRE(isRejected(MakeRecord({ good, { STRUCTURE_FILE_SIZE, 1, 1, "a", "UInt8 a;" } }))); // past the end
        REQUIRE(isRejected(MakeRecord({ good, { UINT64_MAX, 1, 1, "a", "UInt8 a;" } })));
        REQUIRE(isRejected(MakeRecord({ good, { 0xFFF, 1, 1, "a", "UInt16 a;" } })));
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 1, 3, "a", "UInt8 a;" } }))); // the alignment
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 1, 1, "", "UInt8 a;" } })));  // the name
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 1, 1, "a\n", "UInt8 a;" } })));
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 1, 1, std::string(DISSASM_MAX_STRUCTURE_NAME_SIZE + 1, 'a'), "UInt8 a;" } })));
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 1, 1, "a", "" } }))); // the definition
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 1, 1, "a", "UInt9 a;" } })));
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 1, 1, "a", "UInt8 a;" + std::string(DISSASM_MAX_STRUCTURE_DEFINITION_SIZE, ' ') } })));
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 2, 1, "a", "UInt8 a;" } }))); // the kind
        REQUIRE(isRejected(MakeRecord({ good, { 0x300, 0 } })));                     // nothing to delete
        // too many edits, too many lines
        std::vector<TestRecordEdit> many;
        for (uint32 index = 0; index <= DISSASM_MAX_STRUCTURE_EDITS; index++)
            many.push_back({ 0x100000ull + index, 1, 1, "a", "UInt8 a;" });
        REQUIRE(isRejected(MakeRecord(many)));
        many.clear();
        for (uint32 index = 0; index < 5; index++)
            many.push_back({ 0x100ull + index, 1, 1, "a", "UInt8 a[0][1];UInt8 b[99999999];" });
        REQUIRE(isRejected(MakeRecord(many)));
    }
}

TEST_CASE("StructureEditCursor", "[Dissasm]StructureEdit")
{
    StructureEditFile file;
    StructureEditSettings settings;
    UpdateDissasmParseZones(*settings, MakeStructureParams(file.Get()));
    // [header][text 8][table][text 0x14][code][text 0x600][data][text 0x900][collapsible][text 0xD00]
    REQUIRE(settings->parseZones.size() == 10);
    const auto offsetOf = [&](uint32 zone, uint32 line, uint32 column) -> std::optional<uint64> {
        uint64 offset      = 0;
        CursorState cursor = {};
        cursor.zoneIndex   = zone;
        cursor.lineInZone  = line;
        cursor.offset      = column;
        return GetNewStructureOffset(*settings, cursor, 16, file.Get(), offset).ok ? std::optional<uint64>(offset) : std::nullopt;
    };
    REQUIRE(offsetOf(3, 0, 0) == 0x14);
    REQUIRE(offsetOf(3, 2, 5) == 0x39);
    REQUIRE(offsetOf(3, 0, 500) == 0x23); // after the text of the line
    REQUIRE(offsetOf(1, 0, 12) == 0xF);   // the last line is shorter
    REQUIRE(offsetOf(9, 0x2F, 15) == 0xFFF);
    REQUIRE(offsetOf(9, UINT32_MAX, UINT32_MAX) == 0xFFF);
    REQUIRE(offsetOf(0, 0, 3) == 8); // after the structure
    REQUIRE(offsetOf(2, 0, 0) == 0x14);
    REQUIRE(!offsetOf(4, 5, 0).has_value()); // code
    REQUIRE(!offsetOf(6, 0, 0).has_value()); // data
    REQUIRE(!offsetOf(8, 0, 0).has_value()); // collapsible
    REQUIRE(!offsetOf(10, 0, 0).has_value());
    REQUIRE(!offsetOf(CursorState::NO_ZONE, 0, 0).has_value());

    // and back: the line and the column of the byte, the title of a structure
    for (const uint64 offset : { 8ull, 0x14ull, 0x39ull, 0xFFFull }) {
        const auto place = FindStructurePlace(*settings, offset, 16);
        REQUIRE(place.has_value());
        REQUIRE(offsetOf(place->zoneIndex, place->lineInZone, place->offset) == offset);
    }
    REQUIRE(FindStructurePlace(*settings, 0x10, 16)->zoneIndex == 2);
    REQUIRE(FindStructurePlace(*settings, 0x10, 16)->lineInZone == 0);
    REQUIRE(!FindStructurePlace(*settings, 0x400, 16).has_value());

    // a file without zones: only text
    SettingsData empty;
    CursorState cursor{};
    cursor.lineInZone = 2;
    cursor.offset     = 3;
    uint64 offset     = 0;
    REQUIRE(GetNewStructureOffset(empty, cursor, 16, file.Get(), offset).ok);
    REQUIRE(offset == 0x23);
    REQUIRE(FindStructurePlace(empty, 0x23, 16)->lineInZone == 2);
    REQUIRE(AddStructure(empty, offset, { "Only", "UInt8 a;" }, file.Get()).ok);
    UpdateDissasmParseZones(empty, MakeStructureParams(file.Get()));
    REQUIRE(empty.parseZones.size() == 3);
}
