#include "tests_dissasm_fixture.hpp"
#include "DissasmCache.hpp"
#include "DissasmZoneEdit.hpp"
#include <filesystem>

// The zones edited by the user (Edit zone): the rules of a change, what becomes of the work of the user and the cache record

constexpr uint64 TEST_FILE_SIZE = 0x2000;

static DissasmZonesLayoutParams MakeEditParams(uint64 fileSize = TEST_FILE_SIZE)
{
    DissasmZonesLayoutParams params{};
    params.textSize = 16;
    params.fileSize = fileSize;
    return params;
}

static DisassemblyZone MakeZone(uint64 start, uint64 size, uint64 entryPoint, std::string name = "", DisassemblyLanguage language = DisassemblyLanguage::x86)
{
    DisassemblyZone zone{};
    zone.startingZonePoint = start;
    zone.size              = size;
    zone.entryPoint        = entryPoint;
    zone.language          = language;
    zone.name              = std::move(name);
    return zone;
}

// two code zones and a data zone; a structure at 0 (4 bytes) and a collapsible zone at 0x1800
static void AddEditZones(SettingsData& settings)
{
    settings.disassemblyZones[0x400]         = MakeZone(0x400, 0x200, 0x410, ".text");
    settings.disassemblyZones[0x800]         = MakeZone(0x800, 0x200, NO_ENTRY_POINT, ".init");
    settings.disassemblyZones[0x1000]        = MakeZone(0x1000, 0x100, NO_ENTRY_POINT, ".data");
    settings.disassemblyZones[0x1000].isData = true;
    DissasmStructureType header{ InternalDissasmType::UserDefined, "Header" };
    for (const char* name : { "a", "b", "c", "d" })
        header.internalTypes.push_back({ InternalDissasmType::UInt8, name });
    settings.dissasmTypeMapped[0]            = header;
    settings.collapsibleAndTextZones[0x1800] = { 0x1800, 0x100, true };
}

// the error of a change of the zone at `start`; empty: valid
static std::string CheckChange(const SettingsData& settings, uint64 start, std::vector<DisassemblyZone> zones, uint64 fileSize = TEST_FILE_SIZE)
{
    const auto status = ValidateDissasmZoneChange(settings, { start, std::move(zones) }, fileSize);
    REQUIRE(status.ok == status.message.empty());
    return status.message;
}

static bool Contains(const std::string& text, std::string_view part)
{
    return text.find(part) != std::string::npos;
}

static void ApplyChange(SettingsData& settings, uint64 start, std::vector<DisassemblyZone> zones, uint64 fileSize = TEST_FILE_SIZE)
{
    DissasmZoneChangePlan plan;
    REQUIRE(PlanDissasmZoneChange(settings, { start, std::move(zones) }, fileSize, plan).ok);
    ApplyDissasmZoneChange(
          settings, plan, [&]() { UpdateDissasmParseZones(settings, MakeEditParams(fileSize)); }, [](DissasmCodeZone&, DissasmZoneUserData&) {});
}

TEST_CASE("ZoneEditText", "[Dissasm]ZoneEdit")
{
    const auto current = MakeZone(0x400, 0x200, 0x410, ".text");
    DisassemblyZone zone{};
    REQUIRE(ParseDissasmZoneText({ "main", "0x500", "100h", " 5fF ", DisassemblyLanguage::x64 }, current, zone).ok);
    REQUIRE(zone.name == "main");
    REQUIRE(zone.startingZonePoint == 0x500);
    REQUIRE(zone.size == 0x100);
    REQUIRE(zone.entryPoint == 0x5FF);
    REQUIRE(zone.language == DisassemblyLanguage::x64);
    REQUIRE(ParseDissasmZoneText({ "", "0", "FFFFFFFFFFFFFFFF", "  ", DisassemblyLanguage::x86 }, current, zone).ok);
    REQUIRE(zone.size == UINT64_MAX);
    REQUIRE(zone.entryPoint == NO_ENTRY_POINT);

    for (const char* text : { "", " ", "0x", "h", "12g", "-1", "+1", "1 2", "0x0x1", "10000000000000000" }) {
        REQUIRE(Contains(ParseDissasmZoneText({ "a", text, "1", "", DisassemblyLanguage::x86 }, current, zone).message, "start"));
        REQUIRE(Contains(ParseDissasmZoneText({ "a", "1", text, "", DisassemblyLanguage::x86 }, current, zone).message, "size"));
    }
    for (const char* text : { "0x", "12g", "FFFFFFFFFFFFFFFF" }) // the last one is the value of no entry point
        REQUIRE(Contains(ParseDissasmZoneText({ "a", "1", "1", text, DisassemblyLanguage::x86 }, current, zone).message, "entry point"));
    REQUIRE(!ParseDissasmZoneText({ "a\nb", "1", "1", "", DisassemblyLanguage::x86 }, current, zone).ok);
    // the name of the file is kept as it is
    const auto odd = MakeZone(0x400, 0x200, 0x410, "\x01text");
    REQUIRE(ParseDissasmZoneText({ odd.name, "400", "200", "410", DisassemblyLanguage::x86 }, odd, zone).ok);
    REQUIRE(HaveSameAnalysis(zone, odd));
}

TEST_CASE("ZoneEditValidation", "[Dissasm]ZoneEdit")
{
    SettingsData settings;
    AddEditZones(settings);
    const auto check = [&](DisassemblyZone zone) { return CheckChange(settings, 0x400, { std::move(zone) }); };

    SECTION("fields")
    {
        REQUIRE(check(MakeZone(0x400, 0x200, 0x410, ".text")).empty());
        REQUIRE(check(MakeZone(0x500, 0x300, 0x7FF)).empty());
        REQUIRE(check(MakeZone(0x400, 0x200, NO_ENTRY_POINT, "", DisassemblyLanguage::Thumb)).empty());
        REQUIRE(Contains(check(MakeZone(0x400, 0, NO_ENTRY_POINT)), "size"));
        REQUIRE(Contains(check(MakeZone(0x400, 0x200, 0x600)), "entry point"));
        REQUIRE(Contains(check(MakeZone(0x400, 0x200, 0x3FF)), "entry point"));
        REQUIRE(Contains(check(MakeZone(0x500, 0x100, 0x410)), "entry point")); // the entry point stays behind
        for (const auto language : { DisassemblyLanguage::Default, DisassemblyLanguage::JavaByteCode, DisassemblyLanguage::Count })
            REQUIRE(Contains(check(MakeZone(0x400, 0x200, 0x410, "", language)), "language"));
        REQUIRE(check(MakeZone(0x400, 0x200, 0x410, std::string(DISSASM_MAX_ZONE_NAME_SIZE, 'a'))).empty());
        REQUIRE(Contains(check(MakeZone(0x400, 0x200, 0x410, std::string(DISSASM_MAX_ZONE_NAME_SIZE + 1, 'a'))), "name"));
        REQUIRE(Contains(check(MakeZone(0x400, 0x200, 0x410, std::string("a\0b", 3))), "name"));
        REQUIRE(!CheckChange(settings, 0x401, { MakeZone(0x401, 1, NO_ENTRY_POINT) }).empty()); // no such zone
        REQUIRE(!CheckChange(settings, 0x400, {}).empty());
    }

    SECTION("the range is inside the file")
    {
        REQUIRE(check(MakeZone(0x1900, 0x700, NO_ENTRY_POINT)).empty()); // up to the last byte
        REQUIRE(Contains(check(MakeZone(0x1900, 0x701, NO_ENTRY_POINT)), "inside the file"));
        REQUIRE(Contains(check(MakeZone(0x2000, 1, NO_ENTRY_POINT)), "inside the file"));
        REQUIRE(Contains(check(MakeZone(0x1900, UINT64_MAX, NO_ENTRY_POINT)), "inside the file"));
        REQUIRE(Contains(check(MakeZone(UINT64_MAX, 1, NO_ENTRY_POINT)), "inside the file"));
        REQUIRE(Contains(check(MakeZone(UINT64_MAX, UINT64_MAX, UINT64_MAX - 1)), "inside the file"));
    }

    SECTION("no overlap")
    {
        REQUIRE(check(MakeZone(0x400, 0x400, 0x410)).empty()); // up to the next zone
        REQUIRE(Contains(check(MakeZone(0x400, 0x401, 0x410)), ".init"));
        REQUIRE(Contains(check(MakeZone(0x800, 0x10, NO_ENTRY_POINT)), ".init"));
        REQUIRE(Contains(check(MakeZone(0x9FF, 0x10, NO_ENTRY_POINT)), ".init"));
        REQUIRE(Contains(check(MakeZone(0xA00, 0x601, NO_ENTRY_POINT)), ".data"));
        REQUIRE(check(MakeZone(4, 0x100, NO_ENTRY_POINT)).empty()); // right after the structure
        REQUIRE(Contains(check(MakeZone(3, 0x100, NO_ENTRY_POINT)), "structure"));
        REQUIRE(Contains(check(MakeZone(0x1700, 0x101, NO_ENTRY_POINT)), "collapsible"));
        REQUIRE(Contains(check(MakeZone(0x18FF, 0x10, NO_ENTRY_POINT)), "collapsible"));
    }

    SECTION("a data zone is only renamed")
    {
        auto zone = settings.disassemblyZones[0x1000];
        zone.name = "constants";
        REQUIRE(CheckChange(settings, 0x1000, { zone }).empty());
        zone.size--;
        REQUIRE(Contains(CheckChange(settings, 0x1000, { zone }), "data zone"));
        zone        = settings.disassemblyZones[0x1000];
        zone.isData = false;
        REQUIRE(!CheckChange(settings, 0x1000, { zone }).empty());
    }

    SECTION("several zones")
    {
        REQUIRE(CheckChange(settings, 0x400, { MakeZone(0x400, 0x100, 0x410), MakeZone(0x500, 0x100, NO_ENTRY_POINT) }).empty());
        REQUIRE(!CheckChange(settings, 0x400, { MakeZone(0x400, 0x101, 0x410), MakeZone(0x500, 0x100, NO_ENTRY_POINT) }).empty());
        REQUIRE(!CheckChange(settings, 0x400, { MakeZone(0x400, 0x100, 0x410), MakeZone(0x400, 0x100, 0x410) }).empty());
    }

    SECTION("what the plugin gave is accepted")
    {
        // a truncated file: the section goes past its end; an entry point outside
        settings.disassemblyZones[0x1F00] = MakeZone(0x1F00, 0x1000, 0x10, ".last");
        auto zone                         = settings.disassemblyZones[0x1F00];
        zone.name                         = "renamed";
        REQUIRE(CheckChange(settings, 0x1F00, { zone }).empty());
        zone.language = DisassemblyLanguage::x64;
        REQUIRE(CheckChange(settings, 0x1F00, { zone }).empty());
        zone.size = 0xF00;
        REQUIRE(Contains(CheckChange(settings, 0x1F00, { zone }), "inside the file"));

        // overlapping sections: the common bytes can stay, not grow
        settings.disassemblyZones[0x500] = MakeZone(0x500, 0x200, NO_ENTRY_POINT, ".over");
        REQUIRE(check(MakeZone(0x400, 0x180, 0x410)).empty());
        REQUIRE(Contains(check(MakeZone(0x400, 0x201, 0x410)), ".over"));
        REQUIRE(Contains(check(MakeZone(0x500, 0x10, NO_ENTRY_POINT)), ".over")); // the same start
    }
}

TEST_CASE("ZoneEditApply", "[Dissasm]ZoneEdit")
{
    SettingsData settings;
    AddEditZones(settings);
    UpdateDissasmParseZones(settings, MakeEditParams());
    const auto plugin = settings.disassemblyZones;
    const auto find   = [&](uint64 start) -> DissasmCodeZone* {
        for (auto& zone : settings.parseZones)
            if (zone->zoneType == DissasmParseZoneType::DissasmCodeParseZone && static_cast<DissasmCodeZone&>(*zone).zoneDetails.startingZonePoint == start)
                return static_cast<DissasmCodeZone*>(zone.get());
        return nullptr;
    };

    // a renamed zone is the same object, nothing is analyzed
    auto* text = find(0x400);
    DissasmZoneChangePlan plan;
    REQUIRE(PlanDissasmZoneChange(settings, { 0x400, { MakeZone(0x400, 0x200, 0x410, "main") } }, TEST_FILE_SIZE, plan).ok);
    REQUIRE(plan.userData.empty());
    ApplyChange(settings, 0x400, { MakeZone(0x400, 0x200, 0x410, "main") });
    REQUIRE(find(0x400) == text);
    REQUIRE(text->zoneDetails.name == "main");
    REQUIRE(settings.zoneEdits.size() == 1);

    // edited again after its start moved: still the edit of the same zone of the plugin
    ApplyChange(settings, 0x400, { MakeZone(0x480, 0x100, NO_ENTRY_POINT, "main") });
    REQUIRE(find(0x400) == nullptr);
    REQUIRE(find(0x480) != nullptr);
    ApplyChange(settings, 0x480, { MakeZone(0x480, 0x80, NO_ENTRY_POINT, "a"), MakeZone(0x500, 0x100, 0x510, "b") });
    ApplyChange(settings, 0x500, { MakeZone(0x500, 0x80, 0x510, "c") });
    REQUIRE(settings.zoneEdits.size() == 1);
    REQUIRE(settings.zoneEdits.at(0x400).zones.size() == 2);
    REQUIRE(settings.disassemblyZones.size() == 4);
    REQUIRE(settings.disassemblyZones.at(0x500).name == "c");

    // the zones of the plugin are found again
    const auto zones = GetPluginZones(settings);
    REQUIRE(zones.size() == plugin.size());
    for (const auto& [start, zone] : plugin) {
        REQUIRE(HaveSameAnalysis(zones.at(start), zone));
        REQUIRE(zones.at(start).name == zone.name);
    }

    // the values of the plugin again: no edit
    ApplyChange(settings, 0x800, { MakeZone(0x700, 0x200, NO_ENTRY_POINT, ".init") });
    REQUIRE(settings.zoneEdits.size() == 2);
    ApplyChange(settings, 0x700, { plugin.at(0x800) });
    REQUIRE(settings.zoneEdits.size() == 1);
    REQUIRE(settings.disassemblyZones.contains(0x800));
}

TEST_CASE("ZoneEditCursor", "[Dissasm]ZoneEdit")
{
    SettingsData settings;
    AddEditZones(settings);
    UpdateDissasmParseZones(settings, MakeEditParams());
    const auto indexOf = [&](uint64 start) {
        for (uint32 index = 0; index < static_cast<uint32>(settings.parseZones.size()); index++)
            if (settings.parseZones[index]->zoneType == DissasmParseZoneType::DissasmCodeParseZone &&
                static_cast<DissasmCodeZone&>(*settings.parseZones[index]).zoneDetails.startingZonePoint == start)
                return index;
        return CursorState::NO_ZONE;
    };
    const uint32 text = indexOf(0x400), init = indexOf(0x800);

    // the start moved: the places of the zone go to the new one, the ones of the other zones stay
    settings.disassemblyZones.erase(0x400);
    settings.disassemblyZones[0x480] = MakeZone(0x480, 0x100, NO_ENTRY_POINT);
    auto update                      = UpdateDissasmParseZones(settings, MakeEditParams());
    REQUIRE(update.newIndexes[text] == indexOf(0x480));
    REQUIRE(update.newIndexes[init] == indexOf(0x800));
    REQUIRE(update.MapCursorState(CursorState{ text, 0, 3, 2 }, settings.parseZones) == CursorState{ indexOf(0x480), 0, 3, 2 });

    // split without its first bytes: the zone with the most of its bytes
    const uint32 moved = indexOf(0x480);
    settings.disassemblyZones.erase(0x480);
    settings.disassemblyZones[0x490] = MakeZone(0x490, 0x10, NO_ENTRY_POINT);
    settings.disassemblyZones[0x4A0] = MakeZone(0x4A0, 0xE0, NO_ENTRY_POINT);
    update                           = UpdateDissasmParseZones(settings, MakeEditParams());
    REQUIRE(update.newIndexes[moved] == indexOf(0x4A0));
}

// the line of the instruction at the file offset
static uint32 LineOfOffset(DissasmCodeZone& zone, uint64 fileOffset)
{
    DissasmCommentAnchor anchor{};
    anchor.address  = fileOffset - zone.zoneDetails.startingZonePoint;
    const auto line = zone.GetExpandedLineOfAnchor(anchor);
    REQUIRE(line.has_value());
    return zone.ExpandedToDisplay(line.value());
}

TEST_CASE("ZoneEditUserData", "[Dissasm]ZoneEdit")
{
    // the code of the program from offset 5 (isPrime), a zone that starts at 0
    ZoneLayout layout;
    layout.size = exampleTest1BinaryCodeSize;
    DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true, layout);
    std::string_view name = "isPrime";
    REQUIRE(test.zone->TryRenameLine(35, &test.objects[0], &name).ok);
    REQUIRE(test.AddOrUpdateComment(2, "at the start"));
    REQUIRE(test.AddOrUpdateComment(100, "c100"));
    const auto anchor = test.zone->GetAnchorOfLine(100);
    REQUIRE(anchor.has_value());
    const uint64 commentOffset = anchor->address;
    const auto label           = test.zone->FindLabelByName("isPrime");
    REQUIRE(label.has_value());
    const uint64 labelOffset = label.value();
    REQUIRE(labelOffset < commentOffset);

    SettingsData settings;
    const uint64 fileSize        = exampleTest1BinaryCodeSize;
    settings.disassemblyZones[0] = test.zone->zoneDetails;
    UpdateDissasmParseZones(settings, MakeEditParams(fileSize));
    settings.parseZones[0] = std::move(test.zone);
    const auto analyze     = [&](DissasmCodeZone& zone, DissasmZoneUserData& userData) {
        auto initData = test.lastInitData;
        DissasmReanalysis state;
        REQUIRE(BeginEditedZoneAnalysis(zone, initData, userData, state));
        DissasmAnnotationsImport imported;
        FinishCodeZoneReanalysis(zone, state, imported);
    };
    const auto apply = [&](uint64 start, std::vector<DisassemblyZone> zones) {
        DissasmZoneChangePlan plan;
        REQUIRE(PlanDissasmZoneChange(settings, { start, std::move(zones) }, fileSize, plan).ok);
        ApplyDissasmZoneChange(settings, plan, [&]() { UpdateDissasmParseZones(settings, MakeEditParams(fileSize)); }, analyze);
        return plan.dropped;
    };
    const auto zoneAt = [&](uint64 start) -> DissasmCodeZone& {
        for (auto& zone : settings.parseZones)
            if (zone->zoneType == DissasmParseZoneType::DissasmCodeParseZone && static_cast<DissasmCodeZone&>(*zone).zoneDetails.startingZonePoint == start)
                return static_cast<DissasmCodeZone&>(*zone);
        FAIL("no zone");
        return static_cast<DissasmCodeZone&>(*settings.parseZones[0]);
    };
    const auto commentAt = [&](DissasmCodeZone& zone, uint64 fileOffset) {
        std::string comment;
        zone.GetComment(LineOfOffset(zone, fileOffset), comment);
        return comment;
    };

    SECTION("the start moves: the data keeps its file offsets, the comment before it is dropped")
    {
        REQUIRE(apply(0, { MakeZone(labelOffset, fileSize - labelOffset, labelOffset) }) == 1);
        auto& zone = zoneAt(labelOffset);
        REQUIRE(commentAt(zone, commentOffset) == "c100");
        REQUIRE(zone.FindLabelByName("isPrime") == std::optional<uint64>(0));
        REQUIRE(!zone.CanUndoEdit());

        // and back: what is still there moves again
        REQUIRE(apply(labelOffset, { settings.zoneEdits.at(0).original }) == 0);
        REQUIRE(settings.zoneEdits.empty());
        REQUIRE(commentAt(zoneAt(0), commentOffset) == "c100");
        REQUIRE(zoneAt(0).FindLabelByName("isPrime") == std::optional<uint64>(labelOffset));
    }

    SECTION("a shorter zone")
    {
        REQUIRE(apply(0, { MakeZone(0, commentOffset, 10) }) == 1);
        REQUIRE(zoneAt(0).FindLabelByName("isPrime") == std::optional<uint64>(labelOffset));
        REQUIRE(zoneAt(0).GetCodeSize() == commentOffset);
    }

    SECTION("two zones: each one gets its part")
    {
        REQUIRE(apply(0, { MakeZone(0, commentOffset, 10), MakeZone(commentOffset, fileSize - commentOffset, NO_ENTRY_POINT) }) == 0);
        REQUIRE(zoneAt(0).FindLabelByName("isPrime") == std::optional<uint64>(labelOffset));
        REQUIRE(commentAt(zoneAt(commentOffset), commentOffset) == "c100");
    }

    SECTION("the zone is not analyzed again for its name")
    {
        auto* previous = settings.parseZones[0].get();
        auto renamed   = settings.disassemblyZones.at(0);
        renamed.name   = "code";
        REQUIRE(apply(0, { renamed }) == 0);
        REQUIRE(settings.parseZones[0].get() == previous);
        REQUIRE(zoneAt(0).CanUndoEdit());
        REQUIRE(commentAt(zoneAt(0), commentOffset) == "c100");
    }
}

TEST_CASE("ZoneEditRemovedVariables", "[Dissasm]ZoneEdit")
{
    ZoneLayout layout;
    layout.size = exampleTest1BinaryCodeSize;
    DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true, layout);
    REQUIRE(test.RemoveLocalVariable(36));
    REQUIRE(test.zone->removedLocalVariables.size() == 1);
    const uint64 function   = test.zone->removedLocalVariables.begin()->first;
    const int32 frameOffset = test.zone->removedLocalVariables.begin()->second;
    REQUIRE(function > 0);

    SettingsData settings;
    settings.disassemblyZones[0] = test.zone->zoneDetails;
    UpdateDissasmParseZones(settings, MakeEditParams(exampleTest1BinaryCodeSize));
    settings.parseZones[0] = std::move(test.zone);
    DissasmZoneChangePlan plan;
    REQUIRE(
          PlanDissasmZoneChange(settings, { 0, { MakeZone(function, exampleTest1BinaryCodeSize - function, function) } }, exampleTest1BinaryCodeSize, plan).ok);
    REQUIRE(plan.dropped == 0);
    REQUIRE(plan.userData.at(function).removedVariables == std::set<std::pair<uint64, int32>>{ { 0, frameOffset } });

    DissasmCodeZone zone;
    zone.zoneType    = DissasmParseZoneType::DissasmCodeParseZone;
    zone.zoneDetails = plan.change.zones[0];
    DissasmReanalysis state;
    REQUIRE(BeginEditedZoneAnalysis(zone, test.lastInitData, plan.userData.at(function), state));
    const auto hasVariable = [&]() {
        const auto found = zone.localVariables.FindFunctionByStart(0);
        return found && found->FindVariable(frameOffset);
    };
    REQUIRE(hasVariable());
    DissasmAnnotationsImport imported;
    FinishCodeZoneReanalysis(zone, state, imported);
    REQUIRE(!hasVariable());
}

TEST_CASE("ZoneEditCache", "[Dissasm]ZoneEdit")
{
    SettingsData settings;
    AddEditZones(settings);
    ApplyChange(settings, 0x400, { MakeZone(0x480, 0x80, 0x490, "first"), MakeZone(0x500, 0x100, NO_ENTRY_POINT, "second", DisassemblyLanguage::x64) });
    // takes the bytes the other zone gave up
    ApplyChange(settings, 0x800, { MakeZone(0x600, 0x400, NO_ENTRY_POINT, "") });
    auto data = settings.disassemblyZones.at(0x1000);
    data.name = "constants";
    ApplyChange(settings, 0x1000, { data });

    std::vector<std::byte> record;
    ZoneEditsToBuffer(settings.zoneEdits, record);
    const auto load = [](SettingsData& target, const std::vector<std::byte>& bytes, uint64 fileSize = TEST_FILE_SIZE) {
        DissasmCache cache;
        REQUIRE(cache.AddRegion(std::string(DISSASM_ZONE_EDITS_RECORD), bytes.data(), static_cast<uint32>(bytes.size())));
        return ApplyCachedZoneEdits(target, cache, fileSize);
    };
    const auto isRejected = [&](const std::vector<std::byte>& bytes, uint64 fileSize = TEST_FILE_SIZE) {
        SettingsData target;
        AddEditZones(target);
        const bool rejected = load(target, bytes, fileSize) == DissasmZoneEditsResult::Rejected;
        return rejected && target.zoneEdits.empty() && target.disassemblyZones.size() == 3 && target.disassemblyZones.at(0x400).name == ".text";
    };

    SECTION("round trip")
    {
        SettingsData restored;
        AddEditZones(restored);
        REQUIRE(load(restored, record) == DissasmZoneEditsResult::Applied);
        REQUIRE(restored.disassemblyZones.size() == settings.disassemblyZones.size());
        for (const auto& [start, zone] : settings.disassemblyZones) {
            REQUIRE(HaveSameAnalysis(restored.disassemblyZones.at(start), zone));
            REQUIRE(restored.disassemblyZones.at(start).name == zone.name);
        }
        std::vector<std::byte> again;
        ZoneEditsToBuffer(restored.zoneEdits, again);
        REQUIRE(again == record);

        SettingsData untouched;
        AddEditZones(untouched);
        REQUIRE(ApplyCachedZoneEdits(untouched, DissasmCache{}, TEST_FILE_SIZE) == DissasmZoneEditsResult::None);
        REQUIRE(untouched.zoneEdits.empty());
    }

    SECTION("damaged")
    {
        for (size_t size = 0; size < record.size(); size++)
            if (size > 0)
                REQUIRE(isRejected({ record.begin(), record.begin() + static_cast<std::ptrdiff_t>(size) }));
        auto longer = record;
        longer.push_back(std::byte{ 0 });
        REQUIRE(isRejected(longer));
        for (const size_t offset : { 0, 4, 8, 11 }) { // the magic, the version, the count
            auto damaged = record;
            damaged[offset] ^= std::byte{ 0x80 };
            REQUIRE(isRejected(damaged));
        }
        // any damaged byte: rejected, or zones that a change could give
        for (size_t offset = 0; offset < record.size(); offset++) {
            auto damaged = record;
            damaged[offset] ^= std::byte{ 0xFF };
            SettingsData target;
            AddEditZones(target);
            if (load(target, damaged) != DissasmZoneEditsResult::Applied)
                continue;
            for (const auto& [start, zone] : target.disassemblyZones) {
                REQUIRE(zone.startingZonePoint == start);
                REQUIRE((zone.size > 0 && start < TEST_FILE_SIZE && zone.size <= TEST_FILE_SIZE - start));
            }
        }
    }

    SECTION("zones that a change could not give")
    {
        const auto reject = [&](uint64 pluginStart, std::vector<DisassemblyZone> zones) {
            auto edits                  = settings.zoneEdits;
            edits.at(pluginStart).zones = std::move(zones);
            std::vector<std::byte> bytes;
            ZoneEditsToBuffer(edits, bytes);
            REQUIRE(isRejected(bytes));
        };
        reject(0x400, { MakeZone(0x480, 0x200, NO_ENTRY_POINT) });      // over the other edited zone
        reject(0x400, { MakeZone(0x480, UINT64_MAX, NO_ENTRY_POINT) }); // past the end of the file
        reject(0x400, { MakeZone(0x480, 0, NO_ENTRY_POINT) });          // empty
        reject(0x400, { MakeZone(0x480, 0x80, 0x10) });                 // the entry point is outside
        reject(0x400, {});                                              // no zone
        reject(0x400, { MakeZone(0x480, 0x80, 0x490, std::string(DISSASM_MAX_ZONE_NAME_SIZE + 1, 'a')) });
        reject(0x1000, { MakeZone(0x1000, 0x80, NO_ENTRY_POINT) }); // a data zone keeps its range
        REQUIRE(isRejected(record, 0x900));                         // a shorter file
    }

    SECTION("stale: the plugin gives other zones")
    {
        for (const auto& zone : { MakeZone(0x400, 0x1F0, 0x410), MakeZone(0x400, 0x200, 0x420), MakeZone(0x400, 0x200, 0x410, "", DisassemblyLanguage::x64) }) {
            SettingsData target;
            AddEditZones(target);
            target.disassemblyZones[0x400] = zone;
            REQUIRE(load(target, record) == DissasmZoneEditsResult::Rejected);
            REQUIRE(HaveSameAnalysis(target.disassemblyZones.at(0x400), zone));
        }
        SettingsData target;
        AddEditZones(target);
        target.disassemblyZones.erase(0x400);
        REQUIRE(load(target, record) == DissasmZoneEditsResult::Rejected);
    }
}

TEST_CASE("ZoneEditReopen", "[Dissasm]ZoneEdit")
{
    // edited, saved, opened again: the zones of the plugin validate the file, then the edited zone finds its record
    ZoneLayout layout;
    layout.size = exampleTest1BinaryCodeSize;
    DissasmTestInstance opened(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true, layout);
    Reference<GView::Object> obj = &opened.objects[0];
    SettingsData settings;
    settings.disassemblyZones[0] = opened.zone->zoneDetails;
    ApplyChange(settings, 0, { MakeZone(5, exampleTest1BinaryCodeSize - 5, 10, "code") }, exampleTest1BinaryCodeSize);

    layout.start      = 5;
    layout.size       = exampleTest1BinaryCodeSize - 5;
    layout.entryPoint = 10;
    DissasmTestInstance edited(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true, layout);
    REQUIRE(edited.AddOrUpdateComment(40, "c40"));

    DissasmCache cache;
    REQUIRE(settings.SaveToCache(cache, obj));
    REQUIRE(cache.zonesData.contains("DisassemblyZone.0"));
    REQUIRE(!cache.zonesData.contains("DisassemblyZone.5"));
    std::vector<std::byte> buffer;
    REQUIRE(edited.zone->ToBuffer(buffer));
    REQUIRE(cache.AddRegion("DissasmCodeZone.5", buffer.data(), static_cast<uint32>(buffer.size())));
    cache.fileVersion = DISSASM_CACHE_VERSION;
    cache.hasCache    = true;

    SettingsData reopened;
    reopened.disassemblyZones[0] = opened.zone->zoneDetails;
    REQUIRE(reopened.ValidateCacheData(cache, obj));
    REQUIRE(ApplyCachedZoneEdits(reopened, cache, exampleTest1BinaryCodeSize) == DissasmZoneEditsResult::Applied);
    REQUIRE(reopened.disassemblyZones.size() == 1);
    REQUIRE(reopened.disassemblyZones.at(5).name == "code");
    REQUIRE(reopened.ValidateCacheData(cache, obj)); // with the edits applied too
    DissasmTestInstance restored(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true, layout);
    bool zoneLinesChanged = false;
    REQUIRE(restored.zone->TryLoadDataFromCache(cache, zoneLinesChanged));
    REQUIRE(restored.CheckComment(40, "c40"));

    // the records of a replaced zone are forgotten, one that was not applied is kept aside
    ForgetCodeZoneRecords(cache, *restored.zone);
    REQUIRE(!cache.zonesData.contains("DissasmCodeZone.5"));
    REQUIRE(cache.AddRegion("DissasmCodeZone.5", buffer.data(), static_cast<uint32>(buffer.size())));
    restored.zone->cacheRecordRejected = true;
    ForgetCodeZoneRecords(cache, *restored.zone);
    REQUIRE(!cache.zonesData.contains("DissasmCodeZone.5"));
    REQUIRE(cache.zonesData.contains("DissasmCodeZoneUnapplied.5"));
}

// Split zone / Merge with next zone

// the addresses of a plugin: the VA of a file offset
struct SplitTranslation : public GView::View::BufferViewer::OffsetTranslateInterface {
    static constexpr uint64 IMAGE_BASE = 0x140000000, RVA = 0x1000;
    static uint64 Base(uint32 type)
    {
        return static_cast<DissasmPEConversionType>(type) == DissasmPEConversionType::VA ? IMAGE_BASE + RVA : RVA;
    }
    uint64_t TranslateToFileOffset(uint64 value, uint32 type) override
    {
        return value >= Base(type) ? value - Base(type) : static_cast<uint64>(-1);
    }
    uint64_t TranslateFromFileOffset(uint64 value, uint32 type) override
    {
        return value + Base(type);
    }
};

// the entry point (0x00) calls 0x60, the function at 0x40 calls 0x20: split at 0x40, each part has a function that only the other one calls
constexpr uint64 SPLIT_OFFSET = 0x40;
static std::vector<unsigned char> SplitCode()
{
    std::vector<unsigned char> file = {
        0x48, 0x83, 0xEC, 0x28,       // 0x00: sub rsp, 0x28
        0xE8, 0x57, 0x00, 0x00, 0x00, // 0x04: call 0x60
        0x48, 0x83, 0xC4, 0x28,       // 0x09: add rsp, 0x28
        0xC3,                         // 0x0D: ret
    };
    file.resize(0x20, 0xCC);
    file.insert(file.end(), { 0x31, 0xC0, 0xFF, 0xC0, 0xC3 }); // 0x20: xor eax, eax; inc eax; ret
    file.resize(0x40, 0xCC);
    file.insert(file.end(), { 0x55, 0x48, 0x89, 0xE5 });       // 0x40: push rbp; mov rbp, rsp
    file.insert(file.end(), { 0xE8, 0xD7, 0xFF, 0xFF, 0xFF }); // 0x44: call 0x20
    file.insert(file.end(), { 0x5D, 0xC3 });                   // 0x49: pop rbp; ret
    file.resize(0x60, 0xCC);
    file.insert(file.end(), { 0x31, 0xC9, 0xC3 }); // 0x60: xor ecx, ecx; ret
    file.resize(0x80, 0xCC);
    return file;
}

// a file with a zone, its zones analyzed as the view does
struct SplitTest {
    std::vector<unsigned char> file;
    DissasmTestInstance owner; // of the object
    SplitTranslation translation;
    SettingsData settings;

    SplitTest(std::vector<unsigned char> fileData, uint64 entryPoint) : file(std::move(fileData)), owner(file.data(), file.size(), false, Layout(entryPoint))
    {
        settings.offsetTranslateCallback = &translation;
        settings.disassemblyZones[0]     = MakeZone(0, file.size(), entryPoint, ".text", DisassemblyLanguage::x64);
        UpdateDissasmParseZones(settings, MakeEditParams(file.size()));
        auto initData = InitData(Zone(0));
        REQUIRE(Zone(0).InitZone(initData));
    }
    ZoneLayout Layout(uint64 entryPoint) const
    {
        ZoneLayout layout;
        layout.size       = file.size();
        layout.entryPoint = entryPoint;
        layout.language   = DisassemblyLanguage::x64;
        return layout;
    }
    DissasmCodeZoneInitData InitData(DissasmCodeZone& zone)
    {
        DissasmCodeZoneInitData initData{};
        initData.enableDeepScanDissasmOnStart  = true;
        initData.enableLocalVariablesDetection = true;
        initData.alignPadding                  = true;
        initData.visibleRows                   = 50;
        PrepareCodeZoneInitData(&settings, &owner.objects[0], &zone, initData);
        return initData;
    }
    DissasmCodeZone& Zone(uint64 start)
    {
        for (auto& zone : settings.parseZones)
            if (zone->zoneType == DissasmParseZoneType::DissasmCodeParseZone && static_cast<DissasmCodeZone&>(*zone).zoneDetails.startingZonePoint == start)
                return static_cast<DissasmCodeZone&>(*zone);
        FAIL("no zone");
        return static_cast<DissasmCodeZone&>(*settings.parseZones[0]);
    }
    uint32 Apply(DissasmZoneChange change)
    {
        DissasmZoneChangePlan plan;
        const auto status = PlanDissasmZoneChange(settings, std::move(change), file.size(), plan);
        INFO(status.message);
        REQUIRE(status.ok);
        ApplyDissasmZoneChange(
              settings,
              plan,
              [&]() { UpdateDissasmParseZones(settings, MakeEditParams(file.size())); },
              [&](DissasmCodeZone& zone, DissasmZoneUserData& userData) {
                  auto initData = InitData(zone);
                  DissasmReanalysis state;
                  REQUIRE(BeginEditedZoneAnalysis(zone, initData, userData, state));
                  DissasmAnnotationsImport imported;
                  FinishCodeZoneReanalysis(zone, state, imported);
              });
        return plan.dropped;
    }
    uint32 Split(uint64 start, uint64 offset)
    {
        DissasmZoneChange change;
        REQUIRE(SplitDissasmZone(settings, start, offset, change).ok);
        return Apply(std::move(change));
    }
    uint32 Merge(uint64 start)
    {
        DissasmZoneChange change;
        REQUIRE(MergeDissasmZones(settings, start, change).ok);
        return Apply(std::move(change));
    }
    void Rename(uint64 start, uint64 fileOffset, const std::string& name)
    {
        auto& zone      = Zone(start);
        const auto line = zone.GetLabelDisplayLine(fileOffset - start);
        REQUIRE(line.has_value());
        REQUIRE(zone.RenameLabel(line.value(), zone.GetLabelNameAt(fileOffset - start), name));
    }
    void Comment(uint64 start, uint64 fileOffset, const std::string& text)
    {
        REQUIRE(Zone(start).AddOrUpdateComment(LineOfOffset(Zone(start), fileOffset), text, false));
    }
    std::string GetComment(uint64 start, uint64 fileOffset)
    {
        std::string text;
        Zone(start).GetComment(LineOfOffset(Zone(start), fileOffset), text);
        return text;
    }
    // the split offset of the line (after the title and the header); none: refused
    std::optional<uint64> OffsetOfLine(uint64 start, uint32 line)
    {
        uint64 offset     = 0;
        const auto status = GetDissasmZoneSplitOffset(Zone(start), line + 2u, offset);
        REQUIRE(status.ok == status.message.empty());
        return status.ok ? std::optional<uint64>(offset) : std::nullopt;
    }
};

static bool SetZoneCollapsed(DissasmCodeZone& zone, uint32 line)
{
    int32 newSize = 0;
    return zone.CollapseOrExtendZone(line, DissasmCodeZone::CollapseExpandType::Collapse, newSize);
}

TEST_CASE("ZoneSplitOffset", "[Dissasm]ZoneEdit")
{
    SplitTest test(SplitCode(), 0);
    auto& zone         = test.Zone(0);
    uint64 splitOffset = 0;
    for (const uint32 line : { 0u, 1u }) // the title, the columns header
        REQUIRE(Contains(GetDissasmZoneSplitOffset(zone, line, splitOffset).message, "title"));
    REQUIRE_FALSE(test.OffsetOfLine(0, zone.GetDisplayLinesCount()).has_value());
    REQUIRE_FALSE(GetDissasmZoneSplitOffset(zone, UINT32_MAX, splitOffset).ok);

    // the label and the first instruction: nothing before them
    REQUIRE_FALSE(test.OffsetOfLine(0, 0).has_value());
    REQUIRE(Contains(GetDissasmZoneSplitOffset(zone, LineOfOffset(zone, 0) + 2u, splitOffset).message, "nothing to split"));
    REQUIRE(test.OffsetOfLine(0, LineOfOffset(zone, 4)) == std::optional<uint64>(4));

    // a label: the instruction under it
    const auto label = zone.GetLabelDisplayLine(0x40);
    REQUIRE(label.has_value());
    REQUIRE(LineOfOffset(zone, 0x40) > label.value());
    REQUIRE(test.OffsetOfLine(0, label.value()) == std::optional<uint64>(0x40));

    // the padding: one align line, its first byte
    const uint32 align = LineOfOffset(zone, 0x0E);
    REQUIRE(test.owner.objects.size() == 1);
    REQUIRE(zone.GetCurrentAsmLine(align, &test.owner.objects[0], nullptr).size == 2); // up to 0x10
    REQUIRE(test.OffsetOfLine(0, align) == std::optional<uint64>(0x0E));

    // a collapsed zone: its first instruction, from an instruction and from a label
    REQUIRE(zone.AddCollapsibleZone(LineOfOffset(zone, 0x44), LineOfOffset(zone, 0x4A) + 1u));
    REQUIRE(SetZoneCollapsed(zone, LineOfOffset(zone, 0x44)));
    REQUIRE(test.OffsetOfLine(0, LineOfOffset(zone, 0x44)) == std::optional<uint64>(0x44));
    REQUIRE(zone.AddCollapsibleZone(label.value(), LineOfOffset(zone, 0x44) + 1u));
    REQUIRE(SetZoneCollapsed(zone, label.value()));
    REQUIRE(test.OffsetOfLine(0, label.value()) == std::optional<uint64>(0x40));

    zone.isCollapsed = true; // only the title is shown
    REQUIRE_FALSE(test.OffsetOfLine(0, 5).has_value());
    zone.isCollapsed        = false;
    zone.zoneDetails.isData = true;
    REQUIRE(Contains(GetDissasmZoneSplitOffset(zone, 5, splitOffset).message, "data zone"));
}

TEST_CASE("ZoneSplitOffsetOfDataAndVariables", "[Dissasm]ZoneEdit")
{
    SECTION("a data line")
    {
        SplitTest test(SplitCode(), 0);
        auto& zone = test.Zone(0);
        zone.SetUserDataRange({ 0x20, 0x25, DissasmInstructionSet::ASCII_STRING });
        auto initData = test.InitData(zone);
        DissasmAnnotationsImport imported;
        REQUIRE(ReanalyzeCodeZone(zone, initData, imported));
        REQUIRE(test.OffsetOfLine(0, LineOfOffset(zone, 0x20)) == std::optional<uint64>(0x20));
    }

    SECTION("a local variable")
    {
        ZoneLayout layout;
        layout.size = exampleTest1BinaryCodeSize;
        DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true, layout);
        const auto anchor = test.zone->GetAnchorOfLine(36);
        REQUIRE(anchor.has_value());
        REQUIRE(anchor->kind == DissasmCommentAnchor::Kind::Variable);
        uint64 splitOffset = 0;
        REQUIRE(GetDissasmZoneSplitOffset(*test.zone, 36 + 2, splitOffset).ok);
        const uint32 line = LineOfOffset(*test.zone, splitOffset);
        REQUIRE(line > 36);
        for (uint32 above = 36; above < line; above++)
            REQUIRE(test.zone->IsAnnotationLine(above));
    }

    SECTION("the analysis did not end")
    {
        ZoneLayout layout;
        layout.size           = exampleTest1BinaryCodeSize;
        layout.deepScanBudget = std::chrono::milliseconds(0);
        DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true, layout);
        REQUIRE(test.zone->IsDeepScanPending());
        uint64 splitOffset = 0;
        REQUIRE(Contains(GetDissasmZoneSplitOffset(*test.zone, 20, splitOffset).message, "still analyzed"));
    }
}

TEST_CASE("ZoneSplitFields", "[Dissasm]ZoneEdit")
{
    SettingsData settings;
    AddEditZones(settings);
    DissasmZoneChange change;
    const auto split = [&](uint64 start, uint64 offset) {
        REQUIRE(SplitDissasmZone(settings, start, offset, change).ok);
        REQUIRE(ValidateDissasmZoneChange(settings, change, TEST_FILE_SIZE).ok);
        REQUIRE(change.zoneStart == start);
        REQUIRE(change.zones.size() == 2);
    };

    SECTION("range, entry point, language")
    {
        settings.disassemblyZones[0x400].language = DisassemblyLanguage::Thumb;
        split(0x400, 0x480);
        REQUIRE(HaveSameAnalysis(change.zones[0], MakeZone(0x400, 0x80, 0x410, "", DisassemblyLanguage::Thumb)));
        REQUIRE(HaveSameAnalysis(change.zones[1], MakeZone(0x480, 0x180, NO_ENTRY_POINT, "", DisassemblyLanguage::Thumb)));
        split(0x400, 0x410); // the entry point is the first byte of the second one
        REQUIRE(change.zones[0].entryPoint == NO_ENTRY_POINT);
        REQUIRE(change.zones[1].entryPoint == 0x410);
        split(0x800, 0x9FF);
        REQUIRE(change.zones[1].size == 1);
        REQUIRE(change.zones[0].entryPoint == NO_ENTRY_POINT);
        for (const uint64 offset : { uint64(0), uint64(0x3FF), uint64(0x400), uint64(0x600), uint64(UINT64_MAX) })
            REQUIRE_FALSE(SplitDissasmZone(settings, 0x400, offset, change).ok);
        REQUIRE_FALSE(SplitDissasmZone(settings, 0x401, 0x410, change).ok);
        REQUIRE(Contains(SplitDissasmZone(settings, 0x1000, 0x1010, change).message, "data zone"));
        settings.disassemblyZones[0x400].language = DisassemblyLanguage::JavaByteCode;
        REQUIRE(SplitDissasmZone(settings, 0x400, 0x480, change).ok);
        REQUIRE_FALSE(ValidateDissasmZoneChange(settings, change, TEST_FILE_SIZE).ok);
    }

    SECTION("names")
    {
        const auto nameOfSecond = [&](const std::string& name) {
            settings.disassemblyZones[0x400].name = name;
            split(0x400, 0x480);
            REQUIRE(change.zones[0].name == name);
            REQUIRE(change.zones[1].name != name);
            return change.zones[1].name;
        };
        REQUIRE(nameOfSecond(".text") == ".text_2");
        REQUIRE(nameOfSecond(".text_2") == ".text_3");
        REQUIRE(nameOfSecond("a_9999") == "a_10000");
        REQUIRE(nameOfSecond("a_10000") == "a_10000_2");
        REQUIRE(nameOfSecond("") == "zone_2");
        REQUIRE(nameOfSecond("_7") == "_7_2");
        REQUIRE(nameOfSecond("77") == "77_2");
        settings.disassemblyZones[0x800].name = ".text_2";
        REQUIRE(nameOfSecond(".text") == ".text_3");
        REQUIRE(nameOfSecond(std::string(DISSASM_MAX_ZONE_NAME_SIZE, 'a')) == std::string(DISSASM_MAX_ZONE_NAME_SIZE - 2, 'a') + "_2");
        // the last character (2 bytes) is not cut
        REQUIRE(nameOfSecond(std::string(DISSASM_MAX_ZONE_NAME_SIZE - 3, 'a') + "\xC3\xA9") == std::string(DISSASM_MAX_ZONE_NAME_SIZE - 3, 'a') + "_2");
    }

    SECTION("the last section of a truncated file")
    {
        settings.disassemblyZones[0x1F00] = MakeZone(0x1F00, 0x1000, 0x10, ".last"); // its end and its entry point are outside
        split(0x1F00, 0x1F80);
        REQUIRE(change.zones[1].size == 0xF80);
        REQUIRE(change.zones[0].entryPoint == NO_ENTRY_POINT);
        ApplyChange(settings, 0x1F00, change.zones);
        REQUIRE(MergeDissasmZones(settings, 0x1F00, change).ok);
        DissasmZoneChangePlan plan;
        REQUIRE(PlanDissasmZoneChange(settings, change, TEST_FILE_SIZE, plan).ok);
        ApplyDissasmZoneChange(settings, plan, []() {}, [](DissasmCodeZone&, DissasmZoneUserData&) {});
        REQUIRE(settings.zoneEdits.empty());
        // past the end of the file: no byte of the second one can be shown
        REQUIRE(SplitDissasmZone(settings, 0x1F00, 0x2000, change).ok);
        REQUIRE_FALSE(ValidateDissasmZoneChange(settings, change, TEST_FILE_SIZE).ok);
    }
}

TEST_CASE("ZoneMergeValidation", "[Dissasm]ZoneEdit")
{
    SettingsData settings;
    AddEditZones(settings);
    DissasmZoneChange change;
    settings.disassemblyZones[0x600] = MakeZone(0x600, 0x200, NO_ENTRY_POINT, ".next"); // .text, .next and .init touch each other
    REQUIRE_FALSE(MergeDissasmZones(settings, 0x400, change).ok);                       // not parts of a zone
    REQUIRE_FALSE(ValidateDissasmZoneChange(settings, { 0x400, { MakeZone(0x400, 0x400, 0x410) }, 0x600 }, TEST_FILE_SIZE).ok);

    ApplyChange(settings, 0x400, { MakeZone(0x400, 0x80, 0x410, ".text"), MakeZone(0x480, 0x80, 0x490, "b"), MakeZone(0x500, 0x100, NO_ENTRY_POINT, "c") });
    REQUIRE_FALSE(MergeDissasmZones(settings, 0x500, change).ok); // the last part
    REQUIRE_FALSE(MergeDissasmZones(settings, 0x401, change).ok);
    REQUIRE(MergeDissasmZones(settings, 0x480, change).ok);
    REQUIRE(change.nextZoneStart == std::optional<uint64>(0x500));
    REQUIRE(change.zones.size() == 1);
    REQUIRE(HaveSameAnalysis(change.zones[0], MakeZone(0x480, 0x180, 0x490)));
    REQUIRE(change.zones[0].name == "b");

    // only the exact bytes of two neighbours
    const auto isValid = [&](DissasmZoneChange merge) { return ValidateDissasmZoneChange(settings, merge, TEST_FILE_SIZE).ok; };
    REQUIRE(isValid(change));
    REQUIRE_FALSE(isValid({ 0x480, { MakeZone(0x480, 0x100, 0x490) }, 0x500 }));
    REQUIRE_FALSE(isValid({ 0x480, { MakeZone(0x490, 0x170, 0x490) }, 0x500 }));
    REQUIRE_FALSE(isValid({ 0x480, { MakeZone(0x480, 0x80, 0x490), MakeZone(0x500, 0x100, NO_ENTRY_POINT) }, 0x500 }));
    REQUIRE_FALSE(isValid({ 0x400, { MakeZone(0x400, 0x180, 0x410) }, 0x500 }));
    REQUIRE_FALSE(isValid({ 0x500, { MakeZone(0x480, 0x180, 0x490) }, 0x480 }));
    REQUIRE_FALSE(isValid({ 0x500, { MakeZone(0x500, 0x300, NO_ENTRY_POINT) }, 0x600 })); // of another zone of the plugin
    REQUIRE_FALSE(isValid({ 0x480, { MakeZone(0x480, 0x180, 0x490) }, 0x480 }));

    // all of them again: the entry point of the plugin, no edit is left
    const auto merge = [&](uint64 start) {
        REQUIRE(MergeDissasmZones(settings, start, change).ok);
        DissasmZoneChangePlan plan;
        REQUIRE(PlanDissasmZoneChange(settings, change, TEST_FILE_SIZE, plan).ok);
        ApplyDissasmZoneChange(settings, plan, []() {}, [](DissasmCodeZone&, DissasmZoneUserData&) {});
    };
    SECTION("from the first one")
    {
        merge(0x400);
        REQUIRE(settings.zoneEdits.at(0x400).zones.size() == 2);
        merge(0x400);
    }
    SECTION("from the last one")
    {
        merge(0x480);
        merge(0x400);
    }
    REQUIRE(settings.zoneEdits.empty());
    REQUIRE(settings.disassemblyZones.size() == 4);
    REQUIRE(settings.disassemblyZones.at(0x400).entryPoint == 0x410);

    // a gap, another language
    ApplyChange(settings, 0x400, { MakeZone(0x400, 0x80, 0x410, "a"), MakeZone(0x490, 0x80, NO_ENTRY_POINT, "b") });
    REQUIRE_FALSE(MergeDissasmZones(settings, 0x400, change).ok);
    ApplyChange(settings, 0x490, { MakeZone(0x480, 0x80, NO_ENTRY_POINT, "b", DisassemblyLanguage::x64) });
    REQUIRE(Contains(MergeDissasmZones(settings, 0x400, change).message, "language"));
}

TEST_CASE("ZoneSplitReferences", "[Dissasm]ZoneEdit")
{
    SplitTest test(SplitCode(), 0);
    constexpr uint64 VA = SplitTranslation::IMAGE_BASE + SplitTranslation::RVA;
    REQUIRE(test.Zone(0).GetLabelNameAt(0x20) == "sub_140001020");
    REQUIRE(test.Zone(0).GetLabelNameAt(0x60) == "sub_140001060");
    const bool renamed = GENERATE(false, true);
    CAPTURE(renamed);
    if (renamed) {
        test.Rename(0, 0x20, "helper");
        test.Rename(0, 0x60, "worker");
    }
    REQUIRE(test.Split(0, SPLIT_OFFSET) == 0);
    const std::string helper = renamed ? "helper" : "sub_140001020", worker = renamed ? "worker" : "sub_140001060";

    const auto check = [&]() {
        auto& first  = test.Zone(0);
        auto& second = test.Zone(SPLIT_OFFSET);
        // the same addresses as before the split
        REQUIRE(first.labelAddressBase == VA);
        REQUIRE(second.labelAddressBase == VA + SPLIT_OFFSET);
        REQUIRE(second.GetLabelNameAt(0) == "sub_140001040");
        REQUIRE(second.GetLabelNameAt(0x60 - SPLIT_OFFSET) == worker);
        REQUIRE(first.GetLabelNameAt(0x20) == helper); // found only by the call of the second part, analyzed after it
        REQUIRE(second.GetLabelDisplayLine(0x60 - SPLIT_OFFSET).has_value());
        REQUIRE(first.GetLabelDisplayLine(0x20).has_value());

        // the calls between the parts
        REQUIRE(first.FindCodeZoneOfAddress(VA + 0x60) == &second);
        const auto callees = first.GetCallees(0, nullptr);
        REQUIRE(callees.size() == 1);
        REQUIRE(callees[0].function == worker);
        REQUIRE(callees[0].zone == &second);
        const auto callers = first.GetCallers(0x20);
        REQUIRE(callers.size() == 1);
        REQUIRE(callers[0].function == "sub_140001040");
        REQUIRE(callers[0].zone == &second);

        // the drawn calls
        const auto drawnCall = [&](DissasmCodeZone& zone, uint64 fileOffset) {
            AsmData asmData;
            DissasmInsnExtractLineParams params{};
            params.obj      = &test.owner.objects[0];
            params.settings = &test.settings;
            params.asmData  = &asmData;
            params.zone     = &zone;
            const auto line = zone.GetCurrentAsmLine(LineOfOffset(zone, fileOffset), &test.owner.objects[0], &params);
            return std::string(line.op_str, line.op_str_size);
        };
        REQUIRE(drawnCall(first, 0x04) == worker);
        REQUIRE(drawnCall(second, 0x44) == helper);
    };
    check();

    // split again, both parts of it merged back
    REQUIRE(test.Split(SPLIT_OFFSET, 0x60) == 0);
    REQUIRE(test.settings.zoneEdits.at(0).zones.size() == 3);
    REQUIRE(test.settings.disassemblyZones.at(0x60).name == ".text_3");
    REQUIRE(test.Zone(0).FormatCodeAddress(0x60) == worker);
    REQUIRE(test.Zone(0x60).GetLabelNameAt(0) == worker);
    REQUIRE(test.Merge(SPLIT_OFFSET) == 0);
    check();

    // the zone of the plugin again
    REQUIRE(test.Merge(0) == 0);
    REQUIRE(test.settings.zoneEdits.empty());
    REQUIRE(test.settings.parseZones.size() == 1);
    REQUIRE(test.Zone(0).labelAddressBase == VA);
    REQUIRE(test.Zone(0).siblingZones.empty());
    REQUIRE(test.Zone(0).GetLabelNameAt(0x20) == helper);
    REQUIRE(test.Zone(0).GetLabelNameAt(0x60) == worker);
}

TEST_CASE("ZoneSplitAnnotations", "[Dissasm]ZoneEdit")
{
    SplitTest test(SplitCode(), 0);
    test.Comment(0, 0x04, "first");
    test.Comment(0, SPLIT_OFFSET, "start");
    test.Comment(0, 0x44, "second");
    auto& zone                    = test.Zone(0);
    zone.bookmarks[0x09]          = "b9";
    zone.bookmarks[0x49]          = "b49";
    zone.repeatableComments[0x60] = "repeatable";
    zone.userPrototypes[0x60]     = "int worker(int a)";
    // one collapsible zone in each part and one over the split
    REQUIRE(zone.AddCollapsibleZone(LineOfOffset(zone, 0x04), LineOfOffset(zone, 0x09) + 1u));
    REQUIRE(zone.AddCollapsibleZone(LineOfOffset(zone, 0x44), LineOfOffset(zone, 0x49) + 1u));
    REQUIRE(zone.AddCollapsibleZone(LineOfOffset(zone, 0x20), LineOfOffset(zone, 0x4A) + 1u));

    SECTION("each part has its own")
    {
        REQUIRE(test.Split(0, SPLIT_OFFSET) == 1); // the collapsible zone over the split
        auto& first  = test.Zone(0);
        auto& second = test.Zone(SPLIT_OFFSET);
        REQUIRE(test.GetComment(0, 0x04) == "first");
        REQUIRE(test.GetComment(SPLIT_OFFSET, SPLIT_OFFSET) == "start");
        REQUIRE(test.GetComment(SPLIT_OFFSET, 0x44) == "second");
        REQUIRE(first.userComments.comments.size() == 1);
        REQUIRE(second.userComments.comments.size() == 2);
        REQUIRE(first.bookmarks == std::map<uint64, std::string>{ { 0x09, "b9" } });
        REQUIRE(second.bookmarks == std::map<uint64, std::string>{ { 0x09, "b49" } });
        REQUIRE(second.repeatableComments == std::map<uint64, std::string>{ { 0x20, "repeatable" } });
        REQUIRE(second.userPrototypes.contains(0x20));
        REQUIRE(first.collapsibleZones.size() == 1);
        REQUIRE(second.collapsibleZones.size() == 1);

        // merged: everything at its file offset again
        REQUIRE(test.Merge(0) == 0);
        auto& merged = test.Zone(0);
        REQUIRE(test.GetComment(0, 0x04) == "first");
        REQUIRE(test.GetComment(0, SPLIT_OFFSET) == "start");
        REQUIRE(test.GetComment(0, 0x44) == "second");
        REQUIRE(merged.bookmarks == std::map<uint64, std::string>{ { 0x09, "b9" }, { 0x49, "b49" } });
        REQUIRE(merged.repeatableComments.contains(0x60));
        REQUIRE(merged.userPrototypes.contains(0x60));
        REQUIRE(merged.collapsibleZones.size() == 2);
    }

    SECTION("a data range over the split")
    {
        zone.SetUserDataRange({ 0x20, 0x25, DissasmInstructionSet::ASCII_STRING });
        zone.SetUserDataRange({ 0x3E, 0x42, 4 });
        DissasmZoneChange change;
        DissasmZoneChangePlan plan;
        REQUIRE(SplitDissasmZone(test.settings, 0, SPLIT_OFFSET, change).ok);
        REQUIRE(PlanDissasmZoneChange(test.settings, change, test.file.size(), plan).ok);
        REQUIRE(plan.dropped == 2);
        REQUIRE(plan.userData.at(0).annotations["dataRanges"].size() == 1);
        REQUIRE_FALSE(plan.userData.at(SPLIT_OFFSET).annotations.contains("dataRanges"));
    }

    SECTION("two zones with other address bases")
    {
        nlohmann::json target = { { "addressBase", "0x1000" }, { "bookmarks", { { { "address", "0x1004" } } } } };
        MergeZoneAnnotations(
              target,
              { { "addressBase", "0x3000" },
                { "bookmarks", { { { "address", "0x3010" } } } },
                { "collapsibleZones", { { { "first", { { "address", "0x3020" } } }, { "last", { { "address", "0x3030" } } } } } } });
        REQUIRE(target["bookmarks"].size() == 2);
        REQUIRE(target["bookmarks"][1]["address"] == "0x1010");
        REQUIRE(target["collapsibleZones"][0]["first"]["address"] == "0x1020");
        REQUIRE(target["collapsibleZones"][0]["last"]["address"] == "0x1030");
    }
}

TEST_CASE("ZoneMergeNeedsBothAnalyses", "[Dissasm]ZoneEdit")
{
    SplitTest test(SplitCode(), 0);
    REQUIRE(test.Split(0, SPLIT_OFFSET) == 0);
    DissasmZoneChange change;
    DissasmZoneChangePlan plan;
    REQUIRE(MergeDissasmZones(test.settings, 0, change).ok);
    auto& second = test.Zone(SPLIT_OFFSET);
    REQUIRE(PlanDissasmZoneChange(test.settings, change, test.file.size(), plan).ok);
    // its saved annotations are not read yet
    second.isInit = second.initTried = false;
    REQUIRE(Contains(PlanDissasmZoneChange(test.settings, change, test.file.size(), plan).message, "not analyzed"));
}

TEST_CASE("ZoneSplitInTheView", "[Dissasm]ZoneEdit")
{
    // the whole way: split, split again, saved, opened by another view, merged; a cache next to a file that does not exist
    const auto path      = std::filesystem::temp_directory_path() / "gview_zone_split_test.bin";
    const auto cachePath = DissasmCache::GetCacheFilePath(path.u16string(), true);
    std::error_code ec;
    std::filesystem::remove(cachePath, ec);
    const auto fileData = SplitCode();
    const uint64 size   = fileData.size();
    const auto zoneAt   = [](DissasmTestView& test, uint64 start) -> DissasmCodeZone& {
        for (auto& zone : DissasmTestInstance::GetParseZones(*test.view))
            if (zone->zoneType == DissasmParseZoneType::DissasmCodeParseZone && static_cast<DissasmCodeZone&>(*zone).zoneDetails.startingZonePoint == start)
                return static_cast<DissasmCodeZone&>(*zone);
        FAIL("no zone");
        return test.Zone(0);
    };
    const auto replace = [&](DissasmTestView& test, const DissasmZoneChange& change) {
        DissasmZoneChangePlan plan;
        REQUIRE(PlanDissasmZoneChange(DissasmTestInstance::GetSettings(*test.view), change, size, plan).ok);
        DissasmTestInstance::ReplaceZone(*test.view, plan);
        test.Paint();
        REQUIRE(test.Settle());
    };
    const auto split = [&](DissasmTestView& test, uint64 start, uint64 offset) {
        DissasmZoneChange change;
        REQUIRE(SplitDissasmZone(DissasmTestInstance::GetSettings(*test.view), start, offset, change).ok);
        replace(test, change);
    };
    const auto rename = [&](DissasmTestView& test, uint64 offset, const std::string& name) {
        auto& zone      = zoneAt(test, 0);
        const auto line = zone.GetLabelDisplayLine(offset);
        REQUIRE(line.has_value());
        REQUIRE(zone.RenameLabel(line.value(), zone.GetLabelNameAt(offset), name));
    };
    {
        DissasmTestView test(fileData, { { 0, size } }, path.u16string());
        test.Paint();
        REQUIRE(test.Settle());
        rename(test, 0x20, "helper");
        rename(test, 0x60, "worker");
        auto& zone = zoneAt(test, 0);
        REQUIRE(zone.AddOrUpdateComment(LineOfOffset(zone, 0x49), "c49", false));
        test.ShowLine(0, zone.startLineIndex + 2u + LineOfOffset(zone, 0x44)); // the cursor on the call of the second part
        split(test, 0, SPLIT_OFFSET);
        auto& second       = zoneAt(test, SPLIT_OFFSET);
        const auto& cursor = DissasmTestInstance::GetCursor(*test.view);
        REQUIRE(cursor.startViewLine + cursor.lineInView == second.startLineIndex + 2u + LineOfOffset(second, 0x44));
        test.Click(3); // the buttons of the previous zones are gone
        test.Paint();
        split(test, SPLIT_OFFSET, 0x60);
        DissasmTestInstance::SaveCache(*test.view);
    }
    {
        DissasmTestView test(fileData, { { 0, size } }, path.u16string());
        DissasmTestInstance::LoadCache(*test.view);
        std::filesystem::remove(cachePath, ec);
        test.Paint();
        REQUIRE(test.Settle());
        auto& settings = DissasmTestInstance::GetSettings(*test.view);
        REQUIRE(settings.disassemblyZones.size() == 3);
        REQUIRE(settings.disassemblyZones.at(SPLIT_OFFSET).name != settings.disassemblyZones.at(0x60).name);
        REQUIRE(zoneAt(test, 0).GetLabelNameAt(0x20) == "helper");
        REQUIRE(zoneAt(test, 0).FormatCodeAddress(0x60) == "worker");
        REQUIRE(zoneAt(test, 0x60).GetLabelNameAt(0) == "worker");
        std::string comment;
        REQUIRE(zoneAt(test, SPLIT_OFFSET).GetComment(LineOfOffset(zoneAt(test, SPLIT_OFFSET), 0x49), comment));
        REQUIRE(comment == "c49");

        DissasmZoneChange change;
        for (uint32 index = 0; index < 2; index++) {
            REQUIRE(MergeDissasmZones(settings, 0, change).ok);
            replace(test, change);
        }
        REQUIRE(settings.zoneEdits.empty());
        REQUIRE(zoneAt(test, 0).GetLabelNameAt(0x20) == "helper");
        REQUIRE(zoneAt(test, 0).GetLabelNameAt(0x60) == "worker");
        REQUIRE(zoneAt(test, 0).GetComment(LineOfOffset(zoneAt(test, 0), 0x49), comment));
    }
}
