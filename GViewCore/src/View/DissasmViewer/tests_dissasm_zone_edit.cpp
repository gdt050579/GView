#include "tests_dissasm_fixture.hpp"
#include "DissasmCache.hpp"
#include "DissasmZoneEdit.hpp"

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
