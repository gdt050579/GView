#include "tests_dissasm_fixture.hpp"
#include "DissasmAnnotations.hpp"

// The file content shown / hidden at runtime (UpdateDissasmParseZones): the text zones come and go, the other zones keep what they hold

static DissasmZonesLayoutParams MakeParams(bool showFileContent, uint64 fileSize = 0x2000)
{
    DissasmZonesLayoutParams params{};
    params.textSize                        = 16;
    params.fileSize                        = fileSize;
    params.showFileContent                 = showFileContent;
    params.structuresInitialCollapsedState = true;
    return params;
}

// a structure at 0, a code zone at 0x400, a collapsible zone at 0x1900: [structure][text][code][text][collapsible][text]
static void AddZones(SettingsData& settings)
{
    DissasmStructureType header{ InternalDissasmType::UserDefined, "Header" };
    for (const char* name : { "a", "b", "c", "d" })
        header.internalTypes.emplace_back(InternalDissasmType::UInt32, name);
    settings.dissasmTypeMapped[0]            = header; // 16 bytes
    settings.disassemblyZones[0x400]         = { 0x400, 0x1400, 0x40A, DisassemblyLanguage::x86 };
    settings.collapsibleAndTextZones[0x1900] = { 0x1900, 0x100, true };
}

static void CheckContiguous(const SettingsData& settings)
{
    uint32 line = 0;
    for (size_t index = 0; index < settings.parseZones.size(); index++) {
        const auto& zone = settings.parseZones[index];
        REQUIRE(zone->startLineIndex == line);
        REQUIRE(zone->endingLineIndex > line);
        REQUIRE(zone->zoneID == index);
        line = zone->endingLineIndex;
    }
}

static uint32 CountTextZones(const SettingsData& settings)
{
    uint32 count = 0;
    for (const auto& zone : settings.parseZones)
        if (zone->zoneType == DissasmParseZoneType::CollapsibleAndTextZone && !static_cast<const CollapsibleAndTextZone*>(zone.get())->data.canBeCollapsed)
            count++;
    return count;
}

static void SetCollapsed(SettingsData& settings, size_t index, bool collapsed)
{
    auto& zone           = *settings.parseZones[index];
    zone.isCollapsed     = collapsed;
    zone.endingLineIndex = zone.startLineIndex + 1 + (collapsed ? 0 : zone.extendedSize);
    RelayoutDissasmParseZones(settings.parseZones, 16);
}

TEST_CASE("ToggleFileContentKeepsZones", "[Dissasm]FileContent")
{
    SettingsData settings;
    AddZones(settings);
    auto first = UpdateDissasmParseZones(settings, MakeParams(true));
    REQUIRE(first.newIndexes.empty());
    REQUIRE(first.hasNewCodeZones);
    REQUIRE(settings.parseZones.size() == 6);
    REQUIRE(CountTextZones(settings) == 3);
    CheckContiguous(settings);

    // the state of the zones after the first layout: the structure and the collapsible zone expanded, the code zone analysed (its lines)
    SetCollapsed(settings, 0, false);
    SetCollapsed(settings, 4, false);
    auto* code            = static_cast<DissasmCodeZone*>(settings.parseZones[2].get());
    code->extendedSize    = 500;
    code->endingLineIndex = code->startLineIndex + 501;
    code->userComments.Set({}, "kept");
    RelayoutDissasmParseZones(settings.parseZones, 16);
    CheckContiguous(settings);
    const uint32 structureLines   = settings.parseZones[0]->endingLineIndex;
    const uint32 collapsibleLines = settings.parseZones[4]->endingLineIndex - settings.parseZones[4]->startLineIndex;
    const uint32 totalLines       = settings.parseZones.back()->endingLineIndex;

    const auto hidden = UpdateDissasmParseZones(settings, MakeParams(false));
    REQUIRE(hidden.newIndexes == std::vector<uint32>{ 0, CursorState::NO_ZONE, 1, CursorState::NO_ZONE, 2, CursorState::NO_ZONE });
    REQUIRE(hidden.removedCodeZones.empty());
    REQUIRE(!hidden.hasNewCodeZones);
    REQUIRE(settings.parseZones.size() == 3);
    REQUIRE(CountTextZones(settings) == 0);
    CheckContiguous(settings);
    REQUIRE(settings.parseZones[0]->endingLineIndex == structureLines);
    REQUIRE(settings.parseZones[1].get() == code); // the same object
    REQUIRE(code->endingLineIndex - code->startLineIndex == 501);
    REQUIRE(settings.parseZones[2]->endingLineIndex - settings.parseZones[2]->startLineIndex == collapsibleLines);
    REQUIRE(!settings.parseZones[2]->isCollapsed);

    const auto shown = UpdateDissasmParseZones(settings, MakeParams(true));
    REQUIRE(shown.newIndexes == std::vector<uint32>{ 0, 2, 4 });
    REQUIRE(settings.parseZones.size() == 6);
    REQUIRE(CountTextZones(settings) == 3);
    CheckContiguous(settings);
    REQUIRE(settings.parseZones[2].get() == code);
    std::string comment;
    REQUIRE(code->userComments.Get({}, comment));
    REQUIRE(comment == "kept");
    REQUIRE(settings.parseZones.back()->endingLineIndex == totalLines); // the lines there were
}

TEST_CASE("ToggleFileContentKeepsUserEdits", "[Dissasm]FileContent")
{
    // an analysed zone with edits: nothing of it changes, its history included
    DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true);
    std::string_view labelName = "isPrime";
    REQUIRE(test.zone->TryRenameLine(35, &test.objects[0], &labelName).ok);
    REQUIRE(test.AddOrUpdateComment(10, "c10"));
    const uint32 linesCount = test.zone->GetDisplayLinesCount();

    SettingsData settings;
    settings.disassemblyZones[0] = test.zone->zoneDetails;
    const uint64 fileSize        = test.zone->zoneDetails.size + 0x100;
    UpdateDissasmParseZones(settings, MakeParams(true, fileSize));
    REQUIRE(settings.parseZones.size() == 2);
    auto* zone             = test.zone.get();
    zone->isCollapsed      = false;
    zone->extendedSize     = linesCount + 1;
    zone->endingLineIndex  = zone->startLineIndex + linesCount + 2;
    settings.parseZones[0] = std::move(test.zone);
    RelayoutDissasmParseZones(settings.parseZones, 16);

    for (const bool show : { false, true, false }) {
        const auto update = UpdateDissasmParseZones(settings, MakeParams(show, fileSize));
        REQUIRE(update.removedCodeZones.empty());
        REQUIRE(settings.parseZones.size() == (show ? 2u : 1u)); // hidden: a single zone
        CheckContiguous(settings);
        REQUIRE(settings.parseZones[0].get() == zone);
        REQUIRE(zone->isInit);
        REQUIRE(zone->GetDisplayLinesCount() == linesCount);
        REQUIRE(zone->endingLineIndex == linesCount + 2);
        REQUIRE(zone->FindLabelByName("isPrime").has_value());
        std::string comment;
        REQUIRE(zone->GetComment(10, comment));
        REQUIRE(comment == "c10");
        REQUIRE(zone->CanUndoEdit());
    }
    REQUIRE(zone->UndoEdit().has_value());
    REQUIRE(zone->UndoEdit().has_value());
    REQUIRE(!zone->FindLabelByName("isPrime").has_value());
}

TEST_CASE("ToggleFileContentChangedZones", "[Dissasm]FileContent")
{
    SettingsData settings;
    settings.disassemblyZones[0x100] = { 0x100, 0x100, 0x100, DisassemblyLanguage::x86 };
    settings.disassemblyZones[0x400] = { 0x400, 0x100, 0x400, DisassemblyLanguage::x86 };
    settings.disassemblyZones[0x800] = { 0x800, 0x100, 0x800, DisassemblyLanguage::x86 };
    UpdateDissasmParseZones(settings, MakeParams(false));
    REQUIRE(settings.parseZones.size() == 3);
    auto* kept    = static_cast<DissasmCodeZone*>(settings.parseZones[0].get());
    auto* changed = settings.parseZones[1].get();
    auto* gone    = settings.parseZones[2].get();

    // another language needs another analysis, a zone that is gone is given back; the zone that stays is linked to the new ones only
    settings.disassemblyZones[0x100].name     = ".text";
    settings.disassemblyZones[0x400].language = DisassemblyLanguage::x64;
    settings.disassemblyZones.erase(0x800);
    const auto update = UpdateDissasmParseZones(settings, MakeParams(false));
    REQUIRE(update.hasNewCodeZones);
    REQUIRE(update.newIndexes == std::vector<uint32>{ 0, 1, CursorState::NO_ZONE });
    REQUIRE(update.removedCodeZones.size() == 2);
    REQUIRE(update.removedCodeZones[0].get() == changed);
    REQUIRE(update.removedCodeZones[1].get() == gone);
    REQUIRE(settings.parseZones.size() == 2);
    REQUIRE(settings.parseZones[0].get() == kept);
    REQUIRE(kept->zoneDetails.name == ".text");
    REQUIRE(kept->siblingZones.size() == 1);
    REQUIRE(kept->siblingZones[0] == settings.parseZones[1].get());
    const auto* other = static_cast<const DissasmCodeZone*>(settings.parseZones[1].get());
    REQUIRE(other->zoneDetails.language == DisassemblyLanguage::x64);
    REQUIRE(other->siblingZones.size() == 1);
    REQUIRE(other->siblingZones[0] == kept);
}

TEST_CASE("ToggleFileContentCursor", "[Dissasm]FileContent")
{
    SettingsData settings;
    AddZones(settings);
    UpdateDissasmParseZones(settings, MakeParams(true));
    const auto hidden = UpdateDissasmParseZones(settings, MakeParams(false));
    const auto& zones = settings.parseZones;
    const auto map    = [&](uint32 zone, uint32 line) { return hidden.MapCursorState(CursorState{ zone, line, 7, 3 }, zones); };

    // the same line of the same zone, the same row and column
    REQUIRE(map(2, 1) == CursorState{ 1, 1, 7, 3 });
    REQUIRE(map(4, 0) == CursorState{ 2, 0, 7, 3 });
    // the text between the structure and the code (63 lines): the closest of the two
    REQUIRE(map(1, 0) == CursorState{ 0, 0, 7, 3 });
    REQUIRE(map(1, 62) == CursorState{ 1, 0, 7, 3 });
    // the text after the code: its last line
    const uint32 lastCodeLine = zones[1]->endingLineIndex - zones[1]->startLineIndex - 1;
    REQUIRE(map(3, 0) == CursorState{ 1, lastCodeLine, 7, 3 });
    // the trailing text: there is no zone after it
    REQUIRE(map(5, 0) == CursorState{ 2, 0, 7, 3 });
    REQUIRE(map(5, 90) == CursorState{ 2, 0, 7, 3 });
    // an absolute line and a zone that never was
    REQUIRE(map(CursorState::NO_ZONE, 5) == CursorState{ CursorState::NO_ZONE, 5, 7, 3 });
    REQUIRE(map(6, 5) == CursorState{ 6, 5, 7, 3 });

    const auto shown = UpdateDissasmParseZones(settings, MakeParams(true));
    REQUIRE(shown.MapCursorState({ 1, 1, 7, 3 }, zones) == CursorState{ 2, 1, 7, 3 });

    // no zone is left
    settings.dissasmTypeMapped.clear();
    settings.disassemblyZones.clear();
    settings.collapsibleAndTextZones.clear();
    const auto none = UpdateDissasmParseZones(settings, MakeParams(true));
    REQUIRE(zones.empty());
    REQUIRE(none.MapCursorState({ 2, 9, 7, 3 }, zones) == CursorState{ CursorState::NO_ZONE, 0, 7, 3 });
}

TEST_CASE("ToggleFileContentEdgeLayouts", "[Dissasm]FileContent")
{
    SECTION("no zones: the file is drawn without them")
    {
        SettingsData settings;
        for (const bool show : { true, false, true }) {
            const auto update = UpdateDissasmParseZones(settings, MakeParams(show));
            REQUIRE(settings.parseZones.empty());
            REQUIRE(update.newIndexes.empty());
            REQUIRE(!update.hasNewCodeZones);
        }
    }
    SECTION("zones that end or start after the end of the file")
    {
        SettingsData settings;
        settings.disassemblyZones[0x100]             = { 0x100, UINT64_MAX, 0x100, DisassemblyLanguage::x86 };
        settings.collapsibleAndTextZones[0x2000]     = { 0x2000, 0x10, true };
        settings.collapsibleAndTextZones[UINT64_MAX] = { UINT64_MAX, UINT64_MAX, true };
        for (const bool show : { true, false, true }) {
            UpdateDissasmParseZones(settings, MakeParams(show));
            REQUIRE(settings.parseZones.size() == (show ? 4u : 3u));
            REQUIRE(CountTextZones(settings) == (show ? 1u : 0u)); // only the bytes before the first zone
            CheckContiguous(settings);
        }
    }
    SECTION("a text zone that starts where an empty collapsible zone does")
    {
        SettingsData settings;
        settings.collapsibleAndTextZones[0] = { 0, 0, true };
        UpdateDissasmParseZones(settings, MakeParams(true));
        REQUIRE(settings.parseZones.size() == 2);
        const auto same = UpdateDissasmParseZones(settings, MakeParams(true));
        REQUIRE(same.newIndexes == std::vector<uint32>{ 0, 1 });
        const auto hidden = UpdateDissasmParseZones(settings, MakeParams(false));
        REQUIRE(hidden.newIndexes == std::vector<uint32>{ 0, CursorState::NO_ZONE });
    }
}

TEST_CASE("AlignPaddingKeepsUserEdits", "[Dissasm]FileContent")
{
    // Config.AlignPadding changed: the zone is analysed again in place, the edits come back by their addresses
    DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize, true);
    auto& zone                 = *test.zone;
    std::string_view labelName = "isPrime";
    REQUIRE(zone.TryRenameLine(35, &test.objects[0], &labelName).ok);
    REQUIRE(test.AddOrUpdateComment(40, "c40"));
    const auto anchor = zone.GetAnchorOfLine(40);
    REQUIRE(anchor.has_value());
    const uint32 linesCount = zone.GetDisplayLinesCount();

    for (const bool align : { true, false }) {
        test.lastInitData.alignPadding = align;
        DissasmAnnotationsImport imported;
        REQUIRE(ReanalyzeCodeZone(zone, test.lastInitData, imported));
        REQUIRE((zone.paddingAlignmentBase != DISSASM_NO_PADDING_ALIGNMENT) == align);
        REQUIRE((zone.GetDisplayLinesCount() < linesCount) == align);
        REQUIRE(zone.FindLabelByName("isPrime").has_value());
        const auto line = zone.GetExpandedLineOfAnchor(anchor.value());
        REQUIRE(line.has_value());
        std::string comment;
        REQUIRE(zone.GetComment(zone.ExpandedToDisplay(line.value()), comment));
        REQUIRE(comment == "c40");
        REQUIRE(zone.CanUndoEdit());
    }
    REQUIRE(zone.GetDisplayLinesCount() == linesCount);
}

// with the content hidden: only the zones of the settings, one after another from the line 0, the same after a show / hide
static void CheckHiddenLayout(SettingsData& settings, uint64 fileSize, size_t shownTextZones)
{
    const size_t zonesCount = settings.dissasmTypeMapped.size() + settings.disassemblyZones.size() + settings.collapsibleAndTextZones.size();
    std::vector<std::pair<uint32, uint32>> lines;
    for (const bool show : { false, true, false }) {
        UpdateDissasmParseZones(settings, MakeParams(show, fileSize));
        CheckContiguous(settings);
        REQUIRE(CountTextZones(settings) == (show ? shownTextZones : 0));
        REQUIRE(settings.parseZones.size() == zonesCount + (show ? shownTextZones : 0));
        if (show)
            continue;
        std::vector<std::pair<uint32, uint32>> hiddenLines;
        for (const auto& zone : settings.parseZones)
            hiddenLines.push_back({ zone->startLineIndex, zone->endingLineIndex });
        if (!lines.empty())
            REQUIRE(hiddenLines == lines);
        lines = std::move(hiddenLines);
        // a resize of the view adds nothing back
        RelayoutDissasmParseZones(settings.parseZones, 40);
        CheckContiguous(settings);
        REQUIRE(CountTextZones(settings) == 0);
    }
}

TEST_CASE("HiddenFileContentHasNoTextZones", "[Dissasm]FileContent")
{
    SettingsData settings;
    const auto addCode = [&](uint64 offset, uint64 size) { settings.disassemblyZones[offset] = { offset, size, offset, DisassemblyLanguage::x86 }; };

    SECTION("a single zone, not at the start of the file")
    {
        addCode(0x400, 0x200);
        CheckHiddenLayout(settings, 0x2000, 2);
    }
    SECTION("a zone that ends at the end of the file")
    {
        addCode(0x400, 0x1C00);
        CheckHiddenLayout(settings, 0x2000, 1);
    }
    SECTION("a zone over the whole file")
    {
        addCode(0, 0x2000);
        CheckHiddenLayout(settings, 0x2000, 0);
    }
    SECTION("adjacent zones")
    {
        addCode(0x400, 0x200);
        addCode(0x600, 0x200);
        settings.collapsibleAndTextZones[0x800] = { 0x800, 0x100, true };
        CheckHiddenLayout(settings, 0x2000, 2);
    }
    SECTION("overlapping zones")
    {
        addCode(0x400, 0x1000);
        addCode(0x500, 0x10); // inside of the first one
        addCode(0x1300, 0x200);
        CheckHiddenLayout(settings, 0x2000, 2);
    }
    SECTION("zones beyond the end of the file")
    {
        addCode(0x1F00, 0x1000);
        addCode(0x5000, 0x100);
        settings.collapsibleAndTextZones[UINT64_MAX] = { UINT64_MAX, UINT64_MAX, true };
        CheckHiddenLayout(settings, 0x2000, 1);
    }
    SECTION("an empty file")
    {
        addCode(0x100, 0x100);
        CheckHiddenLayout(settings, 0, 0);
    }
    SECTION("structures, code and collapsible zones")
    {
        AddZones(settings);
        CheckHiddenLayout(settings, 0x2000, 3);
        // the collapsible zone of the plugin is not file content
        REQUIRE(settings.parseZones.back()->zoneType == DissasmParseZoneType::CollapsibleAndTextZone);
        REQUIRE(static_cast<const CollapsibleAndTextZone*>(settings.parseZones.back().get())->data.canBeCollapsed);
    }
}

TEST_CASE("ShowOrHideFileContentKey", "[Dissasm]FileContent")
{
    using namespace GView::App::InstanceCommands;
    const auto& command = Config::ShowOrHideFileContentCommand;
    const auto isIt     = [&](const auto& control) { return &control.get() == &command; };
    REQUIRE(std::count_if(Config::CommandBarCommands.begin(), Config::CommandBarCommands.end(), isIt) == 1);
    REQUIRE(std::count_if(Config::AllKeyboardCommands.begin(), Config::AllKeyboardCommands.end(), isIt) == 1); // the palette, the saved keys

    // free in both key profiles and in the window
    for (const auto profile : { Config::KeyProfile::IDA, Config::KeyProfile::Default }) {
        ApplyKeyProfile(profile);
        for (const auto& control : Config::AllKeyboardCommands)
            CHECK((isIt(control) || control.get().DefaultKey != command.DefaultKey));
        for (const auto* control : Config::KeyEventCommands)
            CHECK(control->DefaultKey != command.DefaultKey);
    }
    for (const auto* control : GViewKeys)
        CHECK(control->DefaultKey != command.DefaultKey);
}
