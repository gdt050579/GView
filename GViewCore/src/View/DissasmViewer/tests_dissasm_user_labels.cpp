#include "DissasmAnnotations.hpp"
#include "DissasmReplay.hpp"
#include "DissasmReplayController.hpp"
#include "DissasmReplayRecorder.hpp"
#include "DissasmWorkDocument.hpp"
#include "tests_dissasm_fixture.hpp"

#include <catch.hpp>

using namespace GView::View::DissasmViewer;

namespace
{
using Anchor = DissasmCommentAnchor::Kind;

// sub_10 is called by the entry point (0x00); 0x20 is code that nothing refers to
std::vector<unsigned char> LabelsSample()
{
    std::vector<unsigned char> file = {
        0xE8, 0x0B, 0x00, 0x00, 0x00, // 0x00: call 0x10
        0x90,                         // 0x05: nop
        0xC3,                         // 0x06: ret
    };
    file.resize(0x10, 0xCC);
    file.insert(file.end(), { 0x31, 0xC0, 0x90, 0xC3 }); // 0x10: xor eax, eax; nop; ret
    file.resize(0x20, 0xCC);
    file.insert(file.end(), { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }); // 0x20: mov eax, 1; ret
    file.resize(0x30, 0xCC);
    return file;
}

ZoneLayout LabelsLayout(size_t size)
{
    ZoneLayout layout;
    layout.size       = size;
    layout.entryPoint = 0;
    layout.language   = DisassemblyLanguage::x64;
    return layout;
}

struct LabelsTest {
    std::vector<unsigned char> file;
    DissasmTestInstance test;
    DissasmCodeZone& zone;

    LabelsTest() : file(LabelsSample()), test(file.data(), file.size(), false, LabelsLayout(file.size())), zone(*test.zone)
    {
    }
    uint32 LineOf(uint64 address, Anchor kind = Anchor::Instruction)
    {
        const auto line = zone.GetExpandedLineOfAnchor({ kind, address, 0 });
        REQUIRE(line.has_value());
        return line.value();
    }
    void Reanalyze()
    {
        DissasmAnnotationsImport imported;
        REQUIRE(ReanalyzeCodeZone(zone, test.lastInitData, imported));
    }
    // the text of every line, the names of the labels included
    std::vector<std::string> Lines()
    {
        std::vector<std::string> lines;
        for (uint32 line = 0; line < zone.GetDisplayLinesCount(); line++) {
            const auto asmLine = test.GetCurrentAsmLine(line);
            lines.push_back(asmLine.size == 0 ? asmLine.label + ":" : test.GetLineText(line));
        }
        return lines;
    }
};

template <typename T>
void Append(std::vector<std::byte>& buffer, const T& value)
{
    const auto* bytes = reinterpret_cast<const std::byte*>(&value);
    buffer.insert(buffer.end(), bytes, bytes + sizeof(value));
}

void AppendLabel(std::vector<std::byte>& buffer, uint64 address, const std::string& name)
{
    Append(buffer, address);
    Append(buffer, static_cast<uint32>(name.size()));
    for (const char c : name)
        buffer.push_back(static_cast<std::byte>(c));
}

std::map<uint64, std::string> ReadLabels(const std::vector<std::byte>& record, const DissasmCodeZone& zone)
{
    DissasmCache cache;
    REQUIRE(cache.AddRegion("DissasmUserLabels.0", record.data(), static_cast<uint32>(record.size())));
    return ReadUserLabels(cache, zone);
}
} // namespace

TEST_CASE("UserLabelAddRenameRemove", "[Dissasm]UserLabels")
{
    LabelsTest sample;
    auto& zone           = sample.zone;
    const auto pristine  = sample.Lines();
    const auto functions = zone.functionStarts;
    const auto ends      = zone.functionEnds;
    const auto xrefs     = zone.xrefs.byTarget.size();
    const uint32 line    = sample.LineOf(0x20);
    REQUIRE(zone.GetLabelNameAt(0x20).empty());

    REQUIRE(zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(zone.IsUserLabel(0x20));
    REQUIRE(zone.GetLabelNameAt(0x20) == "callback");
    REQUIRE(zone.FindLabelByName("callback") == std::optional<uint64>(0x20));
    REQUIRE(sample.LineOf(0x20, Anchor::Label) == line);
    REQUIRE(sample.LineOf(0x20) == line + 1);
    auto expected = pristine;
    expected.insert(expected.begin() + line, "callback:");
    REQUIRE(sample.Lines() == expected);
    REQUIRE(sample.test.GetListing().find("\ncallback:") != std::string::npos);
    // only a name: the analysis is the same
    REQUIRE(zone.functionStarts == functions);
    REQUIRE(zone.functionEnds == ends);
    REQUIRE(zone.xrefs.byTarget.size() == xrefs);

    // a rename as any label
    std::string_view newName = "onEvent";
    REQUIRE(zone.TryRenameLine(line, &sample.test.objects[0], &newName).ok);
    REQUIRE(zone.GetLabelNameAt(0x20) == "onEvent");
    REQUIRE(zone.userLabels == std::map<uint64, std::string>{ { 0x20, "onEvent" } });

    // refused: a name used by any label, an invalid name, a place with a label, not the start of an instruction, outside of the zone
    REQUIRE(zone.AddUserLabel(0x05, "onEvent").message == "Name already exists!");
    REQUIRE(zone.AddUserLabel(0x05, "sub_10").message == "Name already exists!");
    REQUIRE_FALSE(zone.AddUserLabel(0x05, "").ok);
    REQUIRE_FALSE(zone.AddUserLabel(0x05, std::string("a\0b", 3)).ok);
    REQUIRE_FALSE(zone.AddUserLabel(0x05, std::string(DISSASM_MAX_USER_LABEL_NAME_SIZE + 1, 'a')).ok);
    REQUIRE_FALSE(zone.AddUserLabel(0x10, "other").ok);
    REQUIRE_FALSE(zone.AddUserLabel(0x20, "other").ok);
    REQUIRE_FALSE(zone.AddUserLabel(0x22, "other").ok);
    REQUIRE_FALSE(zone.AddUserLabel(0x30, "other").ok);
    REQUIRE_FALSE(zone.AddUserLabel(UINT64_MAX, "other").ok);
    REQUIRE(zone.userLabels.size() == 1);

    // only the labels of the user are removed; the name is free again
    REQUIRE_FALSE(zone.RemoveUserLabel(0x00));
    REQUIRE_FALSE(zone.RemoveUserLabel(0x10));
    REQUIRE_FALSE(zone.RemoveUserLabel(0x05));
    REQUIRE(zone.RemoveUserLabel(0x20));
    REQUIRE(zone.userLabels.empty());
    REQUIRE_FALSE(zone.IsUserLabel(0x20));
    REQUIRE(sample.Lines() == pristine);
    REQUIRE(zone.GetUserLabelNames().empty());
    REQUIRE(zone.AddUserLabel(0x05, "onEvent").ok);

    // a name given by a caller renames labels only: an instruction gets one from the dialog
    std::string_view other = "other";
    REQUIRE_FALSE(zone.TryRenameLine(sample.LineOf(0x20), &sample.test.objects[0], &other).ok);
}

TEST_CASE("UserLabelFirstAndLastInstruction", "[Dissasm]UserLabels")
{
    const std::vector<unsigned char> file = { 0x90, 0x90, 0x90, 0xC3 };
    auto layout                           = LabelsLayout(file.size());
    layout.entryPoint                     = 2;
    DissasmTestInstance test(file.data(), file.size(), false, layout);
    auto& zone = *test.zone;
    REQUIRE(zone.GetLabelNameAt(0).empty());
    const uint32 lines = zone.GetDisplayLinesCount();
    REQUIRE(zone.AddUserLabel(3, "last").ok);
    REQUIRE(zone.AddUserLabel(0, "first").ok);
    REQUIRE(zone.GetDisplayLinesCount() == lines + 2);
    REQUIRE(test.GetCurrentAsmLine(0).label == "first");
    REQUIRE(test.CheckLineMnemonic(1, "nop"));
    REQUIRE(test.GetCurrentAsmLine(lines).label == "last");
    REQUIRE(test.CheckLineMnemonic(lines + 1, "ret"));
    REQUIRE(zone.RemoveUserLabel(0));
    REQUIRE(zone.RemoveUserLabel(3));
    REQUIRE(zone.GetDisplayLinesCount() == lines);
    REQUIRE(test.CheckLineMnemonic(0, "nop"));
    REQUIRE(test.CheckLineMnemonic(lines - 1, "ret"));
}

TEST_CASE("UserLabelArchitectures", "[Dissasm]UserLabels")
{
    struct Sample {
        DisassemblyLanguage language;
        std::vector<unsigned char> file;
        uint64 address, inside;
    };
    const std::vector<Sample> samples = {
        { DisassemblyLanguage::x86, { 0x31, 0xC0, 0x31, 0xC9, 0xC3 }, 2, 3 },
        { DisassemblyLanguage::ARM64, { 0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6 }, 4, 6 }, // nop; nop; ret
        { DisassemblyLanguage::ARM, { 0x00, 0x00, 0xA0, 0xE1, 0x00, 0x00, 0xA0, 0xE1, 0x1E, 0xFF, 0x2F, 0xE1 }, 4, 6 },   // mov r0, r0 x2; bx lr
        { DisassemblyLanguage::Thumb, { 0x00, 0xBF, 0x00, 0xBF, 0x70, 0x47 }, 2, 3 },                                     // nop; nop; bx lr
    };
    for (const auto& sample : samples) {
        auto layout     = LabelsLayout(sample.file.size());
        layout.language = sample.language;
        DissasmTestInstance test(sample.file.data(), sample.file.size(), false, layout);
        INFO(test.zone->GetArchitectureName());
        REQUIRE(test.zone->AddUserLabel(sample.address, "place").ok);
        REQUIRE_FALSE(test.zone->AddUserLabel(sample.inside, "inside").ok);
        REQUIRE(test.zone->GetLabelNameAt(sample.address) == "place");
    }
    DissasmCodeZone notInitialized;
    REQUIRE_FALSE(notInitialized.AddUserLabel(0, "place").ok);
    REQUIRE_FALSE(notInitialized.PlaceUserLabels());
}

TEST_CASE("UserLabelReferences", "[Dissasm]UserLabels")
{
    // another code zone calls 0x20 of the first one
    const auto file               = LabelsSample();
    auto targetLayout             = LabelsLayout(file.size());
    targetLayout.labelAddressBase = 0x1000;
    DissasmTestInstance target(file.data(), file.size(), false, targetLayout);
    const std::vector<unsigned char> callerFile = { 0xE8, 0x1B, 0xF0, 0xFF, 0xFF, 0xC3 }; // 0x2000: call 0x1020; ret
    auto callerLayout                           = LabelsLayout(callerFile.size());
    callerLayout.labelAddressBase               = 0x2000;
    callerLayout.siblings                       = { target.zone.get() };
    DissasmTestInstance caller(callerFile.data(), callerFile.size(), false, callerLayout);
    REQUIRE(target.zone->GetLabelNameAt(0x20).empty());
    REQUIRE(target.zone->AddUserLabel(0x20, "callback").ok);
    REQUIRE(caller.GetListing().find("call   callback") != std::string::npos);
    REQUIRE(target.zone->RemoveUserLabel(0x20));
    REQUIRE(caller.GetListing().find("callback") == std::string::npos);

    // the same zone, without the labels of the deep scan
    LabelsTest sample;
    sample.test.lastInitData.enableDeepScanDissasmOnStart = false;
    sample.Reanalyze();
    REQUIRE(sample.zone.GetLabelNameAt(0x10).empty());
    REQUIRE(sample.zone.AddUserLabel(0x10, "helper").ok);
    REQUIRE(sample.test.GetListing().find("call   helper") != std::string::npos);
    sample.Reanalyze();
    REQUIRE(sample.zone.GetLabelNameAt(0x10) == "helper");
    REQUIRE(sample.zone.IsUserLabel(0x10));
}

TEST_CASE("UserLabelKeepsAnchoredData", "[Dissasm]UserLabels")
{
    LabelsTest sample;
    auto& zone        = sample.zone;
    const uint32 line = sample.LineOf(0x20);
    // a zone that starts on the instruction, one that ends right before it, one that contains it
    REQUIRE(sample.test.AddCollpasibleZone(line, line + 2));
    REQUIRE(sample.test.AddCollpasibleZone(line - 3, line));
    REQUIRE(sample.test.AddCollpasibleZone(line - 5, line + 4));
    REQUIRE(sample.test.AddOrUpdateComment(line, "the instruction"));
    zone.bookmarks[0x20] = "here";
    const auto anchors   = zone.GetCollapsibleZoneAnchors();

    REQUIRE(zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(sample.test.CheckZones({ { line - 5, line + 5 }, { line - 3, line }, { line + 1, line + 3 } }));
    REQUIRE(zone.GetCollapsibleZoneAnchors() == anchors);
    REQUIRE(sample.test.CheckComment(line + 1, "the instruction"));
    REQUIRE_FALSE(sample.test.HasComment(line));
    REQUIRE(zone.GetLabelDisplayLine(0x20) == std::optional<uint32>(line)); // the row of the bookmark

    // inside a collapsed zone: the shown lines do not change
    REQUIRE(zone.RemoveUserLabel(0x20));
    REQUIRE(sample.test.CheckZones({ { line - 5, line + 4 }, { line - 3, line }, { line, line + 2 } }));
    REQUIRE(sample.test.CheckCollapseOrExtendZone(line - 5, DissasmCodeZone::CollapseExpandType::Collapse));
    const uint32 lines = zone.GetDisplayLinesCount();
    REQUIRE(zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(zone.GetDisplayLinesCount() == lines);
}

TEST_CASE("UserLabelUndoRedo", "[Dissasm]UserLabels")
{
    LabelsTest sample;
    auto& zone          = sample.zone;
    const auto pristine = sample.Lines();
    const uint32 line   = sample.LineOf(0x20);
    REQUIRE(sample.test.AddCollpasibleZone(line, line + 2)); // recorded by its lines
    REQUIRE(zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(zone.RenameLabel(line, "callback", "onEvent"));
    REQUIRE(zone.RemoveUserLabel(0x20));

    auto place = zone.UndoEdit(); // the removal
    REQUIRE(place.has_value());
    REQUIRE(place->isLabelLine);
    REQUIRE_FALSE(place->reanalyze);
    REQUIRE(place->address == std::optional<uint64>(0x20));
    REQUIRE(zone.GetLabelNameAt(0x20) == "onEvent");
    REQUIRE(zone.UndoEdit().has_value()); // the rename
    REQUIRE(zone.GetLabelNameAt(0x20) == "callback");
    REQUIRE(zone.userLabels.at(0x20) == "callback");
    REQUIRE(zone.UndoEdit().has_value()); // the label
    REQUIRE(sample.Lines() == pristine);
    REQUIRE(zone.UndoEdit().has_value()); // the collapsible zone is on its lines again
    REQUIRE(sample.test.CheckZones({}));

    for (int edit = 0; edit < 3; edit++)
        REQUIRE(zone.RedoEdit().has_value());
    REQUIRE(zone.GetLabelNameAt(0x20) == "onEvent");
    REQUIRE(sample.test.CheckZones({ { line + 1, line + 3 } }));

    // the history survives a new analysis (the edits of the collapsible zones do not)
    sample.Reanalyze();
    REQUIRE(zone.GetLabelNameAt(0x20) == "onEvent");
    REQUIRE(zone.UndoEdit().has_value());
    REQUIRE(zone.UndoEdit().has_value());
    REQUIRE(zone.userLabels.empty());
    REQUIRE(sample.Lines() == pristine);
}

TEST_CASE("UserLabelReanalysis", "[Dissasm]UserLabels")
{
    LabelsTest sample;
    auto& zone = sample.zone;
    REQUIRE(zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(zone.AddUserLabel(0x05, "middle").ok);
    REQUIRE(zone.AddUserLabel(0x0C, "padding").ok);
    REQUIRE(sample.test.AddOrUpdateComment(sample.LineOf(0x20, Anchor::Label), "on the label"));
    const auto lines = sample.Lines();
    sample.Reanalyze();
    REQUIRE(sample.Lines() == lines);
    REQUIRE(sample.test.CheckComment(sample.LineOf(0x20, Anchor::Label), "on the label"));

    // P on the label: the label of the function has its name and it is not a label of the user any more; back without the function
    REQUIRE(zone.CreateUserFunction(0x20));
    sample.Reanalyze();
    REQUIRE(std::binary_search(zone.functionStarts.begin(), zone.functionStarts.end(), 0x20ull));
    REQUIRE(zone.GetLabelNameAt(0x20) == "callback");
    REQUIRE_FALSE(zone.IsUserLabel(0x20));
    REQUIRE_FALSE(zone.RemoveUserLabel(0x20));
    REQUIRE(zone.DeleteUserFunction(0x20));
    sample.Reanalyze();
    REQUIRE(zone.IsUserLabel(0x20));
    REQUIRE(sample.Lines() == lines);

    // no instruction starts there any more (the padding is one line, data was defined over it): kept for the next analysis
    sample.test.lastInitData.alignPadding = true;
    sample.Reanalyze();
    REQUIRE(zone.GetLabelNameAt(0x0C).empty());
    REQUIRE(zone.GetLabelNameAt(0x05) == "middle");
    REQUIRE(zone.userLabels.size() == 3);
    sample.test.lastInitData.alignPadding = false;
    sample.Reanalyze();
    REQUIRE(sample.Lines() == lines);
}

TEST_CASE("UserLabelCache", "[Dissasm]UserLabels")
{
    LabelsTest sample;
    auto& zone = sample.zone;
    REQUIRE(zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(zone.AddUserLabel(0x05, "middle").ok);
    REQUIRE(zone.RenameLabel(sample.LineOf(0x05, Anchor::Label), "middle", "loc_10")); // the default name of another place
    const uint32 labelLine = sample.LineOf(0x20, Anchor::Label);
    REQUIRE(sample.test.AddOrUpdateComment(labelLine, "on the label"));
    REQUIRE(sample.test.AddCollpasibleZone(labelLine, labelLine + 3)); // starts with the label
    REQUIRE(sample.test.CheckCollapseOrExtendZone(labelLine, DissasmCodeZone::CollapseExpandType::Collapse));

    std::vector<std::byte> zoneRecord, labelsRecord;
    REQUIRE(zone.ToBuffer(zoneRecord));
    UserLabelsToBuffer(zone.userLabels, labelsRecord);
    DissasmCache cache;
    cache.hasCache = true;
    REQUIRE(cache.AddRegion("DissasmCodeZone.0", zoneRecord.data(), static_cast<uint32>(zoneRecord.size())));
    REQUIRE(cache.AddRegion("DissasmUserLabels.0", labelsRecord.data(), static_cast<uint32>(labelsRecord.size())));

    LabelsTest restored;
    restored.zone.userLabels = ReadUserLabels(cache, restored.zone);
    bool zoneLinesChanged    = false;
    REQUIRE(restored.zone.TryLoadDataFromCache(cache, zoneLinesChanged));
    REQUIRE(zoneLinesChanged);
    REQUIRE(restored.zone.userLabels == zone.userLabels);
    REQUIRE(restored.zone.IsUserLabel(0x20));
    REQUIRE(restored.zone.orphanLabelNames.empty());
    REQUIRE(restored.Lines() == sample.Lines());
    REQUIRE(ExportZoneAnnotations(restored.zone) == ExportZoneAnnotations(zone));
    std::string comment;
    REQUIRE(restored.zone.userComments.Get({ Anchor::Label, 0x20, 0 }, comment));
    REQUIRE_FALSE(restored.zone.CanUndoEdit());

    // damaged records
    const uint32 magic = 0x4C554447, version = 1;
    std::vector<std::byte> damaged;
    Append(damaged, magic);
    Append(damaged, version);
    Append(damaged, uint32{ 7 });
    AppendLabel(damaged, 0x20, "good");
    AppendLabel(damaged, 0x05, "");                                                     // dropped: no name
    AppendLabel(damaged, 0x06, std::string(DISSASM_MAX_USER_LABEL_NAME_SIZE + 1, 'a')); // dropped: too long
    AppendLabel(damaged, 0x1000, "outside");                                            // dropped: outside of the zone
    AppendLabel(damaged, 0x22, "inside");                                               // not the start of an instruction: never shown
    AppendLabel(damaged, 0x12, "good");                                                 // a name used twice: the automatic name
    AppendLabel(damaged, 0x10, "function");                                             // the analysis has a label there
    LabelsTest hostile;
    hostile.zone.userLabels = ReadLabels(damaged, hostile.zone);
    REQUIRE(hostile.zone.userLabels == std::map<uint64, std::string>{ { 0x10, "function" }, { 0x12, "good" }, { 0x20, "good" }, { 0x22, "inside" } });
    const uint32 lines = hostile.zone.GetDisplayLinesCount();
    REQUIRE(hostile.zone.PlaceUserLabels());
    REQUIRE_FALSE(hostile.zone.PlaceUserLabels()); // once
    REQUIRE(hostile.zone.GetDisplayLinesCount() == lines + 2);
    REQUIRE(hostile.zone.GetLabelNameAt(0x12) == "good");
    REQUIRE(hostile.zone.GetLabelNameAt(0x20) == "loc_20");
    REQUIRE(hostile.zone.GetLabelNameAt(0x22).empty());
    REQUIRE(hostile.zone.GetLabelNameAt(0x10) == "sub_10");

    // every truncation of a record: no label at all, never a read past its end
    for (size_t size = 1; size < labelsRecord.size(); size++)
        REQUIRE(ReadLabels({ labelsRecord.begin(), labelsRecord.begin() + static_cast<std::ptrdiff_t>(size) }, zone).empty());
    for (const size_t field : { 0, 4 }) { // another magic, another version
        auto wrong = labelsRecord;
        wrong[field] ^= std::byte{ 0x40 };
        REQUIRE(ReadLabels(wrong, zone).empty());
    }
    std::vector<std::byte> tooMany;
    Append(tooMany, magic);
    Append(tooMany, version);
    Append(tooMany, UINT32_MAX);
    AppendLabel(tooMany, 0x20, "good");
    REQUIRE(ReadLabels(tooMany, zone).empty());
}

TEST_CASE("UserLabelAnnotations", "[Dissasm]UserLabels")
{
    LabelsTest sample;
    REQUIRE(sample.zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(sample.zone.AddUserLabel(0x12, "loc_12").ok); // its automatic name
    const auto document = nlohmann::json::parse(BuildAnnotationsDocument({ &sample.zone }, "sample.bin").dump());
    REQUIRE(document["zones"][0]["labels"].size() == 2);

    LabelsTest fresh;
    DissasmAnnotationsImport result;
    std::string error;
    REQUIRE(ImportAnnotationsDocument(document, { &fresh.zone }, result, error));
    REQUIRE(result.labels == 2);
    REQUIRE(result.skipped == 0);
    REQUIRE(result.zonesWithNewLines == std::vector<DissasmCodeZone*>{ &fresh.zone });
    REQUIRE(fresh.Lines() == sample.Lines());
    REQUIRE(fresh.zone.IsUserLabel(0x20));
    // again: nothing new
    result = {};
    REQUIRE(ImportAnnotationsDocument(document, { &fresh.zone }, result, error));
    REQUIRE(result.zonesWithNewLines.empty());
    REQUIRE(fresh.Lines() == sample.Lines());

    // the document is untrusted
    LabelsTest hostile;
    const auto lines = hostile.Lines();
    result           = {};
    REQUIRE(ImportAnnotationsDocument(
          nlohmann::json::parse(R"({"format": "gview-disassembly-annotations", "version": 1, "zones": [{"fileOffset": "0x0", "labels": [
              7, {"address": "0x20"}, {"address": "0x20", "name": ""}, {"address": [], "name": "a"}, {"address": "0x1000", "name": "b"},
              {"address": "0x20", "name": "a\u0000b"}, {"address": "0x21", "name": "c"}]}]})"),
          { &hostile.zone },
          result,
          error));
    REQUIRE(result.labels == 0);
    REQUIRE(result.skipped == 7);
    REQUIRE(hostile.Lines() == lines);
}

TEST_CASE("UserLabelReplay", "[Dissasm]UserLabels")
{
    LabelsTest teacher;
    DissasmReplayRecorder recorder;
    teacher.zone.editObserver = &recorder;
    REQUIRE(teacher.zone.AddUserLabel(0x20, "callback").ok);
    REQUIRE(teacher.zone.RenameLabel(teacher.LineOf(0x20, Anchor::Label), "callback", "onEvent"));
    REQUIRE(teacher.zone.AddUserLabel(0x05, "middle").ok);
    REQUIRE(teacher.zone.RemoveUserLabel(0x05));
    REQUIRE(teacher.zone.UndoEdit().has_value());
    teacher.zone.editObserver = nullptr;
    const auto& journal       = recorder.Journal();
    REQUIRE(journal.events.size() == 5);
    REQUIRE(DescribeReplayEvent(journal, 0, false).starts_with("label added at 0x20"));
    REQUIRE(DescribeReplayEvent(journal, 3, false).starts_with("label removed at 0x5"));

    // the record and the document give the same journal
    std::vector<std::byte> buffer;
    ReplayJournalToBuffer(journal, buffer);
    DissasmReplayJournal loaded;
    REQUIRE(ReplayJournalFromBuffer(buffer.data(), buffer.size(), loaded));
    REQUIRE(loaded == journal);
    uint32 skipped = 0;
    REQUIRE(ReplayJournalFromJson(ReplayJournalToJson(journal), skipped) == journal);
    REQUIRE(skipped == 0);

    // played back on a fresh analysis, then back to its start
    LabelsTest student;
    const auto pristine = student.Lines();
    const auto apply    = [&](const DissasmReplayEvent& event, bool forward) {
        return student.zone.ApplyReplayEdit(
              ToDissasmEdit(event.edit.value(), event.place.anchor), event.kind == DissasmReplayEvent::Kind::Undo ? !forward : forward);
    };
    for (const auto& event : loaded.events)
        REQUIRE(apply(event, true));
    REQUIRE(student.Lines() == teacher.Lines());
    REQUIRE(student.zone.userLabels == teacher.zone.userLabels);
    REQUIRE_FALSE(student.zone.CanUndoEdit());
    for (size_t index = loaded.events.size(); index > 0; index--)
        REQUIRE(apply(loaded.events[index - 1], false));
    REQUIRE(student.Lines() == pristine);
    REQUIRE(student.zone.userLabels.empty());
}
