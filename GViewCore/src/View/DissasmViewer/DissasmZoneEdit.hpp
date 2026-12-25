#pragma once

#include "DissasmAnnotations.hpp"

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace GView::View::DissasmViewer
{
// The zones of the listing changed by the user (Edit zone, Split zone, Merge with next zone): a zone of SettingsData::disassemblyZones is
// replaced by one zone (its name, range, entry point, language) or by several (a split). No UI here: Instance::EditDissasmCodeZoneCommand
// asks for the values, the tests call it directly. SettingsData::zoneEdits keeps every plugin zone that was changed and what replaced it; it
// is saved in the cache.
//
// What a change may do (ValidateDissasmZoneChange):
//  - the name: at most DISSASM_MAX_ZONE_NAME_SIZE bytes. A data zone (uninitialized or not) can only be renamed: its bounds are the ones of
//    its section and its lines come from the code that refers to it
//  - the range: not empty, inside the file (or up to the end the plugin gave); the entry point: none or inside the range; the language: one
//    that is decoded (x86, x64, ARM64, ARM, Thumb), or the one the plugin gave (the Java bytecode is read from the whole file: another zone
//    can not become one). What is as the plugin gave it is accepted as it is (the last section of a truncated file goes past its end)
//  - the layout shows every zone, structure and collapsible zone whole, one after another in the order of their offsets: the bytes of two that
//    overlap would be shown twice, and nothing can be shown inside a zone. The range can not overlap any of them, but where the zones of the
//    plugin already did (the overlapping sections of a malformed file); two zones never start at the same offset
constexpr size_t DISSASM_MAX_ZONE_NAME_SIZE          = 255;
constexpr size_t DISSASM_MAX_EDITED_ZONES            = 1024; // the zones that replace the ones of the plugin, all together
constexpr std::string_view DISSASM_ZONE_EDITS_RECORD = "DissasmZoneEdits";

struct DissasmZoneChange {
    uint64 zoneStart = 0;               // the zone that is replaced: its current file offset
    std::vector<DisassemblyZone> zones; // what replaces it
    // a merge: the start of the next zone, replaced too. Both are parts of the same zone of the plugin, one ends where the other starts, and
    // the new zone (only one) has exactly their bytes
    std::optional<uint64> nextZoneStart = std::nullopt;
};

// the work of the user in a zone, for a zone that replaces it
struct DissasmZoneUserData {
    nlohmann::json annotations; // ExportZoneAnnotations, rebased; null: the previous zone was never prepared
    std::set<std::pair<uint64, int32>> removedVariables;
};

// a valid change and what it does with the work of the user
struct DissasmZoneChangePlan {
    DissasmZoneChange change;
    std::map<uint64, DissasmZoneUserData> userData; // by the file offset of the zones that need an analysis
    uint32 dropped = 0;                             // the annotations that no new zone contains
};

// the fields of the dialog: the numbers are hexadecimal file offsets (400, 0x400, 400h), an empty entry point is none
struct DissasmZoneText {
    std::string name, start, size, entryPoint;
    DisassemblyLanguage language = DisassemblyLanguage::x86;
};
// a name typed by the user: no control characters; its size is checked by ValidateDissasmZoneChange
Utils::GStatus SetDissasmZoneName(const std::string& name, DisassemblyZone& zone);
// the zone of the texts, the other fields are the ones of `current`; the range itself is checked by ValidateDissasmZoneChange
Utils::GStatus ParseDissasmZoneText(const DissasmZoneText& text, const DisassemblyZone& current, DisassemblyZone& result);

// The file offset where a zone is split: the first byte of the line `lineInZone` (0: the title, 1: the columns header, as CursorState). A label
// or a local variable: the instruction it is shown above; a collapsed zone: its first instruction. An error for the title, the header and
// what starts with the zone. The analysis of the zone must have ended
Utils::GStatus GetDissasmZoneSplitOffset(DissasmCodeZone& zone, uint32 lineInZone, uint64& splitOffset);
// The zone that starts at zoneStart split in two: [start, splitOffset) keeps the name, the second one gets the next free number (.text, .text_2).
// The entry point stays in the part that has it, the other fields are the ones of the zone
Utils::GStatus SplitDissasmZone(const SettingsData& settings, uint64 zoneStart, uint64 splitOffset, DissasmZoneChange& change);
// The inverse: the zone that starts at zoneStart and the next part of the same zone of the plugin, with the name of the first one
Utils::GStatus MergeDissasmZones(const SettingsData& settings, uint64 zoneStart, DissasmZoneChange& change);

Utils::GStatus ValidateDissasmZoneChange(const SettingsData& settings, const DissasmZoneChange& change, uint64 fileSize);
// Validates the change and takes the work of the user from the zone (its analysis must have ended). Nothing is changed. A split: the functions
// of a part that only another part refers to stay functions (as created by the user), the analysis of the part alone may not find them.
Utils::GStatus PlanDissasmZoneChange(const SettingsData& settings, DissasmZoneChange change, uint64 fileSize, DissasmZoneChangePlan& plan);
// Applies a plan: the zones of the settings, then `relayout` (UpdateDissasmParseZones), then `analyze` for every zone that needs a new
// analysis (BeginEditedZoneAnalysis), in the order of their offsets. A zone that was only renamed keeps its object.
void ApplyDissasmZoneChange(
      SettingsData& settings,
      DissasmZoneChangePlan& plan,
      const std::function<void()>& relayout,
      const std::function<void(DissasmCodeZone&, DissasmZoneUserData&)>& analyze);
// the first analysis of a zone that replaces another one, with the work of the user; as BeginCodeZoneReanalysis: FinishCodeZoneReanalysis once
// its deep scan ended
bool BeginEditedZoneAnalysis(DissasmCodeZone& zone, DissasmCodeZoneInitData& initData, DissasmZoneUserData& userData, DissasmReanalysis& state);

// the zones as the plugin gave them, without the edits of the user (the validation records of the cache: DisassemblyZone::ToBuffer)
std::map<uint64, DisassemblyZone> GetPluginZones(const SettingsData& settings);

// The "DissasmZoneEdits" record: [magic GDZE][version][count] then count x [zone of the plugin][zones count] zones count x [zone][name], a zone
// is [start][size][entry point][language]. The zone of the plugin tells if the record still belongs to the file.
void ZoneEditsToBuffer(const std::map<uint64, DissasmZoneEdit>& edits, std::vector<std::byte>& buffer);
enum class DissasmZoneEditsResult : uint8 { None, Applied, Rejected };
// applies the record to the zones of the plugin (before they are analyzed), all or nothing: a damaged record, one that does not match the
// zones of the plugin or gives zones that a change could not give is rejected and nothing is changed
DissasmZoneEditsResult ApplyCachedZoneEdits(SettingsData& settings, const DissasmCache& cache, uint64 fileSize);
} // namespace GView::View::DissasmViewer
