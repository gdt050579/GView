#include "DissasmZoneEdit.hpp"
#include "DissasmCache.hpp"
#include "DissasmIOHelpers.hpp"

#include <algorithm>

using namespace GView::View::DissasmViewer;
using GView::Utils::GStatus;
using nlohmann::json;

namespace
{
using ZoneEdits = std::map<uint64, DissasmZoneEdit>;

// bytes [start, end) of the file, the end saturated
struct ByteRange {
    uint64 start = 0;
    uint64 end   = 0;
};

ByteRange MakeRange(uint64 start, uint64 size)
{
    return { start, size > UINT64_MAX - start ? UINT64_MAX : start + size };
}

ByteRange Intersect(const ByteRange& first, const ByteRange& second)
{
    return { std::max(first.start, second.start), std::min(first.end, second.end) };
}

// the common bytes of two ranges are not all common bytes of the ranges the plugin gave
bool AddsOverlap(const ByteRange& first, const ByteRange& firstOriginal, const ByteRange& second, const ByteRange& secondOriginal)
{
    const auto common = Intersect(first, second);
    if (common.start >= common.end)
        return false;
    const auto original = Intersect(firstOriginal, secondOriginal);
    return common.start < original.start || common.end > original.end;
}

std::string RangeText(const ByteRange& range)
{
    LocalString<64> text;
    text.SetFormat("0x%llX - 0x%llX", static_cast<unsigned long long>(range.start), static_cast<unsigned long long>(range.end));
    return text.GetText();
}

// a zone of the listing once the edits are applied
struct PlacedZone {
    const DisassemblyZone* zone;
    const DisassemblyZone* original; // the zone of the plugin it comes from
};

// ordered by the zones of the plugin they come from; the zones and the edits stay owned by the caller
std::vector<PlacedZone> PlaceZones(const std::map<uint64, DisassemblyZone>& pluginZones, const ZoneEdits& edits)
{
    std::vector<PlacedZone> placed;
    for (const auto& [start, zone] : pluginZones) {
        const auto edit = edits.find(start);
        if (edit == edits.end()) {
            placed.push_back({ &zone, &zone });
            continue;
        }
        for (const auto& edited : edit->second.zones)
            placed.push_back({ &edited, &zone });
    }
    return placed;
}

GStatus ValidateFields(const DisassemblyZone& zone, const DisassemblyZone& original, bool isSplit, uint64 fileSize)
{
    if (zone.name.size() > DISSASM_MAX_ZONE_NAME_SIZE)
        return GStatus::Error("The name can have at most " + std::to_string(DISSASM_MAX_ZONE_NAME_SIZE) + " characters!");
    if (zone.name.find('\0') != std::string::npos)
        return GStatus::Error("The name has an invalid character!");
    if (zone.isData != original.isData || zone.isUninitialized != original.isUninitialized || zone.virtualAddress != original.virtualAddress)
        return GStatus::Error("The kind of a zone can not be changed!");
    if (HaveSameAnalysis(zone, original))
        return GStatus::Ok();
    if (original.isData || original.isUninitialized)
        return GStatus::Error("Only the name of a data zone can be changed!");

    const bool sameRange = zone.startingZonePoint == original.startingZonePoint && zone.size == original.size;
    if (zone.size == 0)
        return GStatus::Error("The size of the zone can not be 0!");
    // the end the plugin gave stays valid for a part of its zone (a truncated file)
    const uint64 moved = zone.startingZonePoint - original.startingZonePoint;
    const bool sameEnd = zone.startingZonePoint >= original.startingZonePoint && moved < original.size && zone.size == original.size - moved;
    if (!sameRange && (zone.startingZonePoint >= fileSize || (!sameEnd && zone.size > fileSize - zone.startingZonePoint)))
        return GStatus::Error("The zone must be inside the file: " + RangeText({ 0, fileSize }) + "!");
    if (!DissasmCodeZone::IsNativeCodeLanguage(zone.language) && (isSplit || zone.language != original.language))
        return GStatus::Error("The code of a zone can not be shown in this language!");
    const bool sameEntryPoint = sameRange && zone.entryPoint == original.entryPoint;
    if (zone.entryPoint != NO_ENTRY_POINT && !zone.HasEntryPoint() && !sameEntryPoint)
        return GStatus::Error("The entry point must be inside the zone: " + RangeText(MakeRange(zone.startingZonePoint, zone.size)) + "!");
    return GStatus::Ok();
}

GStatus ValidatePlace(const SettingsData& settings, const PlacedZone& placed, const std::vector<PlacedZone>& zones)
{
    const auto range    = MakeRange(placed.zone->startingZonePoint, placed.zone->size);
    const auto original = MakeRange(placed.original->startingZonePoint, placed.original->size);
    for (const auto& other : zones) {
        if (other.zone == placed.zone)
            continue;
        const auto otherRange    = MakeRange(other.zone->startingZonePoint, other.zone->size);
        const auto otherOriginal = MakeRange(other.original->startingZonePoint, other.original->size);
        // the parts of the same zone share no byte
        const auto common   = Intersect(range, otherRange);
        const bool overlaps = other.original == placed.original ? common.start < common.end : AddsOverlap(range, original, otherRange, otherOriginal);
        if (overlaps || range.start == otherRange.start)
            return GStatus::Error(
                  "The zone would overlap the zone " + other.zone->name + (other.zone->name.empty() ? "" : " ") + "at " + RangeText(otherRange) + "!");
    }
    // the structures and the collapsible zones: at least the line of their offset, even when they have no bytes
    for (const auto& [offset, structure] : settings.dissasmTypeMapped) {
        const auto other = MakeRange(offset, std::max<uint64>(structure.GetByteSize(), 1u));
        if (AddsOverlap(range, original, other, other))
            return GStatus::Error("The zone would overlap the structure at " + RangeText(other) + "!");
    }
    for (const auto& [offset, collapsible] : settings.collapsibleAndTextZones) {
        const auto other = MakeRange(offset, std::max<uint64>(collapsible.size, 1u));
        if (AddsOverlap(range, original, other, other))
            return GStatus::Error("The zone would overlap the collapsible zone at " + RangeText(other) + "!");
    }
    return GStatus::Ok();
}

// `editedStart`: only the edit of this zone of the plugin (the others were validated when they were made)
GStatus ValidateEdits(
      const SettingsData& settings,
      const std::map<uint64, DisassemblyZone>& pluginZones,
      const ZoneEdits& edits,
      std::optional<uint64> editedStart,
      uint64 fileSize)
{
    size_t count = 0;
    for (const auto& [start, edit] : edits)
        count += edit.zones.size();
    if (count > DISSASM_MAX_EDITED_ZONES)
        return GStatus::Error("There are too many edited zones!");
    const auto zones = PlaceZones(pluginZones, edits);
    for (const auto& placed : zones) {
        const uint64 pluginStart = placed.original->startingZonePoint;
        if (editedStart.has_value() ? pluginStart != editedStart.value() : !edits.contains(pluginStart))
            continue;
        const auto edit    = edits.find(pluginStart);
        const bool isSplit = edit != edits.end() && edit->second.zones.size() > 1;
        if (auto status = ValidateFields(*placed.zone, *placed.original, isSplit, fileSize); !status.ok)
            return status;
        if (auto status = ValidatePlace(settings, placed, zones); !status.ok)
            return status;
    }
    return GStatus::Ok();
}

// the edits once the change is applied and the start of the zone of the plugin it changes; none when there is no such zone
std::optional<uint64> AddChange(const SettingsData& settings, const DissasmZoneChange& change, ZoneEdits& edits)
{
    edits                  = settings.zoneEdits;
    const auto isTheZone   = [&change](const DisassemblyZone& zone) { return zone.startingZonePoint == change.zoneStart; };
    const auto isTheNext   = [&change](const DisassemblyZone& zone) { return zone.startingZonePoint == change.nextZoneStart; };
    const auto isInTheEdit = [&isTheZone](const auto& entry) { return std::any_of(entry.second.zones.begin(), entry.second.zones.end(), isTheZone); };
    auto edit              = std::find_if(edits.begin(), edits.end(), isInTheEdit);
    if (change.nextZoneStart.has_value() && (edit == edits.end() || std::none_of(edit->second.zones.begin(), edit->second.zones.end(), isTheNext)))
        return {}; // not a part of the same zone
    if (edit == edits.end()) {
        const auto zone = settings.disassemblyZones.find(change.zoneStart);
        if (zone == settings.disassemblyZones.end())
            return {};
        edit = edits.insert_or_assign(change.zoneStart, DissasmZoneEdit{ zone->second, { zone->second } }).first;
    }
    auto& zones = edit->second.zones;
    zones.erase(std::remove_if(zones.begin(), zones.end(), [&](const auto& zone) { return isTheZone(zone) || isTheNext(zone); }), zones.end());
    zones.insert(zones.end(), change.zones.begin(), change.zones.end());
    std::sort(zones.begin(), zones.end(), [](const auto& first, const auto& second) { return first.startingZonePoint < second.startingZonePoint; });
    const uint64 pluginStart = edit->first;
    // the zone of the plugin again: no edit
    if (zones.size() == 1 && zones[0].name == edit->second.original.name && HaveSameAnalysis(zones[0], edit->second.original))
        edits.erase(edit);
    return pluginStart;
}

void SetZones(SettingsData& settings, const std::map<uint64, DisassemblyZone>& pluginZones, ZoneEdits edits)
{
    std::map<uint64, DisassemblyZone> zones;
    for (const auto& placed : PlaceZones(pluginZones, edits))
        zones[placed.zone->startingZonePoint] = *placed.zone;
    settings.disassemblyZones = std::move(zones);
    settings.zoneEdits        = std::move(edits);
}

const DissasmCodeZone* FindParseZone(const SettingsData& settings, uint64 start)
{
    for (const auto& zone : settings.parseZones)
        if (zone->zoneType == DissasmParseZoneType::DissasmCodeParseZone &&
            static_cast<const DissasmCodeZone*>(zone.get())->zoneDetails.startingZonePoint == start)
            return static_cast<const DissasmCodeZone*>(zone.get());
    return nullptr;
}

// the zone has exactly the bytes of the two zones it replaces
GStatus ValidateMerge(const SettingsData& settings, const DissasmZoneChange& change)
{
    const auto first = settings.disassemblyZones.find(change.zoneStart);
    const auto next  = settings.disassemblyZones.find(change.nextZoneStart.value());
    if (first == settings.disassemblyZones.end() || next == settings.disassemblyZones.end())
        return GStatus::Error("There is no zone to change!");
    const auto& [start, zone] = *first;
    if (next->first <= start || next->first - start != zone.size || next->second.size > UINT64_MAX - zone.size)
        return GStatus::Error("The zones are not next to each other!");
    if (change.zones.size() != 1 || change.zones[0].startingZonePoint != start || change.zones[0].size != zone.size + next->second.size)
        return GStatus::Error("The merged zone must have the bytes of the two zones!");
    return GStatus::Ok();
}

// The parts of a split are analyzed one after another: a function that is found only by the references of another part would lose its name
// and its label (always the ones of a part analyzed before the one that calls them). It becomes a function of the user, which is saved; a
// label the user named inside a function becomes a label of the user.
constexpr size_t MAX_KEPT_FUNCTIONS = 0x10000; // in a part
void KeepReferencedPlaces(
      const SettingsData& settings,
      const DissasmCodeZone& previous,
      uint64 zoneStart,
      const std::vector<DisassemblyZone>& parts,
      std::vector<json>& annotations)
{
    const auto partOf = [&](uint64 address) {
        size_t index = 0;
        while (index < parts.size() && !RebaseToZone(address, zoneStart, parts[index]).has_value())
            index++;
        return index;
    };
    std::map<uint64, std::string> names;
    for (auto& [address, name] : previous.GetUserLabelNames())
        names.emplace(address, std::move(name));
    std::vector<size_t> functions(parts.size(), 0), labels(parts.size(), 0);
    const auto& references = previous.xrefs.byTarget; // sorted by target
    const uint64 base      = previous.labelAddressBase;
    for (size_t index = 0; index < references.size();) {
        const uint64 target = references[index].to;
        const size_t part   = partOf(target - base); // an address before the base wraps around: in no part
        bool isCalledInPart = false, isUsedInPart = false, isUsedByOthers = false;
        for (; index < references.size() && references[index].to == target; index++) {
            const bool samePart = partOf(references[index].from - base) == part;
            isUsedInPart |= samePart;
            isCalledInPart |= samePart && references[index].kind == DissasmXrefKind::Call;
            isUsedByOthers |= !samePart;
        }
        if (part >= parts.size() || !isUsedByOthers || isCalledInPart)
            continue;
        const uint64 address = target - base;
        if (std::binary_search(previous.functionStarts.begin(), previous.functionStarts.end(), address)) {
            const auto user   = previous.userFunctions.find(address);
            const uint8 flags = user != previous.userFunctions.end() ? user->second : uint8(0);
            if ((flags & (USER_FUNCTION_CREATE | USER_FUNCTION_DELETE)) || settings.functionEntries.contains(zoneStart + address) ||
                zoneStart + address == previous.zoneDetails.entryPoint || functions[part]++ >= MAX_KEPT_FUNCTIONS)
                continue;
            json function = { { "address", target }, { "create", true } }; // after the entry with its attributes: it replaces it
            if (flags & (USER_FUNCTION_NORETURN | USER_FUNCTION_RETURNS))
                function["noreturn"] = (flags & USER_FUNCTION_NORETURN) != 0;
            annotations[part]["functions"].push_back(std::move(function));
        } else if (const auto name = names.find(address); !isUsedInPart && name != names.end() && !previous.userLabels.contains(address)) {
            if (labels[part]++ < MAX_KEPT_FUNCTIONS)
                annotations[part]["labels"].push_back({ { "address", target }, { "name", name->second } });
        }
    }
}

// a free name for the second part of a split: .text -> .text_2, .text_2 -> .text_3
std::string NextZoneName(const SettingsData& settings, const std::string& name)
{
    constexpr size_t MAX_DIGITS = 4;
    std::string base            = name.empty() ? "zone" : name;
    uint32 number               = 2;
    const size_t digits         = base.find_last_not_of("0123456789") + 1u; // npos + 1: only digits
    if (digits > 1 && base[digits - 1] == '_' && digits < base.size() && base.size() - digits <= MAX_DIGITS) {
        uint32 current = 0;
        for (size_t index = digits; index < base.size(); index++)
            current = current * 10u + static_cast<uint32>(base[index] - '0');
        number = current + 1u;
        base.resize(digits - 1u);
    }
    std::set<std::string_view> used;
    for (const auto& [start, zone] : settings.disassemblyZones)
        used.insert(zone.name);
    while (true) { // at most one more try than the zones
        const std::string suffix = "_" + std::to_string(number++);
        size_t size              = std::min(base.size(), DISSASM_MAX_ZONE_NAME_SIZE - suffix.size());
        while (size < base.size() && size > 0 && (static_cast<uint8>(base[size]) & 0xC0) == 0x80)
            size--; // not inside an UTF-8 character
        auto candidate = base.substr(0, size) + suffix;
        if (!used.contains(candidate))
            return candidate;
    }
}

// hexadecimal, the whole text: 400, 0x400, 400h
bool ParseHexadecimal(std::string_view text, uint64& value)
{
    while (!text.empty() && text.front() == ' ')
        text.remove_prefix(1);
    while (!text.empty() && text.back() == ' ')
        text.remove_suffix(1);
    if (text.starts_with("0x") || text.starts_with("0X"))
        text.remove_prefix(2);
    else if (text.ends_with('h') || text.ends_with('H'))
        text.remove_suffix(1);
    if (text.empty())
        return false;
    value = 0;
    for (const char c : text) {
        uint64 digit = 0;
        if (c >= '0' && c <= '9')
            digit = static_cast<uint64>(c - '0');
        else if (c >= 'a' && c <= 'f')
            digit = static_cast<uint64>(c - 'a') + 10u;
        else if (c >= 'A' && c <= 'F')
            digit = static_cast<uint64>(c - 'A') + 10u;
        else
            return false;
        if (value > (UINT64_MAX >> 4))
            return false;
        value = (value << 4) | digit;
    }
    return true;
}
} // namespace

GStatus GView::View::DissasmViewer::SetDissasmZoneName(const std::string& name, DisassemblyZone& zone)
{
    if (std::any_of(name.begin(), name.end(), [](char c) { return static_cast<uint8>(c) < ' ' || c == 0x7F; }))
        return GStatus::Error("The name has an invalid character!");
    zone.name = name;
    return GStatus::Ok();
}

GStatus GView::View::DissasmViewer::ParseDissasmZoneText(const DissasmZoneText& text, const DisassemblyZone& current, DisassemblyZone& result)
{
    DisassemblyZone zone = current;
    if (text.name != current.name) { // a name of the file may have any character
        if (auto status = SetDissasmZoneName(text.name, zone); !status.ok)
            return status;
    }
    if (!ParseHexadecimal(text.start, zone.startingZonePoint))
        return GStatus::Error("The start must be a hexadecimal file offset!");
    if (!ParseHexadecimal(text.size, zone.size))
        return GStatus::Error("The size must be a hexadecimal number!");
    zone.entryPoint = NO_ENTRY_POINT;
    if (text.entryPoint.find_first_not_of(' ') != std::string::npos) {
        if (!ParseHexadecimal(text.entryPoint, zone.entryPoint) || zone.entryPoint == NO_ENTRY_POINT)
            return GStatus::Error("The entry point must be a hexadecimal file offset, or empty when the zone has none!");
    }
    zone.language = text.language;
    result        = std::move(zone);
    return GStatus::Ok();
}

GStatus GView::View::DissasmViewer::GetDissasmZoneSplitOffset(DissasmCodeZone& zone, uint32 lineInZone, uint64& splitOffset)
{
    if (zone.zoneDetails.isData || zone.zoneDetails.isUninitialized)
        return GStatus::Error("A data zone can not be split!");
    if (!DissasmCodeZone::IsNativeCodeLanguage(zone.zoneDetails.language))
        return GStatus::Error("The code of this zone can not be split!");
    if (zone.isCollapsed || lineInZone < 2)
        return GStatus::Error("Please move the cursor on the instruction that starts the second zone: the title and the header can not be split!");
    if (zone.IsDeepScanPending())
        return GStatus::Error("The zone is still analyzed!");
    // the address of a local variable is the start of its function, the instruction under the variables
    const auto anchor = zone.GetAnchorOfLine(lineInZone - 2u); // +1 for the title, +1 for the columns header
    if (!anchor.has_value() || !zone.GetExpandedLineOfAnchor({ DissasmCommentAnchor::Kind::Instruction, anchor->address, 0 }).has_value())
        return GStatus::Error("There is no instruction on this line!");
    const auto offset = zone.GetFileOffsetOfAddress(anchor->address);
    if (!offset.has_value())
        return GStatus::Error("There is no instruction on this line!");
    if (offset.value() <= zone.zoneDetails.startingZonePoint)
        return GStatus::Error("The zone starts here: there is nothing to split before this line!");
    splitOffset = offset.value();
    return GStatus::Ok();
}

GStatus GView::View::DissasmViewer::SplitDissasmZone(const SettingsData& settings, uint64 zoneStart, uint64 splitOffset, DissasmZoneChange& change)
{
    const auto found = settings.disassemblyZones.find(zoneStart);
    if (found == settings.disassemblyZones.end())
        return GStatus::Error("There is no zone to change!");
    const auto& zone = found->second;
    if (zone.isData || zone.isUninitialized)
        return GStatus::Error("A data zone can not be split!");
    if (splitOffset <= zoneStart || splitOffset - zoneStart >= zone.size)
        return GStatus::Error("The split must be inside the zone, after its first byte!");
    DisassemblyZone first = zone, second = zone;
    first.size               = splitOffset - zoneStart;
    second.startingZonePoint = splitOffset;
    second.size              = zone.size - first.size;
    second.name              = NextZoneName(settings, zone.name);
    for (auto* part : { &first, &second })
        if (!part->HasEntryPoint())
            part->entryPoint = NO_ENTRY_POINT;
    change = { zoneStart, { std::move(first), std::move(second) } };
    return GStatus::Ok();
}

GStatus GView::View::DissasmViewer::MergeDissasmZones(const SettingsData& settings, uint64 zoneStart, DissasmZoneChange& change)
{
    for (const auto& [pluginStart, edit] : settings.zoneEdits)
        for (size_t index = 0; index + 1 < edit.zones.size(); index++) { // sorted by their starts
            const auto& first = edit.zones[index];
            const auto& next  = edit.zones[index + 1];
            if (first.startingZonePoint != zoneStart)
                continue;
            if (next.startingZonePoint - zoneStart != first.size)
                return GStatus::Error("The next zone does not start where this one ends!");
            if (first.language != next.language)
                return GStatus::Error("The zones have different languages: edit one of them first!");
            if (next.size > UINT64_MAX - first.size)
                return GStatus::Error("The zones are too big!");
            DisassemblyZone merged = first;
            merged.size            = first.size + next.size;
            // one entry point is left: the one of the plugin, else the first one
            const auto& original = edit.original;
            if (!first.HasEntryPoint() || (next.HasEntryPoint() && next.entryPoint == original.entryPoint))
                merged.entryPoint = next.entryPoint;
            // an entry point outside of the zone (a malformed file) was lost by the split
            if (merged.entryPoint == NO_ENTRY_POINT && !original.HasEntryPoint() && merged.startingZonePoint == original.startingZonePoint &&
                merged.size == original.size)
                merged.entryPoint = original.entryPoint;
            change = { zoneStart, { std::move(merged) }, next.startingZonePoint };
            return GStatus::Ok();
        }
    return GStatus::Error("Only the parts of a zone that was split can be merged: there is no such zone after this one!");
}

GStatus GView::View::DissasmViewer::ValidateDissasmZoneChange(const SettingsData& settings, const DissasmZoneChange& change, uint64 fileSize)
{
    if (change.zones.empty())
        return GStatus::Error("A zone can not be removed!");
    if (change.zones.size() > DISSASM_MAX_EDITED_ZONES)
        return GStatus::Error("There are too many edited zones!");
    if (change.nextZoneStart.has_value())
        if (auto status = ValidateMerge(settings, change); !status.ok)
            return status;
    ZoneEdits edits;
    const auto pluginStart = AddChange(settings, change, edits);
    if (!pluginStart.has_value())
        return GStatus::Error("There is no zone to change!");
    return ValidateEdits(settings, GetPluginZones(settings), edits, pluginStart, fileSize);
}

GStatus GView::View::DissasmViewer::PlanDissasmZoneChange(const SettingsData& settings, DissasmZoneChange change, uint64 fileSize, DissasmZoneChangePlan& plan)
{
    plan = {};
    if (auto status = ValidateDissasmZoneChange(settings, change, fileSize); !status.ok)
        return status;
    const auto current = settings.disassemblyZones.find(change.zoneStart);
    if (current == settings.disassemblyZones.end())
        return GStatus::Error("There is no zone to change!");

    // the zones with another analysis: the work of the user goes with its file offsets
    std::vector<DisassemblyZone> analyzed;
    for (const auto& zone : change.zones)
        if (!HaveSameAnalysis(zone, current->second))
            analyzed.push_back(zone);
    if (!analyzed.empty()) {
        std::vector<const DissasmCodeZone*> prepared; // the replaced zones that have an analysis: one, two for a merge
        bool isNextMissing = false;
        for (const auto start : { std::optional<uint64>(change.zoneStart), change.nextZoneStart }) {
            const auto* previous = start.has_value() ? FindParseZone(settings, start.value()) : nullptr;
            if (previous && previous->IsDeepScanPending())
                return GStatus::Error("The zone is still analyzed!");
            if (previous && previous->CanReachAsmLines())
                prepared.push_back(previous);
            else if (previous && !previous->initTried)
                isNextMissing = true;
        }
        if (change.nextZoneStart.has_value() && !prepared.empty() && isNextMissing)
            return GStatus::Error("The zones are not analyzed yet!"); // the work saved for one of them would be lost
        std::vector<DissasmZoneUserData> userData(analyzed.size());
        for (const auto* previous : prepared) {
            const uint64 previousStart = previous->zoneDetails.startingZonePoint;
            // not const: the anchors of the collapsible zones are read from their lines
            auto annotations = DistributeZoneAnnotations(ExportZoneAnnotations(const_cast<DissasmCodeZone&>(*previous)), previousStart, analyzed, plan.dropped);
            if (analyzed.size() > 1)
                KeepReferencedPlaces(settings, *previous, previousStart, analyzed, annotations);
            for (size_t index = 0; index < analyzed.size(); index++) {
                if (userData[index].annotations.is_null())
                    userData[index].annotations = std::move(annotations[index]);
                else
                    MergeZoneAnnotations(userData[index].annotations, std::move(annotations[index]));
            }
            for (const auto& [function, frameOffset] : previous->removedLocalVariables) {
                bool kept = false;
                for (size_t index = 0; index < analyzed.size(); index++)
                    if (const auto address = RebaseToZone(function, previousStart, analyzed[index]); address.has_value()) {
                        userData[index].removedVariables.emplace(address.value(), frameOffset);
                        kept = true;
                    }
                if (!kept)
                    plan.dropped++;
            }
        }
        for (size_t index = 0; index < analyzed.size(); index++)
            plan.userData[analyzed[index].startingZonePoint] = std::move(userData[index]);
    }
    plan.change = std::move(change);
    return GStatus::Ok();
}

void GView::View::DissasmViewer::ApplyDissasmZoneChange(
      SettingsData& settings,
      DissasmZoneChangePlan& plan,
      const std::function<void()>& relayout,
      const std::function<void(DissasmCodeZone&, DissasmZoneUserData&)>& analyze)
{
    ZoneEdits edits;
    if (!AddChange(settings, plan.change, edits).has_value())
        return;
    SetZones(settings, GetPluginZones(settings), std::move(edits));
    relayout();
    for (auto& [start, userData] : plan.userData)
        for (const auto& zone : settings.parseZones)
            if (zone->zoneType == DissasmParseZoneType::DissasmCodeParseZone &&
                static_cast<DissasmCodeZone*>(zone.get())->zoneDetails.startingZonePoint == start) {
                analyze(static_cast<DissasmCodeZone&>(*zone), userData);
                break;
            }
}

bool GView::View::DissasmViewer::BeginEditedZoneAnalysis(
      DissasmCodeZone& zone, DissasmCodeZoneInitData& initData, DissasmZoneUserData& userData, DissasmReanalysis& state)
{
    state                  = {};
    state.annotations      = userData.annotations.is_object() ? std::move(userData.annotations) : json::object();
    state.removedVariables = std::move(userData.removedVariables);
    // what the analysis itself needs (the lines are counted with the data ranges); the rest once it ended
    json needed = json::object();
    for (const char* name : { "addressBase", "dataRanges", "functions", "variableStructures", "prototypes" })
        if (const auto field = state.annotations.find(name); field != state.annotations.end())
            needed[name] = *field;
    zone.cachedCodeOffsets = { { zone.zoneDetails.startingZonePoint, 0 } }; // the addresses are relative to the start of the zone
    DissasmAnnotationsImport imported;
    ImportZoneAnnotations(zone, needed, imported);
    return zone.InitZone(initData);
}

std::map<uint64, DisassemblyZone> GView::View::DissasmViewer::GetPluginZones(const SettingsData& settings)
{
    auto zones = settings.disassemblyZones;
    for (const auto& [start, edit] : settings.zoneEdits)
        for (const auto& zone : edit.zones)
            zones.erase(zone.startingZonePoint);
    for (const auto& [start, edit] : settings.zoneEdits)
        zones[start] = edit.original;
    return zones;
}

constexpr uint32 DISSASM_ZONE_EDITS_MAGIC   = 0x455A4447; // "GDZE"
constexpr uint32 DISSASM_ZONE_EDITS_VERSION = 1;

static void AppendZone(std::vector<std::byte>& buffer, const DisassemblyZone& zone)
{
    append_bytes(buffer, zone.startingZonePoint);
    append_bytes(buffer, zone.size);
    append_bytes(buffer, zone.entryPoint);
    append_bytes(buffer, static_cast<uint32>(zone.language));
}

static bool ReadZone(const std::byte*& start, const std::byte* end, DisassemblyZone& zone)
{
    uint32 language = 0;
    if (!read_primitive(start, end, zone.startingZonePoint) || !read_primitive(start, end, zone.size) || !read_primitive(start, end, zone.entryPoint) ||
        !read_primitive(start, end, language))
        return false;
    if (language == static_cast<uint32>(DisassemblyLanguage::Default) || language >= static_cast<uint32>(DisassemblyLanguage::Count))
        return false;
    zone.language = static_cast<DisassemblyLanguage>(language);
    return true;
}

void GView::View::DissasmViewer::ZoneEditsToBuffer(const std::map<uint64, DissasmZoneEdit>& edits, std::vector<std::byte>& buffer)
{
    buffer.clear();
    append_bytes(buffer, DISSASM_ZONE_EDITS_MAGIC);
    append_bytes(buffer, DISSASM_ZONE_EDITS_VERSION);
    append_bytes(buffer, static_cast<uint32>(edits.size()));
    for (const auto& [start, edit] : edits) {
        AppendZone(buffer, edit.original);
        append_bytes(buffer, static_cast<uint32>(edit.zones.size()));
        for (const auto& zone : edit.zones) {
            AppendZone(buffer, zone);
            append_string(buffer, zone.name);
        }
    }
}

static bool ReadZoneEdits(const DissasmCacheEntry& entry, const std::map<uint64, DisassemblyZone>& pluginZones, ZoneEdits& edits)
{
    const std::byte* start = entry.data.get();
    const std::byte* end   = start + entry.size;
    uint32 magic = 0, version = 0, count = 0;
    if (!read_primitive(start, end, magic) || magic != DISSASM_ZONE_EDITS_MAGIC || !read_primitive(start, end, version) ||
        version != DISSASM_ZONE_EDITS_VERSION || !read_primitive(start, end, count) || count == 0 || count > DISSASM_MAX_EDITED_ZONES)
        return false;
    size_t zonesRead = 0;
    for (uint32 index = 0; index < count; index++) {
        DisassemblyZone saved{};
        uint32 zonesCount = 0;
        if (!ReadZone(start, end, saved) || !read_primitive(start, end, zonesCount) || zonesCount == 0 || zonesCount > DISSASM_MAX_EDITED_ZONES - zonesRead)
            return false;
        zonesRead += zonesCount;
        // the zone the plugin gives now is the one that was edited; its kind and its name come from the plugin
        const auto plugin = pluginZones.find(saved.startingZonePoint);
        if (plugin == pluginZones.end() || plugin->second.size != saved.size || plugin->second.entryPoint != saved.entryPoint ||
            plugin->second.language != saved.language || edits.contains(saved.startingZonePoint))
            return false;
        DissasmZoneEdit edit;
        edit.original = plugin->second;
        for (uint32 zoneIndex = 0; zoneIndex < zonesCount; zoneIndex++) {
            DisassemblyZone zone       = plugin->second;
            uint32 nameSize            = 0;
            const std::byte* nameStart = nullptr;
            if (!ReadZone(start, end, zone) || !read_primitive(start, end, nameSize) || nameSize > DISSASM_MAX_ZONE_NAME_SIZE ||
                !read_text_bytes(start, end, nameSize, nameStart))
                return false;
            zone.name.assign(reinterpret_cast<const char*>(nameStart), nameSize);
            edit.zones.push_back(std::move(zone));
        }
        edits.emplace(saved.startingZonePoint, std::move(edit));
    }
    return start == end;
}

DissasmZoneEditsResult GView::View::DissasmViewer::ApplyCachedZoneEdits(SettingsData& settings, const DissasmCache& cache, uint64 fileSize)
{
    const auto entry = cache.zonesData.find(std::string(DISSASM_ZONE_EDITS_RECORD));
    if (entry == cache.zonesData.end())
        return DissasmZoneEditsResult::None;
    const auto pluginZones = GetPluginZones(settings);
    ZoneEdits edits;
    // together: an edited zone can take the bytes another one gave up
    if (!entry->second.data || !ReadZoneEdits(entry->second, pluginZones, edits) || !ValidateEdits(settings, pluginZones, edits, std::nullopt, fileSize).ok)
        return DissasmZoneEditsResult::Rejected;
    SetZones(settings, pluginZones, std::move(edits));
    return DissasmZoneEditsResult::Applied;
}
