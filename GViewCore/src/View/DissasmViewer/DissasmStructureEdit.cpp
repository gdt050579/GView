#include "DissasmStructureEdit.hpp"
#include "DissasmIOHelpers.hpp"
#include "DissasmZoneEdit.hpp"

#include <algorithm>

using namespace GView::View::DissasmViewer;
using GView::Utils::GStatus;

namespace
{
using StructureEdits = std::map<uint64, DissasmStructureEdit>;

// a structure, a zone or a collapsible zone of the listing
struct PlacedRange {
    DissasmStructureRanges ranges;
    std::string description;
    std::optional<uint64> structure; // the offset of a structure
};

uint64 MeasureStructure(const DissasmStructureType& type, uint64 offset, Reference<GView::Object> obj)
{
    uint64 size = type.GetByteSize();
    if (type.HasDataDependentSize()) {
        std::vector<DissasmStructureLine> lines;
        size = BuildStructureLines(type, offset, obj, lines) - offset;
    }
    return std::max<uint64>(size, 1u);
}

std::vector<PlacedRange> PlaceStructures(const SettingsData& settings, Reference<GView::Object> obj)
{
    std::vector<PlacedRange> placed;
    for (const auto& [offset, structure] : settings.dissasmTypeMapped) {
        auto ranges = GetStructureRanges(settings, offset, structure);
        if (!settings.structureEdits.contains(offset)) // with its strings
            ranges.current = ranges.plugin = MakeRange(offset, MeasureStructure(structure, offset, obj));
        placed.push_back({ ranges, "structure", offset });
    }
    return placed;
}

std::vector<PlacedRange> PlaceCollapsibleZones(const SettingsData& settings)
{
    std::vector<PlacedRange> placed;
    for (const auto& [offset, zone] : settings.collapsibleAndTextZones) {
        const auto range = MakeRange(offset, std::max<uint64>(zone.size, 1u));
        placed.push_back({ { range, range }, "collapsible zone", std::nullopt });
    }
    return placed;
}

std::vector<PlacedRange> PlaceZones(const SettingsData& settings)
{
    std::map<uint64, const DisassemblyZone*> originals; // of the edited zones
    for (const auto& [start, edit] : settings.zoneEdits)
        for (const auto& zone : edit.zones)
            originals[zone.startingZonePoint] = &edit.original;
    std::vector<PlacedRange> placed;
    for (const auto& [start, zone] : settings.disassemblyZones) {
        const auto original   = originals.find(start);
        const auto& pluginOne = original != originals.end() ? *original->second : zone;
        placed.push_back({ { MakeRange(start, std::max<uint64>(zone.size, 1u)), MakeRange(pluginOne.startingZonePoint, std::max<uint64>(pluginOne.size, 1u)) },
                           (zone.isData ? "data zone" : "code zone") + (zone.name.empty() ? std::string() : " " + zone.name),
                           std::nullopt });
    }
    return placed;
}

GStatus ValidateInsideFile(const DissasmStructureRanges& ranges, uint64 fileSize)
{
    if (ranges.current.end <= ranges.plugin.end)
        return GStatus::Ok(); // as far as the one of the plugin
    if (ranges.current.start >= fileSize)
        return GStatus::Error("The offset must be inside the file: " + RangeText({ 0, fileSize }) + "!");
    if (ranges.current.end > fileSize)
        return GStatus::Error("The structure would go past the end of the file: it needs the bytes " + RangeText(ranges.current) + "!");
    return GStatus::Ok();
}

GStatus ValidateOverlap(const DissasmStructureRanges& ranges, const std::vector<PlacedRange>& others)
{
    for (const auto& other : others)
        if (AddsOverlap(ranges.current, ranges.plugin, other.ranges.current, other.ranges.plugin))
            return GStatus::Error("The structure would overlap the " + other.description + " at " + RangeText(other.ranges.current) + "!");
    return GStatus::Ok();
}

GStatus ValidatePlace(const SettingsData& settings, uint64 offset, const DissasmStructureRanges& ranges, Reference<GView::Object> obj)
{
    if (auto status = ValidateInsideFile(ranges, obj->GetData().GetSize()); !status.ok)
        return status;
    auto structures = PlaceStructures(settings, obj);
    structures.erase(
          std::remove_if(structures.begin(), structures.end(), [offset](const PlacedRange& other) { return other.structure == offset; }), structures.end());
    for (const auto& others : { structures, PlaceZones(settings), PlaceCollapsibleZones(settings) })
        if (auto status = ValidateOverlap(ranges, others); !status.ok)
            return status;
    return GStatus::Ok();
}

// the lines the structures of the user have, but the one at `offset`
uint32 CountUserLines(const StructureEdits& edits, uint64 offset)
{
    uint32 lines = 0; // at most DISSASM_MAX_USER_STRUCTURE_LINES: checked before every one of them
    for (const auto& [start, edit] : edits)
        if (start != offset && edit.structure.has_value())
            lines += edit.structure->GetExpandedSize();
    return lines;
}

GStatus ParseText(SettingsData& settings, const DissasmStructureText& text, uint32 maxLines, DissasmStructureType& structure)
{
    if (text.name.empty())
        return GStatus::Error("The structure needs a name!");
    if (text.name.size() > DISSASM_MAX_STRUCTURE_NAME_SIZE)
        return GStatus::Error("The name can have at most " + std::to_string(DISSASM_MAX_STRUCTURE_NAME_SIZE) + " characters!");
    if (std::any_of(text.name.begin(), text.name.end(), [](char c) { return c < 0x20 || c >= 0x7F; }) || text.name.find_first_not_of(' ') == std::string::npos)
        return GStatus::Error("The name must have printable ASCII characters only!");
    if (text.definition.size() > DISSASM_MAX_STRUCTURE_DEFINITION_SIZE)
        return GStatus::Error("The definition can have at most " + std::to_string(DISSASM_MAX_STRUCTURE_DEFINITION_SIZE) + " characters!");
    std::string error;
    auto parsed = settings.ParseStructureDefinition(text.name, text.definition, text.alignment, error, DISSASM_MAX_STRUCTURE_FIELDS, maxLines);
    if (!parsed.has_value())
        return GStatus::Error("The definition is not valid: " + error);
    structure = std::move(*parsed);
    return GStatus::Ok();
}

bool IsSameStructure(const DissasmStructureType& first, const DissasmStructureType& second)
{
    const auto firstText  = DescribeStructure(first);
    const auto secondText = DescribeStructure(second);
    return !firstText.definition.empty() && firstText.name == secondText.name && firstText.definition == secondText.definition &&
           firstText.alignment == secondText.alignment;
}

// the edit of the offset before its new structure is known: the one it has, else what the plugin placed there
DissasmStructureEdit GetEditBase(const SettingsData& settings, uint64 offset, Reference<GView::Object> obj)
{
    if (const auto edit = settings.structureEdits.find(offset); edit != settings.structureEdits.end())
        return edit->second;
    DissasmStructureEdit edit;
    if (const auto plugin = settings.dissasmTypeMapped.find(offset); plugin != settings.dissasmTypeMapped.end()) {
        edit.original     = plugin->second;
        edit.originalSize = MeasureStructure(plugin->second, offset, obj);
    }
    return edit;
}

GStatus ValidateEditsCount(const SettingsData& settings, uint64 offset)
{
    if (!settings.structureEdits.contains(offset) && settings.structureEdits.size() >= DISSASM_MAX_STRUCTURE_EDITS)
        return GStatus::Error("There are too many edited structures!");
    return GStatus::Ok();
}

// the structure of the text at `offset`, instead of the one that is there
GStatus PlaceStructure(SettingsData& settings, uint64 offset, const DissasmStructureText& text, Reference<GView::Object> obj)
{
    if (auto status = ValidateEditsCount(settings, offset); !status.ok)
        return status;
    DissasmStructureType structure;
    const uint32 maxLines = DISSASM_MAX_USER_STRUCTURE_LINES - CountUserLines(settings.structureEdits, offset);
    if (auto status = ParseText(settings, text, maxLines, structure); !status.ok)
        return status;

    auto edit = GetEditBase(settings, offset, obj);
    if (edit.original.has_value() && IsSameStructure(structure, *edit.original))
        return settings.structureEdits.contains(offset) ? RestoreStructure(settings, offset, obj) : GStatus::Ok();
    edit.size = MeasureStructure(structure, offset, obj);
    const DissasmStructureRanges ranges{ MakeRange(offset, edit.size), edit.original.has_value() ? MakeRange(offset, edit.originalSize) : ByteRange{} };
    if (auto status = ValidatePlace(settings, offset, ranges, obj); !status.ok)
        return status;
    settings.dissasmTypeMapped[offset] = structure;
    edit.structure                     = std::move(structure);
    settings.structureEdits[offset]    = std::move(edit);
    return GStatus::Ok();
}

// the structures as the plugin gave them
void ForgetStructureEdits(SettingsData& settings)
{
    for (const auto& [offset, edit] : settings.structureEdits) {
        if (edit.original.has_value())
            settings.dissasmTypeMapped[offset] = *edit.original;
        else
            settings.dissasmTypeMapped.erase(offset);
    }
    settings.structureEdits.clear();
}
} // namespace

DissasmStructureText GView::View::DissasmViewer::DescribeStructure(const DissasmStructureType& type)
{
    if (type.primaryType == InternalDissasmType::UserDefined)
        return { std::string(type.name), FormatStructureDefinition(type), type.alignment };
    DissasmStructureType structure{ InternalDissasmType::UserDefined, type.name };
    structure.internalTypes.push_back(type);
    return { std::string(type.name), FormatStructureDefinition(structure), StructureAlignment::Packed };
}

DissasmStructureRanges GView::View::DissasmViewer::GetStructureRanges(const SettingsData& settings, uint64 offset, const DissasmStructureType& structure)
{
    const auto edit = settings.structureEdits.find(offset);
    if (edit == settings.structureEdits.end()) {
        const auto range = MakeRange(offset, std::max<uint64>(structure.GetByteSize(), 1u));
        return { range, range };
    }
    return { MakeRange(offset, edit->second.size), edit->second.original.has_value() ? MakeRange(offset, edit->second.originalSize) : ByteRange{} };
}

GStatus GView::View::DissasmViewer::AddStructure(SettingsData& settings, uint64 offset, const DissasmStructureText& text, Reference<GView::Object> obj)
{
    if (settings.dissasmTypeMapped.contains(offset))
        return GStatus::Error("There is already a structure at this offset: edit it!");
    return PlaceStructure(settings, offset, text, obj);
}

GStatus GView::View::DissasmViewer::ReplaceStructure(SettingsData& settings, uint64 offset, const DissasmStructureText& text, Reference<GView::Object> obj)
{
    if (!settings.dissasmTypeMapped.contains(offset))
        return GStatus::Error("There is no structure to edit!");
    return PlaceStructure(settings, offset, text, obj);
}

GStatus GView::View::DissasmViewer::DeleteStructure(SettingsData& settings, uint64 offset, Reference<GView::Object> obj)
{
    if (!settings.dissasmTypeMapped.contains(offset))
        return GStatus::Error("There is no structure to delete!");
    if (auto status = ValidateEditsCount(settings, offset); !status.ok)
        return status;
    auto edit = GetEditBase(settings, offset, obj);
    settings.dissasmTypeMapped.erase(offset);
    if (!edit.original.has_value()) {
        settings.structureEdits.erase(offset);
        return GStatus::Ok();
    }
    edit.structure.reset();
    edit.size                       = 0;
    settings.structureEdits[offset] = std::move(edit);
    return GStatus::Ok();
}

bool GView::View::DissasmViewer::CanRestoreStructure(const SettingsData& settings, uint64 offset)
{
    const auto edit = settings.structureEdits.find(offset);
    return edit != settings.structureEdits.end() && edit->second.original.has_value();
}

GStatus GView::View::DissasmViewer::RestoreStructure(SettingsData& settings, uint64 offset, Reference<GView::Object> obj)
{
    if (!CanRestoreStructure(settings, offset))
        return GStatus::Error("The file type has no other structure at this offset!");
    const auto edit  = settings.structureEdits.find(offset);
    const auto range = MakeRange(offset, edit->second.originalSize);
    // a zone or a structure may have its bytes now
    if (auto status = ValidatePlace(settings, offset, { range, range }, obj); !status.ok)
        return status;
    settings.dissasmTypeMapped[offset] = *edit->second.original;
    settings.structureEdits.erase(edit);
    return GStatus::Ok();
}

GStatus GView::View::DissasmViewer::GetNewStructureOffset(
      const SettingsData& settings, const CursorState& cursor, uint32 textSize, Reference<GView::Object> obj, uint64& offset)
{
    const uint64 fileSize = obj->GetData().GetSize();
    if (fileSize == 0)
        return GStatus::Error("The file is empty!");
    textSize            = std::max<uint32>(textSize, 1u);
    const uint64 inZone = static_cast<uint64>(cursor.lineInZone) * textSize + std::min<uint32>(cursor.offset, textSize - 1u);
    if (settings.parseZones.empty()) { // the whole file is text
        offset = std::min<uint64>(inZone, fileSize - 1u);
        return GStatus::Ok();
    }
    if (cursor.zoneIndex >= settings.parseZones.size())
        return GStatus::Error("Please move the cursor on the file content to place a structure!");

    const auto& zone = *settings.parseZones[cursor.zoneIndex];
    switch (zone.zoneType) {
    case DissasmParseZoneType::StructureParseZone: {
        const auto& structure = static_cast<const DissasmParseStructureZone&>(zone);
        const auto range      = MakeRange(structure.textFileOffset, MeasureStructure(structure.dissasmType, structure.textFileOffset, obj));
        if (range.end >= fileSize)
            return GStatus::Error("There are no bytes after this structure!");
        offset = range.end;
        return GStatus::Ok();
    }
    case DissasmParseZoneType::DissasmCodeParseZone:
        return GStatus::Error("A structure can not be placed over a code or a data zone: move the cursor on the file content!");
    default: {
        const auto& data = static_cast<const CollapsibleAndTextZone&>(zone).data;
        if (data.canBeCollapsed)
            return GStatus::Error("A structure can not be placed over a collapsible zone: move the cursor on the file content!");
        if (data.size == 0 || data.startingOffset >= fileSize)
            return GStatus::Error("Please move the cursor on the file content to place a structure!");
        const uint64 size = std::min<uint64>(data.size, fileSize - data.startingOffset);
        offset            = data.startingOffset + std::min<uint64>(inZone, size - 1u);
        return GStatus::Ok();
    }
    }
}

std::optional<CursorState> GView::View::DissasmViewer::FindStructurePlace(const SettingsData& settings, uint64 offset, uint32 textSize)
{
    textSize = std::max<uint32>(textSize, 1u);
    CursorState place;
    const auto setTextPlace = [&](uint64 position) {
        place.lineInZone = static_cast<uint32>(std::min<uint64>(position / textSize, UINT32_MAX));
        place.offset     = static_cast<uint32>(position % textSize);
    };
    if (settings.parseZones.empty()) {
        setTextPlace(offset);
        return place;
    }
    for (uint32 index = 0; index < static_cast<uint32>(settings.parseZones.size()); index++) {
        const auto& zone = *settings.parseZones[index];
        place.zoneIndex  = index;
        if (zone.zoneType == DissasmParseZoneType::StructureParseZone && static_cast<const DissasmParseStructureZone&>(zone).textFileOffset == offset)
            return place;
        if (zone.zoneType != DissasmParseZoneType::CollapsibleAndTextZone)
            continue;
        const auto& data = static_cast<const CollapsibleAndTextZone&>(zone).data;
        if (!data.canBeCollapsed && offset >= data.startingOffset && offset - data.startingOffset < data.size) {
            setTextPlace(offset - data.startingOffset);
            return place;
        }
    }
    return std::nullopt;
}

constexpr uint32 DISSASM_STRUCTURE_EDITS_MAGIC   = 0x45534447; // "GDSE"
constexpr uint32 DISSASM_STRUCTURE_EDITS_VERSION = 1;
constexpr uint8 DISSASM_STRUCTURE_DELETED        = 0;
constexpr uint8 DISSASM_STRUCTURE_PLACED         = 1;

void GView::View::DissasmViewer::StructureEditsToBuffer(const StructureEdits& edits, uint64 fileSize, std::vector<std::byte>& buffer)
{
    buffer.clear();
    append_bytes(buffer, DISSASM_STRUCTURE_EDITS_MAGIC);
    append_bytes(buffer, DISSASM_STRUCTURE_EDITS_VERSION);
    append_bytes(buffer, fileSize);
    append_bytes(buffer, static_cast<uint32>(edits.size()));
    for (const auto& [offset, edit] : edits) {
        append_bytes(buffer, offset);
        append_bytes(buffer, edit.structure.has_value() ? DISSASM_STRUCTURE_PLACED : DISSASM_STRUCTURE_DELETED);
        if (!edit.structure.has_value())
            continue;
        const auto text = DescribeStructure(*edit.structure);
        append_bytes(buffer, static_cast<uint32>(text.alignment));
        append_string(buffer, text.name);
        append_string(buffer, text.definition);
    }
}

static bool ReadText(const std::byte*& start, const std::byte* end, size_t maxSize, std::string& text)
{
    uint32 size            = 0;
    const std::byte* bytes = nullptr;
    if (!read_primitive(start, end, size) || size > maxSize || !read_text_bytes(start, end, size, bytes))
        return false;
    text.assign(reinterpret_cast<const char*>(bytes), size);
    return true;
}

// the edits of the record over the structures of the plugin; their places are not checked here
static bool ReadStructureEdits(SettingsData& settings, const DissasmCacheEntry& entry, Reference<GView::Object> obj, StructureEdits& edits)
{
    const std::byte* start = entry.data.get();
    const std::byte* end   = start + entry.size;
    uint32 magic = 0, version = 0, count = 0;
    uint64 fileSize = 0;
    if (!read_primitive(start, end, magic) || magic != DISSASM_STRUCTURE_EDITS_MAGIC || !read_primitive(start, end, version) ||
        version != DISSASM_STRUCTURE_EDITS_VERSION || !read_primitive(start, end, fileSize) || fileSize != obj->GetData().GetSize() ||
        !read_primitive(start, end, count) || count == 0 || count > DISSASM_MAX_STRUCTURE_EDITS)
        return false;
    uint32 linesLeft = DISSASM_MAX_USER_STRUCTURE_LINES;
    for (uint32 index = 0; index < count; index++) {
        uint64 offset = 0;
        uint8 kind    = 0;
        if (!read_primitive(start, end, offset) || !read_primitive(start, end, kind) || (!edits.empty() && offset <= edits.rbegin()->first))
            return false;
        auto edit = GetEditBase(settings, offset, obj);
        if (kind == DISSASM_STRUCTURE_PLACED) {
            DissasmStructureText text;
            uint32 alignment = 0;
            if (!read_primitive(start, end, alignment) || !ReadText(start, end, DISSASM_MAX_STRUCTURE_NAME_SIZE, text.name) ||
                !ReadText(start, end, DISSASM_MAX_STRUCTURE_DEFINITION_SIZE, text.definition))
                return false;
            text.alignment = static_cast<StructureAlignment>(alignment); // checked by the parser
            DissasmStructureType structure;
            if (offset >= fileSize || !ParseText(settings, text, linesLeft, structure).ok)
                return false;
            linesLeft -= structure.GetExpandedSize();
            edit.size      = MeasureStructure(structure, offset, obj);
            edit.structure = std::move(structure);
        } else if (kind != DISSASM_STRUCTURE_DELETED || !edit.original.has_value()) // only the plugin has something to delete
            return false;
        edits.emplace_hint(edits.end(), offset, std::move(edit));
    }
    return start == end;
}

// the places of all the edited structures; the ones of the plugin that were not edited are as they were given
static bool ValidateStructurePlaces(const SettingsData& settings, const std::vector<PlacedRange>& others, Reference<GView::Object> obj)
{
    for (const auto& [offset, edit] : settings.structureEdits) {
        if (!edit.structure.has_value())
            continue;
        const auto ranges = GetStructureRanges(settings, offset, *edit.structure);
        if (!ValidateInsideFile(ranges, obj->GetData().GetSize()).ok)
            return false;
        for (const auto& other : others)
            if (other.structure != offset && AddsOverlap(ranges.current, ranges.plugin, other.ranges.current, other.ranges.plugin))
                return false;
    }
    return true;
}

DissasmCachedEdits GView::View::DissasmViewer::ApplyCachedUserEdits(SettingsData& settings, const DissasmCache& cache, Reference<GView::Object> obj)
{
    const uint64 fileSize = obj->GetData().GetSize();
    bool hasStructures = false, structuresRejected = false;
    if (const auto entry = cache.zonesData.find(std::string(DISSASM_USER_STRUCTURES_RECORD)); entry != cache.zonesData.end()) {
        ForgetStructureEdits(settings);
        StructureEdits edits;
        hasStructures = entry->second.data && ReadStructureEdits(settings, entry->second, obj, edits);
        if (hasStructures) {
            for (const auto& [offset, edit] : edits) {
                if (edit.structure.has_value())
                    settings.dissasmTypeMapped[offset] = *edit.structure;
                else
                    settings.dissasmTypeMapped.erase(offset);
            }
            settings.structureEdits = std::move(edits);
            hasStructures           = ValidateStructurePlaces(settings, PlaceStructures(settings, obj), obj) &&
                            ValidateStructurePlaces(settings, PlaceCollapsibleZones(settings), obj);
            if (!hasStructures)
                ForgetStructureEdits(settings);
        }
        structuresRejected = !hasStructures;
    }

    auto zones = ApplyCachedZoneEdits(settings, cache, fileSize);
    if (hasStructures && !ValidateStructurePlaces(settings, PlaceZones(settings), obj)) {
        ForgetStructureEdits(settings);
        hasStructures      = false;
        structuresRejected = true;
        if (zones == DissasmZoneEditsResult::Applied) { // they were checked against the structures that are gone
            settings.disassemblyZones = GetPluginZones(settings);
            settings.zoneEdits.clear();
            zones = ApplyCachedZoneEdits(settings, cache, fileSize);
        }
    }
    return { hasStructures || zones == DissasmZoneEditsResult::Applied, structuresRejected || zones == DissasmZoneEditsResult::Rejected };
}
