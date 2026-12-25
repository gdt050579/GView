#pragma once

#include "DissasmCache.hpp"
#include "DissasmZoneRanges.hpp"

#include <map>
#include <string>
#include <vector>

namespace GView::View::DissasmViewer
{
// The structures of the listing changed by the user (New / Edit / Delete structure): SettingsData::dissasmTypeMapped has the result,
// SettingsData::structureEdits what was changed and what the plugin had there; the edits are saved in the cache. No UI here:
// Instance::NewStructure, EditStructure and DeleteStructure ask for the values, the tests call it directly. After a change the zones are laid
// out again (UpdateDissasmParseZones).
//
// The rules of a structure:
//  - the name: 1 to DISSASM_MAX_STRUCTURE_NAME_SIZE printable ASCII characters; the definition: at most DISSASM_MAX_STRUCTURE_DEFINITION_SIZE
//    characters that SettingsData::ParseStructureDefinition accepts, at most DISSASM_MAX_STRUCTURE_FIELDS fields. At most
//    DISSASM_MAX_STRUCTURE_EDITS edits, with DISSASM_MAX_USER_STRUCTURE_LINES lines (the cells of the arrays) all together
//  - its bytes (with its strings as they are in the file, at least one byte) are inside the file: a structure that goes past the end is
//    refused, unless the one of the plugin already went as far
//  - its bytes can not overlap a code / data zone, a collapsible zone or another structure, but where the ones of the plugin already did: the
//    rule of DissasmZoneEdit.hpp, seen from the structures
//  - the structures of the plugin can be edited and deleted too: the edit hides them and it is saved, a deleted one stays deleted when the file
//    is opened again. RestoreStructure (or the same texts again) brings back the one of the plugin and forgets the edit
constexpr size_t DISSASM_MAX_STRUCTURE_NAME_SIZE          = 255;
constexpr size_t DISSASM_MAX_STRUCTURE_DEFINITION_SIZE    = 4096;
constexpr uint32 DISSASM_MAX_STRUCTURE_FIELDS             = 256;
constexpr size_t DISSASM_MAX_STRUCTURE_EDITS              = 1024;
constexpr uint32 DISSASM_MAX_USER_STRUCTURE_LINES         = 0x10000;
constexpr std::string_view DISSASM_USER_STRUCTURES_RECORD = "DissasmStructureEdits";

// what the user writes for a structure
struct DissasmStructureText {
    std::string name, definition;
    StructureAlignment alignment = StructureAlignment::Packed;
};
// The texts of a structure; a variable or an array of the plugin is a structure with one field. The definition is empty when it can not be
// written (the cells are structures)
DissasmStructureText DescribeStructure(const DissasmStructureType& type);

// Every change is checked first; on failure nothing is changed and the message tells why.
Utils::GStatus AddStructure(SettingsData& settings, uint64 offset, const DissasmStructureText& text, Reference<GView::Object> obj);
Utils::GStatus ReplaceStructure(SettingsData& settings, uint64 offset, const DissasmStructureText& text, Reference<GView::Object> obj);
Utils::GStatus DeleteStructure(SettingsData& settings, uint64 offset, Reference<GView::Object> obj);
// the structure of the plugin at `offset`, edited or deleted by the user, as the plugin gave it
Utils::GStatus RestoreStructure(SettingsData& settings, uint64 offset, Reference<GView::Object> obj);
bool CanRestoreStructure(const SettingsData& settings, uint64 offset);

// the bytes of a mapped structure (at least one) and the ones the plugin gave it (empty: it is a structure of the user)
struct DissasmStructureRanges {
    ByteRange current, plugin;
};
DissasmStructureRanges GetStructureRanges(const SettingsData& settings, uint64 offset, const DissasmStructureType& structure);

// The offset of a new structure for the cursor: the byte under it in the file content (its line and its column, the last byte of the line when
// the column is after it), the first byte after the structure it is on. The code and the collapsible zones have no place for a structure
Utils::GStatus GetNewStructureOffset(const SettingsData& settings, const CursorState& cursor, uint32 textSize, Reference<GView::Object> obj, uint64& offset);
// the title of the structure at `offset`, else the byte in the file content; none when it is not shown there
std::optional<CursorState> FindStructurePlace(const SettingsData& settings, uint64 offset, uint32 textSize);

// The "DissasmStructureEdits" record: [magic GDSE][version][file size][count] then count x [offset][kind], in the order of the offsets; the
// kind 0 is a deleted structure of the plugin, 1 has [alignment][name][definition] after it. The file size tells if the record still belongs to
// the file (a file without code zones has nothing else to validate its cache)
void StructureEditsToBuffer(const std::map<uint64, DissasmStructureEdit>& edits, uint64 fileSize, std::vector<std::byte>& buffer);

// Applies the edits of the cache, the ones of the structures and the ones of the zones (ApplyCachedZoneEdits), each record all or nothing.
// Each of them can need the other: a structure on the bytes that a zone gave up, a zone over a deleted structure. The structures go first (when
// two records that no edits could give together do not agree, they win),
// checked against everything but the zones, then the zones are checked against them, then the structures against the resulting zones; when that
// fails the structures of the plugin come back and the record of the zones is applied again, without them.
struct DissasmCachedEdits {
    bool applied  = false; // the zones have to be laid out again
    bool rejected = false; // a record was not applied
};
DissasmCachedEdits ApplyCachedUserEdits(SettingsData& settings, const DissasmCache& cache, Reference<GView::Object> obj);
} // namespace GView::View::DissasmViewer
