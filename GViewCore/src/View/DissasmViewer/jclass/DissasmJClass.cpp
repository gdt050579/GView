#include "DissasmViewer.hpp"
#include "DissasmCodeZone.hpp"
#include "class_listing.hpp"

using namespace GView::View::DissasmViewer;
using namespace GView::View::DissasmViewer::JClass;

static ColorPair GetTextColor(const DissasmColors& colors, TextRole role)
{
    switch (role) {
    case TextRole::Normal:
        return colors.Normal;
    case TextRole::Title:
        return colors.StructureColor;
    case TextRole::Address:
    case TextRole::Number:
        return colors.AsmOffsetColor;
    case TextRole::Mnemonic:
        return colors.AsmDefaultColor;
    case TextRole::Compare:
        return colors.AsmCompareInstructionColor;
    case TextRole::Branch:
        return colors.AsmJumpInstruction;
    case TextRole::Call:
        return colors.AsmFunctionColor;
    case TextRole::Name:
        return colors.AsmLocationInstruction;
    case TextRole::Comment:
        return colors.AsmComment;
    case TextRole::Error:
        return colors.AsmSystemInstructionColor;
    }
    return colors.Normal;
}

void Instance::InitJavaByteCodeZone(DissasmCodeZone* zone)
{
    uint64 availableSize = 0;
    const auto data      = ReadClassData(obj->GetData(), zone->zoneDetails.startingZonePoint, zone->zoneDetails.size, availableSize);
    ClassFile classFile;
    (void) classFile.Parse(data, availableSize); // an incomplete class is listed with its error
    auto listing = std::make_shared<Listing>();
    BuildListing(classFile, availableSize, *listing);

    zone->javaListing = std::move(listing);
    zone->isInit      = true;
    AdjustZoneExtendedSize(zone, zone->javaListing->GetLinesCount());
}

bool Instance::MoveCursorToJavaByteCode(DissasmCodeZone* zone, uint64 fileOffset)
{
    const uint64 start = zone->zoneDetails.startingZonePoint;
    CHECK(fileOffset >= start, false, "");
    if (!zone->isInit || !zone->javaListing)
        InitJavaByteCodeZone(zone);
    const uint32 offset   = static_cast<uint32>(std::min<uint64>(fileOffset - start, UINT32_MAX));
    const uint32 zoneLine = zone->isCollapsed ? 0u : zone->javaListing->FindLine(offset) + 1u; // +1 for the title

    const auto from      = SaveCursorState();
    Cursor.lineInView    = std::min<uint32>(5, zoneLine);
    Cursor.startViewLine = zoneLine + zone->startLineIndex - Cursor.lineInView;
    Cursor.hasMovedView  = true;
    RecordJump(from);
    return true;
}

bool Instance::DrawDissasmJavaByteCodeZone(DrawLineInfo& dli, DissasmCodeZone* zone)
{
    if (!zone->isInit || !zone->javaListing)
        InitJavaByteCodeZone(zone);

    chars.Clear();
    LocalString<256> spaces;
    spaces.SetChars(' ', std::min<uint16>(256, Layout.startingTextLineOffset));
    chars.Set(spaces);

    uint32 textLength = 0;
    if (dli.textLineToDraw == 0) {
        constexpr std::string_view zoneName = "[JClass] JavaBytecode";
        chars.Add(zoneName, ColorMan.Colors.StructureColor);
        textLength = static_cast<uint32>(zoneName.size());
    } else {
        const auto& listing = *zone->javaListing;
        const uint32 line   = dli.textLineToDraw - 1u;
        if (line >= listing.GetLinesCount())
            return false;
        const uint32 spansCount = listing.GetSpansCount(line);
        for (uint32 i = 0; i < spansCount; i++) {
            const auto span = listing.GetSpan(line, i);
            chars.Add(span.text, GetTextColor(ColorMan.Colors, span.role));
        }
        textLength = static_cast<uint32>(listing.GetLine(line).size());
    }

    // chars.Set/Add can reallocate the buffer (long lines): the line pointers are taken once the line is built
    dli.chLineStart   = this->chars.GetBuffer();
    dli.chNameAndSize = dli.chLineStart + Layout.startingTextLineOffset;
    dli.chText        = dli.chNameAndSize;
    HighlightSelectionAndDrawCursorText(dli, textLength, textLength + Layout.startingTextLineOffset);

    if (dli.textLineToDraw == 0)
        RegisterStructureCollapseButton(dli.screenLineToDraw + 1, zone->isCollapsed, zone);

    dli.renderer.WriteSingleLineCharacterBuffer(0, dli.screenLineToDraw + 1u, chars, false);
    return true;
}
