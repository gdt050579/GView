#include "DissasmViewer.hpp"
#include <algorithm>
#include <cassert>

using namespace GView::View::DissasmViewer;
using namespace AppCUI::Input;

#define INTERNAL_SETTINGS ((SettingsData*) this->data)

const std::map<std::string_view, InternalDissasmType> types = { { "UInt8", InternalDissasmType::UInt8 },
                                                                { "UInt16", InternalDissasmType::UInt16 },
                                                                { "UInt32", InternalDissasmType::UInt32 },
                                                                { "UInt64", InternalDissasmType::UInt64 },
                                                                { "Int8", InternalDissasmType::Int8 },
                                                                { "Int16", InternalDissasmType::Int16 },
                                                                { "Int32", InternalDissasmType::Int32 },
                                                                { "Int64", InternalDissasmType::Int64 },
                                                                { "AsciiZ", InternalDissasmType::AsciiZ },
                                                                { "Utf16Z", InternalDissasmType::Utf16Z },
                                                                { "Utf32Z", InternalDissasmType::Utf32Z },
                                                                { "OneArray", InternalDissasmType::UnidimnsionalArray },
                                                                { "BiArray", InternalDissasmType::BidimensionalArray } };

TypeID Settings::AddType(std::string_view name, std::string_view definition)
{
    uint32& availableValue = INTERNAL_SETTINGS->availableID;

    DissasmStructureType userType{ InternalDissasmType::UserDefined, INTERNAL_SETTINGS->KeepStructureName(name), 0, 0, 0 };

    auto definitionBuffer = std::make_unique<char[]>(definition.size() + 1);
    char* newBuffer       = definitionBuffer.get();
    memcpy(newBuffer, definition.data(), definition.size());
    newBuffer[definition.size()] = '\0';

    char* start     = newBuffer;
    const char* end = newBuffer + definition.size();

    constexpr uint32 buffer_size = 128;
    char buffer[buffer_size];
    const char* startingNamePtr = start;
    uint32 size                 = 0;
    uint32 arraySizes           = 0; // the dimensions opened by [
    uint32 readArraySizes       = 0; // the ones closed by ]
    DissasmStructureType newType{};

    while (start < end)
    {
        if (*start == ' ')
        {
            *start       = '\0';
            buffer[size] = '\0';
            auto it      = types.find(buffer);
            if (it != types.end())
            {
                newType.primaryType = static_cast<InternalDissasmType>(it->second);
            } else {
                return TypeIDError;
            }
            size            = 0;
            startingNamePtr = start + 1;
        }
        else if (*start == '[')
        {
            *start = '\0';
            size   = 0;
            arraySizes++;
        }
        else if (*start == ']')
        {
            buffer[size] = '\0';
            *start       = '\0';
            auto res     = Number::ToUInt32(buffer);
            // every ] closes the last [, at most two dimensions
            if (!res.has_value() || arraySizes != readArraySizes + 1 || arraySizes > 2) {
                return TypeIDError;
            } else {
                readArraySizes++;
                if (arraySizes == 1)
                {
                    newType.secondaryType = static_cast<uint32>(newType.primaryType);
                    newType.primaryType   = InternalDissasmType::UnidimnsionalArray;
                    newType.width         = res.value();
                } else // bi-dimensional, as in C: name[height][width] TODO -> possible even more dimensions
                {
                    newType.primaryType = InternalDissasmType::BidimensionalArray;
                    newType.height      = newType.width;
                    newType.width       = res.value();
                }
            }
        }
        else if (*start == ';')
        {
            if (arraySizes != readArraySizes) // [ without ]
                return TypeIDError;
            arraySizes     = 0;
            readArraySizes = 0;
            *start         = '\0';
            buffer[size]   = '\0';
            newType.name   = startingNamePtr;

            if (newType.primaryType == InternalDissasmType::UnidimnsionalArray || newType.primaryType == InternalDissasmType::BidimensionalArray)
                INTERNAL_SETTINGS->BuildArrayCells(newType, DissasmStructureType{ static_cast<InternalDissasmType>(newType.secondaryType), {} });

            size = 0;
            userType.internalTypes.push_back(newType);
            newType = DissasmStructureType{};
        }
        else if (*start == '\n' || *start == '\r')
        {
            size = 0;
        }
        else
        {
            buffer[size++] = *start;
            if (size >= buffer_size) // capping to buffer_size current string
                size = buffer_size - 1;
        }
        start++;
    }

    INTERNAL_SETTINGS->definitionBuffers.push_back(std::move(definitionBuffer));

    INTERNAL_SETTINGS->userDesignedTypes[availableValue] = userType;
    return availableValue++;
}

std::string_view SettingsData::KeepStructureName(std::string_view structureName)
{
    return structureNames.emplace_back(structureName);
}

void SettingsData::BuildArrayCells(DissasmStructureType& array, const DissasmStructureType& cell)
{
    auto addItems = [this](DissasmStructureType& parent, const DissasmStructureType& item, uint32 count) {
        parent.internalTypes.reserve(count);
        for (uint32 i = 0; i < count; i++) {
            while (arrayCellNames.size() <= i)
                arrayCellNames.push_back("[" + std::to_string(arrayCellNames.size()) + "]");
            parent.internalTypes.emplace_back(item).name = arrayCellNames[i];
        }
    };

    // at least one row and one cell, even when a cell has more lines than the limit: their sizes are taken from the first ones
    const uint32 maxCells = std::max<uint32>(DISSASM_MAX_ARRAY_LINES / cell.GetExpandedSize(), 1u);
    array.internalTypes.clear();
    if (array.primaryType != InternalDissasmType::BidimensionalArray) {
        addItems(array, cell, std::min<uint32>(array.width, maxCells));
        return;
    }

    DissasmStructureType row{ InternalDissasmType::UnidimnsionalArray, {}, array.secondaryType, array.width };
    addItems(row, cell, std::min<uint32>(array.width, maxCells));
    const uint32 maxRows = std::max<uint32>(DISSASM_MAX_ARRAY_LINES / row.GetExpandedSize(), 1u);
    addItems(array, row, std::min<uint32>(array.height, maxRows));
}

uint32 DissasmStructureType::GetExpandedSize() const
{
    uint32 result = 1;
    for (const auto& child : this->internalTypes)
        result += child.GetExpandedSize();
    return result;
}

// UInt8, UInt16, UInt32, UInt64 then Int8, Int16, Int32, Int64 (VariableType has the same values): 1, 2, 4, 8 bytes
static uint64 GetPrimitiveTypeByteSize(uint32 type)
{
    if (type <= static_cast<uint32>(InternalDissasmType::Int64))
        return 1ull << (type % 4u);
    return 0; // AsciiZ, Utf16Z, Utf32Z: the size depends on the data
}

static uint64 SaturatedAdd(uint64 a, uint64 b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static uint64 SaturatedMultiply(uint64 a, uint64 b)
{
    return a != 0 && b > UINT64_MAX / a ? UINT64_MAX : a * b;
}

uint64 DissasmStructureType::GetByteSize() const
{
    switch (primaryType)
    {
    case InternalDissasmType::UInt8:
    case InternalDissasmType::UInt16:
    case InternalDissasmType::UInt32:
    case InternalDissasmType::UInt64:
    case InternalDissasmType::Int8:
    case InternalDissasmType::Int16:
    case InternalDissasmType::Int32:
    case InternalDissasmType::Int64:
        return GetPrimitiveTypeByteSize(static_cast<uint32>(primaryType));
    case InternalDissasmType::UnidimnsionalArray:
        // all the cells, the ones that are not expanded too
        return SaturatedMultiply(width, internalTypes.empty() ? GetPrimitiveTypeByteSize(secondaryType) : internalTypes.front().GetByteSize());
    case InternalDissasmType::BidimensionalArray:
        if (internalTypes.empty()) // no rows, only the cell type and the dimensions
            return SaturatedMultiply(static_cast<uint64>(width) * height, GetPrimitiveTypeByteSize(secondaryType));
        return SaturatedMultiply(height, internalTypes.front().GetByteSize());
    case InternalDissasmType::UserDefined:
        break; // the fields
    default:
        return 0;
    }

    uint64 result = 0;
    for (const auto& child : this->internalTypes)
        result = SaturatedAdd(result, child.GetByteSize());
    return result;
}

bool DissasmStructureType::HasDataDependentSize() const
{
    if (GetStringUnitSize(primaryType) != 0)
        return true;
    if (primaryType == InternalDissasmType::UserDefined)
        return std::any_of(internalTypes.begin(), internalTypes.end(), [](const auto& field) { return field.HasDataDependentSize(); });
    return !internalTypes.empty() && internalTypes.front().HasDataDependentSize(); // the cells of an array have the same type
}

uint32 GView::View::DissasmViewer::GetStringUnitSize(InternalDissasmType type)
{
    switch (type) {
    case InternalDissasmType::AsciiZ:
        return 1;
    case InternalDissasmType::Utf16Z:
        return 2;
    case InternalDissasmType::Utf32Z:
        return 4;
    default:
        return 0;
    }
}

// a little endian code unit of 1, 2 or 4 bytes
static uint32 ReadCodeUnit(const uint8* data, uint32 unitSize)
{
    uint32 value = 0;
    for (uint32 i = 0; i < unitSize; i++)
        value |= static_cast<uint32>(data[i]) << (8u * i);
    return value;
}

DissasmStringExtent GView::View::DissasmViewer::MeasureStructureString(Reference<GView::Object> obj, uint64 offset, uint32 unitSize)
{
    DissasmStringExtent result{};
    if (!obj.IsValid() || unitSize == 0)
        return result;

    // most strings are short: they are read by small blocks
    constexpr uint32 BLOCK_SIZE = 256;
    const uint32 maxSize        = DISSASM_MAX_STRUCTURE_STRING_UNITS * unitSize;
    while (result.size < maxSize) {
        if (result.size > UINT64_MAX - offset)
            return result;
        const BufferView block = obj->GetData().Get(offset + result.size, std::min<uint32>(BLOCK_SIZE, maxSize - result.size), false);
        if (!block.IsValid() || block.GetLength() < unitSize) // the last bytes are not a whole code unit: they are not a part of the string
            return result;
        const uint32 available = static_cast<uint32>(block.GetLength()) / unitSize * unitSize;
        for (uint32 position = 0; position < available; position += unitSize) {
            result.size += unitSize;
            if (ReadCodeUnit(block.GetData() + position, unitSize) == 0) {
                result.end = DissasmStringEnd::Terminator;
                return result;
            }
        }
    }
    result.end = DissasmStringEnd::TooLong;
    return result;
}

// the characters shown for the code unit(s) found at `position`, which moves after them
static std::string EscapeCodeUnit(const uint8* data, uint32 size, uint32 unitSize, uint32& position)
{
    uint32 value = ReadCodeUnit(data + position, unitSize);
    position += unitSize;
    switch (value) {
    case '\n':
        return "\\n";
    case '\r':
        return "\\r";
    case '\t':
        return "\\t";
    case '"':
        return "\\\"";
    case '\\':
        return "\\\\";
    default:
        break;
    }
    if (value >= 0x20 && value < 0x7F)
        return std::string(1, static_cast<char>(value));

    // a surrogate pair is one character, a surrogate without its pair is shown as it is
    if (unitSize == 2 && value >= 0xD800 && value < 0xDC00 && size - position >= unitSize) {
        const uint32 low = ReadCodeUnit(data + position, unitSize);
        if (low >= 0xDC00 && low < 0xE000) {
            position += unitSize;
            value = 0x10000u + ((value - 0xD800u) << 10u) + (low - 0xDC00u);
        }
    }
    char text[16];
    const char* format = unitSize == 1 ? "\\x%02X" : (value <= 0xFFFF ? "\\u%04X" : "\\U%08X");
    snprintf(text, sizeof(text), format, static_cast<unsigned int>(value));
    return text;
}

std::string GView::View::DissasmViewer::FormatStructureString(const DissasmStructureLine& line, Reference<GView::Object> obj, uint32 maxCharacters)
{
    const uint32 unitSize = GetStringUnitSize(line.type->primaryType);
    if (unitSize == 0)
        return {};

    std::string note;
    if (line.string.end == DissasmStringEnd::EndOfFile)
        note = " (truncated: end of file)";
    else if (line.string.end == DissasmStringEnd::TooLong)
        note = " (truncated: no terminator in " + std::to_string(DISSASM_MAX_STRUCTURE_STRING_UNITS) + " characters)";

    constexpr std::string_view CUT_MARK = "...";
    const size_t reserved               = note.size() + CUT_MARK.size() + 1; // the closing quote
    const size_t textEnd                = maxCharacters > reserved ? maxCharacters - reserved : 0;

    // only the code units that may fit are read again: each of them takes at least a character
    const uint32 textSize = line.string.end == DissasmStringEnd::Terminator ? line.string.size - unitSize : line.string.size;
    const uint32 toRead   = static_cast<uint32>(std::min<uint64>(textSize, static_cast<uint64>(maxCharacters) * unitSize));
    BufferView data;
    if (toRead > 0 && obj.IsValid())
        data = obj->GetData().Get(line.offset, toRead, false);
    const uint32 available = data.IsValid() ? static_cast<uint32>(data.GetLength()) / unitSize * unitSize : 0;

    std::string result = "\"";
    uint32 position    = 0;
    size_t cutSize     = result.size(); // the longest text that leaves place for the "..."
    while (position < available) {
        uint32 next            = position;
        const std::string text = EscapeCodeUnit(data.GetData(), available, unitSize, next);
        if (result.size() + text.size() > textEnd + CUT_MARK.size())
            break;
        result += text;
        position = next;
        if (result.size() <= textEnd)
            cutSize = result.size();
    }
    const bool isCut = position < textSize;
    if (isCut)
        result.resize(cutSize);
    result += '"';
    if (isCut)
        result += CUT_MARK;
    return result + note;
}

std::string GView::View::DissasmViewer::FormatArrayTitle(const DissasmStructureType& type)
{
    const bool hasRows = type.primaryType == InternalDissasmType::BidimensionalArray;
    std::string title  = "Array";
    if (hasRows)
        title += "[" + std::to_string(type.height) + "]";
    title += "[" + std::to_string(type.width) + "] ";
    title += type.name;
    // the rows with more cells than the expanded ones tell it on their own lines
    if (type.internalTypes.size() < (hasRows ? type.height : type.width))
        title += " (only the first " + std::to_string(type.internalTypes.size()) + (hasRows ? " rows are shown)" : " cells are shown)");
    return title;
}

uint64 GView::View::DissasmViewer::BuildStructureLines(
      const DissasmStructureType& type, uint64 offset, Reference<GView::Object> obj, std::vector<DissasmStructureLine>& lines, uint32 level)
{
    auto& line = lines.emplace_back(DissasmStructureLine{ &type, offset, level, {} });
    if (const uint32 unitSize = GetStringUnitSize(type.primaryType); unitSize != 0) {
        line.string = MeasureStructureString(obj, offset, unitSize);
        return SaturatedAdd(offset, line.string.size);
    }

    uint64 end = offset;
    for (const auto& child : type.internalTypes)
        end = BuildStructureLines(child, end, obj, lines, level + 1);
    // the cells that are not expanded are a part of the array too. When their size depends on the data it is not known (finding it would
    // read an unbounded part of the file): what follows such an array is placed after its last expanded cell
    return type.HasDataDependentSize() ? end : SaturatedAdd(offset, type.GetByteSize());
}
