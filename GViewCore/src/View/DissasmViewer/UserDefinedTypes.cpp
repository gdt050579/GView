#include "DissasmViewer.hpp"
#include <algorithm>
#include <cassert>
#include <charconv>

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

TypeID Settings::AddType(std::string_view name, std::string_view definition, StructureAlignment alignment)
{
    std::string error;
    auto type = INTERNAL_SETTINGS->ParseStructureDefinition(name, definition, alignment, error);
    return type.has_value() ? INTERNAL_SETTINGS->RegisterStructureType(std::move(*type)) : TypeIDError;
}

TypeID SettingsData::RegisterStructureType(DissasmStructureType type)
{
    userDesignedTypes[availableID] = std::move(type);
    return availableID++;
}

static bool IsValidStructureAlignment(StructureAlignment alignment)
{
    switch (alignment) {
    case StructureAlignment::Packed:
    case StructureAlignment::Pack2:
    case StructureAlignment::Pack4:
    case StructureAlignment::Pack8:
    case StructureAlignment::Pack16:
    case StructureAlignment::Natural:
        return true;
    default:
        return false; // any number can come from a plugin
    }
}

static constexpr std::string_view DEFINITION_BLANKS = " \t\r\n";

static std::string_view TrimBlanks(std::string_view text)
{
    const size_t first = text.find_first_not_of(DEFINITION_BLANKS);
    if (first == std::string_view::npos)
        return {};
    return text.substr(first, text.find_last_not_of(DEFINITION_BLANKS) - first + 1);
}

// a part of a definition inside an error text: on one line, not too long
static std::string QuoteDefinitionText(std::string_view text)
{
    constexpr size_t MAX_SIZE = 40;
    std::string result        = "\"";
    for (const char c : text.substr(0, MAX_SIZE))
        result += c >= 0x20 && c < 0x7F ? c : ' ';
    return result + (text.size() > MAX_SIZE ? "...\"" : "\"");
}

// a decimal or a 0x number
static std::optional<uint32> ParseArraySize(std::string_view text)
{
    const bool isHex = text.starts_with("0x") || text.starts_with("0X");
    if (isHex)
        text.remove_prefix(2);
    uint32 value      = 0;
    const char* end   = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value, isHex ? 16 : 10);
    if (result.ec != std::errc() || result.ptr != end)
        return std::nullopt;
    return value;
}

// "Type name", "Type name[cells]" or "Type name[rows][cells]": returns what is wrong, empty when the field is valid. The name is a part of
// the statement, the cells of an array are not built
static std::string ParseStructureField(std::string_view statement, DissasmStructureType& field)
{
    if (statement.empty())
        return "it is empty";
    const std::string_view typeName = statement.substr(0, statement.find_first_of(DEFINITION_BLANKS));
    const auto it                   = types.find(typeName);
    if (it == types.end() || it->second > InternalDissasmType::Utf32Z)
        return "unknown type " + QuoteDefinitionText(typeName);
    field.primaryType = it->second;

    std::string_view rest = TrimBlanks(statement.substr(typeName.size()));
    const auto isDigit    = [](char c) { return c >= '0' && c <= '9'; };
    size_t nameSize       = 0;
    while (nameSize < rest.size()) {
        const char c = rest[nameSize];
        if (!isDigit(c) && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '_')
            break;
        nameSize++;
    }
    if (rest.empty() || rest.front() == '[')
        return "the name is missing";
    if (nameSize == 0 || isDigit(rest.front()))
        return "invalid name " + QuoteDefinitionText(rest);
    field.name = rest.substr(0, nameSize);

    uint32 dimensions = 0;
    for (rest = TrimBlanks(rest.substr(nameSize)); !rest.empty(); rest = TrimBlanks(rest)) {
        if (rest.front() != '[')
            return "unexpected text " + QuoteDefinitionText(rest) + " (a ; may be missing before it)";
        const size_t close = rest.find(']');
        if (close == std::string_view::npos)
            return "a ] is missing";
        const std::string_view sizeText = TrimBlanks(rest.substr(1, close - 1));
        const auto size                 = ParseArraySize(sizeText);
        if (!size.has_value())
            return "invalid array size " + QuoteDefinitionText(sizeText);
        rest.remove_prefix(close + 1);

        dimensions++;
        if (dimensions == 1) {
            field.secondaryType = static_cast<uint32>(field.primaryType);
            field.primaryType   = InternalDissasmType::UnidimnsionalArray;
        } else if (dimensions == 2) { // as in C: name[height][width]
            field.primaryType = InternalDissasmType::BidimensionalArray;
            field.height      = field.width;
        } else {
            return "an array has at most two dimensions";
        }
        field.width = *size;
    }
    return {};
}

// GetExpandedSize of a field once BuildArrayCells ran for it
static uint32 CountFieldLines(const DissasmStructureType& field)
{
    if (field.primaryType != InternalDissasmType::UnidimnsionalArray && field.primaryType != InternalDissasmType::BidimensionalArray)
        return 1;
    const uint32 cells = std::min<uint32>(field.width, DISSASM_MAX_ARRAY_LINES);
    if (field.primaryType == InternalDissasmType::UnidimnsionalArray)
        return 1u + cells;
    const uint32 rowLines = 1u + cells;
    return 1u + rowLines * std::min<uint32>(field.height, std::max<uint32>(DISSASM_MAX_ARRAY_LINES / rowLines, 1u));
}

std::optional<DissasmStructureType> SettingsData::ParseStructureDefinition(
      std::string_view structureName, std::string_view definition, StructureAlignment alignment, std::string& error, uint32 maxFields, uint32 maxLines)
{
    error.clear();
    if (!IsValidStructureAlignment(alignment)) {
        error = "invalid alignment " + std::to_string(static_cast<uint32>(alignment)) + ": it is a power of two up to 16 or the natural one";
        return std::nullopt;
    }

    DissasmStructureType result{ InternalDissasmType::UserDefined, {} };
    result.alignment = alignment;
    for (std::string_view rest = TrimBlanks(definition); !rest.empty(); rest = TrimBlanks(rest)) {
        if (result.internalTypes.size() >= maxFields) {
            error = "the structure has more than " + std::to_string(maxFields) + " fields";
            return std::nullopt;
        }
        const size_t end                 = rest.find(';');
        const std::string_view statement = TrimBlanks(rest.substr(0, end));
        auto& field                      = result.internalTypes.emplace_back();
        std::string problem              = ParseStructureField(statement, field);
        if (problem.empty() && end == std::string_view::npos)
            problem = "the ; after it is missing";
        if (!problem.empty()) {
            error = "field " + std::to_string(result.internalTypes.size()) + " " + QuoteDefinitionText(statement) + ": " + problem;
            return std::nullopt;
        }
        rest.remove_prefix(end + 1);
    }
    if (result.internalTypes.empty()) {
        error = "the structure has no fields";
        return std::nullopt;
    }
    uint64 lines = 1;
    for (const auto& field : result.internalTypes)
        lines += CountFieldLines(field);
    if (lines > maxLines) {
        error = "the structure has too many lines (" + std::to_string(lines) + ", at most " + std::to_string(maxLines) + " can be added)";
        return std::nullopt;
    }

    // only a valid definition leaves something in the settings
    result.name = KeepStructureName(structureName);
    for (auto& field : result.internalTypes) {
        field.name = KeepStructureName(field.name);
        if (field.primaryType == InternalDissasmType::UnidimnsionalArray || field.primaryType == InternalDissasmType::BidimensionalArray)
            BuildArrayCells(field, DissasmStructureType{ static_cast<InternalDissasmType>(field.secondaryType), {} });
    }
    return result;
}

std::string GView::View::DissasmViewer::FormatStructureDefinition(const DissasmStructureType& type)
{
    if (type.primaryType != InternalDissasmType::UserDefined)
        return {};
    std::string result;
    for (const auto& field : type.internalTypes) {
        const bool hasRows = field.primaryType == InternalDissasmType::BidimensionalArray;
        const bool isArray = hasRows || field.primaryType == InternalDissasmType::UnidimnsionalArray;
        const auto cell    = isArray ? static_cast<InternalDissasmType>(field.secondaryType) : field.primaryType;
        const auto it      = std::find_if(types.begin(), types.end(), [cell](const auto& entry) { return entry.second == cell; });
        if (it == types.end() || cell > InternalDissasmType::Utf32Z)
            return {};
        result += it->first;
        result += ' ';
        result += field.name;
        if (hasRows)
            result += "[" + std::to_string(field.height) + "]";
        if (isArray)
            result += "[" + std::to_string(field.width) + "]";
        result += ';';
    }
    return result;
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

// The layout of a structure, the one of the C compilers:
// - a primitive is aligned to its size, a string to its code unit, an array as its cell, a structure as its most aligned field;
// - a field starts at the next multiple of min(its alignment, the limit of the structure); the limit is 1 for a packed structure and there is
//   none for the natural alignment. A structure inside another one keeps the layout given by its own limit;
// - the size of a structure is padded to a multiple of its alignment, the cells of an array follow one another without other padding.
// The offsets are counted from the start of the structure: one placed at an odd file offset has the same layout.
// The fields after a string are aligned from its real end; the size of a structure with strings is padded from its real end too.

// the next multiple of `alignment` (at least 1) counted from `start`, saturated
static uint64 AlignOffset(uint64 start, uint64 offset, uint32 alignment)
{
    const uint64 remainder = (offset - start) % alignment;
    return remainder == 0 ? offset : SaturatedAdd(offset, alignment - remainder);
}

static uint32 GetSimpleTypeAlignment(InternalDissasmType type)
{
    if (type <= InternalDissasmType::Int64)
        return static_cast<uint32>(GetPrimitiveTypeByteSize(static_cast<uint32>(type)));
    return std::max<uint32>(GetStringUnitSize(type), 1u);
}

uint32 DissasmStructureType::GetAlignment() const
{
    switch (primaryType) {
    case InternalDissasmType::UnidimnsionalArray:
    case InternalDissasmType::BidimensionalArray:
        return internalTypes.empty() ? GetSimpleTypeAlignment(static_cast<InternalDissasmType>(secondaryType)) : internalTypes.front().GetAlignment();
    case InternalDissasmType::UserDefined: {
        uint32 result = 1;
        for (const auto& field : internalTypes)
            result = std::max<uint32>(result, GetFieldAlignment(field));
        return result;
    }
    default:
        return GetSimpleTypeAlignment(primaryType);
    }
}

uint32 DissasmStructureType::GetFieldAlignment(const DissasmStructureType& field) const
{
    return std::max<uint32>(std::min<uint32>(field.GetAlignment(), static_cast<uint32>(alignment)), 1u);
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
        result = SaturatedAdd(AlignOffset(0, result, GetFieldAlignment(child)), child.GetByteSize());
    return AlignOffset(0, result, GetAlignment());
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

    const bool isStructure = type.primaryType == InternalDissasmType::UserDefined;
    uint64 end             = offset;
    for (const auto& child : type.internalTypes) {
        if (isStructure) // the cells of an array need no alignment: the size of a cell is already padded
            end = AlignOffset(offset, end, type.GetFieldAlignment(child));
        end = BuildStructureLines(child, end, obj, lines, level + 1);
    }
    // the cells that are not expanded are a part of the array too. When their size depends on the data it is not known (finding it would
    // read an unbounded part of the file): what follows such an array is placed after its last expanded cell
    if (!type.HasDataDependentSize())
        return SaturatedAdd(offset, type.GetByteSize());
    return isStructure ? AlignOffset(offset, end, type.GetAlignment()) : end;
}
