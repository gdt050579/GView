// The structure zones of the disassembly view (Settings::AddType, AddVariable, AddArray, AddBidimensionalArray): the definitions, the sizes,
// the strings and the lines, without a view
#include "tests_dissasm_fixture.hpp"
#include <tuple>

struct StructureTestFile {
    std::vector<GView::Object> objects;

    StructureTestFile(const std::vector<uint8>& bytes, uint32 cacheSize = 0x10000)
    {
        GView::Utils::DataCache cache;
        auto file = std::make_unique<OS::MemoryFile>();
        REQUIRE(file->Create(bytes.data(), bytes.size()));
        REQUIRE(cache.Init(std::move(file), cacheSize));
        objects.push_back(GView::Object(GView::Object::Type::MemoryBuffer, std::move(cache), nullptr, "dummy", "loc", 1));
    }
    Reference<GView::Object> Get()
    {
        return &objects[0];
    }
};

struct StructureTestSettings {
    Settings settings;
    std::unique_ptr<SettingsData> data; // a view takes the ownership of the data

    StructureTestSettings() : data(static_cast<SettingsData*>(settings.data))
    {
    }
    const DissasmStructureType& Type(TypeID id) const
    {
        REQUIRE(id != TypeIDError);
        return data->userDesignedTypes.at(id);
    }
};

static std::vector<uint8> Utf16Bytes(std::initializer_list<uint16> units)
{
    std::vector<uint8> bytes;
    for (const uint16 unit : units) {
        bytes.push_back(static_cast<uint8>(unit & 0xFF));
        bytes.push_back(static_cast<uint8>(unit >> 8));
    }
    return bytes;
}

static std::vector<uint8> Utf32Bytes(std::initializer_list<uint32> units)
{
    std::vector<uint8> bytes;
    for (const uint32 unit : units)
        for (uint32 shift = 0; shift < 32; shift += 8)
            bytes.push_back(static_cast<uint8>((unit >> shift) & 0xFF));
    return bytes;
}

static std::vector<uint8> AsciiBytes(std::string_view text)
{
    return { text.begin(), text.end() };
}

// the text of a string variable placed at the start of a file with these bytes
static std::string StringText(InternalDissasmType type, const std::vector<uint8>& bytes, uint32 maxCharacters = 200)
{
    StructureTestFile file(bytes);
    const DissasmStructureType variable(type, "a");
    std::vector<DissasmStructureLine> lines;
    BuildStructureLines(variable, 0, file.Get(), lines);
    REQUIRE(lines.size() == 1);
    return FormatStructureString(lines[0], file.Get(), maxCharacters);
}

TEST_CASE("StructureDefinitions", "[Dissasm]Structures")
{
    StructureTestSettings test;
    const auto& type =
          test.Type(test.settings.AddType("Header", "UInt16 id;\nAsciiZ name;\nUtf16Z title;\r\nUtf32Z wide;UInt8 m[2][3];Int32 a[2];AsciiZ s[2];"));
    REQUIRE(type.name == "Header");
    REQUIRE(type.internalTypes.size() == 7);
    REQUIRE(type.internalTypes[1].primaryType == InternalDissasmType::AsciiZ);
    REQUIRE(type.internalTypes[1].name == "name");
    REQUIRE(type.internalTypes[2].primaryType == InternalDissasmType::Utf16Z);
    REQUIRE(type.internalTypes[3].primaryType == InternalDissasmType::Utf32Z);

    // name[rows][cells]
    const auto& matrix = type.internalTypes[4];
    REQUIRE(matrix.primaryType == InternalDissasmType::BidimensionalArray);
    REQUIRE(matrix.name == "m");
    REQUIRE(matrix.height == 2);
    REQUIRE(matrix.width == 3);
    REQUIRE(matrix.internalTypes.size() == 2);
    REQUIRE(matrix.internalTypes[1].name == "[1]");
    REQUIRE(matrix.internalTypes[1].internalTypes.size() == 3);
    REQUIRE(matrix.internalTypes[1].internalTypes[2].name == "[2]");
    REQUIRE(matrix.internalTypes[1].internalTypes[2].primaryType == InternalDissasmType::UInt8);
    REQUIRE(matrix.GetExpandedSize() == 1 + 2 * 4);
    REQUIRE(matrix.GetByteSize() == 6);
    REQUIRE(FormatArrayTitle(matrix) == "Array[2][3] m");
    REQUIRE(FormatArrayTitle(matrix.internalTypes[0]) == "Array[3] [0]");

    REQUIRE(type.internalTypes[5].GetByteSize() == 8);
    REQUIRE(type.internalTypes[6].internalTypes[1].primaryType == InternalDissasmType::AsciiZ);
    REQUIRE(type.HasDataDependentSize());
    REQUIRE(!matrix.HasDataDependentSize());
    REQUIRE(type.GetByteSize() == 2 + 6 + 8); // without the strings
    REQUIRE(type.GetExpandedSize() == 1 + 4 + 9 + 3 + 3);

    for (const char* definition :
         { "Text a;", "UInt8 a[2][3][4];", "UInt8 a[2;", "UInt8 a2];", "UInt8 a[2]];", "UInt8 a[x][2];", "UInt8 a[[2];", "UInt8 a[];" })
        REQUIRE(test.settings.AddType("Bad", definition) == TypeIDError);
    // a type name longer than the parser buffer
    REQUIRE(test.settings.AddType("Bad", std::string(500, 'x') + " a;") == TypeIDError);
}

TEST_CASE("StructureArrayDimensions", "[Dissasm]Structures")
{
    StructureTestSettings test;
    auto& mapped = test.data->dissasmTypeMapped;

    test.settings.AddBidimensionalArray(0, "empty", VariableType::UInt32, 0, 0);
    REQUIRE(mapped[0].GetByteSize() == 0);
    REQUIRE(mapped[0].GetExpandedSize() == 1);
    test.settings.AddBidimensionalArray(0, "no cells", VariableType::UInt32, 0, 2);
    REQUIRE(mapped[0].GetByteSize() == 0);
    REQUIRE(mapped[0].GetExpandedSize() == 3);
    test.settings.AddBidimensionalArray(0, "no rows", VariableType::UInt32, 2, 0);
    REQUIRE(mapped[0].GetByteSize() == 0);
    REQUIRE(mapped[0].GetExpandedSize() == 1);

    // the bytes of all the cells, a limited number of lines
    test.settings.AddBidimensionalArray(0, "huge", VariableType::UInt64, UINT32_MAX, UINT32_MAX);
    REQUIRE(mapped[0].GetByteSize() == UINT64_MAX);
    REQUIRE(mapped[0].GetExpandedSize() <= DISSASM_MAX_ARRAY_LINES + 2);
    REQUIRE(FormatArrayTitle(mapped[0]) == "Array[4294967295][4294967295] huge (only the first 1 rows are shown)");
    test.settings.AddBidimensionalArray(0, "rows", VariableType::UInt8, 3, UINT32_MAX);
    REQUIRE(mapped[0].GetByteSize() == 3ull * UINT32_MAX);
    REQUIRE(mapped[0].internalTypes.size() == DISSASM_MAX_ARRAY_LINES / 4);
    test.settings.AddArray(0, "array", VariableType::UInt16, UINT32_MAX);
    REQUIRE(mapped[0].GetByteSize() == 2ull * UINT32_MAX);
    REQUIRE(mapped[0].GetExpandedSize() == DISSASM_MAX_ARRAY_LINES + 1);
    REQUIRE(FormatArrayTitle(mapped[0]) == "Array[4294967295] array (only the first 16384 cells are shown)");
    REQUIRE(test.Type(test.settings.AddType("T", "UInt8 a[4294967295][4294967295];")).GetByteSize() == UINT64_MAX - 0x1FFFFFFFEull);

    // cells of a type defined by the user
    const auto point = test.settings.AddType("Point", "UInt32 x;UInt16 y;");
    test.settings.AddBidimensionalArray(0x10, std::string("points"), point, 3, 2);
    REQUIRE(mapped[0x10].name == "points");
    REQUIRE(mapped[0x10].GetByteSize() == 36);
    REQUIRE(mapped[0x10].GetExpandedSize() == 1 + 2 * (1 + 3 * 3));
    test.settings.AddArray(0x20, "points", point, 3);
    REQUIRE(mapped[0x20].GetByteSize() == 18);
    test.settings.AddBidimensionalArray(0x30, "unknown", static_cast<TypeID>(12345), 3, 2);
    REQUIRE(mapped.find(0x30) == mapped.end());
}

static void CheckString(const std::vector<uint8>& bytes, uint64 offset, uint32 unitSize, uint32 size, DissasmStringEnd end, uint32 cacheSize = 0x10000)
{
    StructureTestFile file(bytes, cacheSize);
    const auto extent = MeasureStructureString(file.Get(), offset, unitSize);
    REQUIRE(extent.size == size);
    REQUIRE(extent.end == end);
}

TEST_CASE("StructureStringSizes", "[Dissasm]Structures")
{
    const auto abc = AsciiBytes(std::string_view("abc\0de", 6));
    CheckString(abc, 0, 1, 4, DissasmStringEnd::Terminator);
    CheckString(abc, 3, 1, 1, DissasmStringEnd::Terminator); // empty
    CheckString(abc, 4, 1, 2, DissasmStringEnd::EndOfFile);
    CheckString(abc, 6, 1, 0, DissasmStringEnd::EndOfFile);
    CheckString(abc, UINT64_MAX, 1, 0, DissasmStringEnd::EndOfFile);
    REQUIRE(MeasureStructureString(nullptr, 0, 1).size == 0);

    // the terminator is a whole code unit; the bytes after the last whole one are not a part of the string
    CheckString(Utf16Bytes({ 'a', 0x0100, 0, 'b' }), 0, 2, 6, DissasmStringEnd::Terminator);
    CheckString({ 'a', 0, 'b' }, 0, 2, 2, DissasmStringEnd::EndOfFile);
    CheckString(Utf32Bytes({ 'a', 0x10000, 0 }), 0, 4, 12, DissasmStringEnd::Terminator);
    CheckString({ 'a', 0, 0, 0, 0, 0, 0 }, 0, 4, 4, DissasmStringEnd::EndOfFile);

    // the limit includes the terminator
    for (const uint32 unitSize : { 1u, 2u, 4u }) {
        std::vector<uint8> bytes((DISSASM_MAX_STRUCTURE_STRING_UNITS + 10) * unitSize, 'x');
        const uint32 limit = DISSASM_MAX_STRUCTURE_STRING_UNITS * unitSize;
        CheckString(bytes, 0, unitSize, limit, DissasmStringEnd::TooLong);
        std::fill_n(bytes.begin() + limit, unitSize, static_cast<uint8>(0));
        CheckString(bytes, 0, unitSize, limit, DissasmStringEnd::TooLong);
        CheckString(bytes, unitSize, unitSize, limit, DissasmStringEnd::Terminator);
    }
}

TEST_CASE("StructureStringTexts", "[Dissasm]Structures")
{
    const auto ascii = InternalDissasmType::AsciiZ;
    const auto utf16 = InternalDissasmType::Utf16Z;
    const auto utf32 = InternalDissasmType::Utf32Z;

    REQUIRE(StringText(ascii, AsciiBytes(std::string_view("abc\0de", 6))) == "\"abc\"");
    REQUIRE(StringText(ascii, { 0 }) == "\"\"");
    REQUIRE(StringText(ascii, { 'a', '"', '\\', '\n', '\r', '\t', 1, 0x7F, 0xFF, 0 }) == "\"a\\\"\\\\\\n\\r\\t\\x01\\x7F\\xFF\"");
    REQUIRE(StringText(ascii, AsciiBytes("abc")) == "\"abc\" (truncated: end of file)");
    // a pair, a lone low surrogate, a high one before a letter and one at the end of the string
    REQUIRE(StringText(utf16, Utf16Bytes({ 'a', 0xE9, 0xD83D, 0xDE00, 0xDE00, 0xD83D, 'b', 0xD83D, 0 })) == "\"a\\u00E9\\U0001F600\\uDE00\\uD83Db\\uD83D\"");
    REQUIRE(StringText(utf16, Utf16Bytes({ 'a', 0xD83D })) == "\"a\\uD83D\" (truncated: end of file)");
    REQUIRE(StringText(utf32, Utf32Bytes({ 'a', 0xD800, 0x1F600, 0x110000, 0xFFFFFFFF, 0 })) == "\"a\\uD800\\U0001F600\\U00110000\\UFFFFFFFF\"");

    // cut at the width of the line, never inside an escape
    REQUIRE(StringText(ascii, AsciiBytes(std::string_view("0123456789\0", 11)), 12) == "\"0123456789\"");
    REQUIRE(StringText(ascii, AsciiBytes(std::string_view("0123456789\0", 11)), 11) == "\"012345\"...");
    REQUIRE(StringText(ascii, { 'a', 1, 2, 3, 0 }, 11) == "\"a\\x01\"...");
    REQUIRE(StringText(ascii, AsciiBytes(std::string_view("abc\0", 4)), 0) == "\"\"...");
    const auto text = StringText(ascii, std::vector<uint8>(5000, 'x'), 80);
    REQUIRE(text.size() == 80);
    REQUIRE(text.ends_with("xx\"... (truncated: no terminator in 4096 characters)"));
}

TEST_CASE("StructureLines", "[Dissasm]Structures")
{
    std::vector<uint8> bytes = { 1, 0, 'a', 'b', 0, 'c', 0, 0, 0, 1, 2, 3, 4, 5, 6, 0x55 };
    bytes.resize(0x100, 0xCC);
    StructureTestFile file(bytes);

    StructureTestSettings test;
    const auto type = test.settings.AddType("Header", "UInt16 id;AsciiZ name;Utf16Z title;UInt8 m[2][3];UInt8 last;");
    test.settings.AddVariable(0, "header", type);

    DissasmZonesLayoutParams params{};
    params.textSize        = 16;
    params.fileSize        = bytes.size();
    params.showFileContent = true;
    params.obj             = file.Get();
    for (const bool collapsed : { true, false }) {
        params.structuresInitialCollapsedState = collapsed;
        BuildDissasmParseZones(*test.data, params);
        REQUIRE(test.data->parseZones.size() == 2);
        const auto& zone = static_cast<const DissasmParseStructureZone&>(*test.data->parseZones[0]);
        REQUIRE(zone.extendedSize == 13);
        REQUIRE(zone.lines.size() == zone.dissasmType.GetExpandedSize());
        REQUIRE(zone.endingLineIndex == (collapsed ? 1u : 14u));

        // the line, its offset, its level
        const std::vector<std::tuple<std::string_view, uint64, uint32>> expected = {
            { "Header", 0, 0 }, { "id", 0, 1 },   { "name", 2, 1 }, { "title", 5, 1 }, { "m", 9, 1 },    { "[0]", 9, 2 },  { "[0]", 9, 3 },
            { "[1]", 10, 3 },   { "[2]", 11, 3 }, { "[1]", 12, 2 }, { "[0]", 12, 3 },  { "[1]", 13, 3 }, { "[2]", 14, 3 }, { "last", 15, 1 },
        };
        REQUIRE(zone.lines.size() == expected.size());
        for (size_t i = 0; i < expected.size(); i++) {
            REQUIRE(zone.lines[i].type->name == std::get<0>(expected[i]));
            REQUIRE(zone.lines[i].offset == std::get<1>(expected[i]));
            REQUIRE(zone.lines[i].level == std::get<2>(expected[i]));
        }

        // the text starts after the last field, not at the size known by the type
        const auto& textZone = static_cast<const CollapsibleAndTextZone&>(*test.data->parseZones[1]);
        REQUIRE(textZone.data.startingOffset == 16);
        REQUIRE(textZone.data.size == bytes.size() - 16);
        REQUIRE(textZone.startLineIndex == zone.endingLineIndex);
    }

    // variables without a structure: they are read from their own offset
    std::vector<DissasmStructureLine> lines;
    REQUIRE(BuildStructureLines(DissasmStructureType(InternalDissasmType::AsciiZ, "a"), 2, file.Get(), lines) == 5);
    lines.clear();
    REQUIRE(BuildStructureLines(DissasmStructureType(InternalDissasmType::UInt32, "a"), 8, file.Get(), lines) == 12);
    REQUIRE(lines[0].offset == 8);

    // the cells that are not expanded are a part of the array, the end does not wrap around
    test.settings.AddArray(0, "array", VariableType::UInt16, 100000);
    lines.clear();
    REQUIRE(BuildStructureLines(test.data->dissasmTypeMapped[0], 4, file.Get(), lines) == 200004);
    REQUIRE(lines.size() == DISSASM_MAX_ARRAY_LINES + 1);
    test.settings.AddBidimensionalArray(0, "huge", VariableType::UInt64, UINT32_MAX, UINT32_MAX);
    lines.clear();
    REQUIRE(BuildStructureLines(test.data->dissasmTypeMapped[0], 4, file.Get(), lines) == UINT64_MAX);

    // an array of strings: every cell starts after the previous one
    test.settings.AddArray(0, "names", VariableType::AsciiZ, 3);
    lines.clear();
    REQUIRE(BuildStructureLines(test.data->dissasmTypeMapped[0], 2, file.Get(), lines) == 8);
    REQUIRE(lines[2].offset == 5);
    REQUIRE(lines[3].offset == 7);
}
