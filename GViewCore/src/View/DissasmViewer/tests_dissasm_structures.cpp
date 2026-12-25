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

static constexpr StructureAlignment ALL_ALIGNMENTS[] = { StructureAlignment::Packed, StructureAlignment::Pack2,  StructureAlignment::Pack4,
                                                         StructureAlignment::Pack8,  StructureAlignment::Pack16, StructureAlignment::Natural };

// the offsets of the fields of a type placed at `offset` (the lines of level 1), counted from it, and its size at the end
static std::vector<uint64> FieldOffsets(const DissasmStructureType& type, const std::vector<uint8>& bytes = {}, uint64 offset = 0)
{
    std::optional<StructureTestFile> file;
    if (!bytes.empty())
        file.emplace(bytes);
    std::vector<DissasmStructureLine> lines;
    const uint64 end = BuildStructureLines(type, offset, file.has_value() ? file->Get() : Reference<GView::Object>(nullptr), lines);
    REQUIRE(lines.size() == type.GetExpandedSize()); // the padding has no lines
    std::vector<uint64> result;
    for (const auto& line : lines)
        if (line.level == 1)
            result.push_back(line.offset - offset);
    result.push_back(end - offset);
    return result;
}

TEST_CASE("StructureAlignmentLayouts", "[Dissasm]Structures")
{
    StructureTestSettings test;
    using Offsets    = std::vector<uint64>;
    const auto check = [&test](std::string_view definition, StructureAlignment alignment, const Offsets& expected) {
        const auto& type = test.Type(test.settings.AddType("T", definition, alignment));
        // the offsets are counted from the start of the structure: an odd file offset changes nothing
        for (const uint64 offset : { 0ull, 1ull, 0x1003ull })
            REQUIRE(FieldOffsets(type, {}, offset) == expected);
        REQUIRE(type.GetByteSize() == expected.back());
    };

    constexpr std::string_view MIXED = "UInt8 a;UInt32 b;UInt16 c;UInt64 d;";
    check(MIXED, StructureAlignment::Natural, { 0, 4, 8, 16, 24 });
    check(MIXED, StructureAlignment::Pack16, { 0, 4, 8, 16, 24 });
    check(MIXED, StructureAlignment::Pack8, { 0, 4, 8, 16, 24 });
    check(MIXED, StructureAlignment::Pack4, { 0, 4, 8, 12, 20 });
    check(MIXED, StructureAlignment::Pack2, { 0, 2, 6, 8, 16 });
    check(MIXED, StructureAlignment::Packed, { 0, 1, 5, 7, 15 });

    // the trailing padding
    check("UInt32 a;UInt8 b;", StructureAlignment::Natural, { 0, 4, 8 });
    check("Int64 a;Int8 b;", StructureAlignment::Natural, { 0, 8, 16 });
    check("Int64 a;Int8 b;", StructureAlignment::Pack4, { 0, 8, 12 });
    check("UInt8 a;UInt8 b;UInt8 c;", StructureAlignment::Natural, { 0, 1, 2, 3 });
    // the arrays are aligned as their cells
    check("UInt8 a;UInt16 b[3];UInt8 c[5];UInt32 d[2][3];UInt8 e;", StructureAlignment::Natural, { 0, 2, 8, 16, 40, 44 });
    check("UInt8 a;UInt16 b[3];UInt8 c[5];UInt32 d[2][3];UInt8 e;", StructureAlignment::Pack2, { 0, 2, 8, 14, 38, 40 });

    // the same layout as the type without an alignment
    for (const char* definition :
         { "UInt8 a;UInt32 b;UInt16 c;UInt64 d;", "UInt8 a;\nUInt64 b[3];\r\nUInt16 c[2][3];Int32 d;", "UInt8 a;AsciiZ s;UInt32 b;" }) {
        const auto& packed = test.Type(test.settings.AddType("T", definition));
        const auto& pack1  = test.Type(test.settings.AddType("T", definition, StructureAlignment::Packed));
        REQUIRE(packed.GetAlignment() == 1);
        REQUIRE(pack1.GetAlignment() == 1);
        REQUIRE(packed.GetByteSize() == pack1.GetByteSize());
        REQUIRE(FieldOffsets(packed, AsciiBytes("xabc")) == FieldOffsets(pack1, AsciiBytes("xabc")));
    }

    for (const uint32 alignment : { 0u, 3u, 5u, 12u, 32u, 256u, 257u, 0x80000000u, 0xFFFFFFFEu })
        REQUIRE(test.settings.AddType("T", MIXED, static_cast<StructureAlignment>(alignment)) == TypeIDError);
}

TEST_CASE("StructureAlignmentArrays", "[Dissasm]Structures")
{
    StructureTestSettings test;
    auto& mapped    = test.data->dissasmTypeMapped;
    const auto item = test.settings.AddType("Item", "UInt32 a;UInt8 b;", StructureAlignment::Natural);

    // the cells are one padded size apart
    test.settings.AddArray(0, "items", item, 3);
    REQUIRE(FieldOffsets(mapped[0], {}, 5) == std::vector<uint64>{ 0, 8, 16, 24 });
    test.settings.AddBidimensionalArray(0, "items", item, 3, 2);
    REQUIRE(FieldOffsets(mapped[0], {}, 5) == std::vector<uint64>{ 0, 24, 48 });
    REQUIRE(mapped[0].GetAlignment() == 4);

    // a structure inside another one keeps its own layout, the outer rule only places it
    DissasmStructureType outer{ InternalDissasmType::UserDefined, "Outer" };
    outer.internalTypes.emplace_back(InternalDissasmType::UInt8, "x");
    outer.internalTypes.push_back(test.Type(item));
    outer.internalTypes.emplace_back(InternalDissasmType::UInt8, "y");
    REQUIRE(FieldOffsets(outer) == std::vector<uint64>{ 0, 1, 9, 10 });
    outer.alignment = StructureAlignment::Pack2;
    REQUIRE(FieldOffsets(outer) == std::vector<uint64>{ 0, 2, 10, 12 });
    outer.alignment = StructureAlignment::Natural;
    REQUIRE(FieldOffsets(outer) == std::vector<uint64>{ 0, 4, 12, 16 });
    outer.internalTypes[1] = test.Type(test.settings.AddType("Item", "UInt32 a;UInt8 b;"));
    REQUIRE(FieldOffsets(outer) == std::vector<uint64>{ 0, 1, 6, 7 });

    // the size known by the type is the one of its lines
    for (const auto alignment : ALL_ALIGNMENTS) {
        for (const char* definition : { "UInt8 a;",
                                        "UInt64 a;UInt8 b;",
                                        "UInt8 a[3];UInt64 b;UInt16 c[2][5];",
                                        "UInt8 a[20000];UInt32 b[3][20000];UInt8 c;",
                                        "UInt8 a[0];UInt64 b[0];UInt16 c[0][3];UInt16 d[3][0];UInt8 e;" }) {
            const auto id = test.settings.AddType("T", definition, alignment);
            REQUIRE(FieldOffsets(test.Type(id)).back() == test.Type(id).GetByteSize());
            for (const uint32 count : { 0u, 1u, 3u, 20000u }) {
                test.settings.AddArray(0, "a", id, count);
                REQUIRE(FieldOffsets(mapped[0], {}, 3).back() == mapped[0].GetByteSize());
                REQUIRE(mapped[0].GetByteSize() == count * test.Type(id).GetByteSize());
                test.settings.AddBidimensionalArray(0, "a", id, count, 2);
                REQUIRE(FieldOffsets(mapped[0], {}, 3).back() == mapped[0].GetByteSize());
            }
        }
    }

    // huge counts: the sizes and the offsets stop at the largest value, the lines are limited
    const auto huge = test.settings.AddType("T", "UInt8 a;UInt64 b[4294967295][4294967295];UInt32 c;UInt64 d;", StructureAlignment::Natural);
    REQUIRE(test.Type(huge).GetByteSize() == UINT64_MAX);
    std::vector<DissasmStructureLine> lines;
    REQUIRE(BuildStructureLines(test.Type(huge), 3, nullptr, lines) == UINT64_MAX);
    REQUIRE(lines.back().offset == UINT64_MAX);
    test.settings.AddBidimensionalArray(0, "a", huge, UINT32_MAX, UINT32_MAX);
    REQUIRE(mapped[0].GetByteSize() == UINT64_MAX);
    lines.clear();
    REQUIRE(BuildStructureLines(test.Type(item), UINT64_MAX - 2, nullptr, lines) == UINT64_MAX);
}

TEST_CASE("StructureAlignmentStrings", "[Dissasm]Structures")
{
    StructureTestSettings test;
    const auto id    = test.settings.AddType("T", "UInt8 a;AsciiZ s;UInt32 b;Utf16Z w;UInt8 c;", StructureAlignment::Natural);
    const auto& type = test.Type(id);
    REQUIRE(type.GetAlignment() == 4);

    std::vector<uint8> bytes = { 1, 'a', 'b', 'c', 'd', 0, 0xCC, 0xCC, 1, 2, 3, 4, 'x', 0, 0, 0, 5 };
    bytes.resize(64, 0xCC);
    // the string ends at 6, the value after it is at 8; the end (17) is padded to 20
    REQUIRE(FieldOffsets(type, bytes) == std::vector<uint64>{ 0, 1, 8, 12, 16, 20 });
    // no padding needed after the string
    REQUIRE(FieldOffsets(type, { 1, 'a', 'b', 0, 1, 2, 3, 4, 0, 0, 5, 0, 0 }) == std::vector<uint64>{ 0, 1, 4, 8, 10, 12 });

    // the cells of an array start at their padded ends
    const auto name = test.settings.AddType("Name", "AsciiZ s;UInt16 v;", StructureAlignment::Natural);
    test.settings.AddArray(0, "names", name, 3);
    REQUIRE(
          FieldOffsets(test.data->dissasmTypeMapped[0], { 0xCC, 'a', 'b', 0, 0xCC, 1, 2, 'a', 0, 3, 4, 0, 0xCC, 5, 6 }, 1) ==
          std::vector<uint64>{ 0, 6, 10, 14 });

    // the end of the file: the strings are empty, the other fields keep their places
    REQUIRE(FieldOffsets(type, { 1, 'a', 'b' }) == std::vector<uint64>{ 0, 1, 4, 8, 8, 12 });
    REQUIRE(FieldOffsets(type, { 1, 'a', 'b' }, 100) == std::vector<uint64>{ 0, 1, 4, 8, 8, 12 });
}

TEST_CASE("StructureAlignmentZones", "[Dissasm]Structures")
{
    StructureTestSettings test;
    const auto id = test.settings.AddType("T", "UInt8 a;UInt32 b;UInt8 c;", StructureAlignment::Natural);
    test.settings.AddVariable(1, "first", id);
    test.settings.AddVariable(28, "last", id); // its last fields are after the end of the file

    const std::vector<uint8> bytes(32, 0xCC);
    StructureTestFile file(bytes);
    DissasmZonesLayoutParams params{};
    params.textSize        = 16;
    params.fileSize        = bytes.size();
    params.showFileContent = true;
    params.obj             = file.Get();
    BuildDissasmParseZones(*test.data, params);

    // text [0, 1), the structure [1, 13) with its padding, text [13, 28), the structure from 28
    REQUIRE(test.data->parseZones.size() == 4);
    const auto& first = static_cast<const DissasmParseStructureZone&>(*test.data->parseZones[1]);
    REQUIRE(first.lines.size() == 4);
    REQUIRE(first.lines[2].offset == 5);
    REQUIRE(first.lines[3].offset == 9);
    const auto& text = static_cast<const CollapsibleAndTextZone&>(*test.data->parseZones[2]);
    REQUIRE(text.data.startingOffset == 13);
    REQUIRE(text.data.size == 15);
    const auto& last = static_cast<const DissasmParseStructureZone&>(*test.data->parseZones[3]);
    REQUIRE(last.lines[2].offset == 32);
    REQUIRE(last.lines[3].offset == 36);
}

TEST_CASE("StructureDefinitionErrors", "[Dissasm]Structures")
{
    StructureTestSettings test;
    std::string error;
    const auto parse = [&](std::string_view definition, StructureAlignment alignment = StructureAlignment::Natural) {
        return test.data->ParseStructureDefinition("T", definition, alignment, error);
    };

    // the blanks do not matter, the type is not registered
    const auto type = parse(" UInt8  a ;\n\n\tUtf16Z s;\r\nUInt16 m [2] [ 0x10 ]; Int32 last_1[4];\n");
    REQUIRE(type.has_value());
    REQUIRE(error.empty());
    REQUIRE(type->name == "T");
    REQUIRE(type->alignment == StructureAlignment::Natural);
    REQUIRE(type->internalTypes[2].internalTypes.size() == 2);
    REQUIRE(test.data->userDesignedTypes.empty());
    // printed and read again
    const std::string definition = FormatStructureDefinition(*type);
    REQUIRE(definition == "UInt8 a;Utf16Z s;UInt16 m[2][16];Int32 last_1[4];");
    const auto again = parse(definition);
    REQUIRE(again.has_value());
    REQUIRE(FormatStructureDefinition(*again) == definition);
    REQUIRE(FormatStructureDefinition(test.Type(test.data->RegisterStructureType(*again))) == definition);
    REQUIRE(FormatStructureDefinition(DissasmStructureType(InternalDissasmType::UInt8, "a")).empty());

    const std::vector<std::pair<std::string_view, std::string_view>> invalid = {
        { "", "the structure has no fields" },
        { " \n", "the structure has no fields" },
        { "UInt8 a;Text b;", "field 2 \"Text b\": unknown type \"Text\"" },
        { "OneArray a;", "field 1 \"OneArray a\": unknown type \"OneArray\"" },
        { "UInt8 a;;", "field 2 \"\": it is empty" },
        { "UInt8;", "field 1 \"UInt8\": the name is missing" },
        { "UInt8 [2];", "field 1 \"UInt8 [2]\": the name is missing" },
        { "UInt8 2a;", "field 1 \"UInt8 2a\": invalid name \"2a\"" },
        { "UInt8 a", "field 1 \"UInt8 a\": the ; after it is missing" },
        { "UInt8 a\nUInt8 b;", "field 1 \"UInt8 a UInt8 b\": unexpected text \"UInt8 b\" (a ; may be missing before it)" },
        { "UInt8 a[2]b;", "field 1 \"UInt8 a[2]b\": unexpected text \"b\" (a ; may be missing before it)" },
        { "UInt8 a[2;", "field 1 \"UInt8 a[2\": a ] is missing" },
        { "UInt8 a[];", "field 1 \"UInt8 a[]\": invalid array size \"\"" },
        { "UInt8 a[-1];", "field 1 \"UInt8 a[-1]\": invalid array size \"-1\"" },
        { "UInt8 a[0x];", "field 1 \"UInt8 a[0x]\": invalid array size \"0x\"" },
        { "UInt8 a[4294967296];", "field 1 \"UInt8 a[4294967296]\": invalid array size \"4294967296\"" },
        { "UInt8 a[2][3][4];", "field 1 \"UInt8 a[2][3][4]\": an array has at most two dimensions" },
    };
    const size_t names = test.data->structureNames.size();
    for (const auto& [text, message] : invalid) {
        REQUIRE(!parse(text).has_value());
        REQUIRE(error == message);
        REQUIRE(test.settings.AddType("T", text, StructureAlignment::Natural) == TypeIDError);
    }
    REQUIRE(!parse(std::string(500, 'x') + " a;").has_value());
    REQUIRE(error.size() < 150);
    REQUIRE(!parse("UInt8 a;", static_cast<StructureAlignment>(3)).has_value());
    REQUIRE(error == "invalid alignment 3: it is a power of two up to 16 or the natural one");
    REQUIRE(test.data->structureNames.size() == names); // nothing is kept
}
