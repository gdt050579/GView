#include "tests_dissasm_fixture.hpp"
#include "jclass/class_listing.hpp"
#include "jclass/opcodes.hpp"

using namespace GView::View::DissasmViewer::JClass;

// class A { int f() { return 7; } }: a complete file, written by hand
static const std::vector<unsigned char> TINY_CLASS = {
    0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34,             // the magic, 52.0
    0x00, 0x08,                                                 // 7 constants
    0x01, 0x00, 0x01, 'A',                                      // 0x0A #1
    0x07, 0x00, 0x01,                                           // 0x0E #2 class A
    0x01, 0x00, 0x03, 'O',  'b',  'j',                          // 0x11 #3
    0x07, 0x00, 0x03,                                           // 0x17 #4 class Obj
    0x01, 0x00, 0x01, 'f',                                      // 0x1A #5
    0x01, 0x00, 0x03, '(',  ')',  'I',                          // 0x1E #6
    0x01, 0x00, 0x04, 'C',  'o',  'd',  'e',                    // 0x24 #7
    0x00, 0x20, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // 0x2B the flags, this, super, no interfaces, no fields
    0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01, // 0x35 one method (0x37), one attribute (0x3F)
    0x00, 0x07, 0x00, 0x00, 0x00, 0x0F, 0x00, 0x01, 0x00, 0x01, // the code: 15 bytes, stack 1, locals 1
    0x00, 0x00, 0x00, 0x03, 0x10, 0x07, 0xAC,                   // 0x49 3 bytes (0x4D): bipush 7, ireturn
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00                          // no exceptions, no attributes, no attributes of the class
};

using Bytes = std::vector<unsigned char>;

// builds a class file piece by piece
struct ClassBuilder {
    Bytes pool, fields, methods;
    uint16 nextConstant = 1, fieldsCount = 0, methodsCount = 0;
    uint16 code = 0, name = 0, descriptor = 0, thisClass = 0;

    static void U1(Bytes& bytes, uint32 value)
    {
        bytes.push_back(static_cast<unsigned char>(value & 0xFFu));
    }
    static void U2(Bytes& bytes, uint32 value)
    {
        U1(bytes, value >> 8);
        U1(bytes, value);
    }
    static void U4(Bytes& bytes, uint32 value)
    {
        U2(bytes, value >> 16);
        U2(bytes, value);
    }
    static void Append(Bytes& bytes, const Bytes& other)
    {
        bytes.insert(bytes.end(), other.begin(), other.end());
    }

    ClassBuilder()
    {
        code       = Utf8("Code");
        name       = Utf8("m");
        descriptor = Utf8("()V");
        thisClass  = Index(7, name);
    }
    uint16 Utf8(std::string_view text)
    {
        U1(pool, 1);
        U2(pool, static_cast<uint32>(text.size()));
        pool.insert(pool.end(), text.begin(), text.end());
        return nextConstant++;
    }
    uint16 Index(uint32 tag, uint32 index)
    {
        U1(pool, tag);
        U2(pool, index);
        return nextConstant++;
    }
    uint16 Pair(uint32 tag, uint32 first, uint32 second)
    {
        U1(pool, tag);
        U2(pool, first);
        U2(pool, second);
        return nextConstant++;
    }
    uint16 Number(uint32 tag, uint32 value)
    {
        U1(pool, tag);
        U4(pool, value);
        return nextConstant++;
    }
    uint16 WideNumber(uint32 tag, uint64 value)
    {
        U1(pool, tag);
        U4(pool, static_cast<uint32>(value >> 32));
        U4(pool, static_cast<uint32>(value));
        nextConstant = static_cast<uint16>(nextConstant + 2);
        return static_cast<uint16>(nextConstant - 2);
    }
    void Method(const Bytes& instructions, const Bytes& afterCode = { 0, 0, 0, 0 })
    {
        U2(methods, 0);
        U2(methods, name);
        U2(methods, descriptor);
        U2(methods, 1);
        U2(methods, code);
        U4(methods, static_cast<uint32>(8 + instructions.size() + afterCode.size()));
        U2(methods, 2);
        U2(methods, 3);
        U4(methods, static_cast<uint32>(instructions.size()));
        Append(methods, instructions);
        Append(methods, afterCode);
        methodsCount++;
    }
    Bytes Build(const Bytes& attributes = { 0, 0 }) const
    {
        Bytes file;
        U4(file, CLASS_FILE_MAGIC);
        U2(file, 0);
        U2(file, 65);
        U2(file, nextConstant);
        Append(file, pool);
        U2(file, 0x21);
        U2(file, thisClass);
        U2(file, 0);
        U2(file, 0);
        U2(file, fieldsCount);
        Append(file, fields);
        U2(file, methodsCount);
        Append(file, methods);
        Append(file, attributes);
        return file;
    }
};

struct ParsedClass {
    ClassFile classFile;
    Listing listing;
    std::vector<std::string> lines;

    explicit ParsedClass(const Bytes& file)
    {
        const bool isComplete = classFile.Parse(BufferView(file.data(), file.size()), file.size());
        REQUIRE(isComplete == classFile.error.empty());
        BuildListing(classFile, file.size(), listing);
        for (uint32 line = 0; line < listing.GetLinesCount(); line++) {
            const std::string text(listing.GetLine(line));
            // the spans are the whole line
            std::string spans;
            for (uint32 i = 0; i < listing.GetSpansCount(line); i++)
                spans += listing.GetSpan(line, i).text;
            REQUIRE(spans == text);
            REQUIRE(text.size() <= Listing::MAX_LINE_LENGTH + 3);
            REQUIRE(std::all_of(text.begin(), text.end(), [](char c) { return c >= 0x20 && c < 0x7F; }));
            lines.push_back(text);
        }
    }
    bool Has(std::string_view part) const
    {
        return std::any_of(lines.begin(), lines.end(), [&](const std::string& line) { return line.find(part) != std::string::npos; });
    }
    // the listing of the instructions of the first method, trimmed
    std::vector<std::string> Code() const
    {
        std::vector<std::string> result;
        auto it = std::find_if(lines.begin(), lines.end(), [](const std::string& line) { return line.find("Code: ") != std::string::npos; });
        if (it == lines.end())
            return result;
        for (++it; it != lines.end() && it->starts_with("            "); ++it)
            result.push_back(it->substr(it->find_first_not_of(' ')));
        return result;
    }
};

TEST_CASE("JClassTinyClass", "[Dissasm][JClass]")
{
    const ParsedClass parsed(TINY_CLASS);
    REQUIRE(parsed.classFile.error.empty());
    REQUIRE(parsed.classFile.endOffset == TINY_CLASS.size());
    const std::vector<std::string> expected = {
        "Class A",
        "    version: 52.0 // Java 8",
        "    flags: 0x0020 super",
        "    this class: #2      // A",
        "    super class: #4      // Obj",
        "    interfaces: 0",
        "",
        "Constant pool: 8",
        "        #1 = Utf8               A",
        "        #2 = Class              #1            // A",
        "        #3 = Utf8               Obj",
        "        #4 = Class              #3            // Obj",
        "        #5 = Utf8               f",
        "        #6 = Utf8               ()I",
        "        #7 = Utf8               Code",
        "",
        "Fields: 0",
        "",
        "Methods: 1",
        "    int f()",
        "        descriptor: ()I",
        "        flags: 0x0000",
        "        Code: stack=1, locals=1, length=3",
        "                0: bipush          7",
        "                2: ireturn",
        "",
        "Attributes: 0",
    };
    REQUIRE(parsed.lines == expected);

    // the line of an offset of the file: the ones that show no byte of their own are never found
    REQUIRE(parsed.listing.FindLine(0) == 0);
    REQUIRE(parsed.listing.FindLine(0x0A) == 8);
    REQUIRE(parsed.listing.FindLine(0x0D) == 8);
    REQUIRE(parsed.listing.FindLine(0x0E) == 9);
    REQUIRE(parsed.listing.FindLine(0x37) == 19);
    REQUIRE(parsed.listing.FindLine(0x4D) == 23);
    REQUIRE(parsed.listing.FindLine(0x4E) == 23);
    REQUIRE(parsed.listing.FindLine(0x4F) == 24);
    REQUIRE(parsed.listing.FindLine(UINT32_MAX) == 24);

    auto withTail = TINY_CLASS;
    withTail.insert(withTail.end(), 5, 0xCC);
    REQUIRE(ParsedClass(withTail).Has("5 bytes after the end of the class (offset 0x56)"));
}

TEST_CASE("JClassConstants", "[Dissasm][JClass]")
{
    ClassBuilder builder;                                                        // #1 Code, #2 m, #3 ()V, #4 Class m
    const auto text      = builder.Utf8("a\"b\n\\\xC3\xA9\xC0\x80\xFF\xC1\x81"); // #5: a quote, a new line, a backslash, U+00E9, U+0000, invalid
    const auto nameType  = builder.Pair(12, 2, 3);                               // #6
    const auto methodRef = builder.Pair(10, 4, nameType);                        // #7
    builder.Number(3, 0xFFFFFFFFu);                                              // #8
    builder.Number(4, 0x3DCCCCCDu);                                              // #9
    builder.WideNumber(5, 0x8000000000000000ull);                                // #10, #11
    builder.WideNumber(6, 0x40091EB851EB851Full);                                // #12, #13
    builder.Index(8, text);                                                      // #14
    builder.Pair(9, 4, nameType);                                                // #15
    builder.Pair(11, 4, nameType);                                               // #16
    ClassBuilder::U1(builder.pool, 15);                                          // #17 MethodHandle
    ClassBuilder::U1(builder.pool, 6);
    ClassBuilder::U2(builder.pool, methodRef);
    builder.nextConstant++;
    builder.Index(16, 3);                         // #18
    builder.Pair(17, 1, nameType);                // #19
    builder.Pair(18, 2, nameType);                // #20
    builder.Index(19, 2);                         // #21
    builder.Index(20, 2);                         // #22
    builder.Number(4, 0x7FC00001u);               // #23
    builder.Number(4, 0xFF800000u);               // #24
    builder.WideNumber(6, 0);                     // #25, #26
    builder.WideNumber(6, 0x7E37E43C8800759Cull); // #27, #28: 1e300
    REQUIRE(builder.nextConstant == 29);

    const ParsedClass parsed(builder.Build());
    REQUIRE(parsed.classFile.error.empty());
    for (const std::string_view line : {
               " #5 = Utf8               a\"b\\n\\\\\\u00e9\\u0000\\xff\\xc1\\x81",
               " #6 = NameAndType        #2:#3         // m:()V",
               " #7 = Methodref          #4.#6         // m.m:()V",
               " #8 = Integer            -1",
               " #9 = Float              0.1f",
               "#10 = Long               -9223372036854775808L",
               "#12 = Double             3.14d",
               "#14 = String             #5            // \"a\\\"b\\n\\\\\\u00e9\\u0000\\xff\\xc1\\x81\"",
               "#15 = Fieldref           #4.#6         // m.m:()V",
               "#16 = InterfaceMethodref #4.#6         // m.m:()V",
               "#17 = MethodHandle       6:#7          // REF_invokeStatic m.m:()V",
               "#18 = MethodType         #3            // ()V",
               "#19 = Dynamic            1:#6          // bootstrap 1 m:()V",
               "#20 = InvokeDynamic      2:#6          // bootstrap 2 m:()V",
               "#21 = Module             #2            // m",
               "#22 = Package            #2            // m",
               "#23 = Float              NaN (0x7fc00001)",
               "#24 = Float              -Infinity",
               "#25 = Double             0.0d",
               "#27 = Double             1e+300d",
         }) {
        INFO(line);
        REQUIRE(parsed.Has(line));
    }
    for (const std::string_view slot : { "#11 =", "#13 =", "#26 =", "#28 =" }) // the second slots
        REQUIRE_FALSE(parsed.Has(slot));
}

TEST_CASE("JClassInvalidConstants", "[Dissasm][JClass]")
{
    SECTION("indexes")
    {
        ClassBuilder builder;
        builder.Index(7, 0xFFFF);           // #5
        builder.Index(8, 4);                // #6: a String of a Class
        builder.Pair(10, 10, 5);            // #7: itself is not a class, #5 is not a name and type
        builder.WideNumber(5, 1);           // #8, #9
        builder.Index(7, 9);                // #10: the second slot
        builder.Index(7, 11);               // #11: itself
        ClassBuilder::U1(builder.pool, 15); // #12: an invalid reference kind, of itself
        ClassBuilder::U1(builder.pool, 10);
        ClassBuilder::U2(builder.pool, 12);
        builder.nextConstant++;
        builder.thisClass = 0x1234;
        builder.name      = 4;
        builder.Method({ 0xB1 });
        const ParsedClass parsed(builder.Build());
        REQUIRE(parsed.classFile.error.empty()); // the structure is complete, only the indexes are wrong
        REQUIRE(parsed.Has("Class <#4660 is not in the constant pool>"));
        REQUIRE(parsed.Has("#5 = Class              #65535        // <#65535 is not in the constant pool>"));
        REQUIRE(parsed.Has("// \"<#4 is Class, not Utf8>\""));
        REQUIRE(parsed.Has("#10 = Class              #9            // <#9 is not in the constant pool>"));
        REQUIRE(parsed.Has("#11 = Class              #11           // <#11 is Class, not Utf8>"));
        REQUIRE(parsed.Has("<invalid reference kind 10> <#12 is MethodHandle, not a field or a method>"));
        REQUIRE(parsed.Has("void <#4 is Class, not Utf8>()"));
    }
    SECTION("tags")
    {
        for (const uint32 tag : { 0u, 2u, 13u, 14u, 21u, 255u }) {
            ClassBuilder builder;
            builder.Index(tag, 1);
            builder.Method({ 0xB1 });
            const ParsedClass parsed(builder.Build());
            REQUIRE(parsed.classFile.error == "unknown tag " + std::to_string(tag) + " of the constant #5 at offset 0x1e");
            REQUIRE(parsed.classFile.constants.size() == 5);
            REQUIRE(parsed.Has("#4 = Class"));
            REQUIRE_FALSE(parsed.Has("Methods"));
            REQUIRE(parsed.lines[1] == "    Error: " + parsed.classFile.error); // told at the start and where the reading stopped
            REQUIRE(parsed.lines.back() == "Error: " + parsed.classFile.error);
        }
    }
    SECTION("a long in the last slot")
    {
        ClassBuilder builder;
        builder.WideNumber(5, 1);
        builder.nextConstant--;
        REQUIRE(ParsedClass(builder.Build()).classFile.error == "the constant #5 needs two slots, it is in the last one");
    }
    SECTION("counts bigger than the file")
    {
        auto file = TINY_CLASS;
        file[8] = file[9] = 0xFF;
        const ParsedClass constants(file);
        REQUIRE_FALSE(constants.classFile.error.empty());
        REQUIRE(constants.lines.size() < 100);

        file    = TINY_CLASS;
        file[8] = 0;
        file[9] = 0;
        REQUIRE(ParsedClass(file).classFile.error == "the constant pool count is 0 (at least 1)");

        for (const size_t offset : { size_t(0x31), size_t(0x33), size_t(0x35), size_t(0x3D), TINY_CLASS.size() - 2 }) {
            file             = TINY_CLASS; // the interfaces, fields, methods, attributes of the method, attributes of the class
            file[offset]     = 0xFF;
            file[offset + 1] = 0xFF;
            const ParsedClass parsed(file);
            REQUIRE(parsed.classFile.error.starts_with("the file ends inside the "));
            REQUIRE(parsed.lines.size() < 100);
        }
    }
    SECTION("not a class")
    {
        REQUIRE(ParsedClass(Bytes{ 'M', 'Z', 0, 0, 0, 0, 0, 0, 0, 0 }).Has("Error: not a class file: the magic is not CAFEBABE"));
        REQUIRE(ParsedClass(Bytes{}).Has("Error: the file ends inside the magic"));
    }
}

TEST_CASE("JClassInstructions", "[Dissasm][JClass]")
{
    ClassBuilder builder;
    const auto nameType = builder.Pair(12, 2, 3);        // #5
    const auto field    = builder.Pair(9, 4, nameType);  // #6
    const auto method   = builder.Pair(10, 4, nameType); // #7
    const auto interfac = builder.Pair(11, 4, nameType); // #8
    const auto dynamic  = builder.Pair(18, 0, nameType); // #9
    const auto number   = builder.Number(3, 100000);     // #10
    const auto big      = builder.WideNumber(5, 5);      // #11
    const auto low      = [](uint16 value) { return static_cast<unsigned char>(value); };

    SECTION("operands")
    {
        builder.Method({ 0x10, 0x80,                       // 0 bipush -128
                         0x11, 0x80,        0x00,          // 2 sipush -32768
                         0x12, low(number),                // 5 ldc
                         0x13, 0,           low(number),   // 7 ldc_w
                         0x14, 0,           low(big),      // 10 ldc2_w
                         0x15, 200,                        // 13 iload 200
                         0x84, 3,           0xFF,          // 15 iinc 3, -1
                         0xB2, 0,           low(field),    // 18 getstatic
                         0xB6, 0,           low(method),   // 21 invokevirtual
                         0xB8, 0,           low(interfac), // 24 invokestatic of an interface
                         0xB9, 0,           low(interfac),
                         2,    0, // 27 invokeinterface
                         0xBA, 0,           low(dynamic),
                         0,    0,  // 32 invokedynamic
                         0xBC, 10, // 37 newarray int
                         0xBC, 3,  // 39 newarray, an invalid type
                         0xC5, 0,           4,
                         2,    // 41 multianewarray
                         0xC2, // 45 monitorenter
                         0xC4, 0x15,        0x01,
                         0x2C, // 46 wide iload 300
                         0xC4, 0x84,        0x01,
                         0x2C, 0xFC,        0x18, // 50 wide iinc 300, -1000
                         0xA7, 0xFF,        0xC8, // 56 goto 0
                         0x99, 0x7F,        0xFF, // 59 ifeq, out of the code
                         0xC8, 0x80,        0x00,
                         0x00, 0x00,                    // 62 goto_w, out of the code
                         0xA8, 0x00,        0x03,       // 67 jsr 70
                         0xA9, 1,                       // 70 ret 1
                         0xB6, 0,           low(field), // 72 a field instead of a method
                         0xBB, 0xFF,        0xFF,       // 75 new, an invalid index
                         0xB1 });                       // 78 return
        const std::vector<std::string> expected = {
            "0: bipush          -128",
            "2: sipush          -32768",
            "5: ldc             #10     // 100000",
            "7: ldc_w           #10     // 100000",
            "10: ldc2_w          #11     // 5L",
            "13: iload           200",
            "15: iinc            3, -1",
            "18: getstatic       #6      // m.m:()V",
            "21: invokevirtual   #7      // m.m:()V",
            "24: invokestatic    #8      // m.m:()V",
            "27: invokeinterface #8, 2   // m.m:()V",
            "32: invokedynamic   #9      // bootstrap 0 m:()V",
            "37: newarray        int",
            "39: newarray        invalid type 3",
            "41: multianewarray  #4, 2   // m",
            "45: monitorenter",
            "46: wide            iload 300",
            "50: wide            iinc 300, -1000",
            "56: goto            0",
            "59: ifeq            32826 (outside of the code)",
            "62: goto_w          -2147483586 (outside of the code)",
            "67: jsr             70",
            "70: ret             1",
            "72: invokevirtual   #6      // <#6 is Fieldref, not Methodref>",
            "75: new             #65535  // <#65535 is not in the constant pool>",
            "78: return",
        };
        REQUIRE(ParsedClass(builder.Build()).Code() == expected);
    }
    SECTION("switches at every alignment")
    {
        for (uint32 nops = 0; nops < 4; nops++) {
            INFO(nops);
            const uint32 padding = (4 - ((nops + 1) & 3)) & 3;
            Bytes table(nops, 0), lookup(nops, 0);
            ClassBuilder::U1(table, 0xAA);
            table.insert(table.end(), padding, 0);
            for (const uint32 value : { 1u, 0xFFFFFFFFu, 1u, 2u, 3u, 1000u })
                ClassBuilder::U4(table, value);
            ClassBuilder::U1(table, 0xB1);
            ClassBuilder::U1(lookup, 0xAB);
            lookup.insert(lookup.end(), padding, 0);
            for (const uint32 value : { 1u, 2u, 0x80000000u, 0u, 70000u, 3u })
                ClassBuilder::U4(lookup, value);
            ClassBuilder::U1(lookup, 0xB1);

            const std::string start = std::to_string(nops);
            auto tableBuilder       = builder;
            tableBuilder.Method(table);
            auto lines = ParsedClass(tableBuilder.Build()).Code();
            REQUIRE(lines.size() == nops + 6);
            REQUIRE(lines[nops] == start + ": tableswitch     -1 .. 1");
            REQUIRE(lines[nops + 1] == "-1: " + std::to_string(nops + 2));
            REQUIRE(lines[nops + 2] == "0: " + std::to_string(nops + 3));
            REQUIRE(lines[nops + 3] == "1: " + std::to_string(nops + 1000) + " (outside of the code)");
            REQUIRE(lines[nops + 4] == "default: " + std::to_string(nops + 1));
            REQUIRE(lines[nops + 5] == std::to_string(table.size() - 1) + ": return");

            auto lookupBuilder = builder;
            lookupBuilder.Method(lookup);
            lines = ParsedClass(lookupBuilder.Build()).Code();
            REQUIRE(lines.size() == nops + 5);
            REQUIRE(lines[nops] == start + ": lookupswitch    2 cases");
            REQUIRE(lines[nops + 1] == "-2147483648: " + start);
            REQUIRE(lines[nops + 2] == "70000: " + std::to_string(nops + 3));
            REQUIRE(lines[nops + 3] == "default: " + std::to_string(nops + 1));
            REQUIRE(lines[nops + 4] == std::to_string(lookup.size() - 1) + ": return");
        }
    }
    SECTION("invalid instructions stop the method, not the class")
    {
        const auto lastLine = [&](const Bytes& code) {
            auto invalid = builder;
            invalid.Method(code);
            invalid.Method({ 0xB1 });
            const ParsedClass parsed(invalid.Build());
            REQUIRE(parsed.classFile.error.empty());
            REQUIRE(parsed.Has("    0: return")); // the next method
            REQUIRE_FALSE(parsed.Code().empty());
            return parsed.Code().back();
        };
        REQUIRE(lastLine({ 0, 0xCA, 0 }) == "1: invalid opcode 0xca, the rest of the code is not decoded");
        REQUIRE(lastLine({ 0xFF, 0 }) == "0: invalid opcode 0xff, the rest of the code is not decoded");
        REQUIRE(lastLine({ 0xC4, 0x00, 0 }).ends_with("invalid opcode 0x00 after wide, the rest of the code is not decoded"));
        REQUIRE(lastLine({ 0xC4, 0xC4, 0 }).find("after wide") != std::string::npos);
        for (const auto& code : { Bytes{ 0x10 },
                                  Bytes{ 0x11, 0 },
                                  Bytes{ 0xB6, 0 },
                                  Bytes{ 0xB9, 0, 8, 1 },
                                  Bytes{ 0xBA, 0, 9, 0 },
                                  Bytes{ 0xC4 },
                                  Bytes{ 0xC4, 0x84, 0, 1, 0 },
                                  Bytes{ 0xC8, 0, 0, 0 },
                                  Bytes{ 0xAA },
                                  Bytes{ 0xAB, 0, 0, 0, 0, 0, 0, 1 } })
            REQUIRE(lastLine(code).ends_with("the code ends inside the instruction"));

        const auto switchOf = [](uint32 opcode, std::initializer_list<uint32> values) {
            Bytes code;
            ClassBuilder::U4(code, opcode << 24);
            for (const uint32 value : values)
                ClassBuilder::U4(code, value);
            return code;
        };
        REQUIRE(lastLine(switchOf(0xAA, { 0, 5, 4 })).find("invalid range 5 .. 4") != std::string::npos);
        REQUIRE(lastLine(switchOf(0xAA, { 0, 0x80000000u, 0x7FFFFFFFu, 0 })).ends_with("the code ends inside the instruction"));
        REQUIRE(lastLine(switchOf(0xAB, { 0, 0xFFFFFFFFu, 0 })).find("invalid count -1") != std::string::npos);
        REQUIRE(lastLine(switchOf(0xAB, { 0, 0x20000001u, 0, 0 })).ends_with("the code ends inside the instruction"));
    }
    SECTION("exception table")
    {
        builder.Method({ 0, 0, 0xB1 }, { 0, 2, 0, 0, 0, 2, 0, 2, 0, 0, 0, 2, 0, 1, 0, 9, 0, 4, 0, 0 });
        const ParsedClass parsed(builder.Build());
        REQUIRE(parsed.Has("Exception table: 2"));
        REQUIRE(parsed.Has("            [0, 2) -> 2 // any"));
        REQUIRE(parsed.Has("            [2, 1) -> 9 #4      // m (outside of the code)"));
    }
    SECTION("every opcode")
    {
        for (uint32 opcode = 0; opcode < 256; opcode++) {
            INFO(opcode);
            const bool isValid = opcode < OPCODES_COUNT;
            REQUIRE(GetOpcodeName(static_cast<uint8>(opcode)).empty() == !isValid);
            REQUIRE((GetOperandKind(static_cast<uint8>(opcode)) == OperandKind::Invalid) == !isValid);
            auto one = builder;
            one.Method({ static_cast<unsigned char>(opcode), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 });
            REQUIRE_FALSE(ParsedClass(one.Build()).Code().empty());
        }
    }
}

TEST_CASE("JClassAttributes", "[Dissasm][JClass]")
{
    ClassBuilder builder;
    const auto constantValue = builder.Utf8("ConstantValue");             // #5
    const auto exceptions    = builder.Utf8("Exceptions");                // #6
    const auto sourceFile    = builder.Utf8("SourceFile");                // #7
    const auto unknown       = builder.Utf8("Unknown");                   // #8
    const auto bootstrap     = builder.Utf8("BootstrapMethods");          // #9
    const auto number        = builder.Number(3, 42);                     // #10
    const auto type          = builder.Utf8("[[La/B;");                   // #11
    const auto descriptor    = builder.Utf8("(I[JLjava/lang/String;)[Z"); // #12
    const auto put           = [](Bytes& bytes, std::initializer_list<uint32> values) {
        for (const uint32 value : values)
            ClassBuilder::U2(bytes, value);
    };
    put(builder.fields, { 0x101A, 2, type, 2, constantValue, 0, 2, number, unknown, 0, 1 });
    ClassBuilder::U1(builder.fields, 0xEE);
    builder.fieldsCount = 1;
    put(builder.methods, { 0x0481, 2, descriptor, 1, exceptions, 0, 4, 1, 4 }); // a method without code
    builder.methodsCount = 1;
    Bytes attributes;
    put(attributes, { 3, sourceFile, 0, 2, 2, bootstrap, 0, 8, 1, number, 1, 4, 0xFFFF, 0, 0 });
    const ParsedClass parsed(builder.Build(attributes));
    REQUIRE(parsed.classFile.error.empty());
    for (const std::string_view line : { "    private static final a.B[][] m",
                                         "        flags: 0x101a private static final synthetic",
                                         "        ConstantValue: #10     // 42",
                                         "        Unknown: 1 bytes",
                                         "    public abstract boolean[] m(int, long[], java.lang.String)",
                                         "        flags: 0x0481 public abstract varargs",
                                         "        Exceptions: 1",
                                         "            #4      // m",
                                         "    SourceFile: #2      // m",
                                         "    BootstrapMethods: 1",
                                         "        0: #10     // <#10 is Integer, not MethodHandle>",
                                         "            #4      // m",
                                         "    <#65535 is not in the constant pool>: 0 bytes" }) {
        INFO(line);
        REQUIRE(std::find(parsed.lines.begin(), parsed.lines.end(), line) != parsed.lines.end());
    }

    // the descriptors that are not valid are shown as they are
    for (const auto& text : std::vector<std::string>{ "",
                                                      "(",
                                                      "()",
                                                      "()VV",
                                                      "(V)V",
                                                      "(I",
                                                      "()[V",
                                                      "(L;)V",
                                                      "(La)V",
                                                      "V",
                                                      "()[",
                                                      "(Q)V",
                                                      std::string(60000, '['),
                                                      "()" + std::string(256, '[') + "I" }) {
        ClassBuilder other;
        other.descriptor = other.Utf8(text);
        other.Method({ 0xB1 });
        const ParsedClass shown(other.Build());
        REQUIRE(shown.classFile.error.empty());
        REQUIRE(std::find(shown.lines.begin(), shown.lines.end(), "    m") != shown.lines.end());
    }
}

TEST_CASE("JClassTruncated", "[Dissasm][JClass]")
{
    ClassBuilder builder;
    const auto nameType = builder.Pair(12, 2, 3);
    builder.WideNumber(6, 1);
    builder.Pair(10, 4, nameType);
    const Bytes table = { 0xAA, 0, 0, 0, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 24, 0, 0, 0, 24, 0xB1 };
    builder.Method(table, { 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0xEE });
    builder.Method({ 0xC4, 0x15, 1, 0, 0xB1 });

    for (const auto& file : { TINY_CLASS, builder.Build() }) {
        REQUIRE(ParsedClass(file).classFile.error.empty());
        size_t previousConstants = 0;
        for (size_t size = 0; size < file.size(); size++) {
            INFO(size);
            const Bytes prefix(file.begin(), file.begin() + static_cast<std::ptrdiff_t>(size)); // its own allocation: a read past it is found
            const ParsedClass parsed(prefix);
            REQUIRE(parsed.classFile.error.starts_with("the file ends inside the "));
            REQUIRE(parsed.classFile.endOffset <= size);
            REQUIRE(parsed.lines.size() < 100);
            REQUIRE(parsed.lines.back() == "Error: " + parsed.classFile.error);
            REQUIRE(parsed.classFile.constants.size() >= previousConstants);
            previousConstants = parsed.classFile.constants.size();
        }
        // every byte changed: no crash, a bounded listing
        for (size_t offset = 4; offset < file.size(); offset++)
            for (const unsigned char value : { 0x00, 0x01, 0x7F, 0x80, 0xFF }) {
                auto changed    = file;
                changed[offset] = value;
                REQUIRE(ParsedClass(changed).lines.size() < 1000);
            }
    }

    // the code that is in the file is listed
    const Bytes prefix(TINY_CLASS.begin(), TINY_CLASS.begin() + 0x4F);
    const ParsedClass parsed(prefix);
    REQUIRE(parsed.Code() == std::vector<std::string>{ "0: bipush          7", "Error: only 2 of the 3 bytes of the code are in the attribute" });
}

TEST_CASE("JClassLimits", "[Dissasm][JClass]")
{
    SECTION("long names")
    {
        ClassBuilder builder;
        builder.name = builder.Utf8(std::string(65535, '\x01'));
        builder.Method({ 0xB1 });
        const ParsedClass parsed(builder.Build()); // checks the length of the lines
        REQUIRE(parsed.Has("\\u0001..."));
    }
    SECTION("too many lines")
    {
        ClassBuilder builder;
        const Bytes code(65535, 0);
        for (uint32 i = 0; i < 9; i++)
            builder.Method(code);
        const auto file = builder.Build();
        ClassFile classFile;
        REQUIRE(classFile.Parse(BufferView(file.data(), file.size()), file.size()));
        Listing listing;
        BuildListing(classFile, file.size(), listing);
        REQUIRE(listing.IsFull());
        REQUIRE(listing.GetLinesCount() == Listing::MAX_LINES);
        REQUIRE(listing.GetLine(Listing::MAX_LINES - 1) == "The listing is too big, the rest of the class is not shown");
        REQUIRE(listing.GetLine(Listing::MAX_LINES).empty());
    }
    SECTION("only the start of a big file is read")
    {
        auto file = TINY_CLASS;
        file.resize(MAX_CLASS_FILE_SIZE + 1000u, 0);
        auto memoryFile = std::make_unique<AppCUI::OS::MemoryFile>();
        REQUIRE(memoryFile->Create(file.data(), file.size()));
        GView::Utils::DataCache cache;
        REQUIRE(cache.Init(std::move(memoryFile), 0x10000));
        uint64 available = 0;
        REQUIRE(ReadClassData(cache, 0, UINT64_MAX, available).GetLength() == MAX_CLASS_FILE_SIZE);
        REQUIRE(available == file.size());
        REQUIRE(ReadClassData(cache, 10, 20, available).GetLength() == 20);
        REQUIRE(ReadClassData(cache, file.size() - 5, 20, available).GetLength() == 5);
        REQUIRE(ReadClassData(cache, file.size(), 20, available).GetLength() == 0);
        REQUIRE(ReadClassData(cache, UINT64_MAX, 20, available).GetLength() == 0);
        REQUIRE(available == 0);

        // a zone bigger than what is read: the error tells the limit
        ClassFile classFile;
        REQUIRE_FALSE(classFile.Parse(BufferView(TINY_CLASS.data(), 20), 1000));
        REQUIRE(classFile.error == "the part of the file that is read (16 MB) ends inside the constant #3");
    }
}

TEST_CASE("JClassView", "[Dissasm][JClass]")
{
    // the class is not at the start of the file, native code follows it
    Bytes file(16, 0x90);
    file.insert(file.end(), TINY_CLASS.begin(), TINY_CLASS.end());
    DissasmTestView test(file, { { 16, TINY_CLASS.size() } }, u"loc", DisassemblyLanguage::JavaByteCode);
    const auto zoneIndex = [&]() {
        const auto& zones = DissasmTestInstance::GetParseZones(*test.view);
        for (size_t i = 0; i < zones.size(); i++)
            if (zones[i]->zoneType == DissasmParseZoneType::DissasmCodeParseZone)
                return i;
        FAIL("no zone");
        return size_t(0);
    }();
    auto& zone       = test.Zone(zoneIndex);
    auto& cursor     = DissasmTestInstance::GetCursor(*test.view);
    const auto lines = ParsedClass(TINY_CLASS).lines;
    test.ShowLine(zone.startLineIndex);
    test.Paint();
    REQUIRE(test.HasButton(0, false));
    REQUIRE(zone.javaListing);
    REQUIRE(zone.extendedSize == lines.size());
    REQUIRE(zone.endingLineIndex == zone.startLineIndex + 1 + lines.size());
    REQUIRE(DissasmTestInstance::GetLastLine(*test.view) + 1 == zone.endingLineIndex);
    for (uint32 row = 0; row < lines.size(); row++) {
        INFO(row);
        REQUIRE(test.GetRowText(row + 1).find(lines[row]) != std::string::npos);
    }

    // drawn again: the same lines, not built again
    const auto* listing = zone.javaListing.get();
    test.Paint();
    REQUIRE(zone.javaListing.get() == listing);

    // the cursor and the scrolling
    DissasmTestInstance::Navigate(*test.view, COMMAND_NAV_DOWN);
    DissasmTestInstance::Navigate(*test.view, COMMAND_NAV_DOWN);
    REQUIRE(cursor.startViewLine + cursor.lineInView == zone.startLineIndex + 2);
    DissasmTestInstance::Navigate(*test.view, COMMAND_NAV_DOWN, true);
    test.Paint();
    REQUIRE(DissasmTestInstance::GetSelectedText(*test.view) == lines[1] + "\n" + lines[2] + "\n"); // the text of the lines, no margin
    DissasmTestInstance::Navigate(*test.view, COMMAND_NAV_PAGE_DOWN);
    test.Paint();
    REQUIRE(cursor.startViewLine + cursor.lineInView == DissasmTestInstance::GetLastLine(*test.view));

    // a jump of another view to a byte of the file
    REQUIRE(test.view->GoTo(16 + 0x4D));
    test.Paint();
    REQUIRE(cursor.startViewLine + cursor.lineInView == zone.startLineIndex + 1 + 23);
    REQUIRE(test.GetRowText(cursor.lineInView).find("bipush") != std::string::npos);

    // collapsed and expanded
    test.ShowLine(zone.startLineIndex);
    test.Paint();
    test.Click(0);
    test.Paint();
    REQUIRE(zone.isCollapsed);
    REQUIRE(test.HasButton(0, true));
    REQUIRE(zone.endingLineIndex == zone.startLineIndex + 1);
    test.Click(0);
    test.Paint();
    REQUIRE_FALSE(zone.isCollapsed);
    REQUIRE(zone.endingLineIndex == zone.startLineIndex + 1 + lines.size());
    REQUIRE(test.GetRowText(1).find("Class A") != std::string::npos);
    REQUIRE(zone.javaListing.get() == listing);
}
