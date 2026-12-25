#include "class_listing.hpp"
#include "opcodes.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace GView::View::DissasmViewer::JClass
{
std::string_view Listing::GetLine(uint32 line) const
{
    if (line >= lines.size())
        return {};
    const size_t start = lines[line].textStart;
    const size_t end   = line + 1u < lines.size() ? lines[line + 1u].textStart : text.size();
    return std::string_view(text).substr(start, end - start);
}

uint32 Listing::GetSpansCount(uint32 line) const
{
    if (line >= lines.size())
        return 0;
    const size_t end = line + 1u < lines.size() ? lines[line + 1u].spansStart : spans.size();
    return static_cast<uint32>(end - lines[line].spansStart);
}

Listing::Span Listing::GetSpan(uint32 line, uint32 index) const
{
    if (index >= GetSpansCount(line))
        return { {}, TextRole::Normal };
    const size_t span  = static_cast<size_t>(lines[line].spansStart) + index;
    const uint32 start = index == 0 ? lines[line].textStart : spans[span - 1u].textEnd;
    return { std::string_view(text).substr(start, spans[span].textEnd - start), spans[span].role };
}

uint32 Listing::FindLine(uint32 offset) const
{
    const auto next = std::upper_bound(lines.begin(), lines.end(), offset, [](uint32 value, const Line& line) { return value < line.offset; });
    if (next == lines.begin())
        return 0;
    // the first of the lines of the same bytes: the ones that show nothing of their own come after it
    const uint32 found = std::prev(next)->offset;
    const auto first   = std::lower_bound(lines.begin(), next, found, [](const Line& line, uint32 value) { return line.offset < value; });
    return static_cast<uint32>(first - lines.begin());
}

bool Listing::AddLine(std::optional<uint32> offset)
{
    if (full)
        return false;
    const uint32 previous = lines.empty() ? 0u : lines.back().offset;
    const bool isLast     = lines.size() + 1u >= MAX_LINES || text.size() >= MAX_TEXT_SIZE;
    // the offsets never decrease: FindLine searches them
    lines.push_back({ static_cast<uint32>(text.size()), static_cast<uint32>(spans.size()), std::max(offset.value_or(previous), previous) });
    lineCut = false;
    if (isLast) {
        Add(TextRole::Error, "The listing is too big, the rest of the class is not shown");
        full = true;
    }
    return !isLast;
}

void Listing::Add(TextRole role, std::string_view value)
{
    if (full || lineCut || lines.empty() || value.empty())
        return;
    const size_t room = MAX_LINE_LENGTH - (text.size() - lines.back().textStart);
    if (value.size() > room) {
        text.append(value.substr(0, room)).append("...");
        lineCut = true;
    } else
        text.append(value);
    const uint32 end = static_cast<uint32>(text.size());
    if (spans.size() > lines.back().spansStart && spans.back().role == role)
        spans.back().textEnd = end;
    else
        spans.push_back({ end, role });
}

template <typename... Args>
static std::string Format(const char* format, Args... args)
{
    char buffer[128];
    const int length = snprintf(buffer, sizeof(buffer), format, args...);
    return std::string(buffer, length > 0 ? std::min<size_t>(static_cast<size_t>(length), sizeof(buffer) - 1u) : 0u);
}

void AppendEscaped(std::string& output, std::string_view utf8, bool isString)
{
    const size_t start = output.size();
    const auto byteAt  = [&](size_t index) { return static_cast<uint32>(static_cast<uint8>(utf8[index])); };
    const auto isNext  = [&](size_t index) { return index < utf8.size() && (byteAt(index) & 0xC0u) == 0x80u; };

    for (size_t i = 0; i < utf8.size();) {
        if (output.size() - start >= MAX_NAME_LENGTH) {
            output += "...";
            return;
        }
        const uint32 byte = byteAt(i);
        uint32 unit       = byte;
        size_t size       = 1;
        bool isValid      = byte != 0 && byte < 0x80u;
        if ((byte & 0xE0u) == 0xC0u && isNext(i + 1)) {
            unit    = ((byte & 0x1Fu) << 6) | (byteAt(i + 1) & 0x3Fu);
            size    = 2;
            isValid = unit >= 0x80u || unit == 0; // 0 is always 2 bytes, the other ones are overlong
        } else if ((byte & 0xF0u) == 0xE0u && isNext(i + 1) && isNext(i + 2)) {
            unit    = ((byte & 0x0Fu) << 12) | ((byteAt(i + 1) & 0x3Fu) << 6) | (byteAt(i + 2) & 0x3Fu);
            size    = 3;
            isValid = unit >= 0x800u;
        }
        if (!isValid) {
            output += Format("\\x%02x", byte);
            i++;
            continue;
        }
        i += size;
        if (unit == '\n')
            output += "\\n";
        else if (unit == '\r')
            output += "\\r";
        else if (unit == '\t')
            output += "\\t";
        else if (unit == '\\')
            output += "\\\\";
        else if (unit == '"' && isString)
            output += "\\\"";
        else if (unit >= 0x20u && unit < 0x7Fu)
            output += static_cast<char>(unit);
        else
            output += Format("\\u%04x", unit);
    }
}

// the shortest text that is read back as the same value
template <typename T>
static std::string FormatFloating(T value, uint64 bits)
{
    constexpr bool isFloat = sizeof(T) == sizeof(uint32);
    if (std::isnan(value))
        return Format(isFloat ? "NaN (0x%08llx)" : "NaN (0x%016llx)", static_cast<unsigned long long>(bits));
    if (std::isinf(value))
        return value < 0 ? "-Infinity" : "Infinity";
    std::string text;
    for (int precision = 1; precision <= std::numeric_limits<T>::max_digits10; precision++) {
        text = Format("%.*g", precision, static_cast<double>(value));
        if constexpr (isFloat) {
            if (std::strtof(text.c_str(), nullptr) == value)
                break;
        } else {
            if (std::strtod(text.c_str(), nullptr) == value)
                break;
        }
    }
    std::replace(text.begin(), text.end(), ',', '.'); // the locale
    if (text.find_first_of(".e") == std::string::npos)
        text += ".0";
    return text + (isFloat ? 'f' : 'd');
}

struct FlagName {
    uint16 flag;
    std::string_view name;
};
constexpr FlagName CLASS_FLAGS[]  = { { 0x0001, "public" },    { 0x0010, "final" },      { 0x0020, "super" }, { 0x0200, "interface" }, { 0x0400, "abstract" },
                                      { 0x1000, "synthetic" }, { 0x2000, "annotation" }, { 0x4000, "enum" },  { 0x8000, "module" } };
constexpr FlagName FIELD_FLAGS[]  = { { 0x0001, "public" },   { 0x0002, "private" },   { 0x0004, "protected" }, { 0x0008, "static" }, { 0x0010, "final" },
                                      { 0x0040, "volatile" }, { 0x0080, "transient" }, { 0x1000, "synthetic" }, { 0x4000, "enum" } };
constexpr FlagName METHOD_FLAGS[] = { { 0x0001, "public" },   { 0x0002, "private" },  { 0x0004, "protected" },    { 0x0008, "static" },
                                      { 0x0010, "final" },    { 0x0400, "abstract" }, { 0x0020, "synchronized" }, { 0x0100, "native" },
                                      { 0x0800, "strictfp" }, { 0x0040, "bridge" },   { 0x0080, "varargs" },      { 0x1000, "synthetic" } };

template <size_t N>
static std::string FormatFlags(const FlagName (&names)[N], uint16 flags)
{
    std::string text;
    for (const auto& name : names)
        if ((flags & name.flag) != 0)
            text.append(name.name).append(" ");
    return text;
}

// the kinds of constants an operand can have
constexpr uint32 Kinds(std::initializer_list<ConstantKind> kinds)
{
    uint32 mask = 0;
    for (const auto kind : kinds)
        mask |= 1u << static_cast<uint32>(kind);
    return mask;
}
constexpr uint32 CLASS_KIND      = Kinds({ ConstantKind::Class });
constexpr uint32 FIELD_KIND      = Kinds({ ConstantKind::FieldRef });
constexpr uint32 METHOD_KIND     = Kinds({ ConstantKind::MethodRef });
constexpr uint32 INTERFACE_KIND  = Kinds({ ConstantKind::InterfaceMethodRef });
constexpr uint32 WIDE_LOADABLES  = Kinds({ ConstantKind::Long, ConstantKind::Double, ConstantKind::Dynamic });
constexpr uint32 SMALL_LOADABLES = Kinds({ ConstantKind::Integer,
                                           ConstantKind::Float,
                                           ConstantKind::Class,
                                           ConstantKind::String,
                                           ConstantKind::MethodHandle,
                                           ConstantKind::MethodType,
                                           ConstantKind::Dynamic });
constexpr uint32 NUMBER_KINDS    = Kinds({ ConstantKind::Integer, ConstantKind::Float, ConstantKind::Long, ConstantKind::Double });
constexpr uint32 ALL_KINDS       = 0xFFFFFFFFu;

// the text of the constants: every step goes to a constant of another kind (method handle -> method -> class -> name), there is no recursion
class ConstantFormatter
{
    const ClassFile& classFile;
    mutable bool invalid = false; // an index of the last text is not valid

    const Constant* Find(std::string& output, uint16 index, uint32 kinds, std::string_view expected) const
    {
        const auto constant = classFile.GetConstant(index);
        if (constant == nullptr) {
            invalid = true;
            output += Format("<#%u is not in the constant pool>", static_cast<uint32>(index));
            return nullptr;
        }
        if ((kinds & (1u << static_cast<uint32>(constant->kind))) == 0) {
            invalid         = true;
            const auto kind = GetConstantKindName(constant->kind);
            output += Format("<#%u is ", static_cast<uint32>(index));
            output.append(kind).append(", not ").append(expected).append(">");
            return nullptr;
        }
        return constant;
    }

  public:
    explicit ConstantFormatter(const ClassFile& classFile) : classFile(classFile)
    {
    }

    // the color of the text appended since the last call
    TextRole TakeRole(TextRole validRole) const
    {
        const auto role = invalid ? TextRole::Error : validRole;
        invalid         = false;
        return role;
    }

    void AppendName(std::string& output, uint16 index, bool isString = false) const
    {
        const auto constant = Find(output, index, Kinds({ ConstantKind::Utf8 }), "Utf8");
        if (constant != nullptr)
            AppendEscaped(output, constant->utf8, isString);
    }
    void AppendClass(std::string& output, uint16 index) const
    {
        const auto constant = Find(output, index, Kinds({ ConstantKind::Class, ConstantKind::Module, ConstantKind::Package }), "Class");
        if (constant != nullptr)
            AppendName(output, constant->first);
    }
    void AppendNameAndType(std::string& output, uint16 index) const
    {
        const auto constant = Find(output, index, Kinds({ ConstantKind::NameAndType }), "NameAndType");
        if (constant == nullptr)
            return;
        AppendName(output, constant->first);
        output += ':';
        AppendName(output, constant->second);
    }
    void AppendReference(std::string& output, uint16 index) const
    {
        const auto constant = Find(output, index, FIELD_KIND | METHOD_KIND | INTERFACE_KIND, "a field or a method");
        if (constant == nullptr)
            return;
        AppendClass(output, constant->first);
        output += '.';
        AppendNameAndType(output, constant->second);
    }
    void AppendValue(std::string& output, uint16 index, uint32 kinds = ALL_KINDS, std::string_view expected = {}) const
    {
        const auto constant = Find(output, index, kinds, expected);
        if (constant == nullptr)
            return;
        switch (constant->kind) {
        case ConstantKind::Unusable:
            break;
        case ConstantKind::Utf8:
            AppendEscaped(output, constant->utf8);
            break;
        case ConstantKind::Integer:
            output += Format("%d", static_cast<int32>(static_cast<uint32>(constant->bits)));
            break;
        case ConstantKind::Float:
            output += FormatFloating(std::bit_cast<float>(static_cast<uint32>(constant->bits)), constant->bits);
            break;
        case ConstantKind::Long:
            output += Format("%lldL", static_cast<long long>(constant->bits));
            break;
        case ConstantKind::Double:
            output += FormatFloating(std::bit_cast<double>(constant->bits), constant->bits);
            break;
        case ConstantKind::Class:
        case ConstantKind::Module:
        case ConstantKind::Package:
        case ConstantKind::MethodType:
            AppendName(output, constant->first);
            break;
        case ConstantKind::String:
            output += '"';
            AppendName(output, constant->first, true);
            output += '"';
            break;
        case ConstantKind::FieldRef:
        case ConstantKind::MethodRef:
        case ConstantKind::InterfaceMethodRef:
            AppendReference(output, index);
            break;
        case ConstantKind::NameAndType:
            AppendNameAndType(output, index);
            break;
        case ConstantKind::MethodHandle: {
            constexpr std::string_view NAMES[] = { "getField",     "getStatic",     "putField",         "putStatic",      "invokeVirtual",
                                                   "invokeStatic", "invokeSpecial", "newInvokeSpecial", "invokeInterface" };
            if (constant->reference >= 1 && constant->reference <= std::size(NAMES))
                output.append("REF_").append(NAMES[constant->reference - 1u]);
            else
                output += Format("<invalid reference kind %u>", static_cast<uint32>(constant->reference));
            output += ' ';
            AppendReference(output, constant->first);
            break;
        }
        case ConstantKind::Dynamic:
        case ConstantKind::InvokeDynamic:
            output += Format("bootstrap %u ", static_cast<uint32>(constant->first));
            AppendNameAndType(output, constant->second);
            break;
        }
    }
};

std::string GetClassName(const ClassFile& classFile, uint16 index)
{
    std::string name;
    ConstantFormatter(classFile).AppendClass(name, index);
    return name;
}

// a type of a descriptor as it is written in Java; `rest` starts after it. False: it is not valid
static bool AppendType(std::string& output, std::string_view& rest, bool isReturn)
{
    size_t dimensions = 0;
    while (dimensions < rest.size() && rest[dimensions] == '[')
        dimensions++;
    if (dimensions > 255 || dimensions >= rest.size())
        return false;
    const char type = rest[dimensions];
    rest.remove_prefix(dimensions + 1u);
    switch (type) {
    case 'B':
        output += "byte";
        break;
    case 'C':
        output += "char";
        break;
    case 'D':
        output += "double";
        break;
    case 'F':
        output += "float";
        break;
    case 'I':
        output += "int";
        break;
    case 'J':
        output += "long";
        break;
    case 'S':
        output += "short";
        break;
    case 'Z':
        output += "boolean";
        break;
    case 'V':
        if (!isReturn || dimensions > 0)
            return false;
        output += "void";
        break;
    case 'L': {
        const size_t end = rest.find(';');
        if (end == std::string_view::npos || end == 0)
            return false;
        std::string name(rest.substr(0, end));
        std::replace(name.begin(), name.end(), '/', '.');
        AppendEscaped(output, name);
        rest.remove_prefix(end + 1u);
        break;
    }
    default:
        return false;
    }
    for (size_t i = 0; i < dimensions; i++)
        output += "[]";
    return true;
}

// a longer descriptor is shown as it is: its Java form would be cut anyway
constexpr size_t MAX_TRANSLATED_DESCRIPTOR = 512;

class ListingBuilder
{
    const ClassFile& classFile;
    Listing& listing;
    ConstantFormatter constants;

    // indentation of the lines
    static constexpr uint32 LEVEL = 4;

    bool Line(uint32 level, std::optional<uint32> offset = std::nullopt)
    {
        if (!listing.AddLine(offset))
            return false;
        constexpr std::string_view SPACES = "                    ";
        listing.Add(TextRole::Normal, SPACES.substr(0, std::min<size_t>(static_cast<size_t>(level) * LEVEL, SPACES.size())));
        return true;
    }
    void ErrorLine(uint32 level, std::string_view message, std::optional<uint32> offset = std::nullopt)
    {
        if (!Line(level, offset))
            return;
        listing.Add(TextRole::Error, "Error: ");
        listing.Add(TextRole::Error, message);
    }
    void Label(std::string_view label)
    {
        listing.Add(TextRole::Normal, label);
        listing.Add(TextRole::Normal, ": ");
    }
    void AddNumber(int64 value)
    {
        listing.Add(TextRole::Number, Format("%lld", static_cast<long long>(value)));
    }
    void AddFlags(uint16 flags, std::string_view names)
    {
        listing.Add(TextRole::Number, Format("0x%04x", static_cast<uint32>(flags)));
        if (names.empty())
            return;
        listing.Add(TextRole::Normal, " ");
        listing.Add(TextRole::Normal, names.substr(0, names.size() - 1u)); // every name ends with a space
    }
    void AddName(uint16 index, TextRole role)
    {
        std::string name;
        constants.AppendName(name, index);
        listing.Add(constants.TakeRole(role), name);
    }
    // `extra`: the other operand of the instruction
    void AddConstant(uint16 index, uint32 kinds, std::string_view expected, std::optional<uint8> extra = std::nullopt)
    {
        std::string operands = Format("#%u", static_cast<uint32>(index));
        if (extra.has_value())
            operands += Format(", %u", static_cast<uint32>(extra.value()));
        operands.resize(std::max<size_t>(operands.size() + 1u, 8u), ' ');
        listing.Add(TextRole::Number, operands);
        std::string value = "// ";
        constants.AppendValue(value, index, kinds, expected);
        listing.Add(constants.TakeRole(TextRole::Comment), value);
    }
    void AddCount(std::string_view label, uint16 count)
    {
        if (!Line(0))
            return;
        listing.Add(TextRole::Title, label);
        listing.Add(TextRole::Title, Format(": %u", static_cast<uint32>(count)));
    }

    void AddHeader(uint64 availableSize);
    void AddConstantPool();
    void AddMember(const Member& member, bool isMethod);
    void AddSignature(const Member& member, bool isMethod);
    void AddAttribute(const Attribute& attribute, uint32 level, bool isCodeAttribute);
    void AddBootstrapMethods(const Attribute& attribute, uint32 level);
    void AddCode(const Attribute& attribute, uint32 level);
    void AddInstructions(BufferView code, uint32 codeOffset, uint32 level);
    bool AddOperands(ByteReader& reader, uint8 opcode, uint32 start, size_t codeSize, uint32 codeOffset, uint32 level);
    bool AddSwitch(ByteReader& reader, bool isTable, uint32 start, size_t codeSize, uint32 codeOffset, uint32 level);
    void AddTarget(uint32 start, int32 distance, size_t codeSize);

  public:
    ListingBuilder(const ClassFile& classFile, Listing& listing) : classFile(classFile), listing(listing), constants(classFile)
    {
    }
    void Build(uint64 availableSize);
};

void ListingBuilder::AddHeader(uint64 availableSize)
{
    if (!Line(0, 0))
        return;
    listing.Add(TextRole::Title, "Class");
    if (classFile.thisClass.has_value()) {
        std::string name = " ";
        constants.AppendClass(name, classFile.thisClass.value());
        listing.Add(constants.TakeRole(TextRole::Name), name);
    }
    if (!classFile.error.empty())
        ErrorLine(1, classFile.error);
    if (classFile.majorVersion.has_value()) {
        const uint32 major = classFile.majorVersion.value();
        const uint32 minor = classFile.minorVersion.value_or(0);
        Line(1);
        Label("version");
        listing.Add(TextRole::Number, Format("%u.%u", major, minor));
        std::string release;
        if (major == 45)
            release = " // Java 1.1";
        else if (major >= 46 && major <= 48)
            release = Format(" // Java 1.%u", major - 44u);
        else if (major >= 49)
            release = Format(" // Java %u%s", major - 44u, minor == 0xFFFF ? ", preview features" : "");
        else
            release = " // not a version of Java";
        listing.Add(TextRole::Comment, release);
    }
    if (classFile.accessFlags.has_value()) {
        Line(1);
        Label("flags");
        AddFlags(classFile.accessFlags.value(), FormatFlags(CLASS_FLAGS, classFile.accessFlags.value()));
    }
    if (classFile.thisClass.has_value()) {
        Line(1);
        Label("this class");
        AddConstant(classFile.thisClass.value(), CLASS_KIND, "Class");
    }
    if (classFile.superClass.has_value()) {
        Line(1);
        Label("super class");
        if (classFile.superClass.value() == 0)
            listing.Add(TextRole::Comment, "none"); // java.lang.Object, a module
        else
            AddConstant(classFile.superClass.value(), CLASS_KIND, "Class");
    }
    if (classFile.interfacesCount.has_value()) {
        Line(1);
        Label("interfaces");
        AddNumber(classFile.interfacesCount.value());
        for (const uint16 index : classFile.interfaces) {
            if (!Line(2))
                return;
            AddConstant(index, CLASS_KIND, "Class");
        }
    }
    if (classFile.error.empty() && classFile.endOffset < availableSize) {
        Line(1);
        listing.Add(
              TextRole::Error,
              Format(
                    "%llu bytes after the end of the class (offset 0x%x)",
                    static_cast<unsigned long long>(availableSize - classFile.endOffset),
                    classFile.endOffset));
    }
}

void ListingBuilder::AddConstantPool()
{
    listing.AddLine();
    AddCount("Constant pool", classFile.constantPoolCount.value());
    for (size_t i = 1; i < classFile.constants.size(); i++) {
        const auto& constant = classFile.constants[i];
        if (constant.kind == ConstantKind::Unusable) // the second slot of a Long / Double
            continue;
        if (!Line(1, constant.offset))
            return;
        const uint16 index = static_cast<uint16>(i);
        listing.Add(TextRole::Address, Format("%6s", Format("#%u", static_cast<uint32>(index)).c_str()));
        listing.Add(TextRole::Normal, " = ");
        std::string kind(GetConstantKindName(constant.kind));
        kind.resize(std::max<size_t>(kind.size() + 1u, 19u), ' ');
        listing.Add(TextRole::Mnemonic, kind);

        std::string value;
        constants.AppendValue(value, index);
        switch (constant.kind) {
        case ConstantKind::Utf8:
            listing.Add(TextRole::Name, value);
            break;
        case ConstantKind::Integer:
        case ConstantKind::Float:
        case ConstantKind::Long:
        case ConstantKind::Double:
            listing.Add(TextRole::Number, value);
            break;
        default: {
            std::string operands;
            const uint32 first = constant.first, second = constant.second;
            if (constant.kind == ConstantKind::MethodHandle)
                operands = Format("%u:#%u", static_cast<uint32>(constant.reference), first);
            else if (constant.kind == ConstantKind::NameAndType)
                operands = Format("#%u:#%u", first, second);
            else if (constant.kind == ConstantKind::Dynamic || constant.kind == ConstantKind::InvokeDynamic)
                operands = Format("%u:#%u", first, second); // the first one is an index of the bootstrap methods
            else if (((FIELD_KIND | METHOD_KIND | INTERFACE_KIND) & (1u << static_cast<uint32>(constant.kind))) != 0)
                operands = Format("#%u.#%u", first, second);
            else
                operands = Format("#%u", first);
            operands.resize(std::max<size_t>(operands.size() + 1u, 14u), ' ');
            listing.Add(TextRole::Number, operands);
            listing.Add(constants.TakeRole(TextRole::Comment), "// " + value);
            break;
        }
        }
    }
}

void ListingBuilder::AddSignature(const Member& member, bool isMethod)
{
    // the flags that are not keywords stay in the line of the flags
    constexpr uint16 FIELD_KEYWORDS  = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0040 | 0x0080;
    constexpr uint16 METHOD_KEYWORDS = 0x0001 | 0x0002 | 0x0004 | 0x0008 | 0x0010 | 0x0020 | 0x0100 | 0x0400 | 0x0800;
    const uint16 keywords            = static_cast<uint16>(member.accessFlags & (isMethod ? METHOD_KEYWORDS : FIELD_KEYWORDS));
    listing.Add(TextRole::Mnemonic, isMethod ? FormatFlags(METHOD_FLAGS, keywords) : FormatFlags(FIELD_FLAGS, keywords));

    const auto descriptor = classFile.GetUtf8(member.descriptorIndex);
    if (descriptor.has_value() && descriptor->size() <= MAX_TRANSLATED_DESCRIPTOR) {
        std::string_view rest = descriptor.value();
        std::string arguments, type;
        bool isValid = true;
        if (isMethod) {
            isValid = rest.starts_with('(');
            if (isValid)
                rest.remove_prefix(1);
            while (isValid && !rest.empty() && rest.front() != ')') {
                if (!arguments.empty())
                    arguments += ", ";
                isValid = AppendType(arguments, rest, false);
            }
            isValid = isValid && !rest.empty();
            if (isValid)
                rest.remove_prefix(1);
        }
        if (isValid && AppendType(type, rest, isMethod) && rest.empty()) {
            listing.Add(TextRole::Normal, type);
            listing.Add(TextRole::Normal, " ");
            AddName(member.nameIndex, TextRole::Name);
            if (isMethod) {
                listing.Add(TextRole::Normal, "(");
                listing.Add(TextRole::Normal, arguments);
                listing.Add(TextRole::Normal, ")");
            }
            return;
        }
    }
    AddName(member.nameIndex, TextRole::Name); // the line of the descriptor shows what it is
}

void ListingBuilder::AddMember(const Member& member, bool isMethod)
{
    if (!Line(1, member.offset))
        return;
    AddSignature(member, isMethod);
    Line(2);
    Label("descriptor");
    AddName(member.descriptorIndex, TextRole::Normal);
    Line(2);
    Label("flags");
    AddFlags(member.accessFlags, isMethod ? FormatFlags(METHOD_FLAGS, member.accessFlags) : FormatFlags(FIELD_FLAGS, member.accessFlags));
    for (const auto& attribute : member.attributes) {
        if (listing.IsFull())
            return;
        AddAttribute(attribute, 2, false);
    }
}

void ListingBuilder::AddAttribute(const Attribute& attribute, uint32 level, bool isCodeAttribute)
{
    const auto name = classFile.GetUtf8(attribute.nameIndex).value_or(std::string_view());
    if (name == "Code" && !isCodeAttribute) { // the attributes of a code are never read as another code
        AddCode(attribute, level);
        return;
    }
    if (!Line(level, attribute.offset))
        return;
    AddName(attribute.nameIndex, TextRole::Normal);
    listing.Add(TextRole::Normal, ": ");

    ByteReader reader(attribute.data);
    uint16 value       = 0;
    const bool isIndex = attribute.length == 2 && attribute.data.GetLength() == 2 && reader.ReadU2(value);
    if (isIndex && name == "ConstantValue") {
        AddConstant(value, NUMBER_KINDS | Kinds({ ConstantKind::String }), "a number or a String");
        return;
    }
    if (isIndex && (name == "SourceFile" || name == "Signature")) {
        AddConstant(value, Kinds({ ConstantKind::Utf8 }), "Utf8");
        return;
    }
    if (name == "Exceptions" && reader.ReadU2(value)) {
        AddNumber(value);
        for (uint32 i = 0; i < value; i++) {
            uint16 index = 0;
            if (!reader.ReadU2(index)) {
                ErrorLine(level + 1, "the attribute ends before all its exceptions");
                return;
            }
            if (!Line(level + 1))
                return;
            AddConstant(index, CLASS_KIND, "Class");
        }
        return;
    }
    if (name == "BootstrapMethods") {
        AddBootstrapMethods(attribute, level);
        return;
    }
    listing.Add(TextRole::Number, Format("%u", attribute.length));
    listing.Add(TextRole::Normal, " bytes");
    if (attribute.data.GetLength() < attribute.length)
        listing.Add(TextRole::Error, Format(", only %zu are in the data", static_cast<size_t>(attribute.data.GetLength())));
}

void ListingBuilder::AddBootstrapMethods(const Attribute& attribute, uint32 level)
{
    constexpr std::string_view TRUNCATED = "the attribute ends before all its methods";
    const uint32 dataOffset              = attribute.offset + ATTRIBUTE_HEADER_SIZE;
    ByteReader reader(attribute.data);
    uint16 count = 0;
    if (!reader.ReadU2(count)) {
        ErrorLine(level + 1, TRUNCATED);
        return;
    }
    AddNumber(count);
    for (uint32 i = 0; i < count; i++) {
        const uint32 offset = dataOffset + static_cast<uint32>(reader.Position());
        uint16 handle = 0, argumentsCount = 0;
        if (!reader.ReadU2(handle) || !reader.ReadU2(argumentsCount)) {
            ErrorLine(level + 1, TRUNCATED);
            return;
        }
        if (!Line(level + 1, offset))
            return;
        listing.Add(TextRole::Address, Format("%u: ", i));
        AddConstant(handle, Kinds({ ConstantKind::MethodHandle }), "MethodHandle");
        for (uint32 argument = 0; argument < argumentsCount; argument++) {
            uint16 index = 0;
            if (!reader.ReadU2(index)) {
                ErrorLine(level + 2, TRUNCATED);
                return;
            }
            if (!Line(level + 2))
                return;
            AddConstant(index, SMALL_LOADABLES | WIDE_LOADABLES, "a loadable constant");
        }
    }
}

void ListingBuilder::AddCode(const Attribute& attribute, uint32 level)
{
    constexpr uint32 MAX_CODE_SIZE = 65535; // the format allows no more
    const uint32 dataOffset        = attribute.offset + ATTRIBUTE_HEADER_SIZE;
    ByteReader reader(attribute.data);
    uint16 maxStack = 0, maxLocals = 0;
    uint32 codeSize = 0;
    if (!Line(level, attribute.offset))
        return;
    listing.Add(TextRole::Normal, "Code: ");
    if (!reader.ReadU2(maxStack) || !reader.ReadU2(maxLocals) || !reader.ReadU4(codeSize)) {
        ErrorLine(level + 1, "the attribute ends inside its header");
        return;
    }
    listing.Add(TextRole::Normal, Format("stack=%u, locals=%u, length=%u", static_cast<uint32>(maxStack), static_cast<uint32>(maxLocals), codeSize));

    const uint32 codeOffset = dataOffset + static_cast<uint32>(reader.Position());
    const uint32 available  = static_cast<uint32>(std::min<size_t>(codeSize, reader.Available()));
    BufferView code;
    reader.Take(available, code);
    if (codeSize == 0)
        ErrorLine(level + 1, "the method has a code attribute without code");
    if (codeSize > MAX_CODE_SIZE)
        ErrorLine(level + 1, Format("the code of a method has at most %u bytes, only these are listed", MAX_CODE_SIZE));
    AddInstructions(BufferView(code.GetData(), std::min<size_t>(available, MAX_CODE_SIZE)), codeOffset, level + 1);
    if (available < codeSize) {
        ErrorLine(level + 1, Format("only %u of the %u bytes of the code are in the attribute", available, codeSize));
        return;
    }

    const uint32 tableOffset = dataOffset + static_cast<uint32>(reader.Position());
    uint16 exceptionsCount   = 0;
    if (!reader.ReadU2(exceptionsCount)) {
        ErrorLine(level + 1, "the attribute ends before its exception table");
        return;
    }
    if (exceptionsCount > 0) {
        if (!Line(level, tableOffset))
            return;
        listing.Add(TextRole::Normal, "Exception table: ");
        AddNumber(exceptionsCount);
    }
    for (uint32 i = 0; i < exceptionsCount; i++) {
        const uint32 offset = dataOffset + static_cast<uint32>(reader.Position());
        uint16 start = 0, end = 0, handler = 0, type = 0;
        if (!reader.ReadU2(start) || !reader.ReadU2(end) || !reader.ReadU2(handler) || !reader.ReadU2(type)) {
            ErrorLine(level + 1, "the attribute ends inside its exception table");
            return;
        }
        if (!Line(level + 1, offset))
            return;
        listing.Add(TextRole::Address, Format("[%u, %u)", static_cast<uint32>(start), static_cast<uint32>(end)));
        listing.Add(TextRole::Normal, " -> ");
        listing.Add(TextRole::Address, Format("%u ", static_cast<uint32>(handler)));
        if (type == 0)
            listing.Add(TextRole::Comment, "// any");
        else
            AddConstant(type, CLASS_KIND, "Class");
        if (start >= end || end > codeSize || handler >= codeSize)
            listing.Add(TextRole::Error, " (outside of the code)");
    }

    std::vector<Attribute> attributes;
    std::optional<uint16> count;
    const bool complete = ReadAttributes(reader, dataOffset, attributes, count);
    for (const auto& nested : attributes) {
        if (listing.IsFull())
            return;
        AddAttribute(nested, level, true);
    }
    if (!complete)
        ErrorLine(level + 1, "the attribute ends inside the attributes of the code");
}

static TextRole GetMnemonicRole(uint8 opcode)
{
    if (opcode >= OPCODE_LCMP && opcode <= OPCODE_DCMPG)
        return TextRole::Compare;
    if ((opcode >= OPCODE_IFEQ && opcode <= OPCODE_LOOKUPSWITCH) || (opcode >= OPCODE_IFNULL && opcode <= OPCODE_JSR_W))
        return TextRole::Branch;
    if ((opcode >= OPCODE_IRETURN && opcode <= OPCODE_RETURN) || (opcode >= OPCODE_INVOKEVIRTUAL && opcode <= OPCODE_INVOKEDYNAMIC))
        return TextRole::Call;
    return TextRole::Mnemonic;
}

void ListingBuilder::AddInstructions(BufferView code, uint32 codeOffset, uint32 level)
{
    ByteReader reader(code);
    uint8 opcode = 0;
    while (true) {
        const uint32 start = static_cast<uint32>(reader.Position());
        if (!reader.ReadU1(opcode))
            return;
        if (!Line(level, codeOffset + start))
            return;
        listing.Add(TextRole::Address, Format("%5u: ", start));
        const auto name = GetOpcodeName(opcode);
        if (name.empty()) {
            listing.Add(TextRole::Error, Format("invalid opcode 0x%02x, the rest of the code is not decoded", static_cast<uint32>(opcode)));
            return;
        }
        const auto kind = GetOperandKind(opcode);
        std::string mnemonic(name);
        if (kind != OperandKind::None)
            mnemonic.resize(std::max<size_t>(mnemonic.size() + 1u, 16u), ' ');
        listing.Add(GetMnemonicRole(opcode), mnemonic);
        if (!AddOperands(reader, opcode, start, code.GetLength(), codeOffset, level))
            return;
    }
}

void ListingBuilder::AddTarget(uint32 start, int32 distance, size_t codeSize)
{
    const int64 target = static_cast<int64>(start) + distance;
    listing.Add(TextRole::Address, Format("%lld", static_cast<long long>(target)));
    if (target < 0 || target >= static_cast<int64>(codeSize))
        listing.Add(TextRole::Error, " (outside of the code)");
}

// false: the instruction is invalid (the line tells it), the next one can not be found
bool ListingBuilder::AddOperands(ByteReader& reader, uint8 opcode, uint32 start, size_t codeSize, uint32 codeOffset, uint32 level)
{
    const auto truncated = [&]() {
        listing.Add(TextRole::Error, " the code ends inside the instruction");
        return false;
    };
    const auto invalid = [&](std::string_view message) {
        listing.Add(TextRole::Error, message);
        return false;
    };
    uint8 u1 = 0, second = 0;
    uint16 u2 = 0;
    uint32 u4 = 0;

    const auto constantOperand = [&](uint32 kinds, std::string_view expected) {
        if (!reader.ReadU2(u2))
            return truncated();
        AddConstant(u2, kinds, expected);
        return true;
    };

    switch (GetOperandKind(opcode)) {
    case OperandKind::None:
        return true;
    case OperandKind::Local:
        if (!reader.ReadU1(u1))
            return truncated();
        AddNumber(u1);
        return true;
    case OperandKind::Byte:
        if (!reader.ReadU1(u1))
            return truncated();
        AddNumber(static_cast<int8>(u1));
        return true;
    case OperandKind::Short:
        if (!reader.ReadU2(u2))
            return truncated();
        AddNumber(static_cast<int16>(u2));
        return true;
    case OperandKind::Loadable1:
        if (!reader.ReadU1(u1))
            return truncated();
        AddConstant(u1, SMALL_LOADABLES, "a loadable constant");
        return true;
    case OperandKind::Loadable2:
        return constantOperand(SMALL_LOADABLES, "a loadable constant");
    case OperandKind::LoadableWide:
        return constantOperand(WIDE_LOADABLES, "Long or Double");
    case OperandKind::Increment:
        if (!reader.ReadU1(u1) || !reader.ReadU1(second))
            return truncated();
        AddNumber(u1);
        listing.Add(TextRole::Normal, ", ");
        AddNumber(static_cast<int8>(second));
        return true;
    case OperandKind::Branch2:
        if (!reader.ReadU2(u2))
            return truncated();
        AddTarget(start, static_cast<int16>(u2), codeSize);
        return true;
    case OperandKind::Branch4:
        if (!reader.ReadU4(u4))
            return truncated();
        AddTarget(start, static_cast<int32>(u4), codeSize);
        return true;
    case OperandKind::TableSwitch:
        return AddSwitch(reader, true, start, codeSize, codeOffset, level);
    case OperandKind::LookupSwitch:
        return AddSwitch(reader, false, start, codeSize, codeOffset, level);
    case OperandKind::Field:
        return constantOperand(FIELD_KIND, "Fieldref");
    case OperandKind::Method:
        return constantOperand(METHOD_KIND, "Methodref");
    case OperandKind::AnyMethod:
        return constantOperand(METHOD_KIND | INTERFACE_KIND, "a method");
    case OperandKind::Class:
        return constantOperand(CLASS_KIND, "Class");
    case OperandKind::InvokeInterface:
        if (!reader.ReadU2(u2) || !reader.ReadU1(u1) || !reader.ReadU1(second))
            return truncated();
        AddConstant(u2, INTERFACE_KIND, "InterfaceMethodref", u1);
        if (second != 0)
            listing.Add(TextRole::Error, " (the last byte is not 0)");
        return true;
    case OperandKind::InvokeDynamic:
        if (!constantOperand(Kinds({ ConstantKind::InvokeDynamic }), "InvokeDynamic"))
            return false;
        if (!reader.ReadU2(u2))
            return truncated();
        if (u2 != 0)
            listing.Add(TextRole::Error, " (the last two bytes are not 0)");
        return true;
    case OperandKind::ArrayType: {
        if (!reader.ReadU1(u1))
            return truncated();
        const auto type = GetArrayTypeName(u1);
        if (type.empty())
            listing.Add(TextRole::Error, Format("invalid type %u", static_cast<uint32>(u1)));
        else
            listing.Add(TextRole::Name, type);
        return true;
    }
    case OperandKind::MultiArray:
        if (!reader.ReadU2(u2) || !reader.ReadU1(u1))
            return truncated();
        AddConstant(u2, CLASS_KIND, "Class", u1);
        return true;
    case OperandKind::Wide: {
        if (!reader.ReadU1(u1))
            return truncated();
        const auto kind = GetOperandKind(u1);
        if (kind != OperandKind::Local && kind != OperandKind::Increment)
            return invalid(Format("invalid opcode 0x%02x after wide, the rest of the code is not decoded", static_cast<uint32>(u1)));
        listing.Add(TextRole::Mnemonic, GetOpcodeName(u1));
        listing.Add(TextRole::Normal, " ");
        if (!reader.ReadU2(u2))
            return truncated();
        AddNumber(u2);
        if (kind == OperandKind::Increment) {
            if (!reader.ReadU2(u2))
                return truncated();
            listing.Add(TextRole::Normal, ", ");
            AddNumber(static_cast<int16>(u2));
        }
        return true;
    }
    case OperandKind::Invalid:
        break;
    }
    return invalid("invalid opcode");
}

bool ListingBuilder::AddSwitch(ByteReader& reader, bool isTable, uint32 start, size_t codeSize, uint32 codeOffset, uint32 level)
{
    const auto truncated = [&]() {
        listing.Add(TextRole::Error, " the code ends inside the instruction");
        return false;
    };
    BufferView padding;
    uint32 defaultDistance = 0, low = 0, high = 0, count = 0;
    // the operands start at a multiple of 4 from the start of the code
    if (!reader.Take((4u - (reader.Position() & 3u)) & 3u, padding) || !reader.ReadU4(defaultDistance) || !reader.ReadU4(low))
        return truncated();
    if (isTable) {
        if (!reader.ReadU4(high))
            return truncated();
        const int64 cases = static_cast<int64>(static_cast<int32>(high)) - static_cast<int32>(low) + 1;
        if (cases < 1) {
            listing.Add(
                  TextRole::Error, Format("invalid range %d .. %d, the rest of the code is not decoded", static_cast<int32>(low), static_cast<int32>(high)));
            return false;
        }
        if (static_cast<uint64>(cases) > reader.Available() / 4u)
            return truncated();
        count = static_cast<uint32>(cases);
        listing.Add(TextRole::Number, Format("%d .. %d", static_cast<int32>(low), static_cast<int32>(high)));
    } else {
        count = low;
        if (count > static_cast<uint32>(INT32_MAX)) {
            listing.Add(TextRole::Error, Format("invalid count %d, the rest of the code is not decoded", static_cast<int32>(count)));
            return false;
        }
        if (count > reader.Available() / 8u)
            return truncated();
        listing.Add(TextRole::Number, Format("%u", count));
        listing.Add(TextRole::Normal, " cases");
    }

    for (uint32 i = 0; i < count; i++) {
        const uint32 offset = codeOffset + static_cast<uint32>(reader.Position());
        uint32 match = low + i, distance = 0;
        if ((!isTable && !reader.ReadU4(match)) || !reader.ReadU4(distance))
            return truncated();
        if (!Line(level + 1, offset))
            return false;
        listing.Add(TextRole::Number, Format("%11d", static_cast<int32>(match)));
        listing.Add(TextRole::Normal, ": ");
        AddTarget(start, static_cast<int32>(distance), codeSize);
    }
    if (!Line(level + 1))
        return false;
    listing.Add(TextRole::Normal, "    default: ");
    AddTarget(start, static_cast<int32>(defaultDistance), codeSize);
    return true;
}

void ListingBuilder::Build(uint64 availableSize)
{
    AddHeader(availableSize);
    if (classFile.constantPoolCount.has_value())
        AddConstantPool();
    if (classFile.fieldsCount.has_value()) {
        listing.AddLine();
        AddCount("Fields", classFile.fieldsCount.value());
        for (const auto& field : classFile.fields) {
            if (listing.IsFull())
                return;
            AddMember(field, false);
        }
    }
    if (classFile.methodsCount.has_value()) {
        listing.AddLine();
        AddCount("Methods", classFile.methodsCount.value());
        for (size_t i = 0; i < classFile.methods.size(); i++) {
            if (listing.IsFull())
                return;
            if (i > 0)
                listing.AddLine();
            AddMember(classFile.methods[i], true);
        }
    }
    if (classFile.attributesCount.has_value()) {
        listing.AddLine();
        AddCount("Attributes", classFile.attributesCount.value());
        for (const auto& attribute : classFile.attributes) {
            if (listing.IsFull())
                return;
            AddAttribute(attribute, 1, false);
        }
    }
    if (!classFile.error.empty())
        ErrorLine(0, classFile.error, classFile.endOffset);
}

void BuildListing(const ClassFile& classFile, uint64 availableSize, Listing& listing)
{
    listing = {};
    ListingBuilder(classFile, listing).Build(availableSize);
}
} // namespace GView::View::DissasmViewer::JClass
