#include "class_parser.hpp"

#include <algorithm>
#include <cstdio>

namespace GView::View::DissasmViewer::JClass
{
std::string_view GetConstantKindName(ConstantKind kind)
{
    switch (kind) {
    case ConstantKind::Unusable:
        return "unusable slot";
    case ConstantKind::Utf8:
        return "Utf8";
    case ConstantKind::Integer:
        return "Integer";
    case ConstantKind::Float:
        return "Float";
    case ConstantKind::Long:
        return "Long";
    case ConstantKind::Double:
        return "Double";
    case ConstantKind::Class:
        return "Class";
    case ConstantKind::String:
        return "String";
    case ConstantKind::FieldRef:
        return "Fieldref";
    case ConstantKind::MethodRef:
        return "Methodref";
    case ConstantKind::InterfaceMethodRef:
        return "InterfaceMethodref";
    case ConstantKind::NameAndType:
        return "NameAndType";
    case ConstantKind::MethodHandle:
        return "MethodHandle";
    case ConstantKind::MethodType:
        return "MethodType";
    case ConstantKind::Dynamic:
        return "Dynamic";
    case ConstantKind::InvokeDynamic:
        return "InvokeDynamic";
    case ConstantKind::Module:
        return "Module";
    case ConstantKind::Package:
        return "Package";
    }
    return "unknown";
}

bool ByteReader::ReadU1(uint8& value)
{
    if (Available() < 1)
        return false;
    value = data.GetData()[position++];
    return true;
}

bool ByteReader::ReadU2(uint16& value)
{
    if (Available() < 2)
        return false;
    const uint8* bytes = data.GetData() + position;
    value              = static_cast<uint16>((static_cast<uint32>(bytes[0]) << 8) | bytes[1]);
    position += 2;
    return true;
}

bool ByteReader::ReadU4(uint32& value)
{
    if (Available() < 4)
        return false;
    const uint8* bytes = data.GetData() + position;
    value =
          (static_cast<uint32>(bytes[0]) << 24) | (static_cast<uint32>(bytes[1]) << 16) | (static_cast<uint32>(bytes[2]) << 8) | static_cast<uint32>(bytes[3]);
    position += 4;
    return true;
}

bool ByteReader::Take(size_t size, BufferView& bytes)
{
    if (Available() < size)
        return false;
    bytes = size > 0 ? BufferView(data.GetData() + position, size) : BufferView();
    position += size;
    return true;
}

enum class ConstantResult : uint8 { Ok, Truncated, UnknownTag };

static ConstantResult ReadConstant(ByteReader& reader, Constant& constant)
{
    constant.offset = static_cast<uint32>(reader.Position());
    uint8 tag       = 0;
    if (!reader.ReadU1(tag))
        return ConstantResult::Truncated;
    constant.kind = static_cast<ConstantKind>(tag);

    bool complete = false;
    uint32 high = 0, low = 0;
    switch (constant.kind) {
    case ConstantKind::Utf8: {
        uint16 length = 0;
        BufferView bytes;
        complete = reader.ReadU2(length) && reader.Take(length, bytes);
        if (complete && length > 0)
            constant.utf8 = { reinterpret_cast<const char*>(bytes.GetData()), length };
        break;
    }
    case ConstantKind::Integer:
    case ConstantKind::Float:
        complete      = reader.ReadU4(low);
        constant.bits = low;
        break;
    case ConstantKind::Long:
    case ConstantKind::Double:
        complete      = reader.ReadU4(high) && reader.ReadU4(low);
        constant.bits = (static_cast<uint64>(high) << 32) | low;
        break;
    case ConstantKind::Class:
    case ConstantKind::String:
    case ConstantKind::MethodType:
    case ConstantKind::Module:
    case ConstantKind::Package:
        complete = reader.ReadU2(constant.first);
        break;
    case ConstantKind::FieldRef:
    case ConstantKind::MethodRef:
    case ConstantKind::InterfaceMethodRef:
    case ConstantKind::NameAndType:
    case ConstantKind::Dynamic:
    case ConstantKind::InvokeDynamic:
        complete = reader.ReadU2(constant.first) && reader.ReadU2(constant.second);
        break;
    case ConstantKind::MethodHandle:
        complete = reader.ReadU1(constant.reference) && reader.ReadU2(constant.first);
        break;
    default:
        return ConstantResult::UnknownTag;
    }
    return complete ? ConstantResult::Ok : ConstantResult::Truncated;
}

bool ReadAttributes(ByteReader& reader, uint32 baseOffset, std::vector<Attribute>& attributes, std::optional<uint16>& count)
{
    uint16 declared = 0;
    if (!reader.ReadU2(declared))
        return false;
    count = declared;
    for (uint32 i = 0; i < declared; i++) {
        Attribute attribute;
        attribute.offset = baseOffset + static_cast<uint32>(reader.Position());
        if (!reader.ReadU2(attribute.nameIndex) || !reader.ReadU4(attribute.length))
            return false;
        const bool complete = attribute.length <= reader.Available();
        reader.Take(complete ? attribute.length : reader.Available(), attribute.data);
        attributes.push_back(attribute);
        if (!complete)
            return false;
    }
    return true;
}

static bool ReadMembers(ByteReader& reader, std::vector<Member>& members, std::optional<uint16>& count)
{
    uint16 declared = 0;
    if (!reader.ReadU2(declared))
        return false;
    count = declared;
    for (uint32 i = 0; i < declared; i++) {
        Member member;
        member.offset = static_cast<uint32>(reader.Position());
        if (!reader.ReadU2(member.accessFlags) || !reader.ReadU2(member.nameIndex) || !reader.ReadU2(member.descriptorIndex))
            return false;
        std::optional<uint16> attributesCount;
        const bool complete = ReadAttributes(reader, 0, member.attributes, attributesCount);
        members.push_back(std::move(member));
        if (!complete)
            return false;
    }
    return true;
}

bool ClassFile::Parse(BufferView data, uint64 availableSize)
{
    *this = {};
    ByteReader reader(data);
    char text[160];

    const auto fail = [&](const char* message) {
        error     = message;
        endOffset = static_cast<uint32>(reader.Position());
        return false;
    };
    const auto truncated = [&](const char* part, size_t index) {
        const bool isLimit = data.GetLength() < availableSize;
        int length         = snprintf(text, sizeof(text), "%s ends inside the %s", isLimit ? "the part of the file that is read (16 MB)" : "the file", part);
        if (index > 0 && length > 0 && static_cast<size_t>(length) < sizeof(text))
            snprintf(text + length, sizeof(text) - static_cast<size_t>(length), " #%zu", index);
        return fail(text);
    };

    uint32 magic = 0;
    if (!reader.ReadU4(magic))
        return truncated("magic", 0);
    if (magic != CLASS_FILE_MAGIC)
        return fail("not a class file: the magic is not CAFEBABE");
    uint16 value = 0;
    if (!reader.ReadU2(value))
        return truncated("version", 0);
    minorVersion = value;
    if (!reader.ReadU2(value))
        return truncated("version", 0);
    majorVersion = value;

    if (!reader.ReadU2(value))
        return truncated("constant pool", 0);
    constantPoolCount = value;
    constants.emplace_back(); // the slot 0
    if (value == 0)
        return fail("the constant pool count is 0 (at least 1)");
    while (constants.size() < value) {
        Constant constant;
        const size_t index = constants.size();
        const size_t start = reader.Position();
        switch (ReadConstant(reader, constant)) {
        case ConstantResult::Ok:
            break;
        case ConstantResult::Truncated:
            return truncated("constant", index);
        case ConstantResult::UnknownTag:
            snprintf(text, sizeof(text), "unknown tag %u of the constant #%zu at offset 0x%zx", static_cast<uint32>(constant.kind), index, start);
            return fail(text);
        }
        constants.push_back(constant);
        if (constant.kind == ConstantKind::Long || constant.kind == ConstantKind::Double) {
            if (constants.size() == value) {
                snprintf(text, sizeof(text), "the constant #%zu needs two slots, it is in the last one", index);
                return fail(text);
            }
            constants.emplace_back();
        }
    }

    if (!reader.ReadU2(value))
        return truncated("access flags", 0);
    accessFlags = value;
    if (!reader.ReadU2(value))
        return truncated("index of the class", 0);
    thisClass = value;
    if (!reader.ReadU2(value))
        return truncated("index of the super class", 0);
    superClass = value;

    if (!reader.ReadU2(value))
        return truncated("interfaces", 0);
    interfacesCount = value;
    for (uint32 i = 0; i < interfacesCount.value(); i++) {
        if (!reader.ReadU2(value))
            return truncated("interfaces", 0);
        interfaces.push_back(value);
    }
    if (!ReadMembers(reader, fields, fieldsCount))
        return truncated("fields", 0);
    if (!ReadMembers(reader, methods, methodsCount))
        return truncated("methods", 0);
    if (!ReadAttributes(reader, 0, attributes, attributesCount))
        return truncated("attributes of the class", 0);
    endOffset = static_cast<uint32>(reader.Position());
    return true;
}

const Constant* ClassFile::GetConstant(uint16 index) const
{
    if (index >= constants.size() || constants[index].kind == ConstantKind::Unusable)
        return nullptr;
    return &constants[index];
}

std::optional<std::string_view> ClassFile::GetUtf8(uint16 index) const
{
    const auto constant = GetConstant(index);
    if (constant == nullptr || constant->kind != ConstantKind::Utf8)
        return std::nullopt;
    return constant->utf8;
}

Buffer ReadClassData(GView::Utils::DataCache& cache, uint64 zoneStart, uint64 zoneSize, uint64& availableSize)
{
    const uint64 fileSize = cache.GetSize();
    availableSize         = zoneStart < fileSize ? std::min<uint64>(zoneSize, fileSize - zoneStart) : 0;
    if (availableSize == 0)
        return {};
    return cache.CopyToBuffer(zoneStart, static_cast<uint32>(std::min<uint64>(availableSize, MAX_CLASS_FILE_SIZE)), false);
}
} // namespace GView::View::DissasmViewer::JClass
