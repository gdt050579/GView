#pragma once

#include "GView.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The class file format (JVM specification, chapter 4): every index, length and count comes from the file and is checked before it is used

namespace GView::View::DissasmViewer::JClass
{
// a class file has no size field and its biggest parts are limited by 16 bit counts: real ones have at most a few MB. Only this much of a
// file is read, a multi-GB file that starts with the magic of a class can not make the view read all of it
constexpr uint32 MAX_CLASS_FILE_SIZE = 16u * 1024u * 1024u;
constexpr uint32 CLASS_FILE_MAGIC    = 0xCAFEBABEu;

enum class ConstantKind : uint8 {
    Unusable           = 0, // the index 0 and the second slot of Long / Double
    Utf8               = 1,
    Integer            = 3,
    Float              = 4,
    Long               = 5,
    Double             = 6,
    Class              = 7,
    String             = 8,
    FieldRef           = 9,
    MethodRef          = 10,
    InterfaceMethodRef = 11,
    NameAndType        = 12,
    MethodHandle       = 15,
    MethodType         = 16,
    Dynamic            = 17,
    InvokeDynamic      = 18,
    Module             = 19,
    Package            = 20
};
std::string_view GetConstantKindName(ConstantKind kind);

// big endian values, no read leaves the data; a failed read does not move the position
class ByteReader
{
    BufferView data;
    size_t position = 0;

  public:
    explicit ByteReader(BufferView data) : data(data)
    {
    }
    size_t Position() const
    {
        return position;
    }
    size_t Available() const
    {
        return data.GetLength() - position;
    }
    bool ReadU1(uint8& value);
    bool ReadU2(uint16& value);
    bool ReadU4(uint32& value);
    bool Take(size_t size, BufferView& bytes);
};

struct Constant {
    ConstantKind kind     = ConstantKind::Unusable;
    uint8 reference       = 0;  // MethodHandle: the reference kind
    uint16 first          = 0;  // the index of the name / class / bootstrap method / reference
    uint16 second         = 0;  // the index of the name and type / descriptor
    uint32 offset         = 0;  // from the start of the class
    uint64 bits           = 0;  // the raw value of the numbers
    std::string_view utf8 = {}; // modified UTF-8, not checked
};

struct Attribute {
    uint16 nameIndex = 0;
    uint32 offset    = 0;  // of the attribute, its data starts ATTRIBUTE_HEADER_SIZE bytes later
    uint32 length    = 0;  // the declared one
    BufferView data  = {}; // shorter than `length` when the file ends inside the attribute
};
constexpr uint32 ATTRIBUTE_HEADER_SIZE = 6;

struct Member { // a field or a method
    uint16 accessFlags                = 0;
    uint16 nameIndex                  = 0;
    uint16 descriptorIndex            = 0;
    uint32 offset                     = 0;
    std::vector<Attribute> attributes = {};
};

// the parts that were read; they keep views of the data given to Parse
struct ClassFile {
    std::optional<uint16> minorVersion, majorVersion;
    std::optional<uint16> constantPoolCount; // the number of slots, the slot 0 included
    std::vector<Constant> constants;         // by index, `constants[0]` is unusable
    std::optional<uint16> accessFlags, thisClass, superClass;
    std::optional<uint16> interfacesCount, fieldsCount, methodsCount, attributesCount;
    std::vector<uint16> interfaces;
    std::vector<Member> fields, methods;
    std::vector<Attribute> attributes;

    std::string error;    // empty: the whole class was read
    uint32 endOffset = 0; // the end of the class, or the place of the error

    // `availableSize`: the size of the zone, bigger than `data` when only its start was read. False: `error` is set, what was read stays
    bool Parse(BufferView data, uint64 availableSize);

    // null: the index is not in the constant pool or it is an unusable slot
    const Constant* GetConstant(uint16 index) const;
    // the text of an Utf8 constant
    std::optional<std::string_view> GetUtf8(uint16 index) const;
};

// the attributes at the position of the reader, with their count: false when the data ends before them (`attributes`: the ones found, the
// last one can be incomplete). `baseOffset`: the offset of the data of the reader in the class
bool ReadAttributes(ByteReader& reader, uint32 baseOffset, std::vector<Attribute>& attributes, std::optional<uint16>& count);

// the start of the zone, at most MAX_CLASS_FILE_SIZE; `availableSize`: the bytes of the zone that are in the file
Buffer ReadClassData(GView::Utils::DataCache& cache, uint64 zoneStart, uint64 zoneSize, uint64& availableSize);
} // namespace GView::View::DissasmViewer::JClass
