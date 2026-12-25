#pragma once

#include "GView.hpp"

#include <iterator>
#include <string_view>

namespace GView::View::DissasmViewer::JClass
{
constexpr uint8 OPCODE_BIPUSH          = 16;
constexpr uint8 OPCODE_SIPUSH          = 17;
constexpr uint8 OPCODE_LDC             = 18;
constexpr uint8 OPCODE_LDC_W           = 19;
constexpr uint8 OPCODE_LDC2_W          = 20;
constexpr uint8 OPCODE_ILOAD           = 21;
constexpr uint8 OPCODE_ALOAD           = 25;
constexpr uint8 OPCODE_ISTORE          = 54;
constexpr uint8 OPCODE_ASTORE          = 58;
constexpr uint8 OPCODE_IINC            = 132;
constexpr uint8 OPCODE_LCMP            = 148;
constexpr uint8 OPCODE_DCMPG           = 152;
constexpr uint8 OPCODE_IFEQ            = 153;
constexpr uint8 OPCODE_JSR             = 168;
constexpr uint8 OPCODE_RET             = 169;
constexpr uint8 OPCODE_TABLESWITCH     = 170;
constexpr uint8 OPCODE_LOOKUPSWITCH    = 171;
constexpr uint8 OPCODE_IRETURN         = 172;
constexpr uint8 OPCODE_RETURN          = 177;
constexpr uint8 OPCODE_GETSTATIC       = 178;
constexpr uint8 OPCODE_PUTFIELD        = 181;
constexpr uint8 OPCODE_INVOKEVIRTUAL   = 182;
constexpr uint8 OPCODE_INVOKESPECIAL   = 183;
constexpr uint8 OPCODE_INVOKESTATIC    = 184;
constexpr uint8 OPCODE_INVOKEINTERFACE = 185;
constexpr uint8 OPCODE_INVOKEDYNAMIC   = 186;
constexpr uint8 OPCODE_NEW             = 187;
constexpr uint8 OPCODE_NEWARRAY        = 188;
constexpr uint8 OPCODE_ANEWARRAY       = 189;
constexpr uint8 OPCODE_CHECKCAST       = 192;
constexpr uint8 OPCODE_INSTANCEOF      = 193;
constexpr uint8 OPCODE_WIDE            = 196;
constexpr uint8 OPCODE_MULTIANEWARRAY  = 197;
constexpr uint8 OPCODE_IFNULL          = 198;
constexpr uint8 OPCODE_IFNONNULL       = 199;
constexpr uint8 OPCODE_GOTO_W          = 200;
constexpr uint8 OPCODE_JSR_W           = 201;
constexpr uint32 OPCODES_COUNT         = 202;

enum class OperandKind : uint8 {
    None,
    Local,           // u1 the index of a local variable
    Byte,            // s1
    Short,           // s2
    Loadable1,       // u1 constant
    Loadable2,       // u2 constant
    LoadableWide,    // u2 constant with two slots
    Increment,       // u1 local variable, s1
    Branch2,         // s2 from the offset of the instruction
    Branch4,         // s4
    TableSwitch,     // padding, s4 default, low, high, the targets
    LookupSwitch,    // padding, s4 default, count, the pairs match : target
    Field,           // u2 constant
    Method,          // u2 constant
    AnyMethod,       // u2 constant, of a class or of an interface
    InvokeInterface, // u2 constant, u1 the count of the arguments, a zero byte
    InvokeDynamic,   // u2 constant, two zero bytes
    Class,           // u2 constant
    ArrayType,       // u1
    MultiArray,      // u2 constant, u1 dimensions
    Wide,            // an opcode with a local variable, with u2 operands
    Invalid
};
OperandKind GetOperandKind(uint8 opcode);
std::string_view GetOpcodeName(uint8 opcode);  // empty: a reserved or an unknown opcode
std::string_view GetArrayTypeName(uint8 type); // the operand of newarray; empty: an invalid one
} // namespace GView::View::DissasmViewer::JClass
