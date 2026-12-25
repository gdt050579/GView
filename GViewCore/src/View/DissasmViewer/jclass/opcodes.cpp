#include "opcodes.hpp"

namespace GView::View::DissasmViewer::JClass
{
// by opcode (JVM specification, chapter 6); 202 (breakpoint), 254 and 255 (impdep) are reserved, never in a class file
constexpr std::string_view OPCODE_NAMES[] = {
    "nop",           "aconst_null", "iconst_m1",     "iconst_0",      "iconst_1",     "iconst_2",
    "iconst_3",      "iconst_4",    "iconst_5",      "lconst_0",      "lconst_1",     "fconst_0",
    "fconst_1",      "fconst_2",    "dconst_0",      "dconst_1",      "bipush",       "sipush",
    "ldc",           "ldc_w",       "ldc2_w",        "iload",         "lload",        "fload",
    "dload",         "aload",       "iload_0",       "iload_1",       "iload_2",      "iload_3",
    "lload_0",       "lload_1",     "lload_2",       "lload_3",       "fload_0",      "fload_1",
    "fload_2",       "fload_3",     "dload_0",       "dload_1",       "dload_2",      "dload_3",
    "aload_0",       "aload_1",     "aload_2",       "aload_3",       "iaload",       "laload",
    "faload",        "daload",      "aaload",        "baload",        "caload",       "saload",
    "istore",        "lstore",      "fstore",        "dstore",        "astore",       "istore_0",
    "istore_1",      "istore_2",    "istore_3",      "lstore_0",      "lstore_1",     "lstore_2",
    "lstore_3",      "fstore_0",    "fstore_1",      "fstore_2",      "fstore_3",     "dstore_0",
    "dstore_1",      "dstore_2",    "dstore_3",      "astore_0",      "astore_1",     "astore_2",
    "astore_3",      "iastore",     "lastore",       "fastore",       "dastore",      "aastore",
    "bastore",       "castore",     "sastore",       "pop",           "pop2",         "dup",
    "dup_x1",        "dup_x2",      "dup2",          "dup2_x1",       "dup2_x2",      "swap",
    "iadd",          "ladd",        "fadd",          "dadd",          "isub",         "lsub",
    "fsub",          "dsub",        "imul",          "lmul",          "fmul",         "dmul",
    "idiv",          "ldiv",        "fdiv",          "ddiv",          "irem",         "lrem",
    "frem",          "drem",        "ineg",          "lneg",          "fneg",         "dneg",
    "ishl",          "lshl",        "ishr",          "lshr",          "iushr",        "lushr",
    "iand",          "land",        "ior",           "lor",           "ixor",         "lxor",
    "iinc",          "i2l",         "i2f",           "i2d",           "l2i",          "l2f",
    "l2d",           "f2i",         "f2l",           "f2d",           "d2i",          "d2l",
    "d2f",           "i2b",         "i2c",           "i2s",           "lcmp",         "fcmpl",
    "fcmpg",         "dcmpl",       "dcmpg",         "ifeq",          "ifne",         "iflt",
    "ifge",          "ifgt",        "ifle",          "if_icmpeq",     "if_icmpne",    "if_icmplt",
    "if_icmpge",     "if_icmpgt",   "if_icmple",     "if_acmpeq",     "if_acmpne",    "goto",
    "jsr",           "ret",         "tableswitch",   "lookupswitch",  "ireturn",      "lreturn",
    "freturn",       "dreturn",     "areturn",       "return",        "getstatic",    "putstatic",
    "getfield",      "putfield",    "invokevirtual", "invokespecial", "invokestatic", "invokeinterface",
    "invokedynamic", "new",         "newarray",      "anewarray",     "arraylength",  "athrow",
    "checkcast",     "instanceof",  "monitorenter",  "monitorexit",   "wide",         "multianewarray",
    "ifnull",        "ifnonnull",   "goto_w",        "jsr_w",
};
static_assert(std::size(OPCODE_NAMES) == OPCODES_COUNT);

std::string_view GetOpcodeName(uint8 opcode)
{
    return opcode < OPCODES_COUNT ? OPCODE_NAMES[opcode] : std::string_view();
}

OperandKind GetOperandKind(uint8 opcode)
{
    if (opcode >= OPCODES_COUNT)
        return OperandKind::Invalid;
    if ((opcode >= OPCODE_ILOAD && opcode <= OPCODE_ALOAD) || (opcode >= OPCODE_ISTORE && opcode <= OPCODE_ASTORE) || opcode == OPCODE_RET)
        return OperandKind::Local;
    if ((opcode >= OPCODE_IFEQ && opcode <= OPCODE_JSR) || opcode == OPCODE_IFNULL || opcode == OPCODE_IFNONNULL)
        return OperandKind::Branch2;
    if (opcode >= OPCODE_GETSTATIC && opcode <= OPCODE_PUTFIELD)
        return OperandKind::Field;
    switch (opcode) {
    case OPCODE_BIPUSH:
        return OperandKind::Byte;
    case OPCODE_SIPUSH:
        return OperandKind::Short;
    case OPCODE_LDC:
        return OperandKind::Loadable1;
    case OPCODE_LDC_W:
        return OperandKind::Loadable2;
    case OPCODE_LDC2_W:
        return OperandKind::LoadableWide;
    case OPCODE_IINC:
        return OperandKind::Increment;
    case OPCODE_TABLESWITCH:
        return OperandKind::TableSwitch;
    case OPCODE_LOOKUPSWITCH:
        return OperandKind::LookupSwitch;
    case OPCODE_INVOKEVIRTUAL:
        return OperandKind::Method;
    case OPCODE_INVOKESPECIAL:
    case OPCODE_INVOKESTATIC:
        return OperandKind::AnyMethod;
    case OPCODE_INVOKEINTERFACE:
        return OperandKind::InvokeInterface;
    case OPCODE_INVOKEDYNAMIC:
        return OperandKind::InvokeDynamic;
    case OPCODE_NEW:
    case OPCODE_ANEWARRAY:
    case OPCODE_CHECKCAST:
    case OPCODE_INSTANCEOF:
        return OperandKind::Class;
    case OPCODE_NEWARRAY:
        return OperandKind::ArrayType;
    case OPCODE_WIDE:
        return OperandKind::Wide;
    case OPCODE_MULTIANEWARRAY:
        return OperandKind::MultiArray;
    case OPCODE_GOTO_W:
    case OPCODE_JSR_W:
        return OperandKind::Branch4;
    default:
        return OperandKind::None;
    }
}

std::string_view GetArrayTypeName(uint8 type)
{
    switch (type) {
    case 4:
        return "boolean";
    case 5:
        return "char";
    case 6:
        return "float";
    case 7:
        return "double";
    case 8:
        return "byte";
    case 9:
        return "short";
    case 10:
        return "int";
    case 11:
        return "long";
    default:
        return {};
    }
}
} // namespace GView::View::DissasmViewer::JClass
