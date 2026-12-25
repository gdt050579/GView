#include "X86UpxStub.hpp"

#include <iterator>

using namespace AppCUI;
using namespace GView::View::DissasmViewer;

namespace
{
// the biggest stubs (the LZMA decoder) have about 3 KB
constexpr uint64 MAX_STUB_BYTES        = 0x4000;
constexpr uint32 MAX_STUB_INSTRUCTIONS = 0x2000;
constexpr int32 CLEARED_STACK_SIZE     = 0x80;
constexpr uint32 MAX_ARGUMENTS         = 3; // DllMain: rcx, rdx, r8

// push rbx; push rsi; push rdi; push rbp, popped in the reverse order
constexpr x86_reg SAVED_REGISTERS[] = { X86_REG_RBX, X86_REG_RSI, X86_REG_RDI, X86_REG_RBP };
constexpr uint32 SAVED_COUNT        = static_cast<uint32>(std::size(SAVED_REGISTERS));

bool IsRegister(const cs_x86_op& op, x86_reg reg)
{
    return op.type == X86_OP_REG && op.reg == reg;
}

bool IsImmediate(const cs_x86_op& op, int32 value)
{
    return op.type == X86_OP_IMM && static_cast<int32>(op.imm) == value; // the small immediates of the stub, sign extended or not
}

// [base + disp], without an index
bool IsMemory(const cs_x86_op& op, x86_reg base)
{
    return op.type == X86_OP_MEM && op.mem.base == base && op.mem.index == X86_REG_INVALID && op.mem.segment == X86_REG_INVALID;
}

bool IsArgumentRegister(const cs_x86_op& op)
{
    return IsRegister(op, X86_REG_RCX) || IsRegister(op, X86_REG_RDX) || IsRegister(op, X86_REG_R8);
}

// the home space of the arguments: [rsp + 8], [rsp + 0x10], [rsp + 0x18]
bool IsArgumentSlot(const cs_x86_op& op)
{
    return IsMemory(op, X86_REG_RSP) && (op.mem.disp == 8 || op.mem.disp == 0x10 || op.mem.disp == 0x18);
}
} // namespace

bool X86UpxStubDetector::MatchHead(const cs_insn& insn)
{
    const cs_x86& x86        = insn.detail->x86;
    const cs_x86_op* ops     = x86.operands;
    const uint8 count        = x86.op_count;
    const x86_reg sourceReg  = is64 ? X86_REG_RSI : X86_REG_ESI;
    const x86_reg unpackedTo = is64 ? X86_REG_RDI : X86_REG_EDI;
    switch (head) {
    case Head::Arguments:
        // the start of a DLL: the arguments saved (x64), then the stub runs only for DLL_PROCESS_ATTACH
        if (is64 && insn.id == X86_INS_MOV && count == 2 && argumentsCount < MAX_ARGUMENTS && IsArgumentSlot(ops[0]) && IsArgumentRegister(ops[1])) {
            argumentsCount++;
            return true;
        }
        if (insn.id == X86_INS_CMP && count == 2 && IsImmediate(ops[1], 1) &&
            (is64 ? (IsRegister(ops[0], X86_REG_DL) || IsRegister(ops[0], X86_REG_EDX)) : (IsMemory(ops[0], X86_REG_ESP) && ops[0].mem.disp == 8))) {
            head = Head::ReasonJump;
            return true;
        }
        head = Head::Saves;
        return MatchHead(insn);
    case Head::ReasonJump:
        head = Head::Saves;
        return insn.id == X86_INS_JNE;
    case Head::Saves:
        if (!is64) {
            head = Head::Source;
            return insn.id == X86_INS_PUSHAL;
        }
        if (insn.id != X86_INS_PUSH || count != 1 || !IsRegister(ops[0], SAVED_REGISTERS[savesCount]))
            return false;
        if (++savesCount == SAVED_COUNT)
            head = Head::Source;
        return true;
    case Head::Source:
        head = Head::Destination;
        if (count != 2 || !IsRegister(ops[0], sourceReg))
            return false;
        return is64 ? insn.id == X86_INS_LEA && IsMemory(ops[1], X86_REG_RIP) : insn.id == X86_INS_MOV && ops[1].type == X86_OP_IMM;
    case Head::Destination:
        // the data is unpacked before the packed one (UPX0 is before UPX1)
        head = Head::Done;
        return insn.id == X86_INS_LEA && count == 2 && IsRegister(ops[0], unpackedTo) && IsMemory(ops[1], sourceReg) && ops[1].mem.disp < 0;
    case Head::Done:
        return true;
    }
    return false;
}

void X86UpxStubDetector::MatchTail(const cs_insn& insn)
{
    const cs_x86& x86      = insn.detail->x86;
    const cs_x86_op* ops   = x86.operands;
    const uint8 count      = x86.op_count;
    const x86_reg stackReg = is64 ? X86_REG_RSP : X86_REG_ESP;

    // the restores start a tail anywhere: an instruction out of place drops the tail followed so far
    const auto matchRestores = [&]() {
        tail = Tail::Restores;
        if (!is64) {
            if (insn.id == X86_INS_POPAL)
                tail = Tail::Jump;
            return;
        }
        const auto isPopOf = [&](x86_reg reg) { return insn.id == X86_INS_POP && count == 1 && IsRegister(ops[0], reg); };
        if (!isPopOf(SAVED_REGISTERS[SAVED_COUNT - 1 - restoresCount]))
            restoresCount = 0; // it can still be the first one
        if (isPopOf(SAVED_REGISTERS[SAVED_COUNT - 1 - restoresCount]) && ++restoresCount == SAVED_COUNT) {
            restoresCount = 0;
            tail          = Tail::Jump;
        }
    };

    switch (tail) {
    case Tail::Restores:
        break;
    case Tail::Jump:
    case Tail::JumpOnly:
        if (GetX86Flow(insn) == X86Flow::Jump) {
            const auto target = GetX86OperandsInfo(insn, is64).directTarget;
            if (target.has_value() && (target.value() < entry || target.value() >= insn.address + insn.size)) {
                stub = X86UpxStub{ entry, insn.address, target.value(), true };
                return;
            }
            break;
        }
        // x64 DLL: the arguments of DllMain are loaded again
        if (is64 && insn.id == X86_INS_MOV && count == 2 && IsArgumentRegister(ops[0]) && IsArgumentSlot(ops[1]))
            return;
        if (tail == Tail::Jump && insn.id == X86_INS_LEA && count == 2 && ops[0].type == X86_OP_REG && ops[0].reg != stackReg && IsMemory(ops[1], stackReg) &&
            ops[1].mem.disp == -CLEARED_STACK_SIZE) {
            clearLimit = ops[0].reg;
            tail       = Tail::ClearPush;
            return;
        }
        break;
    case Tail::ClearPush:
        if (insn.id == X86_INS_PUSH && count == 1 && IsImmediate(ops[0], 0)) {
            clearStart = insn.address;
            tail       = Tail::ClearCompare;
            return;
        }
        break;
    case Tail::ClearCompare:
        if (insn.id == X86_INS_CMP && count == 2 &&
            ((IsRegister(ops[0], stackReg) && IsRegister(ops[1], clearLimit)) || (IsRegister(ops[0], clearLimit) && IsRegister(ops[1], stackReg)))) {
            tail = Tail::ClearLoop;
            return;
        }
        break;
    case Tail::ClearLoop:
        if (insn.id == X86_INS_JNE && GetX86OperandsInfo(insn, is64).directTarget == std::optional<uint64>(clearStart)) {
            tail = Tail::ClearEnd;
            return;
        }
        break;
    case Tail::ClearEnd:
        if (insn.id == X86_INS_SUB && count == 2 && IsRegister(ops[0], stackReg) && IsImmediate(ops[1], -CLEARED_STACK_SIZE)) {
            tail = Tail::JumpOnly;
            return;
        }
        break;
    }
    matchRestores();
}

bool X86UpxStubDetector::Next(const cs_insn& insn)
{
    if (stub.has_value() || !insn.detail)
        return false;
    if (head != Head::Done)
        return insn.id != X86_INS_INVALID && MatchHead(insn);
    MatchTail(insn);
    return !stub.has_value();
}

std::optional<X86UpxStub> GView::View::DissasmViewer::FindX86UpxStub(csh handle, bool is64, DissasmCodeLinesWalker walker)
{
    cs_insn* insn = cs_malloc(handle);
    if (!insn)
        return {};
    const uint64 entry = walker.GetAddress();
    X86UpxStubDetector detector(is64, entry);
    for (uint32 count = 0; count < MAX_STUB_INSTRUCTIONS && walker.GetAddress() - entry < MAX_STUB_BYTES; count++)
        if (!walker.Next(insn) || !detector.Next(*insn))
            break;
    cs_free(insn, 1);
    return detector.GetStub();
}
