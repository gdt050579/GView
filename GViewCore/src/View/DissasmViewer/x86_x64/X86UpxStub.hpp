#pragma once

#include "X86InstructionInfo.hpp"
#include "../DissasmFunctionUtils.hpp"

#include <optional>

namespace GView::View::DissasmViewer
{
// The unpacking stub that UPX puts at the entry point of a packed executable. The addresses have the base of the decoded addresses
// (relative to the zone start).
struct X86UpxStub {
    AppCUI::uint64 entry              = 0;    // the entry point of the file
    AppCUI::uint64 tailJump           = 0;    // the jmp to the original entry point: the last instruction of the stub
    AppCUI::uint64 originalEntryPoint = 0;    // its target, usually before the zone (UPX0): it wraps around then
    bool originalEntryInFile          = true; // false: the target has no bytes in the file, the stub writes them (DissasmCodeZone::InitZone)
};

// Recognizes the stubs of the PE files by their code (the names of the sections are easily changed): the start of the stub, then the first
// tail that jumps out of it. The registers are saved and the pointers to the packed (esi / rsi) and to the unpacked data (edi / rdi, before
// it) are set at the start; the tail restores the registers, clears the stack it used (UPX 3 and newer) and jumps:
//   x86: [cmp byte ptr [esp + 8], 1; jne end]; pushad; mov esi, imm32; lea edi, [esi - disp]
//        ...
//        popad; [lea eax, [esp - 0x80]; clear: push 0; cmp esp, eax; jne clear; sub esp, -0x80]; jmp oep
//   x64: [mov [rsp + 8], rcx; mov [rsp + 0x10], rdx; mov [rsp + 0x18], r8; cmp dl, 1; jne end]; push rbx; push rsi; push rdi; push rbp;
//        lea rsi, [rip + disp]; lea rdi, [rsi - disp]
//        ...
//        pop rbp; pop rdi; pop rsi; pop rbx; [lea rax, [rsp - 0x80]; clear: ...; sub rsp, -0x80]; [the arguments reloaded]; jmp oep
// (the parts in brackets: the DLLs test the reason of the call first, the old versions do not clear the stack)
class X86UpxStubDetector
{
  public:
    X86UpxStubDetector(bool is64, AppCUI::uint64 entry) : is64(is64), entry(entry)
    {
    }
    // called for every line decoded from the entry point, in order (capstone details enabled); false when the code is not a stub or its
    // tail was found (GetStub): there is nothing more to decode
    bool Next(const cs_insn& insn);
    const std::optional<X86UpxStub>& GetStub() const
    {
        return stub;
    }

  private:
    enum class Head : AppCUI::uint8 { Arguments, ReasonJump, Saves, Source, Destination, Done };
    enum class Tail : AppCUI::uint8 { Restores, Jump, ClearPush, ClearCompare, ClearLoop, ClearEnd, JumpOnly };

    bool MatchHead(const cs_insn& insn);
    void MatchTail(const cs_insn& insn);

    bool is64;
    AppCUI::uint64 entry;
    Head head                     = Head::Arguments;
    Tail tail                     = Tail::Restores;
    AppCUI::uint32 argumentsCount = 0; // x64: the arguments saved at the start
    AppCUI::uint32 savesCount     = 0; // x64: the registers pushed at the start
    AppCUI::uint32 restoresCount  = 0; // x64: the registers popped so far, one after the other
    AppCUI::uint64 clearStart     = 0; // the push of the loop that clears the stack
    x86_reg clearLimit            = X86_REG_INVALID;
    std::optional<X86UpxStub> stub;
};

// the stub that starts at the next line of the walker (the entry point); at most a few KB are decoded. `handle`: the one of the walker
std::optional<X86UpxStub> FindX86UpxStub(csh handle, bool is64, DissasmCodeLinesWalker walker);
} // namespace GView::View::DissasmViewer
