// The detection of the UPX unpacking stubs (X86UpxStub.hpp) on stubs assembled by hand: no packed executable is needed
#include "tests_dissasm_fixture.hpp"
#include "DissasmAnnotations.hpp"

namespace
{
constexpr uint32 STUB_START     = 0x40;     // the packed data is before the stub, as in UPX1
constexpr uint64 X86_ZONE_VA    = 0x40A000; // UPX1; UPX0 (no bytes in the file) is at 0x401000
constexpr uint64 X64_ZONE_VA    = 0x14000A000;
constexpr uint64 OEP_FROM_ZONE  = 0x8E00; // the original entry point is this far before the zone: 0x401200 / 0x140001200
constexpr const char* JUMP_NAME = "upx_jump_to_oep";

using Bytes = std::vector<unsigned char>;

void Append(Bytes& code, const Bytes& bytes)
{
    code.insert(code.end(), bytes.begin(), bytes.end());
}

// jmp rel32 to an address relative to the start of the zone; the place of the jump
uint64 AppendJump(Bytes& code, int64 target)
{
    const uint64 place = code.size();
    const auto rel     = static_cast<uint32>(target - static_cast<int64>(place + 5));
    code.push_back(0xE9);
    for (uint32 index = 0; index < 4; index++)
        code.push_back(static_cast<unsigned char>(rel >> (8 * index)));
    return place;
}

// packed data; its last byte starts a mov eax, imm32 that runs into the stub
Bytes PackedData()
{
    Bytes code(STUB_START, 0x37);
    code.back() = 0xB8;
    return code;
}

const Bytes X86_HEAD = {
    0x60,                               // pushad
    0xBE, 0x00, 0xA0, 0x40, 0x00,       // mov esi, 0x40a000
    0x8D, 0xBE, 0x00, 0x70, 0xFF, 0xFF, // lea edi, [esi - 0x9000]
};
const Bytes X86_LOOP = {
    0x57,             // push edi
    0x83, 0xCD, 0xFF, // or ebp, 0xffffffff
    0x8A, 0x06,       // mov al, byte ptr [esi]
    0x46,             // inc esi
    0x88, 0x07,       // mov byte ptr [edi], al
    0x47,             // inc edi
    0x75, 0xF8,       // jne -8 (mov al, byte ptr [esi])
    0x58,             // pop eax
};
const Bytes X86_CLEAR_STACK = {
    0x8D, 0x44, 0x24, 0x80, // lea eax, [esp - 0x80]
    0x6A, 0x00,             // push 0
    0x39, 0xC4,             // cmp esp, eax
    0x75, 0xFA,             // jne -6 (push 0)
    0x83, 0xEC, 0x80,       // sub esp, -0x80
};
const Bytes X86_POPAD = { 0x61 };

const Bytes X64_HEAD = {
    0x53,                                     // push rbx
    0x56,                                     // push rsi
    0x57,                                     // push rdi
    0x55,                                     // push rbp
    0x48, 0x8D, 0x35, 0xB5, 0xFF, 0xFF, 0xFF, // lea rsi, [rip - 0x4b]
    0x48, 0x8D, 0xBE, 0x00, 0x70, 0xFF, 0xFF, // lea rdi, [rsi - 0x9000]
};
const Bytes X64_LOOP = {
    0x8A, 0x06,       // mov al, byte ptr [rsi]
    0x48, 0xFF, 0xC6, // inc rsi
    0x88, 0x07,       // mov byte ptr [rdi], al
    0x48, 0xFF, 0xC7, // inc rdi
    0x75, 0xF4,       // jne -12 (mov al, byte ptr [rsi])
};
const Bytes X64_RESTORES = {
    0x5D, // pop rbp
    0x5F, // pop rdi
    0x5E, // pop rsi
    0x5B, // pop rbx
};
const Bytes X64_CLEAR_STACK = {
    0x48, 0x8D, 0x44, 0x24, 0x80, // lea rax, [rsp - 0x80]
    0x6A, 0x00,                   // push 0
    0x48, 0x39, 0xC4,             // cmp rsp, rax
    0x75, 0xF9,                   // jne -7 (push 0)
    0x48, 0x83, 0xEC, 0x80,       // sub rsp, -0x80
};

struct PackedCode {
    Bytes file;
    uint64 tailJump = 0;
    bool is64       = false;
};

// the packed data, the parts of the stub, its jump and the bytes after it
PackedCode MakeStub(bool is64, std::initializer_list<Bytes> parts, int64 target = -static_cast<int64>(OEP_FROM_ZONE))
{
    PackedCode code{ PackedData(), 0, is64 };
    for (const auto& part : parts)
        Append(code.file, part);
    code.tailJump = AppendJump(code.file, target);
    code.file.resize(code.file.size() + 0x20, 0xCC);
    return code;
}

ZoneLayout MakeLayout(const PackedCode& code)
{
    ZoneLayout layout;
    layout.size             = code.file.size();
    layout.entryPoint       = STUB_START;
    layout.language         = code.is64 ? DisassemblyLanguage::x64 : DisassemblyLanguage::x86;
    layout.labelAddressBase = code.is64 ? X64_ZONE_VA : X86_ZONE_VA;
    // the zone is the whole file: the other addresses have no bytes in it
    layout.addressToFileOffset = [base = layout.labelAddressBase.value(), size = code.file.size()](uint64 va) {
        return va >= base && va - base < size ? std::optional<uint64>(va - base) : std::nullopt;
    };
    return layout;
}

void RequireStub(const PackedCode& code, std::string_view oep)
{
    DissasmTestInstance instance(code.file.data(), code.file.size(), false, MakeLayout(code));
    auto& zone = *instance.zone;
    REQUIRE(zone.upxStub.has_value());
    REQUIRE(zone.upxStub->entry == STUB_START);
    REQUIRE(zone.upxStub->tailJump == code.tailJump);
    REQUIRE_FALSE(zone.upxStub->originalEntryInFile);
    REQUIRE(zone.GetLabelNameAt(STUB_START) == "EntryPoint");
    REQUIRE(zone.GetLabelNameAt(code.tailJump) == JUMP_NAME);
    REQUIRE(zone.FindLabelByName(JUMP_NAME) == std::optional<uint64>(code.tailJump));

    const auto listing = instance.GetListing();
    INFO(listing);
    REQUIRE(listing.find("; UPX unpacking stub") != std::string::npos);
    REQUIRE(
          listing.find("; UPX: jump to the original entry point (OEP) " + std::string(oep) + ", unpacked in memory (no bytes in the file)") !=
          std::string::npos);
    // a location of the stub, not a function
    for (const auto& function : zone.GetFunctions(nullptr))
        REQUIRE(function.start != code.tailJump);
}

// nothing changes on a zone that is not a stub
void RequireNoStub(const PackedCode& code, const ZoneLayout& layout)
{
    DissasmTestInstance instance(code.file.data(), code.file.size(), false, layout);
    REQUIRE_FALSE(instance.zone->upxStub.has_value());
    REQUIRE(instance.zone->instructionBoundaries.empty());
    REQUIRE_FALSE(instance.zone->FindLabelByName(JUMP_NAME).has_value());
    REQUIRE(instance.GetListing().find("UPX") == std::string::npos);
}

void RequireNoStub(const PackedCode& code)
{
    RequireNoStub(code, MakeLayout(code));
}
} // namespace

TEST_CASE("UpxStubX86", "[Dissasm]Upx")
{
    RequireStub(MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD, X86_CLEAR_STACK }), "0x401200");
    RequireStub(MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD }), "0x401200"); // the old versions do not clear the stack
}

TEST_CASE("UpxStubX86Dll", "[Dissasm]Upx")
{
    // the stub runs only for DLL_PROCESS_ATTACH, the other reasons go to the jump to the original entry point
    Bytes reason = {
        0x80, 0x7C, 0x24, 0x08, 0x01,       // cmp byte ptr [esp + 8], 1
        0x0F, 0x85, 0x00, 0x00, 0x00, 0x00, // jne upx_jump_to_oep
    };
    reason[7]       = static_cast<unsigned char>(X86_HEAD.size() + X86_LOOP.size() + X86_POPAD.size() + X86_CLEAR_STACK.size());
    const auto code = MakeStub(false, { reason, X86_HEAD, X86_LOOP, X86_POPAD, X86_CLEAR_STACK });
    RequireStub(code, "0x401200");

    DissasmTestInstance instance(code.file.data(), code.file.size(), false, MakeLayout(code));
    REQUIRE(instance.GetListing().find("jne    upx_jump_to_oep") != std::string::npos);
}

TEST_CASE("UpxStubX64", "[Dissasm]Upx")
{
    RequireStub(MakeStub(true, { X64_HEAD, X64_LOOP, X64_RESTORES, X64_CLEAR_STACK }), "0x140001200");
    RequireStub(MakeStub(true, { X64_HEAD, X64_LOOP, X64_RESTORES }), "0x140001200");
    // a pop out of place before the restores
    RequireStub(MakeStub(true, { X64_HEAD, X64_LOOP, { 0x5D, 0x5F }, X64_RESTORES, X64_CLEAR_STACK }), "0x140001200");
}

TEST_CASE("UpxStubX64Dll", "[Dissasm]Upx")
{
    const Bytes arguments = {
        0x48, 0x89, 0x4C, 0x24, 0x08,       // mov qword ptr [rsp + 8], rcx
        0x48, 0x89, 0x54, 0x24, 0x10,       // mov qword ptr [rsp + 0x10], rdx
        0x4C, 0x89, 0x44, 0x24, 0x18,       // mov qword ptr [rsp + 0x18], r8
        0x80, 0xFA, 0x01,                   // cmp dl, 1
        0x0F, 0x85, 0x10, 0x00, 0x00, 0x00, // jne +0x10
    };
    const Bytes reload = {
        0x4C, 0x8B, 0x44, 0x24, 0x18, // mov r8, qword ptr [rsp + 0x18]
        0x48, 0x8B, 0x54, 0x24, 0x10, // mov rdx, qword ptr [rsp + 0x10]
        0x48, 0x8B, 0x4C, 0x24, 0x08, // mov rcx, qword ptr [rsp + 8]
    };
    RequireStub(MakeStub(true, { arguments, X64_HEAD, X64_LOOP, X64_RESTORES, X64_CLEAR_STACK, reload }), "0x140001200");
}

TEST_CASE("UpxOriginalEntryInFile", "[Dissasm]Upx")
{
    // the original entry point is in the packed data (the unpacked code overlaps it)
    const auto code = MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD, X86_CLEAR_STACK }, 0x10);
    DissasmTestInstance instance(code.file.data(), code.file.size(), false, MakeLayout(code));
    auto& zone = *instance.zone;
    REQUIRE(zone.upxStub.has_value());
    REQUIRE(zone.upxStub->originalEntryPoint == 0x10);
    REQUIRE(zone.upxStub->originalEntryInFile);
    const auto listing = instance.GetListing();
    REQUIRE(listing.find("(OEP) 0x40a010") != std::string::npos);
    REQUIRE(listing.find("no bytes in the file") == std::string::npos);

    // the translation gives a file offset, but not one of the bytes of the address (a section without raw data)
    std::optional<uint64> asked;
    auto initData         = instance.lastInitData;
    initData.hasFileBytes = [&asked](uint64 address) {
        asked = address;
        return false;
    };
    REQUIRE(zone.InitZone(initData));
    REQUIRE(asked == std::optional<uint64>(0x40A010));
    REQUIRE(zone.upxStub.has_value());
    REQUIRE_FALSE(zone.upxStub->originalEntryInFile);
}

TEST_CASE("UpxLabelsOfUser", "[Dissasm]Upx")
{
    const auto code   = MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD, X86_CLEAR_STACK });
    const auto layout = MakeLayout(code);
    DissasmTestInstance instance(code.file.data(), code.file.size(), false, layout);
    auto& zone      = *instance.zone;
    const auto line = zone.GetLabelDisplayLine(code.tailJump);
    REQUIRE(line.has_value());
    REQUIRE(zone.RenameLabel(line.value(), JUMP_NAME, "to_oep"));
    REQUIRE(zone.GetLabelNameAt(code.tailJump) == "to_oep");
    // a new analysis keeps the name
    DissasmAnnotationsImport imported;
    REQUIRE(ReanalyzeCodeZone(zone, instance.lastInitData, imported));
    REQUIRE(zone.upxStub.has_value());
    REQUIRE(zone.GetLabelNameAt(code.tailJump) == "to_oep");
    REQUIRE(instance.GetListing().find("to_oep:") != std::string::npos);

    // the name is taken by a function of the plugin
    auto exported            = layout;
    exported.functionEntries = { { STUB_START + X86_HEAD.size(), { JUMP_NAME, 0, true } } };
    DissasmTestInstance named(code.file.data(), code.file.size(), false, exported);
    REQUIRE(named.zone->GetLabelNameAt(STUB_START + X86_HEAD.size()) == JUMP_NAME);
    REQUIRE(named.zone->GetLabelNameAt(code.tailJump) == std::string(JUMP_NAME) + "_1");
}

TEST_CASE("UpxWithoutDeepScan", "[Dissasm]Upx")
{
    // no labels, the stub is still known (the title of the zone) and its jump has the comment
    const auto code = MakeStub(true, { X64_HEAD, X64_LOOP, X64_RESTORES, X64_CLEAR_STACK });
    DissasmTestInstance instance(code.file.data(), code.file.size(), false, MakeLayout(code));
    auto initData                         = instance.lastInitData;
    initData.enableDeepScanDissasmOnStart = false;
    DissasmCodeZone zone;
    zone.zoneType    = DissasmParseZoneType::DissasmCodeParseZone;
    zone.zoneDetails = instance.zone->zoneDetails;
    REQUIRE(zone.InitZone(initData));
    REQUIRE(zone.upxStub.has_value());
    REQUIRE_FALSE(zone.FindLabelByName(JUMP_NAME).has_value());
    REQUIRE_FALSE(zone.FormatUpxComment(code.tailJump, false).empty());
}

TEST_CASE("UpxNotAStub", "[Dissasm]Upx")
{
    // a function that starts with pushad: pushad; mov esi, 0x40a000; mov edi, 0x401000; popad; jmp
    RequireNoStub(MakeStub(false, { { 0x60, 0xBE, 0x00, 0xA0, 0x40, 0x00, 0xBF, 0x00, 0x10, 0x40, 0x00 }, X86_POPAD }));
    // lea edi, [esi + 0x9000]: after the packed data
    RequireNoStub(MakeStub(false, { { 0x60, 0xBE, 0x00, 0xA0, 0x40, 0x00, 0x8D, 0xBE, 0x00, 0x90, 0x00, 0x00 }, X86_LOOP, X86_POPAD }));
    // no popad before the jump; an instruction between them (inc eax)
    RequireNoStub(MakeStub(false, { X86_HEAD, X86_LOOP }));
    RequireNoStub(MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD, { 0x40 } }));
    // the loop of the stack clearing goes elsewhere
    auto otherLoop = X86_CLEAR_STACK;
    otherLoop[9]   = 0xF6;
    RequireNoStub(MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD, otherLoop }));
    // the end of the stub is not there: the rest of the zone is int3
    auto noTail = MakeStub(false, { X86_HEAD, X86_LOOP });
    std::fill(noTail.file.begin() + static_cast<std::ptrdiff_t>(noTail.tailJump), noTail.file.end(), static_cast<unsigned char>(0xCC));
    RequireNoStub(noTail);
    // a jump inside the stub: to its entry point, to its loop, to itself
    RequireNoStub(MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD }, STUB_START));
    RequireNoStub(MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD }, STUB_START + 16));
    RequireNoStub(MakeStub(true, { X64_HEAD, X64_LOOP, X64_RESTORES, X64_CLEAR_STACK }, STUB_START + 18));
    // x64: the registers in another order, not all of them, pushed in another order
    RequireNoStub(MakeStub(true, { X64_HEAD, X64_LOOP, { 0x5B, 0x5E, 0x5F, 0x5D } }));
    RequireNoStub(MakeStub(true, { X64_HEAD, X64_LOOP, { 0x5D, 0x5F, 0x5E } }));
    auto otherSaves = X64_HEAD;
    std::swap(otherSaves[0], otherSaves[1]);
    RequireNoStub(MakeStub(true, { otherSaves, X64_LOOP, X64_RESTORES }));
    // the code of the other architecture
    auto otherLanguage = MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD });
    otherLanguage.is64 = true;
    RequireNoStub(otherLanguage);
    // an indirect jump: jmp eax
    auto indirect                        = MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD });
    indirect.file[indirect.tailJump]     = 0xFF;
    indirect.file[indirect.tailJump + 1] = 0xE0;
    std::fill(indirect.file.begin() + static_cast<std::ptrdiff_t>(indirect.tailJump) + 2, indirect.file.end(), static_cast<unsigned char>(0xCC));
    RequireNoStub(indirect);

    // a stub that is not at the entry point, a zone without one
    const auto code   = MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD, X86_CLEAR_STACK });
    auto layout       = MakeLayout(code);
    layout.entryPoint = 0;
    RequireNoStub(code, layout);
    layout.entryPoint = NO_ENTRY_POINT;
    RequireNoStub(code, layout);

    // zeros
    for (const bool is64 : { false, true }) {
        const PackedCode zeros{ Bytes(0x200, 0), 0, is64 };
        RequireNoStub(zeros);
    }
}

TEST_CASE("UpxTruncated", "[Dissasm]Upx")
{
    for (const auto& code :
         { MakeStub(false, { X86_HEAD, X86_LOOP, X86_POPAD, X86_CLEAR_STACK }), MakeStub(true, { X64_HEAD, X64_LOOP, X64_RESTORES, X64_CLEAR_STACK }) }) {
        const uint64 stubEnd = code.tailJump + 5;
        for (uint64 size = STUB_START + 1; size <= stubEnd; size++) {
            INFO("size " << size);
            // the zone ends inside the stub, the file goes on: the bytes after the zone are not read
            auto layout = MakeLayout(code);
            layout.size = size;
            DissasmTestInstance shortZone(code.file.data(), code.file.size(), false, layout);
            REQUIRE(shortZone.zone->upxStub.has_value() == (size == stubEnd));
            // the file ends inside the stub, the zone goes on
            layout.size = code.file.size();
            DissasmTestInstance shortFile(code.file.data(), static_cast<size_t>(size), false, layout);
            REQUIRE(shortFile.zone->upxStub.has_value() == (size == stubEnd));
        }
    }
}

TEST_CASE("UpxScanBounds", "[Dissasm]Upx")
{
    const auto withFiller = [](size_t count, unsigned char value) { return MakeStub(false, { X86_HEAD, Bytes(count, value), X86_POPAD, X86_CLEAR_STACK }); };
    // a big decoder (inc eax), bytes that are not instructions in between
    RequireStub(withFiller(0x1000, 0x40), "0x401200");
    RequireStub(MakeStub(false, { X86_HEAD, { 0x0F, 0xFF, 0x0F, 0xFF, 0x90, 0x90 }, X86_POPAD, X86_CLEAR_STACK }), "0x401200");
    // too many instructions, too many bytes (mov eax, 0xb8b8b8b8)
    RequireNoStub(withFiller(0x2000, 0x40));
    RequireNoStub(withFiller(0x4000 / 5 * 5 + 5, 0xB8));
}
