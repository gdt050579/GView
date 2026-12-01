#include "pe.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <set>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

using namespace AppCUI;
using namespace AppCUI::Input;
using namespace AppCUI::Utils;
using namespace AppCUI::Application;
using namespace AppCUI::Controls;
using namespace GView::Utils;
using namespace GView::Type;
using namespace GView;
using namespace GView::View;

constexpr auto OVERLAY_BOOKMARK_VALUE = 0;

GVIEW_PLUGIN_ENTRY_POINTS {
PLUGIN_EXPORT bool Validate(const AppCUI::Utils::BufferView& buf, const std::string_view& extension)
{
    auto dos = buf.GetObject<PE::ImageDOSHeader>();
    if (!dos)
        return false;
    if (dos->e_magic != PE::Constants::IMAGE_DOS_SIGNATURE)
        return false;
    auto nth32 = buf.GetObject<PE::ImageNTHeaders32>(dos->e_lfanew);
    if (!nth32)
        return false;
    return nth32->Signature == PE::Constants::IMAGE_NT_SIGNATURE;
}

PLUGIN_EXPORT TypeInterface* CreateInstance()
{
    return new PE::PEFile();
}

void CreateBufferView(Reference<GView::View::WindowInterface> win, Reference<PE::PEFile> pe)
{
    LocalString<128> tempStr;
    BufferViewer::Settings settings;

    settings.AddZone(0, sizeof(pe->dos), pe->peCols.colMZ, "DOS Header");
    settings.AddZone(pe->dos.e_lfanew, sizeof(pe->nth32), pe->peCols.colPE, "NT Header");
    if (pe->nrSections > 0)
        settings.AddZone(pe->sectStart, pe->nrSections * sizeof(PE::ImageSectionHeader), pe->peCols.colSectDef, "SectDef");

    if (pe->hasOverlay) {
        settings.AddBookmark(OVERLAY_BOOKMARK_VALUE, pe->computedSize);
    }

    // sections
    for (uint32 tr = 0; tr < pe->nrSections; tr++) {
        if ((pe->sect[tr].PointerToRawData != 0) && (pe->sect[tr].SizeOfRawData > 0)) {
            pe->CopySectionName(tr, tempStr);
            settings.AddZone(pe->sect[tr].PointerToRawData, pe->sect[tr].SizeOfRawData, pe->peCols.colSect, tempStr);
            if (tr < 9)
                settings.AddBookmark(tr + 1, pe->sect[tr].PointerToRawData);
        }
    }

    // directories
    auto* dr = pe->dirs;
    for (auto tr = 0; tr < 15; tr++, dr++) {
        if ((dr->VirtualAddress > 0) && (dr->Size > 0)) {
            if (tr == (uint8) PE::DirectoryType::Security) {
                settings.AddZone(dr->VirtualAddress, dr->Size, pe->peCols.colDir[tr], PE::PEFile::DirectoryIDToName(tr));
            } else {
                const auto FA = pe->RVAToFA(dr->VirtualAddress);
                if (FA != PE_INVALID_ADDRESS) {
                    settings.AddZone(FA, dr->Size, pe->peCols.colDir[tr], PE::PEFile::DirectoryIDToName(tr));
                }
            }
        }
    }

    // translation
    settings.SetOffsetTranslationList({ "RVA", "VA" }, pe.ToBase<GView::View::BufferViewer::OffsetTranslateInterface>());

    // set specific color for opcodes
    switch (static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine)) {
    case PE::MachineType::I386:
    case PE::MachineType::IA64:
    case PE::MachineType::AMD64: {
        settings.SetPositionToColorCallback(pe.ToBase<GView::View::BufferViewer::PositionToColorInterface>());
    } break;
    };

    // set entry point
    const uint32 addressOfEntryPoint = pe->hdr64 ? pe->nth64.OptionalHeader.AddressOfEntryPoint : pe->nth32.OptionalHeader.AddressOfEntryPoint;
    settings.SetEntryPointOffset(pe->RVAToFA(addressOfEntryPoint));

    const uint32 pointerToSymbolTable = pe->hdr64 ? pe->nth64.FileHeader.PointerToSymbolTable : pe->nth32.FileHeader.PointerToSymbolTable;
    if (pointerToSymbolTable > 0) {
        const uint64 numberOfSymbols = (uint64) (pe->hdr64 ? pe->nth64.FileHeader.NumberOfSymbols : pe->nth32.FileHeader.NumberOfSymbols);
        settings.AddZone(pointerToSymbolTable, numberOfSymbols * PE::IMAGE_SIZEOF_SYMBOL, pe->peCols.colSectDef, "SymbolTable");

        const auto stringsTableOffset = pointerToSymbolTable + numberOfSymbols * PE::IMAGE_SIZEOF_SYMBOL;
        uint32 stringsTableSize       = 0;
        pe->obj->GetData().Copy(stringsTableOffset, stringsTableSize);

        settings.AddZone(stringsTableOffset, stringsTableSize, pe->peCols.colPE, "StringsTable");
    }

    switch (static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine)) {
    case PE::MachineType::I386:
        settings.SetArchitecture(GView::Dissasembly::Architecture::x86);
        settings.SetDesign(GView::Dissasembly::Design::Intel);
        settings.SetEndianess(GView::Dissasembly::Endianess::Little);
        break;
    case PE::MachineType::IA64:
    case PE::MachineType::AMD64:
        settings.SetArchitecture(GView::Dissasembly::Architecture::x64);
        settings.SetDesign(GView::Dissasembly::Design::Intel);
        settings.SetEndianess(GView::Dissasembly::Endianess::Little);
        break;
    case PE::MachineType::ARM:
    case PE::MachineType::ARMNT:
        settings.SetArchitecture(GView::Dissasembly::Architecture::x86);
        settings.SetDesign(GView::Dissasembly::Design::ARM);
        settings.SetEndianess(GView::Dissasembly::Endianess::Little);
        break;
    case PE::MachineType::ARM64:
        settings.SetArchitecture(GView::Dissasembly::Architecture::x64);
        settings.SetDesign(GView::Dissasembly::Design::ARM);
        settings.SetEndianess(GView::Dissasembly::Endianess::Little);
    default:
        break;
    }

    pe->selectionZoneInterface = win->GetSelectionZoneInterfaceFromViewerCreation(settings);
}

// The known starts of functions: the deep scan of the disassembly labels them even when nothing calls them directly
extern "C++" { // the file is in the extern "C" block of the entry points: the helpers return C++ types
namespace
{
// the compressed integers of the FuncInfo of __CxxFrameHandler4: the low bits of the first byte give the length (0: 1 byte, 01: 2 bytes,
// 011: 3 bytes, 0111: 4 bytes, the value shifted by the length; 1111: the 4 bytes after it), the RVAs are 4 bytes
struct CompressedReader {
    GView::Utils::DataCache& data;
    uint64 offset;
    bool failed = false;

    uint8 Byte()
    {
        uint8 value = 0;
        if (failed) // an offset past a failed read is not followed
            return 0;
        failed |= !data.Copy<uint8>(offset, value);
        offset++;
        return value;
    }
    int32 Int()
    {
        int32 value = 0;
        if (failed)
            return 0;
        failed |= !data.Copy<int32>(offset, value);
        offset += 4;
        return value;
    }
    uint32 Unsigned()
    {
        uint8 first = 0;
        if (failed || !data.Copy<uint8>(offset, first)) {
            failed = true;
            return 0;
        }
        if ((first & 0xF) == 0xF) {
            offset++;
            return static_cast<uint32>(Int());
        }
        const uint32 length = (first & 1) == 0 ? 1 : (first & 3) == 1 ? 2 : (first & 7) == 3 ? 3 : 4;
        uint32 value        = 0;
        for (uint32 index = 0; index < length; index++)
            value |= static_cast<uint32>(Byte()) << (8 * index);
        return value >> length;
    }
};

// the name of a type of the RTTI (the TypeDescriptor of a catch): ".?AVbad_alloc@std@@" -> "std::bad_alloc", ".PEAVCItem@@" ->
// "CItem *"; the other forms (templates, the basic types) as they are
std::string DemangleCatchType(std::string_view name)
{
    std::string_view rest = name.starts_with('.') ? name.substr(1) : name;
    std::string suffix;
    if (rest.starts_with("PEA") || rest.starts_with("PEB")) {
        suffix = rest[2] == 'B' ? " const *" : " *";
        rest.remove_prefix(3);
    } else if (rest.starts_with('?'))
        rest.remove_prefix(1);
    if (!(rest.starts_with("AV") || rest.starts_with("AU")) || !rest.ends_with("@@"))
        return std::string(name);
    rest = rest.substr(2, rest.size() - 4);
    std::vector<std::string_view> parts;
    while (!rest.empty()) {
        const auto at = rest.find('@');
        parts.push_back(rest.substr(0, at));
        rest = at == std::string_view::npos ? std::string_view() : rest.substr(at + 1);
    }
    std::string result;
    for (auto part = parts.rbegin(); part != parts.rend(); ++part) {
        if (part->empty() || part->front() == '?')
            return std::string(name); // a template (?$vector@...), a nested anonymous name
        if (!result.empty())
            result += "::";
        result += *part;
    }
    return result + suffix;
}

// the type a catch takes (HandlerType: adjectives, the RVA of a TypeDescriptor whose name is after the vtable pointer and the spare)
std::string FormatCatchType(Reference<PE::PEFile> pe, GView::Utils::DataCache& data, uint32 adjectives, int32 typeDescriptor)
{
    constexpr uint32 HT_IS_CONST = 1, HT_IS_REFERENCE = 8, HT_IS_STD_DOT_DOT = 0x40;
    if (typeDescriptor == 0 || (adjectives & HT_IS_STD_DOT_DOT))
        return "...";
    const auto fa = pe->RVAToFA(static_cast<uint32>(typeDescriptor) + 16);
    if (fa == PE_INVALID_ADDRESS)
        return "?";
    std::string name;
    for (uint32 index = 0; index < 256; index++) {
        uint8 c = 0;
        if (!data.Copy<uint8>(fa + index, c) || c == 0)
            break;
        if (c < 0x20 || c > 0x7E)
            return "?";
        name += static_cast<char>(c);
    }
    std::string text = (adjectives & HT_IS_CONST) ? "const " : "";
    text += DemangleCatchType(name);
    if (adjectives & HT_IS_REFERENCE)
        text += " &";
    return text;
}

// the C++ exception data of an x64 function (the language specific data of __CxxFrameHandler3 / 4, or of the GS checks that call them:
// the RVA of a FuncInfo, `funcInfo`), [begin, end): RVAs. The funclets are the catch handlers and the unwind actions that are functions of
// .pdata (an unwind action can be another function: a thunk); the try ranges from the IP-to-state map. The data of another handler fails
// the checks: the magic of FuncInfo (FH3), the IP-to-state map inside the function with the states of the unwind map, the counts
bool ReadCppExceptionFunclets(
      Reference<PE::PEFile> pe,
      GView::Utils::DataCache& data,
      uint32 begin,
      uint32 end,
      uint32 funcInfo,
      const std::unordered_set<uint32>& functionStarts,
      std::vector<DissasmViewer::ExceptionFunclet>& funclets,
      std::vector<DissasmViewer::ExceptionObject>& objects)
{
    constexpr uint32 MAX_STATES = 0x4000, MAX_TRY_BLOCKS = 0x400, MAX_CATCHES = 64, MAX_IP_ENTRIES = 0x10000;
    const auto fa = pe->RVAToFA(funcInfo);
    if (funcInfo == 0 || fa == PE_INVALID_ADDRESS)
        return false;
    struct TryBlock {
        int32 low, high;
        std::vector<std::pair<int32, std::string>> catches; // the RVA of the funclet, the type
    };
    std::vector<TryBlock> tryBlocks;
    std::vector<int32> unwindFunclets;
    std::vector<std::tuple<int32, int32, bool>> unwindObjects; // FH4: the destructor (RVA), the object (from the establisher frame), a pointer
    std::vector<std::pair<uint32, int32>> ipStates; // the RVA from which a state holds
    int32 stateCount = 0;
    const auto rvaFa = [&pe](int32 rva) { return rva > 0 ? pe->RVAToFA(static_cast<uint32>(rva)) : PE_INVALID_ADDRESS; };
    // the item `index` of a table of `size` bytes items at an RVA
    const auto itemFa = [&rvaFa](int32 table, uint64 index, uint64 size) {
        const auto start = rvaFa(table);
        return start == PE_INVALID_ADDRESS ? PE_INVALID_ADDRESS : start + index * size;
    };

    uint32 magic = 0;
    if (!data.Copy<uint32>(fa, magic))
        return false;
    if ((magic & 0x1FFFFFFF) >= 0x19930520 && (magic & 0x1FFFFFFF) <= 0x19930522) {
        // __CxxFrameHandler3: FuncInfo { magic, maxState, dispUnwindMap, nTryBlocks, dispTryBlockMap, nIPMapEntries, dispIPToStateMap }
        struct FuncInfo3 {
            uint32 magic;
            int32 maxState, unwindMap;
            uint32 tryBlockCount;
            int32 tryBlockMap;
            uint32 ipCount;
            int32 ipMap;
        } info;
        if (!data.Copy<FuncInfo3>(fa, info) || info.maxState < 0 || static_cast<uint32>(info.maxState) > MAX_STATES || info.tryBlockCount > MAX_TRY_BLOCKS ||
            info.ipCount > MAX_IP_ENTRIES)
            return false;
        stateCount = info.maxState;
        for (int32 state = 0; state < info.maxState; state++) {
            int32 entry[2]; // toState, action
            if (!data.Copy(itemFa(info.unwindMap, state, 8), entry))
                return false;
            if (entry[1] != 0)
                unwindFunclets.push_back(entry[1]);
        }
        for (uint32 index = 0; index < info.ipCount; index++) {
            int32 entry[2]; // ip, state
            if (!data.Copy(itemFa(info.ipMap, index, 8), entry))
                return false;
            if (static_cast<uint32>(entry[0]) >= begin && static_cast<uint32>(entry[0]) < end) // the map has the IPs of the funclets too
                ipStates.emplace_back(static_cast<uint32>(entry[0]), entry[1]);
        }
        if (info.ipCount > 0 && ipStates.empty())
            return false; // the FuncInfo of another function (a catch funclet of ARM64 has the one of its function)
        for (uint32 index = 0; index < info.tryBlockCount; index++) {
            int32 entry[5]; // tryLow, tryHigh, catchHigh, nCatches, dispHandlerArray
            if (!data.Copy(itemFa(info.tryBlockMap, index, 20), entry) || entry[3] < 0 || static_cast<uint32>(entry[3]) > MAX_CATCHES)
                return false;
            TryBlock block{ entry[0], entry[1], {} };
            for (int32 handler = 0; handler < entry[3]; handler++) {
                int32 type[5]; // adjectives, dispType, dispCatchObj, dispOfHandler, dispFrame
                if (!data.Copy(itemFa(entry[4], handler, 20), type))
                    return false;
                block.catches.emplace_back(type[3], FormatCatchType(pe, data, static_cast<uint32>(type[0]), type[1]));
            }
            tryBlocks.push_back(std::move(block));
        }
    } else {
        // __CxxFrameHandler4: a header byte, then the maps (RVAs) and compressed integers
        CompressedReader reader{ data, fa };
        const uint8 header = reader.Byte();
        if (header & 0x80) // reserved
            return false;
        if (header & 4) // BBT flags
            reader.Unsigned();
        const int32 unwindMap   = (header & 8) ? reader.Int() : 0;
        const int32 tryBlockMap = (header & 16) ? reader.Int() : 0;
        int32 ipMap             = reader.Int();
        if (reader.failed)
            return false;
        if (header & 2) { // separated code: the IP-to-state map of each part, the one of this function
            CompressedReader parts{ data, rvaFa(ipMap) };
            const uint32 count = parts.Unsigned();
            ipMap              = 0;
            for (uint32 index = 0; index < count && index < 64 && !parts.failed; index++) {
                const int32 start = parts.Int(), map = parts.Int();
                if (static_cast<uint32>(start) == begin)
                    ipMap = map;
            }
            if (parts.failed)
                return false;
        }
        if (unwindMap != 0) {
            CompressedReader unwind{ data, rvaFa(unwindMap) };
            const uint32 count = unwind.Unsigned();
            if (count > MAX_STATES)
                return false;
            stateCount = static_cast<int32>(count);
            for (uint32 index = 0; index < count && !unwind.failed; index++) {
                const uint32 type = unwind.Unsigned() & 3; // the next offset (>> 2), the type: none, a destructor with an object, an RVA
                if (type == 1 || type == 2) {
                    const int32 destructor = unwind.Int();
                    const auto object      = static_cast<int32>(unwind.Unsigned());
                    unwindObjects.emplace_back(destructor, object, type == 2);
                } else if (type == 3)
                    unwindFunclets.push_back(unwind.Int());
            }
            if (unwind.failed)
                return false;
        }
        if (tryBlockMap != 0) {
            CompressedReader tries{ data, rvaFa(tryBlockMap) };
            const uint32 count = tries.Unsigned();
            if (count > MAX_TRY_BLOCKS)
                return false;
            for (uint32 index = 0; index < count && !tries.failed; index++) {
                TryBlock block{};
                block.low = static_cast<int32>(tries.Unsigned());
                block.high = static_cast<int32>(tries.Unsigned());
                tries.Unsigned(); // catchHigh
                CompressedReader handlers{ data, rvaFa(tries.Int()) };
                const uint32 handlerCount = handlers.Unsigned();
                if (handlerCount > MAX_CATCHES)
                    return false;
                for (uint32 handler = 0; handler < handlerCount && !handlers.failed; handler++) {
                    const uint8 flags        = handlers.Byte(); // adjectives, dispType, dispCatchObj, contIsRVA, the count of continuations
                    const uint32 adjectives  = (flags & 1) ? handlers.Unsigned() : 0;
                    const int32 type         = (flags & 2) ? handlers.Int() : 0;
                    if (flags & 4)
                        handlers.Unsigned();
                    const int32 funclet = handlers.Int();
                    for (uint32 continuation = 0; continuation < ((flags >> 4) & 3u); continuation++) { // RVAs or offsets in the function
                        if (flags & 8)
                            handlers.Int();
                        else
                            handlers.Unsigned();
                    }
                    block.catches.emplace_back(funclet, FormatCatchType(pe, data, adjectives, type));
                }
                if (handlers.failed)
                    return false;
                tryBlocks.push_back(std::move(block));
            }
            if (tries.failed)
                return false;
        }
        if (ipMap != 0) {
            CompressedReader states{ data, rvaFa(ipMap) };
            const uint32 count = states.Unsigned();
            if (count > MAX_IP_ENTRIES)
                return false;
            uint32 ip = begin;
            for (uint32 index = 0; index < count && !states.failed; index++) {
                ip += states.Unsigned();
                ipStates.emplace_back(ip, static_cast<int32>(states.Unsigned()) - 1);
            }
            if (states.failed)
                return false;
        }
    }

    // the checks: the IP-to-state map in the function, in order, with the states of the unwind map; the try blocks on these states
    for (size_t index = 0; index < ipStates.size(); index++)
        if (ipStates[index].first < begin || ipStates[index].first > end || ipStates[index].second < -1 || ipStates[index].second >= std::max(stateCount, 1) ||
            (index > 0 && ipStates[index].first < ipStates[index - 1].first))
            return false;
    for (const auto& block : tryBlocks)
        if (block.low < 0 || block.high < block.low || block.high >= stateCount)
            return false;

    // the funclets: the unwind actions and the catch handlers that are functions of .pdata (once each)
    std::unordered_set<int32> added;
    for (const int32 funclet : unwindFunclets) {
        const auto funcletFa = rvaFa(funclet);
        if (functionStarts.contains(static_cast<uint32>(funclet)) && funcletFa != PE_INVALID_ADDRESS && added.insert(funclet).second)
            funclets.push_back({ funcletFa, false, {}, {} });
    }
    for (const auto& block : tryBlocks) {
        // the code of the try: the runs of the IP-to-state map whose state is one of the try block
        std::vector<std::pair<uint64, uint64>> ranges;
        for (size_t index = 0; index < ipStates.size(); index++) {
            if (ipStates[index].second < block.low || ipStates[index].second > block.high)
                continue;
            const uint32 runEnd   = index + 1 < ipStates.size() ? ipStates[index + 1].first : end;
            const auto rangeBegin = pe->RVAToFA(ipStates[index].first);
            const auto rangeLast  = runEnd > ipStates[index].first ? pe->RVAToFA(runEnd - 1) : PE_INVALID_ADDRESS;
            if (rangeBegin == PE_INVALID_ADDRESS || rangeLast == PE_INVALID_ADDRESS)
                continue;
            if (!ranges.empty() && ranges.back().second == rangeBegin)
                ranges.back().second = rangeLast + 1;
            else
                ranges.emplace_back(rangeBegin, rangeLast + 1);
        }
        for (const auto& [funclet, type] : block.catches) {
            const auto funcletFa = rvaFa(funclet);
            if (functionStarts.contains(static_cast<uint32>(funclet)) && funcletFa != PE_INVALID_ADDRESS && added.insert(funclet).second)
                funclets.push_back({ funcletFa, true, type, ranges });
        }
    }
    // the objects the unwinding destroys (once each slot)
    std::unordered_set<int32> slots;
    for (const auto& [destructor, object, isPointer] : unwindObjects)
        if (slots.insert(object).second) {
            const auto destructorFa = rvaFa(destructor);
            objects.push_back({ object, destructorFa == PE_INVALID_ADDRESS ? 0 : destructorFa, isPointer });
        }
    return !funclets.empty() || !objects.empty();
}

// the language specific data of a function with an exception handler (x64 / ARM64) at `handlerData` (the file offset after the RVA of the
// handler), [begin, end): RVAs; `parts`: its other code (x64: the chained entries, its cold code elsewhere), RVA ranges. The scope table of
// __C_specific_handler (a count, then the scopes { begin, end, handler, target }: every scope inside the function or one of its parts, its
// handler EXCEPTION_EXECUTE_HANDLER (1) or a function of .pdata, its target 0 (__finally) or in the function; `leafHandlers`: ARM64, a
// filter can be a leaf function without .pdata, a handler in the code), else the FuncInfo of the C++ exception handling (the same word is
// its RVA). The data of another handler (the GS cookie) fails the checks
void AddFunctionExceptionData(
      DissasmViewer::Settings& settings,
      Reference<PE::PEFile> pe,
      GView::Utils::DataCache& data,
      uint32 begin,
      uint32 end,
      const std::vector<std::pair<uint32, uint32>>& parts,
      uint64 handlerData,
      const std::unordered_set<uint32>& functionStarts,
      uint8 prologSize,
      uint8 frameRegister,
      uint8 frameOffset,
      bool leafHandlers)
{
    struct ScopeRecord {
        uint32 BeginAddress;
        uint32 EndAddress;
        uint32 HandlerAddress;
        uint32 JumpTarget;
    };
    constexpr uint32 MAX_SCOPES = 64;
    const auto fa         = pe->RVAToFA(begin);
    uint32 scopeCount     = 0;
    if (fa == PE_INVALID_ADDRESS || !data.Copy<uint32>(handlerData, scopeCount))
        return;
    const auto isCode = [&pe](uint32 rva) {
        for (uint32 index = 0; index < pe->nrSections; index++) {
            const auto& section = pe->sect[index];
            if (rva >= section.VirtualAddress && rva - section.VirtualAddress < std::max(section.Misc.VirtualSize, section.SizeOfRawData))
                return (section.Characteristics & (__IMAGE_SCN_MEM_EXECUTE | __IMAGE_SCN_CNT_CODE)) != 0;
        }
        return false;
    };
    // the end of the part of the function that contains an RVA (0: none)
    const auto partEnd = [&](uint32 rva) -> uint32 {
        if (rva >= begin && rva < end)
            return end;
        for (const auto& [partBegin, partLimit] : parts)
            if (rva >= partBegin && rva < partLimit)
                return partLimit;
        return 0;
    };
    std::vector<DissasmViewer::ExceptionScope> scopes;
    bool valid = scopeCount > 0 && scopeCount <= MAX_SCOPES;
    for (uint32 index = 0; index < scopeCount && valid; index++) {
        ScopeRecord scope;
        if (!data.Copy<ScopeRecord>(handlerData + 4 + static_cast<uint64>(index) * sizeof(ScopeRecord), scope)) {
            valid = false;
            break;
        }
        const uint32 scopePartEnd = partEnd(scope.BeginAddress);
        valid                     = scopePartEnd != 0 && scope.BeginAddress < scope.EndAddress && scope.EndAddress <= scopePartEnd + 1 &&
                (scope.HandlerAddress == 1 || functionStarts.contains(scope.HandlerAddress) || (leafHandlers && isCode(scope.HandlerAddress))) &&
                (scope.JumpTarget == 0 ? scope.HandlerAddress != 1 : partEnd(scope.JumpTarget) != 0);
        if (!valid)
            break;
        const auto scopeBegin = pe->RVAToFA(scope.BeginAddress);
        const auto scopeLast  = pe->RVAToFA(scope.EndAddress - 1);
        const auto handler    = scope.HandlerAddress == 1 ? 0 : pe->RVAToFA(scope.HandlerAddress);
        const auto target     = scope.JumpTarget == 0 ? 0 : pe->RVAToFA(scope.JumpTarget);
        valid = scopeBegin != PE_INVALID_ADDRESS && scopeLast != PE_INVALID_ADDRESS && handler != PE_INVALID_ADDRESS && target != PE_INVALID_ADDRESS;
        if (valid)
            scopes.push_back({ scopeBegin, scopeLast + 1, handler, target });
    }
    if (valid) {
        settings.AddExceptionScopes(fa, prologSize, frameRegister, frameOffset, scopes);
        return;
    }
    std::vector<DissasmViewer::ExceptionFunclet> funclets;
    std::vector<DissasmViewer::ExceptionObject> objects;
    if (!ReadCppExceptionFunclets(pe, data, begin, end, scopeCount, functionStarts, funclets, objects))
        return;
    if (!funclets.empty())
        settings.AddExceptionFunclets(fa, prologSize, frameRegister, frameOffset, funclets);
    if (!objects.empty())
        settings.AddExceptionObjects(fa, prologSize, frameRegister, frameOffset, objects);
}

// x64 exception data (.pdata, or the x64 one of an ARM64X image): a RUNTIME_FUNCTION for nearly every function that is not a leaf, with its
// size; the table at `tableRVA`, `tableSize` bytes
void AddX64RuntimeFunctions(DissasmViewer::Settings& settings, Reference<PE::PEFile> pe, GView::Utils::DataCache& data, uint32 tableRVA, uint32 tableSize)
{
    struct RuntimeFunction {
        uint32 BeginAddress;
        uint32 EndAddress;
        uint32 UnwindInfoAddress;
    };
    constexpr uint32 MAX_RUNTIME_FUNCTIONS = 0x100000;
    constexpr uint8 UNW_FLAG_CHAININFO     = 0x4;
    constexpr uint8 UNW_FLAG_HANDLERS      = 0x3; // UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER: a language specific handler and its data
    std::vector<RuntimeFunction> handled;         // the functions with a handler (their scope tables are read after the loop)
    std::unordered_set<uint32> functionStarts;    // the funclets of the scopes are functions of .pdata
    std::vector<std::pair<RuntimeFunction, uint32>> chained; // a chained entry, the start of the entry it chains to
    struct PrimaryFunction {
        uint32 end;
        uint8 prologSize;
    };
    std::unordered_map<uint32, PrimaryFunction> primaries; // the function entries, by start
    const auto start   = tableRVA != 0 ? pe->RVAToFA(tableRVA) : PE_INVALID_ADDRESS;
    const uint32 count = start != PE_INVALID_ADDRESS ? std::min<uint32>(tableSize / sizeof(RuntimeFunction), MAX_RUNTIME_FUNCTIONS) : 0;
    for (uint32 index = 0; index < count; index++) {
        RuntimeFunction function;
        if (!data.Copy<RuntimeFunction>(start + static_cast<uint64>(index) * sizeof(RuntimeFunction), function))
            break;
        if (function.BeginAddress == 0 || function.EndAddress <= function.BeginAddress)
            continue;
        // a chained entry (or an indirect one, odd unwind address) is a part of the function of another entry, not a function start:
        // the entry of that function is the one after its unwind codes (indirect: at the unwind address)
        RuntimeFunction primary;
        if (function.UnwindInfoAddress & 1) {
            const auto at = pe->RVAToFA(function.UnwindInfoAddress & ~1u);
            if (at != PE_INVALID_ADDRESS && data.Copy<RuntimeFunction>(at, primary))
                chained.emplace_back(function, primary.BeginAddress);
            continue;
        }
        uint8 versionAndFlags = 0, prologSize = 0, codeCount = 0;
        const auto unwindInfo = pe->RVAToFA(function.UnwindInfoAddress);
        if (unwindInfo != PE_INVALID_ADDRESS && data.Copy<uint8>(unwindInfo, versionAndFlags) && ((versionAndFlags >> 3) & UNW_FLAG_CHAININFO)) {
            if (data.Copy<uint8>(unwindInfo + 2, codeCount) && data.Copy<RuntimeFunction>(unwindInfo + 4 + 2ull * ((codeCount + 1u) & ~1u), primary))
                chained.emplace_back(function, primary.BeginAddress);
            continue;
        }
        if (unwindInfo != PE_INVALID_ADDRESS)
            data.Copy<uint8>(unwindInfo + 1, prologSize);
        primaries[function.BeginAddress] = { function.EndAddress, prologSize };
        const auto fa = pe->RVAToFA(function.BeginAddress);
        if (fa != PE_INVALID_ADDRESS)
            settings.AddFunctionEntry(fa, {}, DissasmViewer::FunctionEntryType::ExceptionData, function.EndAddress - function.BeginAddress);
        functionStarts.insert(function.BeginAddress);
        if (unwindInfo != PE_INVALID_ADDRESS && ((versionAndFlags >> 3) & UNW_FLAG_HANDLERS))
            handled.push_back(function);
    }
    // the chained entries: a part of the function of their primary entry (followed through the chained ones). Right after it (the
    // padding between them) it is the rest of the function (its size), elsewhere a chunk of it (its cold code: AddFunctionChunk), the
    // parts that follow each other one chunk
    std::sort(chained.begin(), chained.end(), [](const auto& left, const auto& right) { return left.first.BeginAddress < right.first.BeginAddress; });
    std::unordered_map<uint32, uint32> chainedTo;
    for (const auto& [part, parent] : chained)
        chainedTo.emplace(part.BeginAddress, parent);
    std::unordered_map<uint32, uint32> functionEnds; // the extended ones
    struct Chunk {
        uint32 begin, end, function;
    };
    std::vector<Chunk> chunks;
    constexpr uint32 MAX_PADDING = 16;
    for (const auto& [part, parent] : chained) {
        uint32 root = parent;
        for (uint32 steps = 0; steps < 32 && !primaries.contains(root); steps++) {
            const auto next = chainedTo.find(root);
            if (next == chainedTo.end())
                break;
            root = next->second;
        }
        const auto primary = primaries.find(root);
        if (primary == primaries.end() || root == part.BeginAddress)
            continue;
        auto& end = functionEnds.try_emplace(root, primary->second.end).first->second;
        if (part.BeginAddress >= end && part.BeginAddress - end < MAX_PADDING) {
            end = part.EndAddress;
            continue;
        }
        if (!chunks.empty() && chunks.back().function == root && part.BeginAddress >= chunks.back().end && part.BeginAddress - chunks.back().end < MAX_PADDING)
            chunks.back().end = part.EndAddress;
        else
            chunks.push_back({ part.BeginAddress, part.EndAddress, root });
    }
    for (const auto& [root, end] : functionEnds) {
        const auto fa = pe->RVAToFA(root);
        if (fa != PE_INVALID_ADDRESS && end > primaries[root].end)
            settings.AddFunctionEntry(fa, {}, DissasmViewer::FunctionEntryType::ExceptionData, end - root);
    }
    for (const auto& chunk : chunks) {
        const auto fa         = pe->RVAToFA(chunk.begin);
        const auto functionFa = pe->RVAToFA(chunk.function);
        if (fa != PE_INVALID_ADDRESS && functionFa != PE_INVALID_ADDRESS)
            settings.AddFunctionChunk(fa, chunk.end - chunk.begin, functionFa, primaries[chunk.function].prologSize);
    }

    // the language specific data of the functions with a handler: the scope tables of __C_specific_handler, the FuncInfo of C++; the
    // scopes can be in the other parts of the function (its cold code)
    std::unordered_map<uint32, std::vector<std::pair<uint32, uint32>>> partsOf;
    for (const auto& [root, end] : functionEnds)
        if (end > primaries[root].end)
            partsOf[root].emplace_back(primaries[root].end, end);
    for (const auto& chunk : chunks)
        partsOf[chunk.function].emplace_back(chunk.begin, chunk.end);
    const std::vector<std::pair<uint32, uint32>> noParts;
    for (const auto& function : handled) {
        const auto unwindInfo = pe->RVAToFA(function.UnwindInfoAddress);
        struct UnwindHeader {
            uint8 versionAndFlags, prologSize, codeCount, frame; // frame: the register (low 4 bits), its offset / 16 (high 4 bits)
        } header;
        if (!data.Copy<UnwindHeader>(unwindInfo, header))
            continue;
        const uint64 handlerData = unwindInfo + 4 + 2ull * ((header.codeCount + 1u) & ~1u) + 4; // the codes (an even count), the handler RVA
        const auto parts         = partsOf.find(function.BeginAddress);
        AddFunctionExceptionData(
              settings,
              pe,
              data,
              function.BeginAddress,
              function.EndAddress,
              parts != partsOf.end() ? parts->second : noParts,
              handlerData,
              functionStarts,
              header.prologSize,
              header.frame & 0xF,
              header.frame >> 4,
              false);
    }
}

// ARM64X (ARM64 and ARM64EC code in one image, with x64 code: its exception pass-through thunks, the x64 code linked into it): the CHPE
// metadata of the load config (IMAGE_ARM64EC_METADATA) gives the code map, the ranges of each kind of code, and the .pdata of the x64 code
// (the extra table of runtime functions). The x64 ranges, by RVA
struct HybridCodeMap {
    std::vector<std::pair<uint32, uint32>> x64Ranges;
    std::vector<std::pair<uint32, uint32>> arm64ECRanges; // the code of the ARM64EC convention (x4 / x5 for the variadic arguments)
    uint32 x64ExceptionTable     = 0;
    uint32 x64ExceptionTableSize = 0;
    uint32 auxiliaryIAT          = 0; // the RVA of the auxiliary IAT (the slots the ARM64EC code calls the imports through)
};
HybridCodeMap ReadHybridCodeMap(Reference<PE::PEFile> pe, GView::Utils::DataCache& data)
{
    HybridCodeMap result;
    if (static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine) != PE::MachineType::ARM64)
        return result;
    constexpr uint32 CHPE_METADATA_POINTER = 200; // the field of the 64 bit load config
    constexpr uint32 MAX_CODE_RANGES       = 0x10000;
    constexpr uint32 CODE_RANGE_ARM64EC    = 1; // the low 2 bits of the start: 0 ARM64, 1 ARM64EC, 2 AMD64
    constexpr uint32 CODE_RANGE_AMD64      = 2;
    const auto& directory = pe->GetDirectory(PE::DirectoryType::Config);
    const auto config     = directory.VirtualAddress != 0 ? pe->RVAToFA(directory.VirtualAddress) : PE_INVALID_ADDRESS;
    uint32 configSize     = 0;
    uint64 metadataVA     = 0;
    if (config == PE_INVALID_ADDRESS || !data.Copy<uint32>(config, configSize) || configSize < CHPE_METADATA_POINTER + 8 ||
        !data.Copy<uint64>(config + CHPE_METADATA_POINTER, metadataVA) || metadataVA == 0)
        return result;
    const auto metadata = pe->VAtoFA(metadataVA);
    // the version, the RVA of the code map and its count; the extra table of runtime functions and its size (bytes) at 64 / 68
    struct CodeMapHeader {
        uint32 version, codeMap, codeMapCount;
    } header;
    if (metadata == PE_INVALID_ADDRESS || !data.Copy<CodeMapHeader>(metadata, header))
        return result;
    const auto codeMap = header.codeMap != 0 ? pe->RVAToFA(header.codeMap) : PE_INVALID_ADDRESS;
    for (uint32 index = 0; codeMap != PE_INVALID_ADDRESS && index < std::min(header.codeMapCount, MAX_CODE_RANGES); index++) {
        struct CodeRange {
            uint32 startAndKind, length;
        } range;
        if (!data.Copy<CodeRange>(codeMap + 8ull * index, range))
            break;
        const uint32 begin = range.startAndKind & ~3u;
        if ((range.startAndKind & 3) == CODE_RANGE_AMD64 && range.length > 0 && range.length <= 0xFFFFFFFFu - begin)
            result.x64Ranges.emplace_back(begin, begin + range.length);
        else if ((range.startAndKind & 3) == CODE_RANGE_ARM64EC && range.length > 0 && range.length <= 0xFFFFFFFFu - begin)
            result.arm64ECRanges.emplace_back(begin, begin + range.length);
    }
    std::sort(result.x64Ranges.begin(), result.x64Ranges.end());
    if (!data.Copy<uint32>(metadata + 64, result.x64ExceptionTable) || !data.Copy<uint32>(metadata + 68, result.x64ExceptionTableSize))
        result.x64ExceptionTable = result.x64ExceptionTableSize = 0;
    if (!data.Copy<uint32>(metadata + 44, result.auxiliaryIAT))
        result.auxiliaryIAT = 0;
    return result;
}

// ARM64X: the dynamic value relocations of ARM64X (symbol 6 of the DVRT the load config points to) change the image for its x64 view (the one
// an x64 / ARM64EC process maps): the bytes each of them gives, by RVA (an entry of type 1 assigns the 1 << meta bytes after it, type 0 fills
// 1 << meta bytes with zeros; the first one of an RVA kept); the deltas (type 2, pointers moved) are not kept. Empty when the image has none
std::map<uint32, std::vector<uint8>> ReadArm64XAssignments(Reference<PE::PEFile> pe, GView::Utils::DataCache& data)
{
    constexpr uint32 DVRT_OFFSET        = 224; // DynamicValueRelocTableOffset, DynamicValueRelocTableSection of the 64 bit load config
    constexpr uint32 DVRT_SECTION       = 228;
    constexpr uint64 ARM64X_RELOCATIONS = 6; // IMAGE_DYNAMIC_RELOCATION_ARM64X
    constexpr uint32 MAX_DVRT_SIZE      = 0x100000;
    std::map<uint32, std::vector<uint8>> result;
    if (!pe->hdr64 || static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine) != PE::MachineType::ARM64)
        return result;
    const auto& directory = pe->GetDirectory(PE::DirectoryType::Config);
    const auto config     = directory.VirtualAddress != 0 ? pe->RVAToFA(directory.VirtualAddress) : PE_INVALID_ADDRESS;
    uint32 configSize     = 0;
    uint32 dvrtOffset     = 0;
    uint16 dvrtSection    = 0;
    if (config == PE_INVALID_ADDRESS || !data.Copy<uint32>(config, configSize) || configSize < DVRT_SECTION + 2 ||
        !data.Copy<uint32>(config + DVRT_OFFSET, dvrtOffset) || !data.Copy<uint16>(config + DVRT_SECTION, dvrtSection) || dvrtSection == 0 ||
        dvrtSection > pe->nrSections)
        return result;
    const auto table = pe->RVAToFA(static_cast<uint64>(pe->sect[dvrtSection - 1].VirtualAddress) + dvrtOffset);
    uint32 version = 0, size = 0;
    if (table == PE_INVALID_ADDRESS || !data.Copy<uint32>(table, version) || !data.Copy<uint32>(table + 4, size) || version != 1 || size > MAX_DVRT_SIZE)
        return result;
    const uint64 end = table + 8 + size;
    for (uint64 position = table + 8; position + 12 <= end;) {
        uint64 symbol      = 0;
        uint32 relocations = 0;
        if (!data.Copy<uint64>(position, symbol) || !data.Copy<uint32>(position + 8, relocations) || position + 12 + relocations > end)
            return result;
        const uint64 blocksEnd = position + 12 + relocations;
        // the blocks of a base relocation: the RVA of a page, the size of the block, then 16 bit entries (the offset in the page, the type, a
        // meta value)
        for (uint64 block = position + 12; symbol == ARM64X_RELOCATIONS && block + 8 <= blocksEnd;) {
            uint32 page = 0, blockSize = 0;
            if (!data.Copy<uint32>(block, page) || !data.Copy<uint32>(block + 4, blockSize) || blockSize < 8 || block + blockSize > blocksEnd)
                break;
            for (uint64 entry = block + 8; entry + 2 <= block + blockSize;) {
                uint16 value = 0;
                if (!data.Copy<uint16>(entry, value))
                    break;
                entry += 2;
                const uint32 type = (value >> 12) & 3, bytes = 1u << (value >> 14);
                const uint32 rva = page + (value & 0xFFF);
                if (type == 0)
                    result.try_emplace(rva, std::vector<uint8>(bytes, 0));
                else if (type == 1) {
                    std::vector<uint8> assigned(bytes, 0);
                    bool read = true;
                    for (uint32 index = 0; index < bytes && read; index++)
                        read = data.Copy<uint8>(entry + index, assigned[index]);
                    if (read)
                        result.try_emplace(rva, std::move(assigned));
                }
                entry += type == 1 ? bytes : (type == 2 ? 4u : 0u);
            }
            block += blockSize;
        }
        position = blocksEnd;
    }
    return result;
}

// the bytes of the x64 view of an ARM64X image at an RVA: those of the file with the ones the ARM64X relocations give
bool ReadX64ViewBytes(
      Reference<PE::PEFile> pe, GView::Utils::DataCache& data, const std::map<uint32, std::vector<uint8>>& assignments, uint32 rva, uint8* bytes, uint32 size)
{
    const auto fa = pe->RVAToFA(rva);
    if (fa == PE_INVALID_ADDRESS)
        return false;
    for (uint32 index = 0; index < size; index++)
        if (!data.Copy<uint8>(fa + index, bytes[index]))
            return false;
    for (auto it = assignments.lower_bound(rva >= 8 ? rva - 8 : 0); it != assignments.end() && it->first < static_cast<uint64>(rva) + size; ++it)
        for (uint32 index = 0; index < it->second.size(); index++)
            if (const uint64 position = static_cast<uint64>(it->first) + index; position >= rva && position < static_cast<uint64>(rva) + size)
                bytes[position - rva] = it->second[index];
    return true;
}
} // namespace
} // extern "C++"

void AddDissasmFunctionEntries(DissasmViewer::Settings& settings, Reference<PE::PEFile> pe, GView::Utils::DataCache& data)
{
    if (pe->dirs == nullptr)
        return;

    // exports (a forwarded export points to a "dll.function" text inside the export directory, not to code)
    const auto& exportDir = pe->GetDirectory(PE::DirectoryType::Export);
    for (const auto& item : pe->exp) {
        if (item.RVA >= exportDir.VirtualAddress && item.RVA < static_cast<uint64>(exportDir.VirtualAddress) + exportDir.Size)
            continue;
        const auto fa = pe->RVAToFA(item.RVA);
        if (fa != PE_INVALID_ADDRESS)
            settings.AddFunctionEntry(fa, item.Name, DissasmViewer::FunctionEntryType::Export);
    }

    // ARM64 / ARM (Thumb-2) exception data (.pdata): 8 bytes entries, the start of a function and its unwind data: packed (the function
    // length in its bits 2..12) or the RVA of its .xdata record (the function length in the bits 0..17 of its first word); the length is in
    // 4 bytes units for ARM64, in 2 bytes units for ARM, whose function starts have the Thumb bit
    const auto machine = static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine);
    if (machine == PE::MachineType::ARM64 || machine == PE::MachineType::ARMNT) {
        const uint64 lengthUnit = machine == PE::MachineType::ARM64 ? 4 : 2;
        struct Arm64RuntimeFunction {
            uint32 BeginAddress;
            uint32 UnwindData;
        };
        constexpr uint32 MAX_RUNTIME_FUNCTIONS = 0x100000;
        const auto& exceptionDir               = pe->GetDirectory(PE::DirectoryType::Exception);
        const auto start                       = exceptionDir.VirtualAddress != 0 ? pe->RVAToFA(exceptionDir.VirtualAddress) : PE_INVALID_ADDRESS;
        const uint32 count = start != PE_INVALID_ADDRESS ? std::min<uint32>(exceptionDir.Size / sizeof(Arm64RuntimeFunction), MAX_RUNTIME_FUNCTIONS) : 0;
        // ARM64: the functions with an exception handler (the X bit of their .xdata) and the file offset of its data (after the RVA of the
        // handler, past the epilog scopes and the unwind codes)
        struct HandledFunction {
            uint32 begin, end;
            uint64 handlerData;
        };
        std::vector<HandledFunction> handled;
        std::unordered_set<uint32> functionStarts;
        for (uint32 index = 0; index < count; index++) {
            Arm64RuntimeFunction function;
            if (!data.Copy<Arm64RuntimeFunction>(start + static_cast<uint64>(index) * sizeof(Arm64RuntimeFunction), function))
                break;
            if ((function.BeginAddress & ~1u) == 0)
                continue;
            uint64 length     = 0;
            bool fragment     = false; // ARM64: a separated part of a function (its cold code): its unwind codes start with end_c
            const uint32 flag = function.UnwindData & 3;
            if (flag == 1 || flag == 2) { // packed unwind data (2: code without prologue and epilogue, a separated part of a function)
                length   = static_cast<uint64>((function.UnwindData >> 2) & 0x7FF) * lengthUnit;
                fragment = machine == PE::MachineType::ARM64 && flag == 2;
            } else if (flag == 0) {
                uint32 header       = 0;
                const auto xdataFa = pe->RVAToFA(function.UnwindData);
                if (xdataFa != PE_INVALID_ADDRESS && data.Copy<uint32>(xdataFa, header))
                    length = static_cast<uint64>(header & 0x3FFFF) * lengthUnit;
                // the header: the function length (18 bits), the version (2), X (a handler), E (one epilog in the header), the epilog
                // count (5), the code words (5); both 0: an extension word (the epilog count 16 bits, the code words 8)
                uint32 epilogs = (header >> 22) & 0x1F, codeWords = header >> 27, extension = 0;
                uint64 position = xdataFa + 4;
                if (epilogs == 0 && codeWords == 0 && data.Copy<uint32>(position, extension)) {
                    epilogs   = extension & 0xFFFF;
                    codeWords = (extension >> 16) & 0xFF;
                    position += 4;
                }
                // the codes: the prologue then the epilogs; a fragment without prologue (MSVC's cold code after the other functions, reached by
                // a jump of its function or a veneer) starts with end_c (0xE5)
                const uint64 codes = position + (((header >> 21) & 1) ? 0 : 4ull * epilogs);
                uint8 firstCode    = 0;
                fragment = machine == PE::MachineType::ARM64 && xdataFa != PE_INVALID_ADDRESS && codeWords > 0 && data.Copy<uint8>(codes, firstCode) && firstCode == 0xE5;
                if (machine == PE::MachineType::ARM64 && xdataFa != PE_INVALID_ADDRESS && ((header >> 20) & 1) && length > 0 && !fragment)
                    handled.push_back({ function.BeginAddress, function.BeginAddress + static_cast<uint32>(length), codes + 4ull * codeWords + 4 });
            } else
                continue; // 3: reserved (MSVC: its veneers, the RVA of the entry whose unwind data they share)
            const auto fa = pe->RVAToFA(function.BeginAddress & ~1u);
            if (fa != PE_INVALID_ADDRESS && fragment) {
                settings.AddCodeRange(fa, length); // a chunk of its function, not a function start
                settings.AddInstructionBoundary(fa); // as a function entry is (the bytes of a table before it never run into it)
                continue;
            }
            if (fa != PE_INVALID_ADDRESS)
                settings.AddFunctionEntry(fa, {}, DissasmViewer::FunctionEntryType::ExceptionData, length);
            functionStarts.insert(function.BeginAddress & ~1u);
        }
        // the scope tables of __C_specific_handler, the FuncInfo of the C++ exception handling (as x64; no frame register in the data)
        for (const auto& function : handled)
            AddFunctionExceptionData(settings, pe, data, function.begin, function.end, {}, function.handlerData, functionStarts, 0, 0, 0, true);
        // ARM64X: the functions of its x64 code
        const auto hybrid = ReadHybridCodeMap(pe, data);
        if (!hybrid.x64Ranges.empty())
            AddX64RuntimeFunctions(settings, pe, data, hybrid.x64ExceptionTable, hybrid.x64ExceptionTableSize);
        // its ARM64EC code: the variadic arguments of its calls after the fourth are in the stack
        for (const auto& [begin, end] : hybrid.arm64ECRanges)
            if (const auto fa = pe->RVAToFA(begin); fa != PE_INVALID_ADDRESS)
                settings.AddArm64ECCode(fa, end - begin);
    }
    // x64 exception data (.pdata): a RUNTIME_FUNCTION for nearly every function that is not a leaf, with its size
    else if (pe->hdr64) {
        const auto& exceptionDir = pe->GetDirectory(PE::DirectoryType::Exception);
        AddX64RuntimeFunctions(settings, pe, data, exceptionDir.VirtualAddress, exceptionDir.Size);
    }

    // TLS callbacks: run before the entry point (IDA names them TlsCallback_N); the directory fields are 64 bit for PE32+
    const auto& tlsDir = pe->GetDirectory(PE::DirectoryType::TLS);
    const auto tlsFa   = (tlsDir.VirtualAddress != 0 && tlsDir.Size != 0) ? pe->RVAToFA(tlsDir.VirtualAddress) : PE_INVALID_ADDRESS;
    if (tlsFa == PE_INVALID_ADDRESS)
        return;
    const uint32 pointerSize = pe->hdr64 ? 8 : 4;
    auto readPointer         = [&data, pointerSize](uint64 offset, uint64& value) {
        if (pointerSize == 8)
            return data.Copy<uint64>(offset, value);
        uint32 value32 = 0;
        const bool ok  = data.Copy<uint32>(offset, value32);
        value          = value32;
        return ok;
    };
    uint64 callbacksVA = 0;
    if (!readPointer(tlsFa + 3ull * pointerSize, callbacksVA) || callbacksVA == 0) // StartAddressOfRawData, EndAddressOfRawData, AddressOfIndex
        return;
    const auto callbacks = pe->VAtoFA(callbacksVA);
    if (callbacks == PE_INVALID_ADDRESS)
        return;
    constexpr uint32 MAX_TLS_CALLBACKS = 64;
    LocalString<32> name;
    for (uint32 index = 0; index < MAX_TLS_CALLBACKS; index++) {
        uint64 callbackVA = 0;
        if (!readPointer(callbacks + static_cast<uint64>(index) * pointerSize, callbackVA) || callbackVA == 0)
            break;
        const auto fa = pe->VAtoFA(callbackVA);
        if (fa != PE_INVALID_ADDRESS && name.SetFormat("TlsCallback_%u", index))
            settings.AddFunctionEntry(fa, name.ToStringView(), DissasmViewer::FunctionEntryType::TlsCallback);
    }
}

// a pointer of the image (4 or 8 bytes) at a file offset
static bool ReadImagePointer(GView::Utils::DataCache& data, uint64 offset, bool is64, uint64& value)
{
    if (is64)
        return data.Copy<uint64>(offset, value);
    uint32 value32 = 0;
    const bool ok  = data.Copy<uint32>(offset, value32);
    value          = value32;
    return ok;
}

// The delay loaded imports (IMAGE_DELAYLOAD_DESCRIPTOR): the code calls them through their own IAT (call [__imp_Name]), whose slots hold
// the address of a load thunk until the first call (__imp_load_Name: lea rax, [__imp_Name]; jmp __tailMerge_dll). The slots are named
// like the imports, the load thunks and the __tailMerge_ helpers of every DLL are functions (IDA names).
// an import by ordinal (Ordinal:357): the name its DLL exports the ordinal under (certcli.dll: CSPrintErrorLineFile), demangled as the
// other imports; empty when the DLL is not found or does not name it
static std::string ResolveOrdinalImport(
      DissasmViewer::Settings& settings, std::string_view dllName, std::string_view importName, std::u16string_view filePath, bool is32BitImage)
{
    constexpr std::string_view ORDINAL_PREFIX = "Ordinal:";
    if (importName.size() <= ORDINAL_PREFIX.size() || importName.substr(0, ORDINAL_PREFIX.size()) != ORDINAL_PREFIX)
        return {};
    uint32 ordinal = 0;
    for (const char c : importName.substr(ORDINAL_PREFIX.size())) {
        if (c < '0' || c > '9' || ordinal > 0xFFFF)
            return {};
        ordinal = ordinal * 10 + static_cast<uint32>(c - '0');
    }
    auto name = settings.GetImportOrdinalName(dllName, ordinal, filePath, is32BitImage);
    String demangled;
    if (!name.empty() && GView::Utils::Demangle(name.c_str(), demangled))
        return demangled.GetText();
    return name;
}

void AddDissasmDelayImports(DissasmViewer::Settings& settings, Reference<PE::PEFile> pe, GView::Utils::DataCache& data, std::u16string_view filePath)
{
    struct DelayLoadDescriptor {
        uint32 Attributes; // bit 0: the fields are RVAs (VC 6 used VAs)
        uint32 DllNameRVA;
        uint32 ModuleHandleRVA;
        uint32 ImportAddressTableRVA;
        uint32 ImportNameTableRVA;
        uint32 BoundImportAddressTableRVA;
        uint32 UnloadInformationTableRVA;
        uint32 TimeDateStamp;
    };
    constexpr uint32 MAX_DELAY_DLLS      = 1024;
    constexpr uint32 MAX_DELAY_FUNCTIONS = 0x10000;
    constexpr uint32 MAX_NAME_SIZE       = 512;
    const auto& directory                = pe->GetDirectory(PE::DirectoryType::DelayImport);
    if (directory.VirtualAddress == 0 || directory.Size < sizeof(DelayLoadDescriptor))
        return;
    const auto start = pe->RVAToFA(directory.VirtualAddress);
    if (start == PE_INVALID_ADDRESS)
        return;
    const bool is64           = pe->hdr64;
    const uint32 pointerSize  = is64 ? 8 : 4;
    const uint64 ordinalFlag  = is64 ? 0x8000000000000000ull : 0x80000000ull;
    const auto machine        = static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine);
    const bool isX86          = machine != PE::MachineType::ARM64 && machine != PE::MachineType::ARMNT;
    std::set<uint64> namedFunctions; // the file offsets of the thunks / helpers already named
    LocalString<128> text;

    for (uint32 dll = 0; dll < MAX_DELAY_DLLS; dll++) {
        DelayLoadDescriptor descriptor{};
        if (!data.Copy<DelayLoadDescriptor>(start + static_cast<uint64>(dll) * sizeof(DelayLoadDescriptor), descriptor) || descriptor.DllNameRVA == 0)
            break;
        // VC 6: the fields are VAs (32 bit images)
        const uint64 fieldBase = (descriptor.Attributes & 1) ? 0 : pe->imageBase;
        const auto toRVA       = [fieldBase](uint32 value) -> uint64 { return value >= fieldBase ? value - fieldBase : 0; };
        const uint64 iat       = toRVA(descriptor.ImportAddressTableRVA);
        const uint64 names     = toRVA(descriptor.ImportNameTableRVA);
        const auto namesFa     = names != 0 ? pe->RVAToFA(names) : PE_INVALID_ADDRESS;
        if (iat == 0 || namesFa == PE_INVALID_ADDRESS)
            continue;
        // __tailMerge_ + the name of the DLL ('.' and '-' become '_'): certenroll.dll -> __tailMerge_certenroll_dll
        const auto dllName        = pe->ReadString(static_cast<uint32>(toRVA(descriptor.DllNameRVA)), MAX_NAME_SIZE);
        std::string tailMergeName = "__tailMerge_";
        for (const char c : dllName)
            tailMergeName.push_back(c == '.' || c == '-' ? '_' : c);
        // the thunks of the imports by ordinal: __imp_load_certenroll_Ordinal_42 (the ordinals of two DLLs are not the same functions)
        std::string ordinalPrefix = "__imp_load_";
        for (const char c : dllName.substr(0, std::min(dllName.size(), dllName.rfind('.'))))
            ordinalPrefix.push_back(c == '-' ? '_' : c);
        ordinalPrefix += "_Ordinal_";

        for (uint32 index = 0; index < MAX_DELAY_FUNCTIONS; index++) {
            uint64 nameEntry = 0;
            if (!ReadImagePointer(data, namesFa + static_cast<uint64>(index) * pointerSize, is64, nameEntry) || nameEntry == 0)
                break;
            const uint64 slot = iat + static_cast<uint64>(index) * pointerSize;
            std::string rawName;
            std::string ordinalName; // the name of the export of the ordinal in the DLL (its slot and its thunk named after it)
            if (nameEntry & ordinalFlag) {
                text.SetFormat("Ordinal:%u", static_cast<uint32>(nameEntry & 0xFFFF));
                rawName     = text.GetText();
                ordinalName = ResolveOrdinalImport(settings, dllName, rawName, filePath, !is64);
            } else
                rawName = std::string(pe->ReadString(static_cast<uint32>(toRVA(static_cast<uint32>(nameEntry)) + 2), MAX_NAME_SIZE)); // after the hint
            if (rawName.empty())
                continue;
            // the slot, named like a regular import (demangled C++ names); Demangle adds to its output: a new string for every name
            String demangled;
            if (!ordinalName.empty())
                settings.AddMemoryMapping(slot, ordinalName, DissasmViewer::MemoryMappingType::FunctionMapping);
            else if (GView::Utils::Demangle(rawName.c_str(), demangled))
                settings.AddMemoryMapping(slot, demangled.GetText(), DissasmViewer::MemoryMappingType::FunctionMapping);
            else
                settings.AddMemoryMapping(slot, rawName, DissasmViewer::MemoryMappingType::FunctionMapping);

            // the load thunk: the first value of the slot
            const auto slotFa = pe->RVAToFA(slot);
            uint64 thunkVA    = 0;
            if (slotFa == PE_INVALID_ADDRESS || !ReadImagePointer(data, slotFa, is64, thunkVA) || thunkVA < pe->imageBase)
                continue;
            const auto thunkFa = pe->RVAToFA(thunkVA - pe->imageBase);
            if (thunkFa == PE_INVALID_ADDRESS || !namedFunctions.insert(thunkFa).second)
                continue;
            const std::string thunkName = !ordinalName.empty()         ? "__imp_load_" + ordinalName
                                          : (nameEntry & ordinalFlag) ? ordinalPrefix + std::to_string(nameEntry & 0xFFFF)
                                                                      : "__imp_load_" + rawName;
            settings.AddFunctionEntry(thunkFa, thunkName, DissasmViewer::FunctionEntryType::Symbol);

            // the helper the thunk jumps to: x64 lea rax, [rip + slot]; jmp rel32 - x86 mov eax, slot; jmp rel32
            if (!isX86)
                continue;
            uint8 code[12]{};
            const uint32 codeSize = is64 ? 12 : 10;
            bool readCode         = true;
            for (uint32 byte = 0; byte < codeSize && readCode; byte++)
                readCode = data.Copy<uint8>(thunkFa + byte, code[byte]);
            if (!readCode)
                continue;
            const auto dword = [&code](uint32 at) {
                return static_cast<uint32>(code[at]) | (static_cast<uint32>(code[at + 1]) << 8) | (static_cast<uint32>(code[at + 2]) << 16) |
                       (static_cast<uint32>(code[at + 3]) << 24);
            };
            uint64 tailMergeVA = 0;
            if (is64 && code[0] == 0x48 && code[1] == 0x8D && code[2] == 0x05 && code[7] == 0xE9 &&
                thunkVA + 7 + static_cast<int64>(static_cast<int32>(dword(3))) == pe->imageBase + slot)
                tailMergeVA = thunkVA + 12 + static_cast<int64>(static_cast<int32>(dword(8)));
            else if (!is64 && code[0] == 0xB8 && code[5] == 0xE9 && dword(1) == pe->imageBase + slot)
                tailMergeVA = (thunkVA + 10 + static_cast<int64>(static_cast<int32>(dword(6)))) & 0xFFFFFFFFull;
            if (tailMergeVA < pe->imageBase)
                continue;
            const auto tailMergeFa = pe->RVAToFA(tailMergeVA - pe->imageBase);
            if (tailMergeFa != PE_INVALID_ADDRESS && namedFunctions.insert(tailMergeFa).second)
                settings.AddFunctionEntry(tailMergeFa, tailMergeName, DissasmViewer::FunctionEntryType::Symbol);
        }
    }
}

// the RVA a data directory of the optional header (64 bit) has in the x64 view of an ARM64X image (ReadArm64XAssignments); 0 when the
// relocations do not change it
uint32 ReadArm64XDirectory(Reference<PE::PEFile> pe, const std::map<uint32, std::vector<uint8>>& assignments, PE::DirectoryType type)
{
    // the RVA of DataDirectory[type].VirtualAddress: the signature, the file header, 112 bytes of the 64 bit optional header before its
    // directories
    const uint64 directoryField = static_cast<uint64>(pe->dos.e_lfanew) + 4 + 20 + 112 + 8ull * static_cast<uint32>(type);
    const auto assigned         = directoryField <= 0xFFFFFFFFu ? assignments.find(static_cast<uint32>(directoryField)) : assignments.end();
    if (assigned == assignments.end() || assigned->second.size() != 4)
        return 0;
    const auto& bytes  = assigned->second;
    const uint32 value = bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (static_cast<uint32>(bytes[3]) << 24);
    return value != pe->GetDirectory(type).VirtualAddress ? value : 0;
}

// ARM64X: the load config of the x64 view of the image (the one an x64 process maps): the dynamic value relocations of ARM64X (symbol 6 of the
// DVRT the load config points to) give the load config directory of the optional header another RVA in that view, a load config with the
// CFG pointers its x64 code calls through (call cs:__guard_dispatch_icall_fptr) and its own tables; 0 when the image has none
uint32 ReadArm64XLoadConfig(Reference<PE::PEFile> pe, const std::map<uint32, std::vector<uint8>>& assignments)
{
    return ReadArm64XDirectory(pe, assignments, PE::DirectoryType::Config);
}

// ARM64X: the imports of its x64 view (the imports of the ARM64EC code: free / malloc of the UCRT, RtlIsEcCode): the ARM64X relocations fill
// the lookup tables of descriptors that are empty in the native view (DbgHelp: api-ms-win-crt-heap; 9 imports, free called 1756 times through
// the stubs and veneers of the ARM64EC code). Their IAT slots named as the other imports (`importSlots`: the slots named, by RVA). The
// auxiliary IAT of the CHPE metadata (__hybrid_auxiliary_iat: the ARM64EC code calls the imports through it, adrp x16, slot; ldr x16; br x16)
// has the layout of the IAT: its slots get the names of the slots of the IAT, those in a section of data
void AddDissasmArm64XImports(
      DissasmViewer::Settings & settings,
      Reference<PE::PEFile> pe,
      GView::Utils::DataCache & data,
      std::u16string_view filePath,
      const std::map<uint32, std::vector<uint8>>& assignments,
      uint32 auxiliaryIAT,
      std::unordered_map<uint64, std::string>& importSlots)
{
    constexpr uint32 MAX_DESCRIPTORS = 4096;
    constexpr uint32 MAX_FUNCTIONS   = 0x10000;
    constexpr uint32 MAX_NAME_SIZE   = 512;
    if (!pe->hdr64 || static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine) != PE::MachineType::ARM64)
        return;
    const auto read32 = [](const uint8* bytes) { return bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (static_cast<uint32>(bytes[3]) << 24); };
    uint32 directory  = ReadArm64XDirectory(pe, assignments, PE::DirectoryType::Import);
    if (directory == 0)
        directory = pe->GetDirectory(PE::DirectoryType::Import).VirtualAddress;
    LocalString<64> text;
    for (uint32 index = 0; !assignments.empty() && directory != 0 && index < MAX_DESCRIPTORS; index++) {
        // IMAGE_IMPORT_DESCRIPTOR {OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk}
        std::array<uint8, 20> descriptor{};
        if (!ReadX64ViewBytes(pe, data, assignments, directory + 20 * index, descriptor.data(), 20))
            break;
        const uint32 lookupTable = read32(&descriptor[0]), nameRVA = read32(&descriptor[12]), firstThunk = read32(&descriptor[16]);
        if (lookupTable == 0 && nameRVA == 0 && firstThunk == 0)
            break;
        const std::string dllName(pe->ReadString(nameRVA, MAX_NAME_SIZE));
        const uint32 lookup = lookupTable != 0 ? lookupTable : firstThunk;
        for (uint32 entry = 0; firstThunk != 0 && entry < MAX_FUNCTIONS; entry++) {
            std::array<uint8, 8> bytes{};
            if (!ReadX64ViewBytes(pe, data, assignments, lookup + 8 * entry, bytes.data(), 8))
                break;
            const uint64 value = read32(&bytes[0]) | (static_cast<uint64>(read32(&bytes[4])) << 32);
            if (value == 0)
                break;
            const uint64 slot = firstThunk + 8ull * entry;
            if (importSlots.contains(slot))
                continue;
            std::string name;
            if (value >> 63) { // by ordinal
                text.SetFormat("Ordinal:%u", static_cast<uint32>(value & 0xFFFF));
                name = ResolveOrdinalImport(settings, dllName, text.ToStringView(), filePath, false);
                if (name.empty())
                    name = text.GetText();
            } else {
                const std::string rawName(pe->ReadString(static_cast<uint32>(value & 0x7FFFFFFF) + 2, MAX_NAME_SIZE)); // after the hint
                String demangled;
                if (rawName.empty())
                    continue;
                name = GView::Utils::Demangle(rawName.c_str(), demangled) ? std::string(demangled.GetText()) : rawName;
            }
            settings.AddMemoryMapping(slot, name, DissasmViewer::MemoryMappingType::FunctionMapping);
            importSlots.emplace(slot, std::move(name));
        }
    }
    // the auxiliary IAT: its slot n is the one of the slot n of the IAT
    const auto& iat          = pe->GetDirectory(PE::DirectoryType::IAT);
    const auto inDataSection = [&pe](uint64 begin, uint64 end) {
        for (uint32 index = 0; index < pe->nrSections; index++) {
            const auto& section = pe->sect[index];
            if (begin >= section.VirtualAddress &&
                end <= static_cast<uint64>(section.VirtualAddress) + std::max(section.Misc.VirtualSize, section.SizeOfRawData))
                return (section.Characteristics & (__IMAGE_SCN_MEM_EXECUTE | __IMAGE_SCN_CNT_CODE)) == 0;
        }
        return false;
    };
    // (each slot: the size of the IAT directory may pass the end of the section of the auxiliary IAT, d3dcompiler)
    if (auxiliaryIAT == 0 || iat.VirtualAddress == 0 || iat.Size == 0)
        return;
    for (const auto& [slot, name] : importSlots)
        if (const uint64 auxiliarySlot = auxiliaryIAT + (slot - iat.VirtualAddress);
            slot >= iat.VirtualAddress && slot - iat.VirtualAddress < iat.Size && inDataSection(auxiliarySlot, auxiliarySlot + 8))
            settings.AddMemoryMapping(auxiliarySlot, name, DissasmViewer::MemoryMappingType::FunctionMapping);
}

// The CHPE metadata of an ARM64X image (IMAGE_ARM64EC_METADATA of ntimage.h, `metadataVA`: __chpe_metadata): its fields (RVAs, counts), the
// tables it points to (the code map, the auxiliary IATs), and the pointers to the functions of the emulator that the loader fills in, named as
// the compilers name them (mingw-w64 chpe.S, MSVC): the ARM64EC code calls through them, an indirect call is checked by
//   adrp x9, __os_arm64x_check_icall_cfg; ldr x9, [x9, #...]; adrp x10, exit_thunk; add x10, ...; mov x11, target; blr x9; blr x11
// and an exit thunk (an ARM64EC call of x64 code) calls __os_arm64x_dispatch_call_no_redirect
void AddDissasmArm64ECMetadata(
      DissasmViewer::Settings& settings, Reference<PE::PEFile> pe, GView::Utils::DataCache& data, uint64 metadataVA, std::unordered_set<uint64>& named)
{
    if (static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine) != PE::MachineType::ARM64)
        return;
    const auto start = pe->VAtoFA(metadataVA);
    uint32 version   = 0;
    if (start == PE_INVALID_ADDRESS || !data.Copy<uint32>(start, version) || version == 0)
        return;
    using Type = DissasmViewer::DataFieldType;
    // the fields (4 bytes each) and, for the RVAs, the name of what they point to (a table, a pointer of the emulator)
    struct Field {
        Type type;
        std::string_view name;
        std::string_view target;
    };
    constexpr Field fields[] = {
        { Type::Value, "Version", {} },
        { Type::RVA, "CodeMap", "__hybrid_code_map" },
        { Type::Value, "CodeMapCount", {} },
        { Type::RVA, "CodeRangesToEntryPoints", "__x64_code_ranges_to_entry_points" },
        { Type::RVA, "RedirectionMetadata", "__arm64x_redirection_metadata" },
        { Type::RVA, "DispatchCallNoRedirect", "__os_arm64x_dispatch_call_no_redirect" },
        { Type::RVA, "DispatchRet", "__os_arm64x_dispatch_ret" },
        { Type::RVA, "DispatchCall", "__os_arm64x_check_call" },
        { Type::RVA, "DispatchIcall", "__os_arm64x_check_icall" },
        { Type::RVA, "DispatchIcallCfg", "__os_arm64x_check_icall_cfg" },
        { Type::RVA, "AlternateEntryPoint", {} },
        { Type::RVA, "AuxiliaryIAT", "__hybrid_auxiliary_iat" },
        { Type::Value, "CodeRangesToEntryPointsCount", {} },
        { Type::Value, "RedirectionMetadataCount", {} },
        { Type::RVA, "GetX64InformationFunctionPointer", "__os_arm64x_get_x64_information" },
        { Type::RVA, "SetX64InformationFunctionPointer", "__os_arm64x_set_x64_information" },
        { Type::RVA, "ExtraRFETable", "__arm64x_extra_rfe_table" },
        { Type::Value, "ExtraRFETableSize", {} },
        { Type::RVA, "DispatchFptr", "__os_arm64x_dispatch_fptr" },
        { Type::RVA, "AuxiliaryIATCopy", "__hybrid_auxiliary_iat_copy" },
        // version 2
        { Type::RVA, "AuxDelayloadIAT", "__hybrid_auxiliary_delayload_iat" },
        { Type::RVA, "AuxDelayloadIATCopy", "__hybrid_auxiliary_delayload_iat_copy" },
        { Type::Value, "ReservedBitField", {} },
    };
    constexpr uint32 VERSION1_FIELDS = 20;
    const uint32 count               = version >= 2 ? static_cast<uint32>(std::size(fields)) : VERSION1_FIELDS;
    for (uint32 index = 0; index < count; index++) {
        const auto& field = fields[index];
        uint32 value      = 0;
        if (!data.Copy<uint32>(start + 4ull * index, value))
            return;
        settings.AddDataField(metadataVA + 4ull * index, 4, field.type, field.name);
        // a target in the image, not named before (the load config's own names win)
        if (!field.target.empty() && value != 0 && pe->RVAToFA(value) != PE_INVALID_ADDRESS && named.insert(pe->imageBase + value).second)
            settings.AddMemoryMapping(value, field.target, DissasmViewer::MemoryMappingType::TextMapping);
    }
}

// The load config directory (_load_config_used), named like IDA:
// - the variables it points to: the security cookie of /GS (mov rax, cs:__security_cookie in every protected function), the pointers of
//   the Control Flow Guard that the indirect calls go through (call cs:__guard_dispatch_icall_fptr), the tables (__guard_fids_table, ...)
// - the functions: every valid target of an indirect call (the CFG function table: RVAs, with flag bytes after them), the exception
//   handlers of a 32 bit image (the SafeSEH table)
// (`configRVA`: the directory, or the load config of the x64 view of an ARM64X image, ReadArm64XLoadConfig: `name` _load_config_used_x64;
// `named`: the variables and tables a load config named before, a pointer or a table of both views keeps its name and is read once, the
// others of the second one get `suffix`: __guard_dispatch_icall_fptr_x64)
void AddDissasmLoadConfig(
      DissasmViewer::Settings& settings,
      Reference<PE::PEFile> pe,
      GView::Utils::DataCache& data,
      uint32 configRVA,
      std::string_view name,
      std::string_view suffix,
      std::unordered_set<uint64>& named)
{
    const auto before     = named;
    const auto start      = configRVA != 0 ? pe->RVAToFA(configRVA) : PE_INVALID_ADDRESS;
    uint32 size           = 0; // the first field: the size of the structure (it grows with the Windows versions)
    if (start == PE_INVALID_ADDRESS || !data.Copy<uint32>(start, size))
        return;
    const bool is64 = pe->hdr64;
    settings.AddMemoryMapping(configRVA, name, DissasmViewer::MemoryMappingType::TextMapping);
    struct ConfigField {
        uint32 offset32, offset64;
        std::string_view name;
    };
    // the pointers (to variables, to the function pointers of the guards, to tables)
    constexpr ConfigField fields[] = {
        { 32, 40, "__lock_prefix_table" },
        { 60, 88, "__security_cookie" },
        { 64, 96, "__safe_se_handler_table" },
        { 72, 112, "__guard_check_icall_fptr" },
        { 76, 120, "__guard_dispatch_icall_fptr" },
        { 80, 128, "__guard_fids_table" },
        { 104, 160, "__guard_iat_table" },
        { 112, 176, "__guard_longjmp_table" },
        { 120, 192, "__dynamic_value_reloc_table" },
        { 124, 200, "__chpe_metadata" },
        { 132, 216, "__guard_ss_verify_failure_fptr" },
        { 144, 232, "__guard_ss_verify_sp_default" },
        { 156, 248, "__enclave_config" },
        { 160, 256, "__volatile_metadata" },
        { 164, 264, "__guard_eh_cont_table" },
        { 172, 280, "__guard_xfg_check_icall_fptr" },
        { 176, 288, "__guard_xfg_dispatch_icall_fptr" },
        { 180, 296, "__guard_xfg_table_dispatch_icall_fptr" },
        { 184, 304, "__castguard_check_failure_os_handled_fptr" },
        { 188, 312, "__guard_memcpy_fptr" },
    };
    const uint32 pointerSize = is64 ? 8u : 4u;
    // the fields of the directory: a line each in the data zone, named (P: the size of a pointer)
    {
        using Type            = DissasmViewer::DataFieldType;
        constexpr uint8 P     = 0;
        struct Field {
            uint8 size;
            Type type;
            std::string_view name;
        };
        constexpr Field common[] = {
            { 4, Type::Value, "Size" },           { 4, Type::Value, "TimeDateStamp" },    { 2, Type::Value, "MajorVersion" },
            { 2, Type::Value, "MinorVersion" },   { 4, Type::Value, "GlobalFlagsClear" }, { 4, Type::Value, "GlobalFlagsSet" },
            { 4, Type::Value, "CriticalSectionDefaultTimeout" },                          { P, Type::Value, "DeCommitFreeBlockThreshold" },
            { P, Type::Value, "DeCommitTotalFreeThreshold" },                             { P, Type::Pointer, "LockPrefixTable" },
            { P, Type::Value, "MaximumAllocationSize" },                                  { P, Type::Value, "VirtualMemoryThreshold" },
        };
        // the order of these two differs between the layouts
        constexpr Field affinity64[] = { { 8, Type::Value, "ProcessAffinityMask" }, { 4, Type::Value, "ProcessHeapFlags" } };
        constexpr Field affinity32[] = { { 4, Type::Value, "ProcessHeapFlags" }, { 4, Type::Value, "ProcessAffinityMask" } };
        constexpr Field rest[] = {
            { 2, Type::Value, "CSDVersion" },
            { 2, Type::Value, "DependentLoadFlags" },
            { P, Type::Pointer, "EditList" },
            { P, Type::Pointer, "SecurityCookie" },
            { P, Type::Pointer, "SEHandlerTable" },
            { P, Type::Value, "SEHandlerCount" },
            { P, Type::Pointer, "GuardCFCheckFunctionPointer" },
            { P, Type::Pointer, "GuardCFDispatchFunctionPointer" },
            { P, Type::Pointer, "GuardCFFunctionTable" },
            { P, Type::Value, "GuardCFFunctionCount" },
            { 4, Type::Value, "GuardFlags" },
            { 12, Type::Value, "CodeIntegrity" },
            { P, Type::Pointer, "GuardAddressTakenIatEntryTable" },
            { P, Type::Value, "GuardAddressTakenIatEntryCount" },
            { P, Type::Pointer, "GuardLongJumpTargetTable" },
            { P, Type::Value, "GuardLongJumpTargetCount" },
            { P, Type::Pointer, "DynamicValueRelocTable" },
            { P, Type::Pointer, "CHPEMetadataPointer" },
            { P, Type::Pointer, "GuardRFFailureRoutine" },
            { P, Type::Pointer, "GuardRFFailureRoutineFunctionPointer" },
            { 4, Type::Value, "DynamicValueRelocTableOffset" },
            { 2, Type::Value, "DynamicValueRelocTableSection" },
            { 2, Type::Value, "Reserved2" },
            { P, Type::Pointer, "GuardRFVerifyStackPointerFunctionPointer" },
            { 4, Type::Value, "HotPatchTableOffset" },
            { 4, Type::Value, "Reserved3" },
            { P, Type::Pointer, "EnclaveConfigurationPointer" },
            { P, Type::Pointer, "VolatileMetadataPointer" },
            { P, Type::Pointer, "GuardEHContinuationTable" },
            { P, Type::Value, "GuardEHContinuationCount" },
            { P, Type::Pointer, "GuardXFGCheckFunctionPointer" },
            { P, Type::Pointer, "GuardXFGDispatchFunctionPointer" },
            { P, Type::Pointer, "GuardXFGTableDispatchFunctionPointer" },
            { P, Type::Pointer, "CastGuardOsDeterminedFailureMode" },
            { P, Type::Pointer, "GuardMemcpyFunctionPointer" },
        };
        const uint64 directoryVA = pe->imageBase + configRVA;
        uint32 offset            = 0;
        const auto addFields     = [&](const auto& fields) {
            for (const auto& field : fields) {
                const uint32 fieldSize = field.size == P ? pointerSize : field.size;
                if (offset + fieldSize > size)
                    return;
                settings.AddDataField(directoryVA + offset, fieldSize, field.type, field.name);
                offset += fieldSize;
            }
        };
        addFields(common);
        if (is64)
            addFields(affinity64);
        else
            addFields(affinity32);
        addFields(rest);
    }
    const auto readField     = [&](uint32 offset32, uint32 offset64) -> uint64 {
        const uint32 offset = is64 ? offset64 : offset32;
        uint64 value        = 0;
        return offset + pointerSize <= size && ReadImagePointer(data, start + offset, is64, value) ? value : 0;
    };
    for (const auto& field : fields) {
        const uint64 va = readField(field.offset32, field.offset64);
        if (va > pe->imageBase && named.insert(va).second)
            settings.AddMemoryMapping(va - pe->imageBase, std::string(field.name) + std::string(suffix), DissasmViewer::MemoryMappingType::TextMapping);
    }
    // ARM64X: the CHPE metadata (named once, by the load config of the ARM64 view)
    if (const uint64 metadata = is64 ? readField(124, 200) : 0; metadata > pe->imageBase && !before.contains(metadata))
        AddDissasmArm64ECMetadata(settings, pe, data, metadata, named);
    // the CFG function table: an RVA for every valid target of an indirect call, followed by the flag bytes of GuardFlags (bits 28..31)
    constexpr uint32 MAX_TABLE_ENTRIES = 0x100000;
    uint32 guardFlags                  = 0;
    const uint32 flagsOffset           = is64 ? 144 : 88;
    const uint64 functionTable         = readField(80, 128);
    const uint64 functionCount         = readField(84, 136);
    // the entries of the guard tables: an RVA (the function, the IAT slot, the target) and the flag bytes of GuardFlags
    if (flagsOffset + 4 <= size && data.Copy<uint32>(start + flagsOffset, guardFlags)) {
        const uint32 entrySize = 4 + ((guardFlags >> 28) & 0xF);
        struct GuardTable {
            uint32 table32, table64, count32, count64;
            std::string_view entry;
            bool locations; // the targets are places inside the functions (Settings::AddCodeLocation)
        };
        constexpr GuardTable tables[] = {
            { 80, 128, 84, 136, "function", false },
            { 104, 160, 108, 168, "iat entry", false },
            { 112, 176, 116, 184, "longjmp target", true },
            { 164, 264, 168, 272, "eh continuation", true },
        };
        for (const auto& table : tables) {
            const uint64 tableVA = readField(table.table32, table.table64);
            const uint64 count   = readField(table.count32, table.count64);
            if (tableVA <= pe->imageBase || count > MAX_TABLE_ENTRIES || before.contains(tableVA))
                continue;
            const auto tableFa = table.locations ? pe->RVAToFA(tableVA - pe->imageBase) : PE_INVALID_ADDRESS;
            for (uint64 index = 0; index < count; index++) {
                settings.AddDataField(tableVA + index * entrySize, 4, DissasmViewer::DataFieldType::RVA, table.entry);
                if (entrySize > 4)
                    settings.AddDataField(tableVA + index * entrySize + 4, entrySize - 4, DissasmViewer::DataFieldType::Value, "flags");
                uint32 rva = 0;
                if (tableFa != PE_INVALID_ADDRESS && data.Copy<uint32>(tableFa + index * entrySize, rva))
                    if (const auto fa = pe->RVAToFA(rva); fa != PE_INVALID_ADDRESS)
                        settings.AddCodeLocation(fa);
            }
        }
    }
    if (flagsOffset + 4 <= size && data.Copy<uint32>(start + flagsOffset, guardFlags) && functionTable > pe->imageBase && functionCount <= MAX_TABLE_ENTRIES &&
        !before.contains(functionTable)) {
        const uint32 entrySize = 4 + ((guardFlags >> 28) & 0xF);
        const auto tableFa     = pe->RVAToFA(functionTable - pe->imageBase);
        for (uint64 index = 0; tableFa != PE_INVALID_ADDRESS && index < functionCount; index++) {
            uint32 rva = 0;
            if (!data.Copy<uint32>(tableFa + index * entrySize, rva))
                break;
            if (const auto fa = pe->RVAToFA(rva); fa != PE_INVALID_ADDRESS)
                settings.AddFunctionEntry(fa, {}, DissasmViewer::FunctionEntryType::Symbol);
        }
    }
    // the SafeSEH handlers (32 bit): RVAs of functions
    const uint64 handlerTable = is64 ? 0 : readField(64, 96);
    const uint64 handlerCount = is64 ? 0 : readField(68, 104);
    if (handlerTable > pe->imageBase && handlerCount <= MAX_TABLE_ENTRIES) {
        const auto tableFa = pe->RVAToFA(handlerTable - pe->imageBase);
        for (uint64 index = 0; tableFa != PE_INVALID_ADDRESS && index < handlerCount; index++) {
            uint32 rva = 0;
            if (!data.Copy<uint32>(tableFa + index * 4, rva))
                break;
            if (const auto fa = pe->RVAToFA(rva); fa != PE_INVALID_ADDRESS)
                settings.AddFunctionEntry(fa, {}, DissasmViewer::FunctionEntryType::Symbol);
            settings.AddDataField(handlerTable + index * 4, 4, DissasmViewer::DataFieldType::RVA, "handler");
        }
    }
}

// The directories of the image as typed structures of the data zones (IDA): the import descriptors (__IMPORT_DESCRIPTOR_KERNEL32, their
// lookup tables and hint / name entries), the export directory and its tables, the TLS directory (_tls_used) and its callbacks, the debug
// directory and its CodeView record (the PDB)
void AddDissasmDirectoryFields(DissasmViewer::Settings& settings, Reference<PE::PEFile> pe, GView::Utils::DataCache& data)
{
    using Type                    = DissasmViewer::DataFieldType;
    const bool is64               = pe->hdr64;
    const uint32 pointerSize      = is64 ? 8u : 4u;
    const uint64 base             = pe->imageBase;
    constexpr uint32 MAX_ENTRIES  = 0x10000;
    const auto readString         = [&](uint64 rva) {
        std::string text;
        const auto fa = pe->RVAToFA(rva);
        for (uint32 index = 0; fa != PE_INVALID_ADDRESS && index < 512; index++) {
            uint8 c = 0;
            if (!data.Copy<uint8>(fa + index, c) || c == 0)
                break;
            text.push_back(static_cast<char>(c));
        }
        return text;
    };
    // an RVA in a section of data (not executable): the lookup tables and the hint / name entries of the imports are there; a descriptor
    // whose lookup table is in the code (a corrupted one) would type every 8 bytes of the code (cmd: 28000 fields, minutes to count the lines)
    const auto inDataSection = [&pe](uint64 rva) {
        for (uint32 index = 0; index < pe->nrSections; index++) {
            const auto& section = pe->sect[index];
            if (rva >= section.VirtualAddress && rva - section.VirtualAddress < std::max(section.Misc.VirtualSize, section.SizeOfRawData))
                return (section.Characteristics & (__IMAGE_SCN_MEM_EXECUTE | __IMAGE_SCN_CNT_CODE)) == 0;
        }
        return false;
    };
    const auto addFields = [&](uint64 rva, std::initializer_list<std::tuple<uint32, Type, std::string_view>> fields) {
        uint64 offset = 0;
        for (const auto& [size, type, name] : fields) {
            settings.AddDataField(base + rva + offset, size, type, name);
            offset += size;
        }
    };

    // the imports: IMAGE_IMPORT_DESCRIPTOR {OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk} until an empty one
    if (const auto& directory = pe->GetDirectory(PE::DirectoryType::Import); directory.VirtualAddress != 0) {
        for (uint32 index = 0; index < 4096; index++) {
            const uint64 rva = directory.VirtualAddress + index * 20ull;
            const auto fa    = pe->RVAToFA(rva);
            uint32 fields[5] = {};
            if (fa == PE_INVALID_ADDRESS || !data.Copy<uint32>(fa, fields[0]) || !data.Copy<uint32>(fa + 4, fields[1]) || !data.Copy<uint32>(fa + 8, fields[2]) ||
                !data.Copy<uint32>(fa + 12, fields[3]) || !data.Copy<uint32>(fa + 16, fields[4]))
                break;
            if ((fields[0] | fields[3] | fields[4]) == 0)
                break;
            std::string dll = readString(fields[3]);
            if (const auto dot = dll.rfind('.'); dot != std::string::npos)
                dll = dll.substr(0, dot);
            std::string label = "__IMPORT_DESCRIPTOR_";
            for (const char c : dll)
                label.push_back(std::isalnum(static_cast<unsigned char>(c)) ? static_cast<char>(std::toupper(static_cast<unsigned char>(c))) : '_');
            settings.AddMemoryMapping(rva, label, DissasmViewer::MemoryMappingType::TextMapping);
            addFields(rva, { { 4, Type::RVA, "OriginalFirstThunk" }, { 4, Type::Value, "TimeDateStamp" }, { 4, Type::Value, "ForwarderChain" },
                             { 4, Type::RVA, "Name" }, { 4, Type::RVA, "FirstThunk" } });
            // the import lookup table: an RVA of a hint / name entry, or an ordinal (the high bit)
            for (uint32 entry = 0; fields[0] != 0 && entry < MAX_ENTRIES; entry++) {
                const uint64 slotRVA = fields[0] + static_cast<uint64>(entry) * pointerSize;
                const auto slotFa    = pe->RVAToFA(slotRVA);
                uint64 value         = 0;
                if (slotFa == PE_INVALID_ADDRESS || !inDataSection(slotRVA) || !ReadImagePointer(data, slotFa, is64, value) || value == 0)
                    break;
                const bool byOrdinal = (value >> (is64 ? 63 : 31)) != 0;
                if (byOrdinal) {
                    settings.AddDataField(base + slotRVA, pointerSize, Type::Value, "ordinal " + std::to_string(value & 0xFFFF));
                    continue;
                }
                const uint64 hintRVA   = value & 0x7FFFFFFF;
                const std::string name = readString(hintRVA + 2);
                settings.AddDataField(base + slotRVA, pointerSize, Type::RVA, name);
                if (!inDataSection(hintRVA))
                    continue;
                settings.AddDataField(base + hintRVA, 2, Type::Value, "hint");
                if (!name.empty())
                    settings.AddDataField(base + hintRVA + 2, static_cast<uint32>(name.size() + 1), Type::String, "name");
            }
        }
    }

    // the exports: IMAGE_EXPORT_DIRECTORY, the addresses of the functions (by ordinal), the names and their ordinals
    if (const auto& directory = pe->GetDirectory(PE::DirectoryType::Export); directory.VirtualAddress != 0) {
        const auto fa       = pe->RVAToFA(directory.VirtualAddress);
        uint32 fields[10]   = {}; // from Name (offset 12)
        bool ok             = fa != PE_INVALID_ADDRESS;
        for (uint32 index = 0; ok && index < 7; index++)
            ok = data.Copy<uint32>(fa + 12 + index * 4ull, fields[index]);
        if (ok) {
            addFields(directory.VirtualAddress,
                      { { 4, Type::Value, "Characteristics" }, { 4, Type::Value, "TimeDateStamp" }, { 2, Type::Value, "MajorVersion" },
                        { 2, Type::Value, "MinorVersion" }, { 4, Type::RVA, "Name" }, { 4, Type::Value, "Base" }, { 4, Type::Value, "NumberOfFunctions" },
                        { 4, Type::Value, "NumberOfNames" }, { 4, Type::RVA, "AddressOfFunctions" }, { 4, Type::RVA, "AddressOfNames" },
                        { 4, Type::RVA, "AddressOfNameOrdinals" } });
            const uint32 ordinalBase = fields[1], functions = fields[2], names = fields[3];
            const uint32 functionsRVA = fields[4], namesRVA = fields[5], ordinalsRVA = fields[6];
            std::vector<std::string> functionNames(std::min(functions, MAX_ENTRIES));
            for (uint32 index = 0; index < names && index < MAX_ENTRIES; index++) {
                uint32 nameRVA = 0;
                uint16 ordinal = 0;
                const auto nameFa    = pe->RVAToFA(namesRVA + index * 4ull);
                const auto ordinalFa = pe->RVAToFA(ordinalsRVA + index * 2ull);
                if (nameFa == PE_INVALID_ADDRESS || ordinalFa == PE_INVALID_ADDRESS || !data.Copy<uint32>(nameFa, nameRVA) || !data.Copy<uint16>(ordinalFa, ordinal))
                    break;
                const std::string name = readString(nameRVA);
                if (ordinal < functionNames.size())
                    functionNames[ordinal] = name;
                settings.AddDataField(base + namesRVA + index * 4ull, 4, Type::RVA, "name");
                settings.AddDataField(base + ordinalsRVA + index * 2ull, 2, Type::Value, "ordinal");
                if (!name.empty())
                    settings.AddDataField(base + nameRVA, static_cast<uint32>(name.size() + 1), Type::String, "export name");
            }
            for (uint32 index = 0; index < functionNames.size(); index++)
                settings.AddDataField(base + functionsRVA + index * 4ull, 4, Type::RVA,
                                      functionNames[index].empty() ? "ordinal " + std::to_string(ordinalBase + index) : functionNames[index]);
        }
    }

    // TLS: IMAGE_TLS_DIRECTORY (_tls_used) and its callbacks (pointers until 0)
    if (const auto& directory = pe->GetDirectory(PE::DirectoryType::TLS); directory.VirtualAddress != 0) {
        settings.AddMemoryMapping(directory.VirtualAddress, "_tls_used", DissasmViewer::MemoryMappingType::TextMapping);
        addFields(directory.VirtualAddress,
                  { { pointerSize, Type::Pointer, "StartAddressOfRawData" }, { pointerSize, Type::Pointer, "EndAddressOfRawData" },
                    { pointerSize, Type::Pointer, "AddressOfIndex" }, { pointerSize, Type::Pointer, "AddressOfCallBacks" },
                    { 4, Type::Value, "SizeOfZeroFill" }, { 4, Type::Value, "Characteristics" } });
        uint64 callbacks  = 0;
        const auto tlsFa  = pe->RVAToFA(directory.VirtualAddress);
        if (tlsFa != PE_INVALID_ADDRESS && ReadImagePointer(data, tlsFa + 3ull * pointerSize, is64, callbacks) && callbacks > base) {
            for (uint32 index = 0; index < 256; index++) {
                uint64 callback  = 0;
                const auto entry = pe->RVAToFA(callbacks - base + index * static_cast<uint64>(pointerSize));
                if (entry == PE_INVALID_ADDRESS || !ReadImagePointer(data, entry, is64, callback) || callback == 0)
                    break;
                settings.AddDataField(callbacks + index * static_cast<uint64>(pointerSize), pointerSize, Type::Pointer, "callback");
            }
        }
    }

    // the debug directory: IMAGE_DEBUG_DIRECTORY entries; a CodeView record (RSDS): its GUID, age and the path of the PDB
    if (const auto& directory = pe->GetDirectory(PE::DirectoryType::Debug); directory.VirtualAddress != 0) {
        for (uint32 index = 0; index < directory.Size / 28 && index < 64; index++) {
            const uint64 rva = directory.VirtualAddress + index * 28ull;
            addFields(rva, { { 4, Type::Value, "Characteristics" }, { 4, Type::Value, "TimeDateStamp" }, { 2, Type::Value, "MajorVersion" },
                             { 2, Type::Value, "MinorVersion" }, { 4, Type::Value, "Type" }, { 4, Type::Value, "SizeOfData" },
                             { 4, Type::RVA, "AddressOfRawData" }, { 4, Type::Value, "PointerToRawData" } });
            const auto fa = pe->RVAToFA(rva);
            uint32 type = 0, dataSize = 0, dataRVA = 0, signature = 0;
            if (fa == PE_INVALID_ADDRESS || !data.Copy<uint32>(fa + 12, type) || !data.Copy<uint32>(fa + 16, dataSize) || !data.Copy<uint32>(fa + 20, dataRVA))
                continue;
            const auto recordFa = dataRVA != 0 ? pe->RVAToFA(dataRVA) : PE_INVALID_ADDRESS;
            if (type == 2 && dataSize >= 24 && recordFa != PE_INVALID_ADDRESS && data.Copy<uint32>(recordFa, signature) && signature == 0x53445352) { // RSDS
                const std::string pdb = readString(dataRVA + 24);
                addFields(dataRVA, { { 4, Type::Value, "Signature" }, { 16, Type::Value, "Guid" }, { 4, Type::Value, "Age" } });
                settings.AddDataField(base + dataRVA + 24, static_cast<uint32>(pdb.size() + 1), Type::String, "PdbFileName");
            }
        }
    }
}

// x86 MSVC merges .rdata into .text (/MERGE:.rdata=.text): the read-only data starts the section, its last group the debug data
// (.rdata$zzzdbg: the CodeView / POGO records the debug directory points to), then the code (after the zeros of its alignment); the delay
// import descriptors and the names they point to close the section. The RVAs where the code starts and where the read-only data at its
// end starts (0: none); codeStart 0 when the section is not one (its own .rdata section, no debug directory in it, the entry point
// before the code)
struct MergedReadOnlyData {
    uint32 codeStart = 0;
    uint32 tailStart = 0;
};
static MergedReadOnlyData FindMergedReadOnlyData(Reference<PE::PEFile> pe, GView::Utils::DataCache& data, uint32 sectionStart, uint32 sectionEnd, uint32 entryPoint)
{
    struct DebugDirectory {
        uint32 Characteristics, TimeDateStamp;
        uint16 MajorVersion, MinorVersion;
        uint32 Type, SizeOfData, AddressOfRawData, PointerToRawData;
    };
    constexpr uint32 MAX_DEBUG_ENTRIES = 32;
    constexpr uint32 MAX_ALIGNMENT     = 0x100;
    MergedReadOnlyData result;
    const auto& debug = pe->GetDirectory(PE::DirectoryType::Debug);
    if (debug.VirtualAddress < sectionStart || debug.VirtualAddress >= sectionEnd || debug.Size < sizeof(DebugDirectory))
        return result;
    const auto debugFa = pe->RVAToFA(debug.VirtualAddress);
    if (debugFa == PE_INVALID_ADDRESS)
        return result;
    uint32 dataEnd = debug.VirtualAddress + debug.Size;
    for (uint32 index = 0; index < std::min<uint32>(debug.Size / sizeof(DebugDirectory), MAX_DEBUG_ENTRIES); index++) {
        DebugDirectory entry;
        if (!data.Copy<DebugDirectory>(debugFa + static_cast<uint64>(index) * sizeof(DebugDirectory), entry))
            break;
        if (entry.AddressOfRawData >= sectionStart && entry.AddressOfRawData < sectionEnd && entry.SizeOfData < sectionEnd - entry.AddressOfRawData)
            dataEnd = std::max(dataEnd, entry.AddressOfRawData + entry.SizeOfData);
    }
    if (dataEnd >= sectionEnd)
        return result;
    // the zeros of the alignment of the first function
    uint32 codeStart = dataEnd;
    const auto codeFa = pe->RVAToFA(codeStart);
    for (uint8 value = 0; codeFa != PE_INVALID_ADDRESS && codeStart < sectionEnd && codeStart - dataEnd < MAX_ALIGNMENT; codeStart++)
        if (!data.Copy<uint8>(codeFa + (codeStart - dataEnd), value) || value != 0)
            break;
    const bool entryInSection = entryPoint >= sectionStart && entryPoint < sectionEnd;
    if (codeStart >= sectionEnd || (entryInSection && entryPoint < codeStart))
        return result;
    result.codeStart  = codeStart;
    const auto& delay = pe->GetDirectory(PE::DirectoryType::DelayImport);
    if (delay.VirtualAddress > codeStart && delay.VirtualAddress < sectionEnd && (!entryInSection || entryPoint < delay.VirtualAddress))
        result.tailStart = delay.VirtualAddress;
    return result;
}

void CreateDissasmView(Reference<GView::View::WindowInterface> win, Reference<PE::PEFile> pe)
{
    DissasmViewer::Settings settings;

    // one code zone for every executable section (and a data zone for every section of initialized data) (.text, PAGE / INIT of the drivers, CODE of Delphi, UPX1 of the packed files) and for the
    // section of the entry point: the sections are not contiguous in the file and in memory in the same way, a zone keeps the addresses of
    // one section. Only the zone of the entry point has an entry point.
    if (pe->HasPanel(PE::Panels::IDs::Sections)) {
        uint64 entryPoint = pe->hdr64 ? pe->nth64.OptionalHeader.AddressOfEntryPoint : pe->nth32.OptionalHeader.AddressOfEntryPoint;
        entryPoint        = pe->RVAToFA(entryPoint);
        DissasmViewer::DisassemblyLanguage language = pe->hdr64 ? DissasmViewer::DisassemblyLanguage::x64 : DissasmViewer::DisassemblyLanguage::x86;
        if (static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine) == PE::MachineType::ARM64)
            language = DissasmViewer::DisassemblyLanguage::ARM64;
        else if (static_cast<PE::MachineType>(pe->nth32.FileHeader.Machine) == PE::MachineType::ARMNT) {
            language   = DissasmViewer::DisassemblyLanguage::Thumb; // Windows on ARM 32: Thumb-2 only
            entryPoint = pe->RVAToFA(pe->nth32.OptionalHeader.AddressOfEntryPoint & ~1u);
        }

        LocalString<128> sectionName;
        const uint64 fileSize = win->GetObject()->GetData().GetSize();
        const auto hybrid     = ReadHybridCodeMap(pe, win->GetObject()->GetData());
        std::vector<std::pair<uint64, uint64>> zones; // the raw data of the zones added: a malformed file can have sections that overlap
        for (auto tr = 0U; tr < pe->nrSections; tr++) {
            const auto& section = pe->sect[tr];
            const uint64 start  = section.PointerToRawData;
            const uint64 size   = section.SizeOfRawData;
            // the uninitialized data of a data section: the part past its raw data (VirtualSize > SizeOfRawData), a .bss without raw data
            const bool isExecutableSection = (section.Characteristics & (__IMAGE_SCN_MEM_EXECUTE | __IMAGE_SCN_CNT_CODE)) != 0;
            if (!isExecutableSection && section.Misc.VirtualSize > size) {
                pe->CopySectionName(tr, sectionName);
                auto uninitializedName = sectionName.ToStringView();
                uninitializedName      = uninitializedName.substr(0, uninitializedName.find('\0'));
                if (uninitializedName != ".rsrc" && uninitializedName != ".reloc" && uninitializedName != ".pdata")
                    settings.AddUninitializedDataZone(
                          pe->imageBase + section.VirtualAddress + size, section.Misc.VirtualSize - size, language, std::string(uninitializedName) + " (uninitialized)");
            }
            if (size == 0 || start >= fileSize) // UPX0: no bytes in the file
                continue;
            const bool hasEntryPoint = entryPoint != PE_INVALID_ADDRESS && entryPoint >= start && entryPoint - start < size;
            const bool isCode        = (section.Characteristics & (__IMAGE_SCN_MEM_EXECUTE | __IMAGE_SCN_CNT_CODE)) != 0;
            pe->CopySectionName(tr, sectionName);
            auto name = sectionName.ToStringView();
            name      = name.substr(0, name.find('\0')); // the 8 bytes of the name are padded with zeros
            // the initialized data (.rdata, .data, .idata, ...) is a data zone: the strings, the pointers and the labels the code refers to;
            // the resources, the relocations and the exception data are shown by their panels
            const bool isData = !isCode && !hasEntryPoint && (section.Characteristics & __IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 && name != ".rsrc" &&
                                name != ".reloc" && name != ".pdata";
            if (!isCode && !hasEntryPoint && !isData)
                continue;
            const bool overlaps =
                  std::any_of(zones.begin(), zones.end(), [start, size](const auto& zone) { return start < zone.second && zone.first < start + size; });
            if (overlaps)
                continue;
            zones.emplace_back(start, start + size);
            const uint64 dataSize = section.Misc.VirtualSize != 0 ? std::min<uint64>(size, section.Misc.VirtualSize) : size;
            const auto merged     = isData ? MergedReadOnlyData{}
                                           : FindMergedReadOnlyData(
                                                   pe,
                                                   win->GetObject()->GetData(),
                                                   section.VirtualAddress,
                                                   section.VirtualAddress + static_cast<uint32>(dataSize),
                                                   pe->hdr64 ? pe->nth64.OptionalHeader.AddressOfEntryPoint : pe->nth32.OptionalHeader.AddressOfEntryPoint);
            if (isData) // the data, not the file alignment padding after it (VirtualSize < SizeOfRawData); its zeros are variables
                settings.AddDataZone(start, dataSize, language, name);
            else if (merged.codeStart != 0) {
                // .rdata merged into the code section: a data zone for it (its strings, pointers, the load config), a code zone for the code
                const uint64 codeOffset = start + (merged.codeStart - section.VirtualAddress);
                const uint64 tailOffset = merged.tailStart != 0 ? start + (merged.tailStart - section.VirtualAddress) : start + size;
                const std::string dataName = std::string(name) + " (.rdata)";
                settings.AddDataZone(start, codeOffset - start, language, dataName);
                settings.AddDisassemblyZone(codeOffset, tailOffset - codeOffset, hasEntryPoint ? entryPoint : DissasmViewer::NO_ENTRY_POINT, language, name);
                if (tailOffset < start + dataSize)
                    settings.AddDataZone(tailOffset, start + dataSize - tailOffset, language, dataName);
            } else if (!hybrid.x64Ranges.empty()) {
                // ARM64X: the x64 code of the section is a zone of its own, decoded as x64; the part past the code (the alignment) stays
                // with the zone before it
                uint64 pieceStart = start;
                bool pieceIsX64   = false;
                const auto addPiece = [&](uint64 pieceEnd) {
                    if (pieceEnd <= pieceStart)
                        return;
                    const bool pieceHasEntryPoint = hasEntryPoint && entryPoint >= pieceStart && entryPoint < pieceEnd;
                    settings.AddDisassemblyZone(
                          pieceStart,
                          pieceEnd - pieceStart,
                          pieceHasEntryPoint ? entryPoint : DissasmViewer::NO_ENTRY_POINT,
                          pieceIsX64 ? DissasmViewer::DisassemblyLanguage::x64 : language,
                          pieceIsX64 ? std::string(name) + " (x64)" : std::string(name));
                    pieceStart = pieceEnd;
                };
                const uint32 codeEnd = section.VirtualAddress + static_cast<uint32>(dataSize);
                for (const auto& [rangeBegin, rangeEnd] : hybrid.x64Ranges) {
                    if (rangeEnd <= section.VirtualAddress || rangeBegin >= codeEnd)
                        continue;
                    const uint64 begin = start + (std::max(rangeBegin, section.VirtualAddress) - section.VirtualAddress);
                    if (begin < pieceStart)
                        continue; // ranges that overlap
                    addPiece(begin);
                    pieceIsX64 = true;
                    if (rangeEnd >= codeEnd)
                        break;
                    addPiece(start + (rangeEnd - section.VirtualAddress));
                    pieceIsX64 = false;
                }
                addPiece(start + size);
            } else
                settings.AddDisassemblyZone(start, size, hasEntryPoint ? entryPoint : DissasmViewer::NO_ENTRY_POINT, language, name);
        }
    }

    // translation
    settings.SetOffsetTranslationList({ "RVA", "VA" }, pe.ToBase<GView::View::BufferViewer::OffsetTranslateInterface>());

    uint32 typeImageDOSHeader = settings.AddType(
          "ImageDOSHeader",
          R"(UInt16 e_magic;
UInt16 e_cblp;
UInt16 e_cp;
UInt16 e_crlc;
UInt16 e_res[4];)");

    //                uint32 typeImageDOSHeader = settings.AddType(
    //              "ImageDOSHeader",
    //              R"(UInt16 e_magic;
    // UInt16 e_cblp;
    // UInt16 e_cp;
    // UInt16 e_crlc;
    // UInt16 e_cparhdr;
    // UInt16 e_minalloc;
    // UInt16 e_maxalloc;
    // UInt16 e_ss;
    // UInt16 e_sp;
    // UInt16 e_csum;
    // UInt16 e_ip;
    // UInt16 e_cs;
    // UInt16 e_lfarlc;
    // UInt16 e_ovno;
    // UInt16 e_res[4];
    // UInt16 e_oemid;
    // UInt16 e_oeminfo;
    // UInt16 e_res2[10];
    // UInt32 e_lfanew;)");

    settings.AddVariable(0, "ImageDOSHeader", typeImageDOSHeader);

    // LocalString<128> processedName;

    // the imports by ordinal named after the export of their DLL (the prototypes and the names of the arguments of the APIs apply)
    const std::u16string_view filePath = win->GetObject()->GetPath();
    std::unordered_map<uint64, std::string> importSlots; // the slots named, by RVA (the auxiliary IAT of an ARM64X image)
    for (const auto& [RVA, dllIndex, Name] : pe->impFunc) {
        // processedName.SetFormat("%s:%s", pe->impDLL[dllIndex].Name.GetText(), Name.GetText());
        const auto ordinalName = dllIndex < pe->impDLL.size()
                                       ? ResolveOrdinalImport(settings, pe->impDLL[dllIndex].Name.GetText(), Name.ToStringView(), filePath, !pe->hdr64)
                                       : std::string();
        if (!ordinalName.empty())
            settings.AddMemoryMapping(RVA, ordinalName, DissasmViewer::MemoryMappingType::FunctionMapping);
        else
            settings.AddMemoryMapping(RVA, Name, DissasmViewer::MemoryMappingType::FunctionMapping);
        importSlots.try_emplace(RVA, !ordinalName.empty() ? ordinalName : std::string(Name.ToStringView()));
    }
    const auto arm64XAssignments = ReadArm64XAssignments(pe, win->GetObject()->GetData()); // ARM64X: the changes of its x64 view
    AddDissasmArm64XImports(
          settings, pe, win->GetObject()->GetData(), filePath, arm64XAssignments, ReadHybridCodeMap(pe, win->GetObject()->GetData()).auxiliaryIAT, importSlots);
    AddDissasmFunctionEntries(settings, pe, win->GetObject()->GetData());
    AddDissasmDelayImports(settings, pe, win->GetObject()->GetData(), filePath);
    std::unordered_set<uint64> configVariables;
    AddDissasmLoadConfig(
          settings, pe, win->GetObject()->GetData(), pe->GetDirectory(PE::DirectoryType::Config).VirtualAddress, "_load_config_used", {}, configVariables);
    if (const uint32 x64Config = ReadArm64XLoadConfig(pe, arm64XAssignments); x64Config != 0) // ARM64X: the one of its x64 code
        AddDissasmLoadConfig(settings, pe, win->GetObject()->GetData(), x64Config, "_load_config_used_x64", "_x64", configVariables);
    AddDissasmDirectoryFields(settings, pe, win->GetObject()->GetData());

    win->CreateViewer(settings);
}

// the PE vocabulary of HDF.json, resolved once per window (missing symbols are logged; their disclosures are skipped)
void InitPePredicates(Reference<GView::View::WindowInterface> win, Reference<PE::PEFile> pe)
{
    auto hdf = win->GetHDF();
    if (!hdf.IsValid())
        return;
    const std::string_view names[] = { "IsPE",
                                       "HasOverlayData",
                                       "IsSigned",
                                       "HasValidSignature",
                                       "IsLikelyPacked",
                                       "HasRWXSection",
                                       "HasTLSCallbacks",
                                       "UsesDynamicApiResolution",
                                       "ImportsProcessInjectionAPIs",
                                       "ContainsDomain",
                                       "UsesCryptoWallets",
                                       "UsesNetworkAPIs" };
    HDF::PredicateId ids[std::size(names)];
    HDF::EngineInterface::Lookup report;
    if (!hdf->LookupPredicates(names, ids, &report))
        for ([[maybe_unused]] const auto& missing : report.missing)
            LOG_ERROR("HDF: the PE predicate %s is not declared in HDF.json", missing.c_str());
    auto& p                       = pe->predicates;
    p.IsPE                        = ids[0];
    p.HasOverlayData              = ids[1];
    p.IsSigned                    = ids[2];
    p.HasValidSignature           = ids[3];
    p.IsLikelyPacked              = ids[4];
    p.HasRWXSection               = ids[5];
    p.HasTLSCallbacks             = ids[6];
    p.UsesDynamicApiResolution    = ids[7];
    p.ImportsProcessInjectionAPIs = ids[8];
    p.ContainsDomain              = ids[9];
    p.UsesCryptoWallets           = ids[10];
    p.UsesNetworkAPIs             = ids[11];
    p.CheckSuspicDetails          = hdf->Action("CheckSuspicDetails");
    pe->hdf                       = hdf;
}

PLUGIN_EXPORT bool PopulateWindow(Reference<GView::View::WindowInterface> win)
{
    auto pe = win->GetObject()->GetContentType<PE::PEFile>();
    pe->win = win;
    pe->Update();
    InitPePredicates(win, pe);
    if (pe->hdf.IsValid()) {
        // everything disclosed here is part of Init_T(x), the initial extraction the core opened for the window's subject
        const auto subject = win->GetSubject();
        if (HDF::EngineInterface::IsValid(pe->predicates.IsPE))
            pe->hdf->Disclose(subject, pe->predicates.IsPE, { subject });
        if (pe->hasOverlay && HDF::EngineInterface::IsValid(pe->predicates.HasOverlayData))
            pe->hdf->Disclose(subject, pe->predicates.HasOverlayData, { subject, pe->overlaySize });
        pe->EmitHDFStaticHeuristics(pe->hdf, subject);
        // the PE plugin is the tool of <CheckSuspicDetails>(x) for this subject
        pe->predicates.owner = subject;
        if (pe->predicates.CheckSuspicDetails != HDF::INVALID_ACTION_ID)
            pe->hdf->RegisterActionExecutor(pe->predicates.CheckSuspicDetails, subject, Reference<HDF::ActionExecutorInterface>(pe.operator->()));
    }

#ifdef DISSASM_DEV
    CreateDissasmView(win, pe);
    CreateBufferView(win, pe);
#else
    CreateBufferView(win, pe);
    CreateDissasmView(win, pe);
#endif

    if (pe->HasPanel(PE::Panels::IDs::Information))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Information(win->GetObject(), pe)), true);
    if (pe->HasPanel(PE::Panels::IDs::Headers))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Headers(pe, win)), true);
    if (pe->HasPanel(PE::Panels::IDs::Sections))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Sections(pe, win)), false);
    if (pe->HasPanel(PE::Panels::IDs::Directories))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Directories(pe, win)), true);
    if (pe->HasPanel(PE::Panels::IDs::Imports))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Imports(pe, win)), true);
    if (pe->HasPanel(PE::Panels::IDs::Exports))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Exports(pe, win)), true);
    if (pe->HasPanel(PE::Panels::IDs::Resources))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Resources(pe, win)), false);
    if (pe->HasPanel(PE::Panels::IDs::Icons))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Icons(pe, win)), true);
    if (pe->HasPanel(PE::Panels::IDs::Symbols))
        win->AddPanel(Pointer<TabPage>(new PE::Panels::Symbols(pe, win)), false);
    if (pe->HasPanel(PE::Panels::IDs::GoInformation)) {
        win->AddPanel(Pointer<TabPage>(new PE::Panels::GoInformation(win->GetObject(), pe)), true);
        win->AddPanel(Pointer<TabPage>(new PE::Panels::GoFiles(win->GetObject(), pe)), true);
        win->AddPanel(Pointer<TabPage>(new PE::Panels::GoFunctions(pe, win)), false);
    }
    if (pe->HasPanel(PE::Panels::IDs::OpCodes)) {
        win->AddPanel(Pointer<TabPage>(new PE::Panels::OpCodes(win->GetObject(), pe)), true);
    }

    return true;
}

// static metadata: the HDF vocabulary the PE plugin discloses (checked against HDF.json by "GView hdf validate")
PLUGIN_EXPORT void RegisterPlugin(Reference<GView::PluginRegistry> registry)
{
    auto& v = registry->HDFVocabulary();
    v.Predicate("IsPE", { { "x", "Subject" } }, "{x} is a PE file");
    v.Predicate("HasOverlayData", { { "x", "Subject" }, { "size", "Int" } }, "{x} has {size} bytes of overlay data");
    v.Predicate("IsSigned", { { "x", "Subject" } }, "{x} has an Authenticode signature");
    v.Predicate("HasValidSignature", { { "x", "Subject" } }, "the signature of {x} is valid");
    v.Predicate(
          "IsLikelyPacked",
          { { "x", "Subject" }, { "hint", "String" }, { "section", "String" }, { "entropy", "Real" } },
          "{x} is likely packed ({hint}): section {section} has entropy {entropy}");
    v.Predicate("HasRWXSection", { { "x", "Subject" }, { "section", "String" }, { "size", "Int" } }, "section {section} of {x} is RWX (size {size})");
    v.Predicate("HasTLSCallbacks", { { "x", "Subject" }, { "count", "Int" } }, "{x} defines {count} TLS callback(s)");
    v.Predicate(
          "UsesDynamicApiResolution",
          { { "x", "Subject" }, { "count", "Int" }, { "sample", "String" } },
          "{x} likely resolves APIs dynamically ({count} indicators, e.g. {sample})");
    v.Predicate(
          "ImportsProcessInjectionAPIs",
          { { "x", "Subject" }, { "count", "Int" }, { "sample", "String" } },
          "{x} imports {count} process-injection related APIs (e.g. {sample})");
    // <CheckSuspicDetails>(x): what a stealer looks like in a PE (the running example of the HDF chapter)
    v.Sort("Domain", "String");
    v.Predicate("ContainsDomain", { { "x", "Subject" }, { "d", "Domain" } }, "{x} contains the domain {d}");
    v.Predicate("UsesCryptoWallets", { { "x", "Subject" } }, "{x} accesses crypto wallets");
    v.Predicate("UsesNetworkAPIs", { { "x", "Subject" } }, "{x} uses network APIs");
    v.Action("CheckSuspicDetails", { { "x", "Subject" } }, "Look for suspicious details in {x}");
}

PLUGIN_EXPORT void UpdateSettings(IniSection sect)
{
    sect["Pattern"]      = "magic:4D 5A";
    sect["Priority"]     = 1;
    sect["Description"]  = "Portable executable format for Windows OS binaries";
    sect["OpCodes.Mask"] = (uint32) GView::Dissasembly::Opcodes::All;

    LocalString<128> buffer;
    for (const auto& command : PE::PE_COMMANDS) {
        buffer.SetFormat("Command.%s", command.Caption);
        sect[buffer.GetText()] = command.DefaultKey;
    }
}
}
