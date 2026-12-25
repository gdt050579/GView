#pragma once

#include "Internal.hpp"

#include <unordered_map>
#include <utility>
#include <deque>
#include <optional>
#include <set>
#include <chrono>
#include <list>
#include <cassert>
#include <capstone/capstone.h>

#include "AdvancedSelection.hpp"
#include "DissasmAssistantRequest.hpp"
#include "DissasmDataTypes.hpp"
#include "Config.hpp"
#include "DissasmCache.hpp"
#include "DissasmReplayHost.hpp"

class DissasmTestInstance;

namespace GView
{
namespace View
{
    namespace DissasmViewer
    {
        using namespace AppCUI;

        inline char* portable_strdup(const char* s)
        {
#if defined(_WIN32)
            return _strdup(s);
#else
            return strdup(s);
#endif
        }

        static constexpr size_t CACHE_OFFSETS_DIFFERENCE      = 500;
        static constexpr size_t DISSASM_MAX_CACHED_LINES      = 50;
        static constexpr size_t DISSASM_INITIAL_EXTENDED_SIZE = 1;
        static constexpr size_t DISSAM_MINIMUM_COMMENTS_X     = 50;
        static constexpr size_t DISSAM_MAXIMUM_STRING_PREVIEW = 180;
        static constexpr size_t DISSASM_MINIMUM_STRING_PREVIEW = 3; // shorter texts are rarely strings (random bytes, small numbers)

        // x86/x64: a cached offset (zone line <-> file offset) is kept every DISSASM_INSTRUCTION_OFFSET_MARGIN bytes of code, so decoding
        // any line never needs more than the bytes between two cached offsets
        static constexpr uint64 DISSASM_INSTRUCTION_OFFSET_MARGIN = 500;
        static constexpr uint64 DISSASM_MAX_INSTRUCTION_SIZE      = 15;
        // a line: an instruction, or the padding up to the next 16 bytes aligned address (align 0x10, DecodeX86Line)
        static constexpr uint64 DISSASM_MAX_LINE_SIZE             = 16;
        static constexpr uint64 DISSASM_NO_PADDING_ALIGNMENT      = UINT64_MAX; // DecodeX86Line: every padding instruction is a line
        // the zones of the uninitialized data (AddUninitializedDataZone) have no bytes in the file: they get file offsets from here on (after
        // the end of any file, one space of DISSASM_UNINITIALIZED_ZONE_SPACE each, in their order), their bytes read as zeros (GetZoneBytes)
        static constexpr uint64 DISSASM_UNINITIALIZED_ZONES_BASE = 1ull << 62;
        static constexpr uint64 DISSASM_UNINITIALIZED_ZONE_SPACE = 1ull << 40;
        static constexpr uint64 DISSASM_MAX_UNINITIALIZED_ZONE   = 64ull * 1024 * 1024;

        // DecodeX86Line: the instruction set of a zone; 32 bit ARM: the mode at every address (ARM, Thumb, data), from its changes
        struct DissasmInstructionSet {
            enum class Kind : uint8 { X86, Arm64, Arm32 };
            Kind kind               = Kind::X86;
            bool uninitialized      = false; // the data lines of an uninitialized zone have no values: dd ? / db 0x10 dup(?)
            ArmCodeMode defaultMode = ArmCodeMode::Arm;
            std::vector<std::pair<uint64, ArmCodeMode>> modeChanges; // relative address -> the mode from there on, sorted
            ArmCodeMode ModeAt(uint64 address) const
            {
                const auto next = std::upper_bound(
                      modeChanges.begin(), modeChanges.end(), address, [](uint64 value, const std::pair<uint64, ArmCodeMode>& change) { return value < change.first; });
                return next == modeChanges.begin() ? defaultMode : (next - 1)->second;
            }
            // the data inside the code found by the analysis (the jump tables of the switches) or defined by the user (IDA D / A): data lines
            // of `unit` bytes (1, 2, 4, 8), or a string (ASCII_STRING, UTF16_STRING)
            static constexpr uint8 ASCII_STRING = 0;
            static constexpr uint8 UTF16_STRING = 0x10;
            static constexpr uint8 BYTES_ROW    = 0x20; // the bytes of a data zone that are not a string / a pointer: rows of up to 16 bytes
            // the address of a reference: the value (a VA), the image base plus the value (an RVA), the address of the value plus the value (a
            // signed offset from the field)
            static constexpr uint8 REFERENCE_VA       = 0;
            static constexpr uint8 REFERENCE_RVA      = 1;
            static constexpr uint8 REFERENCE_RELATIVE = 2;
            static bool IsValidDataUnit(uint64 unit)
            {
                return unit == ASCII_STRING || unit == UTF16_STRING || unit == 1 || unit == 2 || unit == 4 || unit == 8;
            }
            struct DataRange {
                uint64 start; // relative addresses [start, end)
                uint64 end;
                uint8 unit;
                bool isOffset = false; // the values (4 / 8 bytes) are addresses: shown with the name of what they point to
                uint8 reference = REFERENCE_VA; // isOffset: how a value gives its address
                bool operator==(const DataRange&) const = default;
            };
            std::vector<DataRange> dataRanges; // sorted, not overlapping
            // the padding instructions (nop / int3) that the code reaches (a fall through, a branch target): instructions, never an align
            // line (IDA: align only for the bytes no code reaches). Relative addresses, sorted
            std::vector<uint64> reachablePadding;
            const DataRange* DataRangeAt(uint64 address) const
            {
                const auto next = std::upper_bound(
                      dataRanges.begin(), dataRanges.end(), address, [](uint64 value, const DataRange& range) { return value < range.start; });
                return next != dataRanges.begin() && address < (next - 1)->end ? &*(next - 1) : nullptr;
            }
            // the start of the first range after `address` (an instruction never runs into it)
            std::optional<uint64> NextDataRangeStart(uint64 address) const
            {
                const auto next = std::upper_bound(
                      dataRanges.begin(), dataRanges.end(), address, [](uint64 value, const DataRange& range) { return value < range.start; });
                return next != dataRanges.end() ? std::optional<uint64>(next->start) : std::nullopt;
            }
            // adds the range (inside [0, codeSize)) when it overlaps no other one; false when it was not added
            bool AddDataRange(const DataRange& range)
            {
                if (range.end <= range.start)
                    return false;
                const auto next = std::upper_bound(
                      dataRanges.begin(), dataRanges.end(), range.start, [](uint64 value, const DataRange& item) { return value < item.start; });
                if ((next != dataRanges.end() && next->start < range.end) || (next != dataRanges.begin() && (next - 1)->end > range.start))
                    return false;
                dataRanges.insert(next, range);
                return true;
            }
        };
        static constexpr uint64 DISSASM_MAX_CODE_WINDOW_SIZE      = 4096;

        static constexpr uint32 DISSASM_ASSISTANT_FUNCTION_NAMES_TO_REQUEST = 5;

        enum class QueryTypeSmartAssistant : uint8 { FunctionName, ExplainCode, ConvertToHighLevel, FunctionNameAndExplanation, MitreTechiques };

        struct QuerySmartAssistantParams {
            bool stopAtTheEndOfTheFunction;
            bool displayPromptUsesMnemonicParam;
            bool includeComments;
            std::string_view mnemonicStarsWith, mnemonicStartsWithError;
            std::string_view displayPrompt;
            std::string_view prompt;
            // selection based queries: the code starts at the selected line (not below a function label) and at most `maxLines`
            // zone lines are analysed (0 = the default limit)
            bool startsAtSelectedLine;
            uint32 maxLines;
        };

        struct DisassemblyZone {
            uint64 startingZonePoint;
            uint64 size;
            uint64 entryPoint; // NO_ENTRY_POINT: the zone has none
            DisassemblyLanguage language;
            std::string name{};  // shown in the title of the zone (a section name), not saved in the cache
            bool isData = false; // a data zone (AddDataZone): no instructions, its bytes are data lines
            // an uninitialized data zone (AddUninitializedDataZone): its VA, its file offset is from DISSASM_UNINITIALIZED_ZONES_BASE
            bool isUninitialized  = false;
            uint64 virtualAddress = 0;

            bool HasEntryPoint() const
            {
                return entryPoint >= startingZonePoint && entryPoint - startingZonePoint < size;
            }

            // the validation record of the zone: the hash of its bytes (`hashWholeZone` false: only the first data cache window, as the
            // caches saved before did) and its fields
            bool ToBuffer(std::vector<std::byte>& buffer, Reference<GView::Object> obj, bool hashWholeZone = true) const;
        };
        // the analysis of a zone is valid for the other details (the name is only shown)
        bool HaveSameAnalysis(const DisassemblyZone& first, const DisassemblyZone& second);
        // a zone of the plugin changed by the user and the zones that replace it, in the order of their offsets (DissasmZoneEdit.hpp)
        struct DissasmZoneEdit {
            DisassemblyZone original;
            std::vector<DisassemblyZone> zones;
        };

        enum class InternalDissasmType : uint8 {
            UInt8,
            UInt16,
            UInt32,
            UInt64,
            Int8,
            Int16,
            Int32,
            Int64,
            AsciiZ,
            Utf16Z,
            Utf32Z,
            UnidimnsionalArray,
            BidimensionalArray,
            UserDefined,
            CustomTypesStartingId
        };

        struct DissasmStructureType {
            InternalDissasmType primaryType{ InternalDissasmType::CustomTypesStartingId };
            std::string_view name{};

            uint32 secondaryType{ 0 };
            uint32 width{ 0 };
            uint32 height{ 0 };

            std::vector<DissasmStructureType> internalTypes{};
            // UserDefined: the rule its own fields are placed by (a structure inside another one keeps its rule)
            StructureAlignment alignment{ StructureAlignment::Packed };

            // lines of the type when it is expanded: its own line and the ones of its fields / cells
            uint32 GetExpandedSize() const;
            // bytes of the file covered by the type, with the padding of its alignment, saturated. The size of a string depends on the data,
            // the type alone can not tell it: a string counts as 0 here, a type with strings gives only the bytes of its other fields
            // (HasDataDependentSize). The real size comes from BuildStructureLines
            uint64 GetByteSize() const;
            bool HasDataDependentSize() const;
            // the alignment of the type, at least 1: a primitive - its size, a string - its code unit, an array - its cell, a structure - the
            // largest one of its fields
            uint32 GetAlignment() const;
            // the alignment of a field of this structure: the one of its type, limited by the rule of the structure
            uint32 GetFieldAlignment(const DissasmStructureType& field) const;

            DissasmStructureType() = default;
            DissasmStructureType(InternalDissasmType primary, std::string_view name, uint32 secondary = 0, uint32 width = 0, uint32 height = 0)
                : primaryType(primary), name(name), secondaryType(secondary), width(width), height(height)
            {
            }
        };

        // a structure placed, changed or deleted by the user at a file offset (DissasmStructureEdit.hpp)
        struct DissasmStructureEdit {
            std::optional<DissasmStructureType> original;  // the one of the plugin; none: the plugin placed nothing there
            uint64 originalSize = 0;                       // the bytes it covers, with its strings
            std::optional<DissasmStructureType> structure; // the one of the user; none: the structure of the plugin is deleted
            uint64 size = 0;
        };

        enum class DissasmParseZoneType : uint8 { StructureParseZone, DissasmCodeParseZone, CollapsibleAndTextZone };

        struct ParseZone {
            // zones are owned through std::unique_ptr<ParseZone>, the derived members must be destroyed as well
            virtual ~ParseZone() = default;

            uint32 startLineIndex;
            uint32 endingLineIndex;
            uint32 extendedSize;
            // uint32 textLinesOffset;
            uint16 zoneID; // TODO: maybe can be replaced by the index in an array
            bool isCollapsed = false; // set by the layout; a zone created outside of it (the tests) is expanded

            DissasmParseZoneType zoneType;
        };

        // a zero terminated string of a structure: at most this many code units are read, the terminator included
        static constexpr uint32 DISSASM_MAX_STRUCTURE_STRING_UNITS = 4096;
        // lines of the rows and cells of one array: the cells after them are not expanded (the array line tells it)
        static constexpr uint32 DISSASM_MAX_ARRAY_LINES = 16384;

        enum class DissasmStringEnd : uint8 { Terminator, EndOfFile, TooLong };

        struct DissasmStringExtent {
            uint32 size          = 0; // bytes, with the terminator when there is one
            DissasmStringEnd end = DissasmStringEnd::EndOfFile;
        };

        // a line of an expanded structure zone
        struct DissasmStructureLine {
            const DissasmStructureType* type; // inside DissasmParseStructureZone::dissasmType
            uint64 offset;                    // the file offset of the value
            uint32 level;                     // 0: the structure, 1: its fields ...
            DissasmStringExtent string;       // AsciiZ, Utf16Z, Utf32Z
        };

        struct DissasmParseStructureZone : public ParseZone {
            DissasmStructureType dissasmType;
            uint64 textFileOffset; // the file offset of the structure
            // every line of the expanded structure (extendedSize + 1), computed once: the offset of a field depends on the size of the
            // strings before it. A collapsed zone shows only the first one
            std::vector<DissasmStructureLine> lines;
        };

        // bytes of a code unit of a string type, 0 for the other types
        uint32 GetStringUnitSize(InternalDissasmType type);
        // looks for the terminator of the string found at `offset`: DISSASM_MAX_STRUCTURE_STRING_UNITS, the end of the file and what the data
        // cache returns are the limits
        DissasmStringExtent MeasureStructureString(Reference<GView::Object> obj, uint64 offset, uint32 unitSize);
        // the text of a string line: quoted, on at most `maxCharacters` characters (printable ASCII), "..." after a text that does not fit and
        // a note for a string without a terminator. Little endian code units, the ones that are not printable ASCII are escaped
        std::string FormatStructureString(const DissasmStructureLine& line, Reference<GView::Object> obj, uint32 maxCharacters);
        // the line of an array: its dimensions, its name and a note when it has more cells than the expanded ones
        std::string FormatArrayTitle(const DissasmStructureType& type);
        // the definition SettingsData::ParseStructureDefinition reads back as the same fields ("UInt32 x;UInt8 m[2][3];"), without the name and
        // the alignment of the structure; empty for a type that can not be written as a definition
        std::string FormatStructureDefinition(const DissasmStructureType& type);
        // adds the lines of the type placed at `offset`; returns the end (exclusive) of its bytes, saturated
        uint64 BuildStructureLines(
              const DissasmStructureType& type, uint64 offset, Reference<GView::Object> obj, std::vector<DissasmStructureLine>& lines, uint32 level = 0);

        struct CollapsibleAndTextData {
            uint64 startingOffset;
            uint64 size;

            bool canBeCollapsed;
        };

        struct CollapsibleAndTextZone : public ParseZone {
            CollapsibleAndTextData data;
        };

        struct AsmOffsetLine {
            uint64 offset;
            uint32 line;
        };

        struct DissasmCodeZone;
        struct X86OperandsInfo;
        struct MemoryMappingEntry;
        struct DissasmDataField;
        struct DissasmInsnExtractLineParams {
            Reference<GView::Object> obj;
            uint32 asmLine;
            uint32 actualLine;
            struct DissasmCodeZone* zone;
            struct DrawLineInfo* dli;
            struct SettingsData* settings;
            struct AsmData* asmData;
        };

        struct DissasmAsmPreCacheLine {
            enum InstructionFlag : uint8 { NoneFlag = 0x00, CallFlag = 0x1, PushFlag = 0x2, JmpFlag = 0x4 };

            enum class LocalVariableKind : uint8 { None, Definition, Reference };

            // the jump arrows are drawn left of the instructions: ARROW_LANES vertical lanes followed by a column for the arrow heads
            static constexpr uint32 ARROW_LANES   = 3;
            static constexpr uint32 ARROW_COLUMNS = ARROW_LANES + 1;
            // the sides of an arrow cell that are connected to its neighbours
            enum ArrowCellFlag : uint8 {
                ArrowNone  = 0x00,
                ArrowUp    = 0x01,
                ArrowDown  = 0x02,
                ArrowLeft  = 0x04,
                ArrowRight = 0x08,
                ArrowHead  = 0x10, // the arrow reaches its target on this line
            };

            uint64 address     = 0;
            uint8 bytes[24]    = {};
            uint16 size        = 0;
            uint32 currentLine = 0;
            char mnemonic[CS_MNEMONIC_SIZE] = {};
            char* op_str       = nullptr;
            uint32 op_str_size = 0;
            std::optional<uint64> branchTarget; // target of a direct jump / call, same base as `address`
            uint8 flags                           = 0;
            uint8 instructionKind                 = 0; // X86InstructionKind (x86_x64/X86InstructionInfo.hpp): the color of the mnemonic
            uint8 arrowCells[ARROW_COLUMNS]       = {}; // ArrowCellFlag for every arrow column
            const void* mapping                   = nullptr;
            bool isCollapsedLine                  = false; // the line of a collapsed zone (it hides the other lines of the zone)
            bool hasNoBytes                       = false; // a line of an uninitialized zone: no op codes, no text

            // the argument of the x64 calling convention written by the instruction (GetX64ArgumentSlot)
            static constexpr uint8 NO_ARGUMENT = 0xFF;
            uint8 argumentSlot                 = NO_ARGUMENT;
            bool argumentPair                  = false; // ARM64: stp x8, x9, [sp, #8]: the slot after argumentSlot too
            // 32 bit: a call to a function of the zone that pops its arguments (ret 8): the pushes it takes (DissasmCodeZone::calleeStackPurges)
            static constexpr uint8 NO_PUSHES = 0xFF;
            uint8 calleePushes               = NO_PUSHES;

            // the comment is the name of a status / HRESULT of the operand (FormatDistinctiveConstant): an argument takes it as its value
            bool constantComment = false;

            bool shouldAddButton = false;
            bool isZoneCollapsed = false;

            // local variable defined by this line (variable line) or used by the operands of this instruction
            LocalVariableKind localVariableKind = LocalVariableKind::None;
            int32 localVariableOffset           = 0;
            uint64 localVariableFunction        = 0;
            uint32 localVariableNameStart       = 0; // position of the variable name inside op_str
            uint32 localVariableNameSize        = 0;

            // generated text shown after the user comment (referenced string, import, API argument name): recomputed every time the line
            // is built, never saved and never mixed with the comments of the user
            std::string autoComment;
            // a label line: its name (the mnemonic keeps only its first CS_MNEMONIC_SIZE - 1 characters)
            std::string label;

            // the text of the mnemonic column: the whole name of a label
            std::string_view GetMnemonicText() const
            {
                return label.empty() ? std::string_view(mnemonic) : std::string_view(label);
            }

            uint32 GetLineSize() const
            {
                return size * 2 + op_str_size;
            }

            DissasmAsmPreCacheLine() = default;

            DissasmAsmPreCacheLine(DissasmAsmPreCacheLine&& other) noexcept(true)
            {
                CopyFieldsFrom(other);
                op_str       = other.op_str;
                other.op_str = nullptr;
            }
            DissasmAsmPreCacheLine(const DissasmAsmPreCacheLine& other)
            {
                CopyFieldsFrom(other);
                op_str = other.op_str ? portable_strdup(other.op_str) : nullptr;
            }
            // op_str is an owned raw buffer: assigning would either leak or double free it
            DissasmAsmPreCacheLine& operator=(const DissasmAsmPreCacheLine&) = delete;
            DissasmAsmPreCacheLine& operator=(DissasmAsmPreCacheLine&&)      = delete;
            bool TryGetDataFromInsn(DissasmInsnExtractLineParams& params);
            void SetMnemonic(std::string_view text); // always NUL terminated, truncated to CS_MNEMONIC_SIZE - 1
            void SetOperands(const char* operands, const struct DissasmCodeZone* zone);
            // x86 / x64: the operands with the names of the places at their fixed addresses (cs:dword_14000C0D0, lea rcx, aText, push offset
            // aText), else as they are
            void SetSymbolicOperands(const cs_insn& insn, const struct X86OperandsInfo& operands, DissasmInsnExtractLineParams& params);
            void DropCommentShownInOperands(); // the automatic comment is in the operands already (an import, a label)

            ~DissasmAsmPreCacheLine()
            {
                if (op_str)
                    free(op_str);
            }

          private:
            void CopyFieldsFrom(const DissasmAsmPreCacheLine& other)
            {
                address     = other.address;
                size        = other.size;
                currentLine = other.currentLine;
                op_str_size = other.op_str_size;
                memcpy(bytes, other.bytes, sizeof(bytes));
                memcpy(mnemonic, other.mnemonic, CS_MNEMONIC_SIZE);
                branchTarget           = other.branchTarget;
                flags                  = other.flags;
                instructionKind        = other.instructionKind;
                memcpy(arrowCells, other.arrowCells, sizeof(arrowCells));
                mapping                = other.mapping;
                isCollapsedLine        = other.isCollapsedLine;
                hasNoBytes             = other.hasNoBytes;
                shouldAddButton        = other.shouldAddButton;
                isZoneCollapsed        = other.isZoneCollapsed;
                argumentSlot           = other.argumentSlot;
                argumentPair           = other.argumentPair;
                calleePushes           = other.calleePushes;
                constantComment        = other.constantComment;
                localVariableKind      = other.localVariableKind;
                localVariableOffset    = other.localVariableOffset;
                localVariableFunction  = other.localVariableFunction;
                localVariableNameStart = other.localVariableNameStart;
                localVariableNameSize  = other.localVariableNameSize;
                autoComment            = other.autoComment;
                label                  = other.label;
            }
        };

        struct AsmFunctionDetails {
            struct NameType {
                const char* name;
                const char* type;
            };

            std::string_view functionName;
            std::vector<NameType> params;
            std::string_view prototype;  // "HANDLE CreateFileW(LPCWSTR lpFileName, ...)"
            std::string_view returnType; // "HANDLE"; empty for void
            std::string_view returnName; // the name of a variable that holds its return value when not the one of its name (GetReturnValueName):
                                         // an inferred wrapper, the one of the API it returns (File for the wrapper of CreateFileW)
            bool callerCleansStack = false; // 32 bit x86: cdecl whatever its name (a demangled C++ function of GCC or __cdecl)
            bool demangled         = false; // told by a demangled C++ name: its types, no names for the inference
        };
        // the prototypes of the common APIs (Windows, the C run-time / POSIX; DissasmApiPrototypes.cpp): by the name of an import / a function
        // (the import prefixes, the version / stdcall suffixes, the underscore of Mach-O, Zw for Nt); null when it is not known
        const AsmFunctionDetails* FindApiPrototype(std::string_view name);
        // the name of an argument added to a line before its generated text (lpFileName "C:\file.txt"), a constant with its symbolic name
        // (dwDesiredAccess = GENERIC_READ): AnnounceCallInstruction, the writes of DissasmCodeZone::argumentDefinitions
        void NameArgumentLine(DissasmAsmPreCacheLine& line, std::string_view functionName, const char* name);
        size_t GetApiPrototypesCount();
        void ForEachApiPrototype(const std::function<void(const AsmFunctionDetails&)>& callback);
        // the type a pointer parameter points to (the variable whose address is passed): PHKEY / LPDWORD / HMODULE* / REFIID -> HKEY / DWORD /
        // HMODULE / IID, LPCWSTR -> WCHAR; empty for void and for a type that is not a pointer
        std::string GetPointedType(std::string_view type);
        // the name of a variable that holds the value an API returns (the decompiler's): the verb dropped from Get / Create / Open / Load /
        // Find / Allocate (GetProcAddress -> ProcAddress, CreateFileW -> File: the A / W ending too, ExAllocatePoolWithTag -> PoolWithTag),
        // else the function and _result (malloc_result; a BOOL / NTSTATUS / HRESULT status: CreateProcess_result)
        std::string GetReturnValueName(const AsmFunctionDetails& function);
        // the symbolic name of a constant passed to a parameter of an API (DissasmApiConstants.cpp, IDA's standard enumerations):
        // GENERIC_READ | GENERIC_WRITE for the dwDesiredAccess of CreateFileW, OPEN_EXISTING, HKEY_LOCAL_MACHINE, MEM_COMMIT | MEM_RESERVE,
        // a pool tag ('NtFs'), CTL_CODE(...) for an I/O control code; empty when the parameter / the value has no name
        std::string FormatApiConstant(std::string_view function, std::string_view parameter, uint64 value);
        // the symbolic name of a value an API returns, the one it is compared with (cmp eax, 0x102 after WaitForSingleObject: WAIT_TIMEOUT;
        // GetLastError: ERROR_ALREADY_EXISTS; an HRESULT, an NTSTATUS, an LSTATUS, INVALID_HANDLE_VALUE); empty when it has none
        std::string FormatApiReturnConstant(const AsmFunctionDetails& function, uint64 value);
        // the name of a value that is a status wherever it is (an error NTSTATUS: STATUS_OBJECT_NAME_NOT_FOUND, an HRESULT error: E_INVALIDARG,
        // HRESULT_FROM_WIN32(ERROR_NOT_FOUND)); empty for the other values
        std::string FormatDistinctiveConstant(uint64 value);
        // COM (DissasmComInterfaces.cpp): the name of a known GUID (16 bytes: IID_IWbemLocator, CLSID_ShellLink, FOLDERID_Startup); the
        // interface of an IID; the methods of the interfaces by their index in the vtable (the ones of the bases first: IUnknown::Release is
        // 2), with the parameter that receives the interface a method gives; the APIs that give one (CoCreateInstance: by its IID)
        struct DissasmComMethod {
            std::string_view name;
            int8 outParameter;           // the parameter (after this, from 0) of the interface it gives; -1: none
            std::string_view outInterface; // its interface, else the IID of riidParameter says which
            int8 riidParameter;          // -1: none
            const char* parameters;      // its parameters after This ("REFIID riid, void** ppvObject"); null: no prototype
        };
        struct DissasmComProducer {
            int8 riidParameter;      // the parameter of the IID of the interface (-1: always outInterface)
            int8 outParameter;       // the parameter that receives it; -1: the return value
            std::string_view outInterface;
        };
        std::string_view FindGuidName(const uint8* bytes);
        std::string_view FindInterfaceOfIid(const uint8* bytes);
        bool IsComInterface(std::string_view name);
        std::optional<std::pair<std::string_view, DissasmComMethod>> FindComMethod(std::string_view interfaceName, uint32 index);
        const DissasmComProducer* FindComProducer(std::string_view function);
        // the prototype of a method by its qualified name ("IWbemLocator::ConnectServer"): HRESULT IWbemLocator::ConnectServer(IWbemLocator*
        // This, const BSTR strNetworkResource, ...); null when it is not known
        const AsmFunctionDetails* FindComMethodPrototype(std::string_view qualifiedName);
        // an immediate operand (3, 0x80000000, -1, #0x10 of ARM); the one of the last operand of an instruction (edx, 0x80000000)
        std::optional<int64> ParseOperandImmediate(std::string_view text);
        std::optional<uint64> GetLastOperandImmediate(std::string_view operands);
        // the sets of constants the user can give to an operand (IDA M): their names (ACCESS_RIGHTS, WIN32_ERRORS, HRESULTS, POOL_TAG ...) and
        // titles; the name of a value in one (empty: none); the operands with the immediate of the last one replaced by its name in the set
        // (edx, 0x80000000 -> edx, GENERIC_READ), none when it is not an immediate / the set does not name it
        void ForEachConstantSet(const std::function<void(std::string_view id, std::string_view title)>& callback);
        bool IsConstantSetName(std::string_view id);
        std::string FormatConstantOfSet(std::string_view id, uint64 value);
        std::optional<std::string> ApplyOperandConstant(std::string_view operands, std::string_view id);
        // a prototype the user writes for a function (IDA Y): "int decrypt(char* buf, int len)" parsed as the ones of the APIs; its texts are
        // kept with it. Null when it is not one: no parentheses, a name / a parameter name that is not an identifier, a parameter without a
        // name, a pointer to a function as a parameter, more than DISSASM_MAX_USER_PROTOTYPE_SIZE characters
        constexpr size_t DISSASM_MAX_USER_PROTOTYPE_SIZE = 512;
        struct DissasmUserPrototype {
            std::deque<std::string> strings;
            AsmFunctionDetails details;
        };
        std::shared_ptr<const DissasmUserPrototype> ParseUserPrototype(std::string_view text);
        // the name of a function in a prototype of the user: a demangled name without its parameters, its qualifiers and the return type of a
        // template (std::locale::~locale()_1: std::locale::~locale)
        std::string EditablePrototypeName(std::string_view name);
        // the text Y proposes for a prototype told by a demangled name (ParseUserPrototype accepts it): void when it returns nothing, every
        // parameter named (the ones without a name a2, a3, ...: their types kept, void* when not known)
        std::string FormatEditablePrototype(const AsmFunctionDetails& details);
        // a prototype of the tables (the COM methods: IWbemLocator::ConnectServer), parsed as the ones of the APIs (not strict)
        std::shared_ptr<const DissasmUserPrototype> ParseApiPrototype(std::string_view text);
        // GCC (System V x64): a demangled C++ name that is no constructor / destructor (std::istream::ignore(long)): the integer eightbytes
        // its parameters take, in registers then in the stack (a float none, std::error_code two; none known: another class by value,
        // variadic, a name of MSVC)
        std::optional<uint32> GetGccMethodParameters(std::string_view name);
        // a qualified name of a constructor / destructor of C++ (std::locale::~locale, Foo::Foo<int>)
        bool IsCxxConstructorOrDestructor(std::string_view functionName);
        // the arguments a format string passes after it (printf, DbgPrintEx, scanf): one text per argument slot, the conversion that takes it
        // (%s, %08x); `slotsOf4Bytes`: 32 bit x86 (a value of 8 bytes takes two slots), `floatsInXmm`: System V / AAPCS64 (no slot for a double)
        std::vector<std::string> GetFormatArgumentTexts(std::string_view format, bool scanf, bool slotsOf4Bytes, bool floatsInXmm);
        // GCC: the class of a demangled name of a method (std::istream for std::istream::ignore(long)); empty for a function without a scope or of
        // a namespace (IsGccNamespace)
        std::string GetGccMethodClass(std::string_view name);
        // GCC: an operator of a class (std::istream::operator>>(int&), Foo::operator=(Foo const&), a conversion): never static (but new / delete,
        // and since C++23 () / [])
        bool IsGccMemberOperator(std::string_view name);
        // its prototype once the code of the function tells the highest argument register it reads (0: rdi .. 5: r9): one more than its
        // parameters (this for a const method, the address of what a function returns, else one of them: this when the entry reads memory
        // through it first, `readsFirstArgument`: a result is written first), two more (that address, then this); null otherwise. A static
        // method (`staticMethod`: its callers tell it) takes its parameters alone: the highest register read is the last of them
        std::shared_ptr<const DissasmUserPrototype> MakeGccMethodPrototype(
              std::string_view name, int32 highestRead, bool readsFirstArgument = false, bool staticMethod = false);
        // a type of parameter that takes 8 bytes of the stack in 32 bit code (__int64, double, LARGE_INTEGER, ...): two pushes
        bool IsWideX86Type(std::string_view type);
        // 32 bit: the pushes a known API takes from the stack when it returns (stdcall: its parameters, 8 byte ones twice); none for the C
        // run-time (cdecl: its caller removes them, the lowercase names but the Winsock ones) and the variadic ones
        std::optional<uint32> GetX86StdcallPushes(const AsmFunctionDetails& prototype);
        // the structures the APIs take by address (STARTUPINFOW, WIN32_FIND_DATAW, PROCESS_INFORMATION, ...; DissasmApiStructures.cpp), laid
        // out for 32 or 64 bit code; null when it is not known
        const DissasmApiStructure* FindApiStructure(std::string_view name, bool is64);
        size_t GetApiStructuresCount(bool is64);
        void ForEachApiStructure(bool is64, const std::function<void(const DissasmApiStructure&)>& callback);
        // IDA T: the displacement of the memory operand of an instruction as the field of a structure: x86 [rbx + 0x3c] -> [rbx +
        // STARTUPINFOW.dwFlags], [rbx] -> [rbx + STARTUPINFOW.cb]; ARM [x19, #0x3c] -> [x19, #STARTUPINFOW.dwFlags]. None when the operands
        // have no memory operand with a base register and a positive displacement (rip / pc relative, an index register on ARM, [rbx - 8])
        std::optional<std::string> ApplyOperandStructure(std::string_view operands, const DissasmApiStructure& structure, bool isArm);
        // the field at an offset of the structure, as IDA writes it after the variable: .dwFlags, .ftLastWriteTime.dwHighDateTime,
        // .cFileName+2, +0x46 (the padding); the offset 0 is the variable itself (lea), or its first field for an access of the memory (.cb)
        std::string FormatApiStructureMember(const DissasmApiStructure& structure, uint32 offset, bool memoryAccess = false);
        // the color of a cell of the navigation band (DissasmBandCell), the one of the rows of the Functions window for a category: the
        // injection red, the anti-debug pink, the processes magenta, the network aqua, the crypto yellow, ... the other functions dark blue
        AppCUI::Graphics::Color GetDissasmBandColor(uint8 cell);

        struct DissasmAsmPreCacheData {
            std::vector<DissasmAsmPreCacheLine> cachedAsmLines;
            std::unordered_map<uint32, uint8> instructionFlags;
            uint16 index;
            uint32 maxLineSize;
            bool CheckInstructionHasFlag(uint32 line, DissasmAsmPreCacheLine::InstructionFlag flag) const
            {
                const auto it = instructionFlags.find(line);
                if (it == instructionFlags.end())
                    return false;
                return (it->second & flag) > 0;
            }
            void AddInstructionFlag(uint32 line, DissasmAsmPreCacheLine::InstructionFlag flag)
            {
                auto& val = instructionFlags[line];
                val |= flag;
            }
            bool HasAnyFlag(uint32 line) const
            {
                const auto it = instructionFlags.find(line);
                if (it == instructionFlags.end())
                    return false;
                return it->second > 0;
            }
            DissasmAsmPreCacheLine* GetLine()
            {
                if (index >= cachedAsmLines.size())
                    return nullptr;
                return &cachedAsmLines[index++];
            }
            void ComputeMaxLine()
            {
                maxLineSize = 0;
                for (const auto& cachedLine : cachedAsmLines) {
                    const auto lineSize = cachedLine.GetLineSize();
                    if (lineSize > maxLineSize)
                        maxLineSize = lineSize;
                }
            }
            void PrepareLabelArrows();

            void Clear()
            {
                for (auto& cachedLine : cachedAsmLines) {
                    free(cachedLine.op_str);
                    cachedLine.op_str = nullptr;
                }
                cachedAsmLines.clear();
                index       = 0;
                maxLineSize = 0;
            }
            void Reset()
            {
                index = 0;
            }

            DissasmAsmPreCacheData(size_t initial_size = 128) : index(0), maxLineSize(0)
            {
                cachedAsmLines.reserve(initial_size);
            }
            ~DissasmAsmPreCacheData()
            {
                Clear();
            }

            // the arguments of a known API: the names of its parameters are added to the automatic comments of the pushes placed before the call
            // the arguments of a call to a known function, on the lines prepared before it: the pushes (x86) or the instructions that write
            // the argument registers / stack slots (x64; System V: the pushes of the arguments after the sixth); `formatArguments`: the arguments
            // after the format of a variadic function too, by the conversions of the string it shows (`variadicFloatsApart`: a double in a vector
            // register, not in the integer ones: System V, AAPCS64; `variadicSlots`: the registers they can take, ARM64EC: x0 .. x3, the others in the stack x4
            // points to)
            void AnnounceCallInstruction(
                  const AsmFunctionDetails* functionDetails,
                  bool registerArguments,
                  bool systemVPushes       = false,
                  bool formatArguments     = false,
                  bool variadicFloatsApart = false,
                  uint8 variadicSlots      = 0xFF);
        };

        // The lines of a x86/x64 code zone in the expanded layout (every line shown, no zone collapsed): the labels and the local variable
        // lines (annotations, keyed by their expanded line) placed between the instructions. The shown lines are derived from it
        // (DissasmCodeZone::DisplayToExpanded): a collapsed zone is a single line that hides the other lines of its range.
        struct DissasmCodeInternalType {
            AnnotationContainer annotations;
            // only while a cache record of versions 1 / 2 is loaded: its comments by line (DissasmCodeZone::MoveLineCommentsToAnchors)
            DissasmComments commentsData;
        };

        // A collapsible zone of a code zone: the range of lines [start, end) in the expanded layout. The zones are nested, never partially
        // overlapping; a collapsed zone shows only one line ("collapsed" and its name).
        struct DissasmCollapsibleZone {
            uint32 start = 0;
            uint32 end   = 0; // exclusive
            std::string name{};
            bool isCollapsed = false;

            bool Contains(uint32 line) const
            {
                return start <= line && line < end;
            }
            bool Contains(const DissasmCollapsibleZone& other) const
            {
                return start <= other.start && other.end <= end;
            }
        };

        struct DissasmFunctionEntry {
            std::string name;      // empty: an automatic name (sub_...)
            uint64 size   = 0;     // 0: unknown
            bool isExport = false; // the name is the name of an export
            // x64 structured exception handling (Settings::AddExceptionScopes): the __try scopes of the function and its frame in the
            // unwind data (the prologue size, the frame register and its offset / 16)
            std::vector<ExceptionScope> exceptionScopes{};
            uint8 prologSize    = 0;
            uint8 frameRegister = 0;
            uint8 frameOffset   = 0;
            std::vector<ExceptionFunclet> exceptionFunclets{}; // the C++ exception handling (Settings::AddExceptionFunclets)
            std::vector<std::pair<uint64, uint64>> chunks{};   // its chunks (Settings::AddFunctionChunk): file offset, size
            std::vector<ExceptionObject> exceptionObjects{};   // the objects its unwinding destroys (Settings::AddExceptionObjects)
            bool exceptionData = false;                      // an entry of the exception data (.pdata): its size covers its code only
        };

        struct DissasmCodeZoneInitData {
            Reference<DrawLineInfo> dli;
            int32 adjustedZoneSize;
            bool hasAdjustedSize;
            bool enableDeepScanDissasmOnStart;
            bool enableLocalVariablesDetection; // requires enableDeepScanDissasmOnStart
            bool alignPadding = true;           // the padding between the functions (int3, nop) is one line: align 0x10
            Reference<GView::Object> obj;
            uint32 visibleRows;
            // the VA of the start of the zone (DissasmCodeZone::labelAddressBase); none: the labels are named after the file offsets
            std::optional<uint64> labelAddressBase;
            // an address (address space of the labels) that is a location of the file: the immediates and the absolute memory operands of
            // 32 bit code are cross references only then (a constant is not); empty: they are not cross references
            std::function<bool(uint64)> isFileAddress;
            // the known starts of functions given by the plugin, by file offset (exports, exception data, TLS callbacks); can be null
            const std::map<uint64, DissasmFunctionEntry>* functionEntries = nullptr;
            // the file offsets where an instruction starts (the section starts of the plugin); the function entries are ones as well
            const std::vector<uint64>* instructionBoundaries = nullptr;
            std::optional<uint64> globalOffsetTable; // 32 bit x86 PIC: ebx in the PLT stubs (SettingsData::globalOffsetTable)
            // 32 bit ARM: the mode from a file offset on (ARM, Thumb, data); can be null
            const std::map<uint64, ArmCodeMode>* armCodeModes = nullptr;
            // the pointers the loader writes, by file offset (SettingsData::relocatedPointers); can be null
            const std::map<uint64, uint64>* relocatedPointers = nullptr;
            // the places inside the functions that are never function starts, by file offset (SettingsData::codeLocations); can be null
            const std::set<uint64>* codeLocations = nullptr;
            // the call sites of the exception handling of GCC / clang (SettingsData::landingPads); can be null
            const std::vector<LandingPad>* landingPads = nullptr;
            // the code of one function or fragment, by file offset -> size (SettingsData::codeRanges); can be null
            const std::map<uint64, uint64>* codeRanges = nullptr;
            // the fields of the structures of the data, by VA; can be null
            const std::map<uint64, DissasmDataField>* dataFields = nullptr;
            // the named places of the plugin (imports, Objective-C references), keyed by RVA (by VA without an offset translation); can be null
            const std::unordered_map<uint64, MemoryMappingEntry>* memoryMappings = nullptr;
            // the import used by the operands of an instruction (import thunks: jmp [slot]); empty: there are no imports
            std::function<const MemoryMappingEntry*(const X86OperandsInfo&)> findImport;
            // the file offset of an address (address space of the labels): the jump tables of the switches are read there
            std::function<std::optional<uint64>(uint64)> addressToFileOffset;
            // an address (address space of the labels) has bytes in the file. addressToFileOffset does not tell it: an address of a section
            // without raw data (UPX0) gets the offset of the bytes of another section. Empty: the addresses that have a file offset
            std::function<bool(uint64)> hasFileBytes;
            // the VA of the RVA 0 (PE): the jump tables of MSVC x64 hold RVAs
            std::optional<uint64> imageBase;
            // the time the deep scan may take in InitZone; it continues later (DissasmCodeZone::ContinueDeepScan) when it does not end. None: the
            // deep scan ends in InitZone
            std::optional<std::chrono::milliseconds> deepScanBudget;
            // the time the line count (a linear sweep of the whole code) may take in InitZone; the zone shows the lines counted so far and
            // the count continues later (ContinueDeepScan, before the deep scan). None: the lines are counted in InitZone
            std::optional<std::chrono::milliseconds> lineCountBudget;
        };

        struct MemoryMappingEntry {
            std::string name;
            MemoryMappingType type;
        };
        struct DissasmDataField {
            uint32 size;
            DataFieldType type;
            std::string name;
        };

        // TODO: improve to be more generic!
        enum class DissasmPEConversionType : uint8 { FileOffset = 0, RVA = 1, VA = 2 };
        // what the search (Ctrl+F) looks for: the text of the listing, a byte pattern, an immediate / displacement value
        enum class DissasmSearchKind : uint8 { Text, Bytes, Immediate };
        struct DissasmSearch {
            DissasmSearchKind kind = DissasmSearchKind::Text;
            std::string text;
            bool matchCase = false;
        };

        struct SettingsData {
            String name;

            DisassemblyLanguage defaultLanguage;
            std::map<uint64, DisassemblyZone> disassemblyZones;
            std::deque<std::unique_ptr<char[]>> definitionBuffers; // the names of the fields (Settings::AddType)
            std::deque<std::string> structureNames;                // the names given to the types and to the variables
            std::deque<std::string> arrayCellNames;                // "[0]", "[1]" ... shared by all the arrays (a deque keeps their addresses)
            std::map<uint64, DissasmZoneEdit> zoneEdits;           // the edits of the user in disassemblyZones, by the file offset the plugin gave
            uint32 availableID;

            std::unordered_map<uint64, MemoryMappingEntry> memoryMappings; // memory locations to functions
            std::map<uint64, DissasmFunctionEntry> functionEntries;         // the known function starts, by file offset
            std::vector<uint64> instructionBoundaries;                      // the file offsets where an instruction starts (sections)
            std::map<uint64, uint64> arm64ECCode;                           // Settings::AddArm64ECCode: file offset -> end
            bool IsArm64ECCode(uint64 fileOffset) const
            {
                const auto range = arm64ECCode.upper_bound(fileOffset);
                return range != arm64ECCode.begin() && fileOffset < std::prev(range)->second;
            }
            std::optional<uint64> globalOffsetTable;                         // 32 bit x86 PIC: the value of ebx in the PLT stubs
            std::map<uint64, ArmCodeMode> armCodeModes;                     // 32 bit ARM: the mode from a file offset on
            std::map<uint64, uint64> relocatedPointers;                     // the pointers the loader writes (file offset -> VA)
            std::set<uint64> codeLocations;                                 // Settings::AddCodeLocation: never function starts (file offsets)
            std::vector<LandingPad> landingPads;                            // Settings::AddLandingPads: the call sites of GCC / clang
            std::map<uint64, uint64> codeRanges;                            // Settings::AddCodeRange: the FDEs (file offset -> size)
            // Mach-O LC_DYLD_CHAINED_FIXUPS (Settings::AddChainedFixups): decoded into relocatedPointers / memoryMappings when the viewer
            // (or the headless analysis) takes the settings
            std::vector<uint8> chainedFixups;
            uint64 chainedFixupsImageBase = 0;
            // Mach-O LC_DYLD_INFO (Settings::AddDyldBindInfo): the bind / weak bind opcodes, decoded with the chained fixups
            struct DyldBindInfo {
                std::vector<uint8> opcodes;
                std::vector<uint64> segmentAddresses;
                uint8 pointerSize;
                uint64 imageBase;
            };
            std::vector<DyldBindInfo> dyldBindInfos;
            // Mach-O: the symbol of every pointer that dyld binds, by RVA. The line of the pointer shows it even when a structure that starts
            // there names the place (the isa of a metaclass bound to _OBJC_METACLASS_$_NSObject, the vptr of a typeinfo)
            std::unordered_map<uint64, std::string> boundSymbols;
            // the fields of the structures of the data (AddDataField and the parsers of the metadata), by VA
            std::map<uint64, DissasmDataField> dataFields;
            // the export names by ordinal of the DLLs of the imports by ordinal (Settings::GetImportOrdinalName), by DLL name in lower case
            // and the bitness of the image ("certcli.dll|32"); empty for a DLL not found
            std::map<std::string, std::unordered_map<uint32, std::string>> exportNamesByOrdinal;
            // the file offset (from DISSASM_UNINITIALIZED_ZONES_BASE) of a VA of an uninitialized data zone
            std::optional<uint64> GetUninitializedFileOffset(uint64 address) const
            {
                for (auto it = disassemblyZones.lower_bound(DISSASM_UNINITIALIZED_ZONES_BASE); it != disassemblyZones.end(); ++it) {
                    const auto& zone = it->second;
                    if (zone.isUninitialized && address >= zone.virtualAddress && address - zone.virtualAddress < zone.size)
                        return zone.startingZonePoint + (address - zone.virtualAddress);
                }
                return {};
            }
            std::vector<uint64> offsetsToSearch;
            std::vector<std::unique_ptr<ParseZone>> parseZones;
            std::map<uint64, DissasmStructureType> dissasmTypeMapped; // mapped types against the offset of the file
            std::map<uint64, DissasmStructureEdit> structureEdits;    // the edits of the user in dissasmTypeMapped, by file offset
            std::map<uint64, CollapsibleAndTextData> collapsibleAndTextZones;
            std::unordered_map<TypeID, DissasmStructureType> userDesignedTypes; // user defined types
            Reference<BufferViewer::OffsetTranslateInterface> offsetTranslateCallback;

            // a copy of the name (NUL terminated) that lives as long as the settings
            std::string_view KeepStructureName(std::string_view name);
            // the rows and the cells of an array that has its type, width and height set, up to DISSASM_MAX_ARRAY_LINES
            void BuildArrayCells(DissasmStructureType& array, const DissasmStructureType& cell);
            // reads and checks a definition without registering the type; on failure `error` tells the field and what is wrong with it. The
            // names of the type live as long as the settings. maxFields, maxLines (GetExpandedSize): checked before anything is built
            std::optional<DissasmStructureType> ParseStructureDefinition(
                  std::string_view structureName,
                  std::string_view definition,
                  StructureAlignment alignment,
                  std::string& error,
                  uint32 maxFields = UINT32_MAX,
                  uint32 maxLines  = UINT32_MAX);
            TypeID RegisterStructureType(DissasmStructureType type);

            bool SaveToCache(DissasmCache& cache, Reference<GView::Object> obj);
            bool ValidateCacheData(DissasmCache& cache, Reference<GView::Object> obj);
            SettingsData();
        };

        // Zones layout (Instance::RecomputeDissasmZones): the zones are placed in the order of their file offsets, one after another.
        // The bytes of the file that are not shown by a structure / code / collapsible zone are shown as raw text by the text zones: a gap
        // zone covers the bytes between the end of the previous zone and the start of the next one, the trailing zone the bytes after
        // the last zone (until the end of the file).
        struct DissasmZonesLayoutParams {
            uint32 textSize;   // bytes shown on a text line
            uint64 fileSize;
            bool showFileContent; // the gap / trailing text zones are shown
            bool structuresInitialCollapsedState;
            Reference<GView::Object> obj; // the strings of the structures are read from it (none: they are empty)
        };
        void BuildDissasmParseZones(SettingsData& settings, const DissasmZonesLayoutParams& params);
        // lines of the text of a text zone: a collapsible zone has its title line besides them
        uint32 GetTextZoneExtendedSize(const CollapsibleAndTextData& data, uint32 textSize);
        // the text line size changed: the text zones get their new number of lines and every zone is moved after the previous one (the
        // structure and code zones keep their lines); true when any line changed
        bool RelayoutDissasmParseZones(std::vector<std::unique_ptr<ParseZone>>& zones, uint32 textSize);
        // after lines were hidden: a cursor below `line` moves up to it, the view only when it does not show the line; true when the view moved
        bool LimitCursorToLine(uint32 line, uint32 visibleRows, uint32& startViewLine, uint32& lineInView);

        // The code zone records were keyed by the first line of their zone ("DissasmParseZoneType.<line>"): it depended on the view width
        // and on the zones placed before, so it rarely matches the current layout. When the cache is loaded they are moved (once) to the
        // file offset key of their zone ("DissasmCodeZone.<offset>"): the next save writes them under that key.
        void MigrateLegacyCodeZoneRecords(DissasmCache& cache, const std::vector<std::unique_ptr<ParseZone>>& zones);
        // every code zone knows the other code zones of the file (DissasmCodeZone::siblingZones)
        void LinkCodeZones(const std::vector<std::unique_ptr<ParseZone>>& zones);
        // the records of a prepared code zone that is replaced (DissasmZoneEdit.hpp): its data goes on in the new zones. A record that could not
        // be applied stays aside in the cache
        void ForgetCodeZoneRecords(DissasmCache& cache, const DissasmCodeZone& zone);
        // the variables the user removed (function start, frame offset) removed from a new analysis of the zone
        void RemoveUserRemovedVariables(DissasmCodeZone& zone, const std::set<std::pair<uint64, int32>>& removed);
        // the data defined by the user in a code zone, saved in the cache (read before the zone is analyzed)
        std::vector<DissasmInstructionSet::DataRange> ReadUserDataRanges(const DissasmCache& cache, const DissasmCodeZone& zone);
        // the functions edited by the user in a code zone (DissasmCodeZone::userFunctions), saved in the cache (read before the zone is
        // analyzed)
        std::map<uint64, uint8> ReadUserFunctions(const DissasmCache& cache, const DissasmCodeZone& zone);
        // the structures the user gave to the variables of a code zone (DissasmCodeZone::userVariableStructures), saved in the cache (read
        // before the zone is analyzed); the entries of a damaged record are dropped
        std::map<std::pair<uint64, int32>, std::string> ReadUserVariableStructures(const DissasmCache& cache, const DissasmCodeZone& zone);
        // the bytes of the record (the cache, the tests)
        void UserVariableStructuresToBuffer(const std::map<std::pair<uint64, int32>, std::string>& structures, std::vector<std::byte>& buffer);
        // the structure offsets of the operands of a code zone (DissasmCodeZone::operandStructures, IDA T), saved in the cache; the entries of a
        // damaged record are dropped
        std::map<uint64, std::string> ReadOperandStructures(const DissasmCache& cache, const DissasmCodeZone& zone);
        void OperandStructuresToBuffer(const std::map<uint64, std::string>& structures, std::vector<std::byte>& buffer);
        // the symbolic constants of the operands of a code zone (DissasmCodeZone::operandConstants, IDA M), saved in the cache; an entry with
        // a set that does not exist dropped
        std::map<uint64, std::string> ReadOperandConstants(const DissasmCache& cache, const DissasmCodeZone& zone);
        void OperandConstantsToBuffer(const std::map<uint64, std::string>& constants, std::vector<std::byte>& buffer);
        // the bookmarks of a code zone (DissasmCodeZone::bookmarks), saved in the cache; an empty / too long description or an address outside
        // of the zone dropped
        std::map<uint64, std::string> ReadBookmarks(const DissasmCache& cache, const DissasmCodeZone& zone);
        void BookmarksToBuffer(const std::map<uint64, std::string>& bookmarks, std::vector<std::byte>& buffer);
        // the repeatable comments of a code zone (DissasmCodeZone::repeatableComments), saved in the cache; an empty / too long text
        // (DISSASM_MAX_REPEATABLE_COMMENT_SIZE) or an address outside of the zone dropped
        std::map<uint64, std::string> ReadRepeatableComments(const DissasmCache& cache, const DissasmCodeZone& zone);
        void RepeatableCommentsToBuffer(const std::map<uint64, std::string>& comments, std::vector<std::byte>& buffer);
        // the prototypes the user gave to the functions of a code zone (DissasmCodeZone::userPrototypes, Y), saved in the cache; a text that is
        // not a prototype or a function outside of the zone dropped
        std::map<uint64, std::string> ReadUserPrototypes(const DissasmCache& cache, const DissasmCodeZone& zone);
        void UserPrototypesToBuffer(const std::map<uint64, std::string>& prototypes, std::vector<std::byte>& buffer);
        // the labels the user added to a code zone (DissasmCodeZone::userLabels, N), saved in the cache; an empty / too long name
        // (DISSASM_MAX_USER_LABEL_NAME_SIZE) or an address outside of the zone dropped
        std::map<uint64, std::string> ReadUserLabels(const DissasmCache& cache, const DissasmCodeZone& zone);
        void UserLabelsToBuffer(const std::map<uint64, std::string>& labels, std::vector<std::byte>& buffer);
        constexpr size_t DISSASM_MAX_REPEATABLE_COMMENT_SIZE = 64 * 1024;
        // a name the record and the annotations accept: empty (no structure) or the name of a structure (letters, digits, _)
        bool IsValidUserStructureName(std::string_view name);

        struct LayoutDissasm {
            uint32 visibleRows;
            uint32 totalCharactersPerLine;
            uint32 textSize; // charactersPerLine minus the left parts
            uint32 startingTextLineOffset;
            bool structuresInitialCollapsedState;

            uint32 totalLinesSize;
        };

        struct AsmData {
            std::unordered_map<uint32, const AsmFunctionDetails*> functions;
            std::deque<DissasmCodeZone*> zonesToClear;
        };
        // the APIs with known arguments (AnnounceCallInstruction, FindApiPrototype): their names in asmData.functions (empty: the arguments
        // are not named)
        void AddKnownFunctions(AsmData& asmData);

        struct DrawLineInfo {
            const uint8* start;
            const uint8* end;
            Character* chLineStart;
            Character* chNameAndSize;
            Character* chText;
            bool recomputeOffsets;

            uint32 currentLineFromOffset;
            uint32 screenLineToDraw;
            uint32 textLineToDraw;

            Renderer& renderer;

            uint32 lineOffset;
            ColorPair errorColor;
            DrawLineInfo(Renderer& renderer, uint32 lineOffset, ColorPair errorColor)
                : start(nullptr), end(nullptr), chLineStart(nullptr), chNameAndSize(nullptr), chText(nullptr), recomputeOffsets(true), currentLineFromOffset(0),
                  screenLineToDraw(0), textLineToDraw(0), renderer(renderer), lineOffset(lineOffset), errorColor(errorColor)
            {
            }

            void WriteErrorToScreen(std::string_view error) const;
        };

        // A cursor location stored by the jumps history. The line is kept relative to the zone that contains it, so the
        // location survives other zones being collapsed / expanded (that shifts the absolute line numbers).
        struct CursorState {
            static constexpr uint32 NO_ZONE = 0xFFFFFFFFu;

            uint32 zoneIndex{ NO_ZONE }; // NO_ZONE -> lineInZone is an absolute line
            uint32 lineInZone{ 0 };
            uint32 lineInView{ 0 }; // the row of the cursor on the screen
            uint32 offset{ 0 };     // the column of the cursor

            bool operator==(const CursorState& other) const
            {
                return zoneIndex == other.zoneIndex && lineInZone == other.lineInZone && lineInView == other.lineInView && offset == other.offset;
            }
        };

        // What UpdateDissasmParseZones did with the zones of the previous layout
        struct DissasmZonesUpdate {
            // the index of every previous zone in the new layout; CursorState::NO_ZONE: the zone is gone
            std::vector<uint32> newIndexes;
            std::vector<uint32> previousLines; // the lines every previous zone had
            // the code zones that are not in the new layout: alive until the caller dropped its pointers to them
            std::vector<std::unique_ptr<ParseZone>> removedCodeZones;
            bool hasNewCodeZones = false; // a code zone without a previous one: not analysed yet

            // a place of the previous layout in the new one: the same line of the same zone; the place of a zone that is gone goes to the
            // closest line of the zones around it. A place without a zone, or of no previous zone, stays as it is
            CursorState MapCursorState(const CursorState& state, const std::vector<std::unique_ptr<ParseZone>>& zones) const;
        };
        // The zones laid out again (the file content shown / hidden) without losing what they hold: a code zone whose settings are the same
        // is the same object (its analysis, the edits of the user, a scan that did not end), the structures and the collapsible zones stay
        // collapsed / expanded, the text zones are created again. The places of a code zone whose start moved (edited by the user) go to the new
        // code zone that has the most of its bytes. The first layout is the one of BuildDissasmParseZones.
        DissasmZonesUpdate UpdateDissasmParseZones(SettingsData& settings, const DissasmZonesLayoutParams& params);

        // Back / forward history of the jumps (follow call / jump, go to entry point, go to line), like in a browser:
        // the list holds the visited locations (oldest first) and `current` is the one the cursor arrived at last.
        class JumpsHolder
        {
            const size_t maxCapacity;
            size_t current;
            std::deque<CursorState> history;

          public:
            JumpsHolder(size_t maxCapacity) : maxCapacity(maxCapacity), current(0)
            {
                assert(maxCapacity >= 2);
            }

            // records a jump: `from` replaces the current entry (the cursor may have moved since it arrived there) and the
            // locations that could be reached with "forward" are dropped
            void Record(const CursorState& from, const CursorState& to)
            {
                if (history.empty())
                    history.push_back(from);
                else {
                    history.erase(history.begin() + static_cast<std::ptrdiff_t>(current) + 1, history.end());
                    history[current] = from;
                }
                if (!(to == from))
                    history.push_back(to);
                while (history.size() > maxCapacity)
                    history.pop_front();
                current = history.size() - 1;
            }

            std::optional<CursorState> JumpBack()
            {
                if (history.empty() || current == 0)
                    return std::nullopt;
                return history[--current];
            }

            std::optional<CursorState> JumpForward()
            {
                if (current + 1 >= history.size())
                    return std::nullopt;
                return history[++current];
            }

            size_t Size() const
            {
                return history.size();
            }

            // every location: the lines of a zone change when its analysis ends (EndDeepScan moves them with their instructions)
            template <typename F>
            void ForEach(F&& f)
            {
                for (auto& state : history)
                    f(state);
            }
        };

        enum class CollapsibleZoneOperation : uint8 { Add, Expand, Collapse, Remove };

        // the replay journal (DissasmReplay.hpp, DissasmReplayRecorder.hpp, DissasmReplayController.hpp, DissasmWorkDocument.hpp): they need
        // the zones, which need this header
        class DissasmReplayRecorder;
        class DissasmReplayController;
        struct DissasmReplayJournal;
        struct DissasmWorkMeta;
        struct DissasmReanalysis;     // DissasmAnnotations.hpp
        struct DissasmZoneChangePlan; // DissasmZoneEdit.hpp
        enum class DissasmReplayImportSource : uint8;

        // The columns before the disassembly of a code line: the address, the bytes (op codes) and their text. The widths come from the
        // configuration (Config.AddressWidth / OpCodeBytes / TextBytes, the mouse can drag the separators of the header) and from the zone
        // (the hex digits of its largest address).
        enum class AsmColumnKind : uint8 { Address, OpCodes, Text };
        struct AsmColumns {
            static constexpr uint32 MIN_ADDRESS_WIDTH = 5; // "..." + 3 digits + a space
            static constexpr uint32 MAX_ADDRESS_WIDTH = 24;
            static constexpr uint32 MAX_BYTES         = 16; // the longest instruction (x86: 15 bytes)
            static constexpr uint32 DEFAULT_BYTES     = 8;

            uint32 addressDigits = 8;             // hex digits shown for an address (the largest address of the zone: no leading zeros)
            uint32 addressWidth  = 11;            // characters of the address column, without its separator
            uint32 opCodeBytes   = DEFAULT_BYTES; // 0: no op codes column
            uint32 textBytes     = DEFAULT_BYTES; // 0: no text column

            // "0x" + the digits + a space
            static uint32 AutoAddressWidth(uint32 digits)
            {
                return digits + 3;
            }
            uint32 OpCodesWidth() const
            {
                return opCodeBytes * 3; // "xx " for every byte
            }
            uint32 TextWidth() const
            {
                return textBytes + 1; // the characters and a space
            }
            // the characters before the arrows: every column with its separator
            uint32 Width() const
            {
                return addressWidth + 1 + (opCodeBytes > 0 ? OpCodesWidth() + 1 : 0) + (textBytes > 0 ? TextWidth() + 1 : 0);
            }
        };
        // the address as the address column shows it, `width` characters (spaces after it): "0x" + `digits` hex digits, or, in a column
        // too narrow for it, "..." (U+2026) and its last digits (the part that changes from line to line)
        std::u16string FormatAsmColumnAddress(uint64 address, uint32 digits, uint32 width);
        // the hex digits of the largest address of a zone (at least 4)
        uint32 AsmAddressDigits(uint64 largestAddress);

        // DissasmReplayHost: the playback of a replay journal in this view (CreateReplayController)
        class Instance : public View::ViewControl, private DissasmReplayHost
        {
            enum class MouseLocation : uint8 { OnView, OnHeader, Outside };
            struct MousePositionInfo {
                MouseLocation location;
                uint32 lines;
                uint32 offset;
            };

            struct CursorDissasm {
                uint32 startViewLine, lineInView, offset;
                [[nodiscard]] LinePosition ToLinePosition() const;
                uint64 GetOffset(uint32 textSize) const;
                bool hasMovedView;
            } Cursor;

            LayoutDissasm Layout;
            ColorManager ColorMan;

            struct {
                // uint8 buffer[256];
                uint32 size;
                uint64 start, end;
                // bool highlight;
            } CurrentSelection;

            struct ButtonsData {
                int x;
                int y;
                SpecialChars c;
                ColorPair color;
                uint64 offsetStructure;
                ParseZone* zone;
                bool isCollapsed;
                uint32 lineInZone;  // 0: the title of the zone, else the first line of a collapsible zone (after the title and the columns header)
                uint64 lineAddress; // the address of that line
            };

            struct {
                std::vector<ButtonsData> buttons;
            } MyLine;

            struct ZoneLocation {
                uint32 zoneIndex;
                uint32 startingLine;
                uint32 endingLine;
            };

            Reference<GView::Object> obj;
            Pointer<SettingsData> settings;
            static Config config;
            std::optional<bool> shownFileContent; // Config.ShowFileContent of the current zones (none before the first layout)
            CharacterBuffer chars;
            AdvancedSelection selection;
            CodePage codePage;
            Menu rightClickMenu;
            // uint64 rightClickOffset;

            AsmData asmData;
            JumpsHolder jumps_holder;

            // the operand numbers of the instruction on the cursor line, used by the hexadecimal <-> decimal switch (H key) and
            // by the cursor information; computed when needed and kept until the cursor line or the drawn lines change
            struct CursorLineNumber {
                uint32 column; // same base as Cursor.offset
                uint32 length;
                uint32 index; // FindOperandNumbers index (bit of DissasmCodeZone::decimalOperands)
                uint64 value;
                bool isHex;
            };
            struct {
                bool computed         = false;
                uint32 line           = 0;
                uint64 generation     = 0;
                uint32 columnsVersion = 0;     // Config::ColumnsVersion of the operand columns below
                bool valid            = false; // the cursor line is an instruction
                DissasmCodeZone* zone = nullptr;
                uint64 address        = 0;
                std::vector<CursorLineNumber> numbers;
                std::string location;              // the function of the line and the offset in it, the file offset (status bar)
                std::string instruction;           // the mnemonic and what it does (DescribeInstruction, status bar)
                std::string operands;              // the operands of the instruction and their columns (the token under the cursor)
                std::vector<uint32> operandColumns;
            } cursorLineNumbers;
            // the name / register / number under the cursor: all its occurrences are highlighted in the drawn lines (empty: none)
            std::string GetCursorToken();
            int PrintCursorLocationInfo(int x, int y, AppCUI::Graphics::Renderer& r);
            int PrintCursorInstructionInfo(int x, int y, AppCUI::Graphics::Renderer& r); // Op: cmovne: move if not equal ...
            uint64 drawnLinesGeneration = 0; // changes every time the lines of a dissasm zone are recomputed
            DissasmCache cacheData;
            Reference<CommonInterfaces::QueryInterface> queryInterface;

            void RecomputeDissasmLayout();
            bool WriteTextLineToChars(DrawLineInfo& dli);
            bool WriteStructureToScreen(DrawLineInfo& dli, const DissasmStructureLine& line, DissasmParseStructureZone* structureZone);
            bool DrawCollapsibleAndTextZone(DrawLineInfo& dli, CollapsibleAndTextZone* zone);
            bool DrawStructureZone(DrawLineInfo& dli, DissasmParseStructureZone* structureZone);
            bool DrawDissasmZone(DrawLineInfo& dli, DissasmCodeZone* zone);
            bool DrawDissasmX86AndX64CodeZone(DrawLineInfo& dli, DissasmCodeZone* zone);
            bool DrawDissasmJavaByteCodeZone(DrawLineInfo& dli, DissasmCodeZone* zone);
            void InitJavaByteCodeZone(DissasmCodeZone* zone); // reads the class and builds its lines, once
            bool MoveCursorToJavaByteCode(DissasmCodeZone* zone, uint64 fileOffset);
            bool PrepareDrawLineInfo(DrawLineInfo& dli);

            void RegisterStructureCollapseButton(uint32 screenLine, bool isCollapsed, ParseZone* zone, uint32 lineInZone = 0, uint64 lineAddress = 0);
            void ChangeZoneCollapseState(ParseZone* zoneToChange, uint32 line);
            void MoveCursorUpTo(uint32 line); // LimitCursorToLine for the cursor of the view

            void AddStringToChars(DrawLineInfo& dli, ColorPair pair, const char* fmt, ...);
            void AddStringToChars(DrawLineInfo& dli, ColorPair pair, string_view stringToAdd);

            void HighlightSelectionAndDrawCursorText(DrawLineInfo& dli, uint32 maxLineLength, uint32 availableCharacters);
            // the zones laid out again after a setting changed; the code zones keep their analysis and the edits of the user
            void RecomputeDissasmZones();
            uint64 GetZonesMaxSize() const;
            void UpdateLayoutTotalLines();

            // Utils
            bool ProcessSelectedDataToPrintable(UnicodeStringBuilder& usb);
            // the text of selection `index` when it is inside one x86/x64 code zone, built from the zone as the lines are drawn (the
            // selection storage only has the lines that were drawn on the screen)
            bool TryGetCodeZoneSelectionText(uint32 index, std::string& text);
            inline LinePosition OffsetToLinePosition(uint64 offset) const;
            // inline uint64 LinePositionToOffset(LinePosition linePosition) const;
            [[nodiscard]] vector<ZoneLocation> GetZonesIndexesFromPosition(uint64 startingOffset, uint64 endingOffset = 0) const;
            [[nodiscard]] vector<ZoneLocation> GetZonesIndexesFromLinePosition(uint32 lineStart, uint32 lineEnd = 0) const;

            void AdjustZoneExtendedSize(ParseZone* zone, uint32 newExtendedSize);

            void AnalyzeMousePosition(int x, int y, MousePositionInfo& mpInfo);

            // the REQ: banner on row 0 (never used by the lines) of a window of a problem of the course (any role): the requirement on one
            // line, all of it in a tooltip on hover, its window on a click. Empty: not a window of the course, row 0 is left as it is
            std::string requirementLine; // FlattenToLine of the description
            std::string requirementFull; // the description as the teacher wrote it
            bool mouseOnBanner = false;
            void LoadRequirement();
            void PaintRequirementBanner(AppCUI::Graphics::Renderer& renderer);

            void MoveTo(int32 offset = 0, int32 lines = 0, AppCUI::Input::Key key = AppCUI::Input::Key::None, bool select = false);
            void MoveScrollTo(int32 offset, int32 lines);

            int PrintCursorPosInfo(int x, int y, uint32 width, bool addSeparator, Renderer& r);
            int PrintCursorLineInfo(int x, int y, uint32 width, bool addSeparator, Renderer& r);
            // "Analysis 45%" while the zones are analysed in the frame updates (the labels and the references come when it ends)
            int PrintAnalysisInfo(int x, int y, Renderer& r);
            // the analysis of the native code zones, weighted by their sizes; nullopt when it has ended (or it is off)
            std::optional<uint32> AnalysisProgressPercent() const;

            void OpenCurrentSelection();

            // Operations
            // void AddNewCollapsibleTextZone();
            void AddComment();
            void RemoveComment();
            void RenameLabel();
            void RemoveLocalVariable();
            // dli: the line of the paint that prepares the zone (its errors are written there), none for a zone prepared in the background
            bool InitDissasmCodeZone(DrawLineInfo* dli, DissasmCodeZone* zone);
            // the code zones never shown are prepared too: their references to the other zones (the calls from PAGE to .text) are known
            // once they are analyzed. One zone (PrepareNextCodeZone, the frame updates) or all of them (PrepareCodeZones); false when
            // every zone is prepared
            bool PrepareNextCodeZone();
            // every data zone is prepared: analyzed once more with the pointers of the data zones prepared after them (a table of __const to
            // the strings of __cstring, .data to .rdata); false when there is nothing to do
            bool LinkDataZones();
            bool dataZonesLinked = false;
            void PrepareCodeZones();
            void PrepareCodeOnlyZones(); // the zones of instructions (not the data zones), their analysis ended
            void CommandExportAsmFile();
            // the annotations of the user as a plain text (JSON) file keyed by the addresses: written / added to the analysed zones
            void ExportAnnotations();
            void ImportAnnotations();
            void CreateSignatures();
            void ApplySignatures();
            void ProcessSpaceKey(bool goToEntryPoint = false);

            // jumps history (back / forward)
            CursorState SaveCursorState() const;
            void RestoreCursorState(const CursorState& state);
            void RecordJump(const CursorState& from);
            bool JumpInHistory(bool back);

            // hexadecimal <-> decimal operand numbers
            void RefreshCursorLineNumbers();
            // the display options changed (columns shown): the prepared lines of every drawn zone are built again
            void RefreshDrawnLines();
            // the address of the first decoded instruction of the zone as it is shown (config.AddressMode: VA, RVA or file offset)
            uint64 GetDisplayAddressBase(DissasmCodeZone* zone);
            // the columns of the code lines of a zone (configuration + the digits of its addresses)
            AsmColumns GetAsmColumns(DissasmCodeZone* zone);

            // the separators of the columns header, where the mouse can drag them (filled while the header rows are drawn)
            struct ColumnSeparator {
                int32 x, y;
                AsmColumnKind kind;
                uint32 addressDigits; // of the zone of that header (a double click gives the address column its automatic width)
            };
            std::vector<ColumnSeparator> columnSeparators;
            std::optional<AsmColumnKind> draggedColumn; // a separator being dragged (saved to GView.ini when released)
            uint32 dragAddressWidth = 0;                // the width of the address column while a separator is dragged
            int32 dragStartX        = 0;                // where the drag started (a click without a move changes nothing)
            bool dragMoved          = false;
            const ColumnSeparator* FindColumnSeparator(int x, int y) const;
            // the width of a column from the position of its separator (x, a column of the view)
            void ResizeColumn(AsmColumnKind kind, int x);
            // the widths of the columns to the settings file ([View.Dissasm] Config.AddressWidth / OpCodeBytes / TextBytes)
            void SaveColumnWidths();
            // VA -> RVA -> file offset -> VA (only file offsets without the offset translation of a plugin)
            void ChangeAddressMode();
            // the cross references to the label / target of the cursor line, Enter jumps to one
            void ShowXrefs();
            // the instructions that use `target` (address space of the labels); the selected one gets the cursor
            void ShowXrefsTo(DissasmCodeZone* zone, uint64 target, const std::string& targetName);
            // the references to several places (an import: its slots and its thunks), but the ones made from `ignored` ([start, end): its thunks)
            void ShowXrefsTo(DissasmCodeZone* zone,
                             const std::vector<uint64>& targets,
                             const std::vector<std::pair<uint64, uint64>>& ignored,
                             const std::string& targetName);
            // the imports of the file (IDA's Imports, beyond: the category of each, its prototype, the places that use it); Enter: the uses
            void ShowImports();
            void ShowStrings();
            DissasmCodeZone* GetCursorOrFirstCodeZone();
            void UndoOrRedo(bool redo); // Ctrl+Z / Ctrl+Y: the edits of the zone of the cursor
            void ShowCommandPalette();
            void ShowCallTree(); // Ctrl+R: the callers and the callees of the function of the cursor
            void ShowFunctionGraph(); // Ctrl+B: the basic blocks of the function of the cursor
            void ToggleKeyProfile();  // Ctrl+Shift+P: the GView keys <-> the IDA keys
            // the suggestions of the assistant: shown (Ctrl+Shift+A), accepted (A) / dismissed (Shift+A) on the line of the cursor
            bool showAISuggestions = true;
            void AcceptOrDismissAISuggestion(bool accept);
            // names suggested for the current function and the functions it calls (Ctrl+Shift+K): one request at a time on a worker
            // thread, followed by the frame updates (the UI stays responsive while the assistant answers), Esc stops them
            struct {
                DissasmCodeZone* zone = nullptr;
                std::deque<uint64> functions; // relative addresses, not asked yet
                uint32 total    = 0;
                uint32 answered = 0;
                DissasmAssistantRequest request; // the request of requestFunction
                uint64 requestFunction = 0;
            } aiNaming;
            void StartAINaming();
            bool RunAINamingStep(bool wait); // false when the naming ended
            void StopAINaming();
            // asks the assistant on a worker thread while a window shows the time it takes; none when the user cancels it (Esc)
            std::optional<DissasmAssistantAnswer> AskAssistantWaiting(DissasmAssistantRequest::Assistant* assistant, std::string prompt, std::string displayPrompt);
            // the requests that were cancelled go on in the background: the view waits for them when it is destroyed (the assistant
            // belongs to the window)
            DissasmAssistantRequest::AbandonedRequests abandonedAssistantRequests;
            void FindNext(); // the next match of the last search (F6)
            std::optional<DissasmSearch> lastSearch;
            bool RunSearch(const DissasmSearch& search, bool showErrors);
            // moves the cursor to the instruction at the file offset (and to the labels above it); recorded in the jumps history
            bool MoveCursorToZoneFileOffset(DissasmCodeZone* zone, uint64 fileOffset, bool landOnLabels);
            // the deep scans that did not end in InitZone continue in the frame updates; their end adds the labels (the lines change):
            // HasPendingDeepScans (public)
            void EndDeepScan(DissasmCodeZone* zone, bool cancel);
            void FinishDeepScans(); // the actions that need the labels (rename, comments, cache, export) end the pending scans first
            // a jump that landed on an instruction of a zone still analysed (no labels yet): when its scan ends, the cursor goes to the label
            // of the place (as MoveCursorToZoneFileOffset with landOnLabels), unless it moved meanwhile
            struct LandingAfterScan {
                DissasmCodeZone* zone = nullptr;
                uint32 lineInZone     = 0; // the line of the cursor in the zone (the zones above may change their sizes meanwhile)
            };
            std::optional<LandingAfterScan> landingAfterScan;
            // a jump to a zone that still counts its lines: the count ends now (its place has a line), its deep scan goes on
            void FinishLineCountOf(DissasmCodeZone* zone);
            // the commands that use the analysis of every zone (labels, cross references, the cache, the export); not the moves, the
            // jumps and the view settings
            static bool NeedsWholeAnalysis(uint32 commandId);
            void CancelDeepScans();
            // GoTo: the file offset of an address / a label name, or the line (line:N); the reason when it can not be reached
            std::optional<uint64> ResolveGoToText(std::string_view text, std::string& error, std::optional<uint32>& line);
            // the cursor on the instruction of a file offset of a code zone (a zone that is not prepared yet: once it is drawn)
            bool GoToFileOffset(uint64 fileOffset);
            void ShowFunctions();
            std::optional<uint64> pendingGoTo; // the file offset to reach once its zone is prepared (it is drawn)
            bool movedCursorWhileDrawing = false; // pendingGoTo was reached during a paint: Paint draws the view again
            bool repaintRequested = false;      // asked during a paint: the next frame update repaints
            bool frameUpdatesSeen    = false; // the frontend delivers frame updates (FPS mode): the deep scans continue there
            uint32 deepScanFrames    = 0;
            // the last key / mouse action of the user: while they rest, a frame update gives the analysis a larger slice
            std::chrono::steady_clock::time_point lastUserInput{};
            void NoteUserInput()
            {
                lastUserInput = std::chrono::steady_clock::now();
            }
            // the load times of the view (Config.TimingLog): the file opened -> the view created -> the first paint -> the analysis
            // of every zone done (the deep scans of the frame updates, the zones never shown, the blocking FinishDeepScans)
            struct LoadTiming {
                using Clock = std::chrono::steady_clock;
                Clock::time_point openStarted, viewCreated, firstPaintStarted, done;
                std::string name; // of the object, taken in OnStart (the report never reads the object)
                uint64 size         = 0;
                double viewCreateMs = 0, cacheLoadMs = 0, firstPaintMs = 0, frameWorkMs = 0, maxFrameMs = 0, finishBlockingMs = 0;
                double maxPrepareMs = 0, maxScanStepMs = 0, maxCommitMs = 0; // the longest parts of a frame update
                uint32 frames = 0, finishCalls = 0, waitDepth = 0;
                bool painted = false, reported = false, inFrameUpdate = false;
                static double Ms(Clock::time_point from, Clock::time_point to)
                {
                    return std::chrono::duration<double, std::milli>(to - from).count();
                }
                // the time a key waits for the analysis (FinishDeepScans) while the analysis of the load runs; a frame
                // update counts its own time
                struct WaitTimer {
                    LoadTiming& timing;
                    const Clock::time_point started = Clock::now();
                    explicit WaitTimer(LoadTiming& t) : timing(t)
                    {
                        timing.waitDepth++;
                    }
                    ~WaitTimer()
                    {
                        if (--timing.waitDepth != 0)
                            return; // one wait for a key: the outermost timer counts it
                        const double ms = Ms(started, Clock::now());
                        if (!timing.reported && !timing.inFrameUpdate && ms >= 1.0) {
                            timing.finishBlockingMs += ms;
                            timing.finishCalls++;
                        }
                    }
                };
            } loadTiming;
            void ReportLoadTiming(); // once, when the analysis of every zone is done (OnFrameUpdate)
            // the number under the cursor, or the only number of the cursor line
            const CursorLineNumber* GetCursorLineNumber();
            void ToggleNumberBase();
            // IDA D / A / U on the cursor line: the data of the user changes, the zone is analyzed again (its annotations are kept)
            enum class UserDataEdit : uint8 { Data, String, Undefine };
            void DefineUserData(UserDataEdit edit);
            // IDA P (a function starts at the cursor line), Delete function, the noreturn attribute of the function of the cursor line: the
            // functions of the user change, the zone is analyzed again
            enum class UserFunctionEdit : uint8 { Create, Delete, ToggleNoReturn };
            void EditUserFunction(UserFunctionEdit edit);
            // IDA Alt+Q: the structure of the variable of the cursor line (its line or an instruction that uses it), chosen in a list
            void SetVariableStructure();
            // IDA T: the displacement of the memory operand of the cursor instruction as the field of a structure, chosen in the same list
            void SetOperandStructure();
            // IDA M: the immediate of the cursor instruction as a symbolic constant (GENERIC_READ), chosen among the sets that name its value
            void SetOperandConstant();
            // IDA Alt+M / Ctrl+M: a bookmark on the cursor line (its description; again: edited), the list of the bookmarks of the file
            void MarkPosition();
            void ShowBookmarks();
            // IDA ;: the repeatable comment of the label / the instruction of the cursor line (shown on the lines that refer to it too)
            void AddRepeatableComment();
            // IDA Y: the prototype of the function of the cursor line (empty: none), then a new analysis of the zone
            void SetFunctionPrototype();
            // the zone analyzed again; the cursor goes back to `keepAddress` (relative) when given. background: a big zone shows its lines at
            // once and its deep scan continues in the frame updates (the annotations come back when it ends, EndDeepScan); otherwise the whole
            // analysis runs now (ReanalyzeCodeZone)
            bool ReanalyzeZone(DissasmCodeZone* zone, std::optional<uint64> keepAddress, bool background);
            void FillCodeZoneInitData(DissasmCodeZoneInitData& initData, DrawLineInfo* dli, DissasmCodeZone* zone);
            // Config.AlignPadding changed: the code zones prepared with the other value are analyzed again (their annotations are kept)
            void ApplyAlignPadding();
            void RefreshDataZones(); // the data zones analyzed again: a code zone changed its references (its labels there)
            // the labels of a zone changed (analyzed, renamed): the lines of the other zones are prepared again (their operands and comments
            // name its places: cs:dword_14000C0D0, dq sub_140001000)
            void ForgetLinesReferringTo(DissasmCodeZone* zone);
            // a label line was added / removed above the instruction at `address` (the zone had `linesBefore` shown lines): the cursor and
            // the jumps history stay on their instructions, the size of the zone and its lines are updated
            void UserLabelLineChanged(DissasmCodeZone* zone, uint64 address, uint32 linesBefore);
            int PrintCursorValueInfo(int x, int y, Renderer& r);
            void CommandExecuteCollapsibleZoneOperation(CollapsibleZoneOperation operation);
            void DissasmZoneProcessSpaceKey(DissasmCodeZone* zone, uint32 line, uint64* offsetToReach = nullptr);

            // the line of an anchor in its zone (after the title and the columns header), the line that contains its address when no line
            // starts there any more; none without such a line
            std::optional<uint32> GetZoneLineOfAnchor(DissasmCodeZone* zone, const DissasmCommentAnchor& anchor);
            // the new analysis of a zone started: its lines, and the annotations of the user now or when its scan ends (EndDeepScan)
            void ShowReanalyzedZone(DissasmCodeZone* zone, std::unique_ptr<DissasmReanalysis> state);
            // the structures placed at runtime (DissasmStructureEdit.hpp): a new one at the byte of the cursor, the one of the cursor edited or
            // deleted. As the edits of the zones, not edits that can be undone nor ones of the replay journal
            void NewStructure();
            void EditStructure();
            void DeleteStructure();
            const DissasmParseStructureZone* GetCursorStructure() const; // null: the cursor is not on a structure
            void ShowEditedStructures(uint64 offset);                    // the zones laid out again, the cursor on the structure / the byte at `offset`
            // the properties of the zone of the cursor: its name, range, entry point and language
            void EditDissasmCodeZoneCommand();
            // the zone of the cursor split at its line (GetDissasmZoneSplitOffset), merged with the next part of the same zone of the plugin
            void SplitDissasmCodeZoneCommand();
            void MergeDissasmCodeZoneCommand();
            // the code zone of the cursor; none (and a message: move the cursor on a zone to `action` it) on another zone
            DissasmCodeZone* GetCursorCodeZone(std::string_view action);
            // a zone (two for a merge) replaced by one or several (DissasmZoneEdit.hpp): laid out and analyzed again with the annotations of the user, the
            // cursor and the jumps history on their instructions. It is not an edit that can be undone nor one of the replay journal: both
            // keep their places by the zone
            void ReplaceCodeZone(DissasmZoneChangePlan& plan);
            void QuerySmartAssistant(QueryTypeSmartAssistant queryType);
            void QuerySmartAssistantX86X64(
                  DissasmCodeZone* codeZone, uint32 line, const QuerySmartAssistantParams& queryParams, QueryTypeSmartAssistant queryType);

            void LoadCacheData();
            void SaveCacheData();

            // the replay journal of the file: recorded while the user works (the observer of the edits of the zones), saved in the cache
            // file; muted in the windows of a solution (Solution / Replay roles)
            std::unique_ptr<DissasmReplayRecorder> replay;
            // the playback of a journal in this view (CreateReplayController)
            std::unique_ptr<DissasmReplayController> replayController;
            // the role of the window in a course (OnStart: the binding of the object); Solution / Replay never read nor write the cache
            GView::Security::Learning::WorkspaceRole role = GView::Security::Learning::WorkspaceRole::Normal;
            // a work document handed to the window (Hooks::TakePendingWorkDocument): applied once the zones are analysed
            std::optional<std::string> pendingWorkDocument;
            bool pendingWorkDocumentIsDraft = false; // a local draft (resume): the window stays unsaved once it is applied
            // the place to go back to (resume where I left off): applied once the zones are analysed, after a pending work document
            std::optional<CursorState> pendingResumePlace;
            bool resumePlaceHeld         = false; // the restore still decides the annotations (dialogs): the place waits
            uint32 resumePlaceZoneFrames = 0;     // the frames the place waited for its own zone to be analysed
            std::string workDocumentError; // why the pending work document could not be applied (empty: it was applied / there was none)
            uint64 courseWorkRevision  = 0; // the revision of the course server the work was last saved as / loaded from (0: none)
            bool mouseClickInProgress  = false; // a click moves the cursor (MoveScrollTo): a visit at once
            uint64 readOnlyNoticeMs    = 0;     // the last "read only" notification (one per READ_ONLY_NOTICE_MS)
            bool replayWaitingForAnalysis = false; // a replay step was asked while the analysis runs (the status line says so)
            // "Replay 12/57 ([ ] step, { } start / end): comment added at 0x401040" (ReplayStatusLine; empty without a replay)
            std::string ReplayStatusText() const;
            // the read-only menu of the windows of a solution (selections, collapsible zones: no edit)
            Menu readOnlyRightClickMenu;
            // a command / key that changes the annotations (or exports / imports them): refused in the windows of a solution
            static bool IsAnnotationEditCommand(uint32 commandId);
            // read-only window and an edit command: one throttled notification, true (the command is refused)
            bool RefuseInReadOnly(uint32 commandId);
            // the replay journal editor of the window (DissasmReplayEditor.cpp): refused in the windows of a solution, and in a student's task
            // window unless the token is course staff
            void ShowReplayJournalEditor();
            // the replay buttons (Back / Forward / To start / To end): one step, then the view is drawn again
            void RunReplayCommand(uint32 commandId);
            // the code zone and the anchor of the line of the cursor / of a saved cursor; none for a line that is not a line of an analysed code
            // zone (a title, a structure, a text zone)
            std::optional<std::pair<DissasmCodeZone*, DissasmCommentAnchor>> ResolveCursorPlace() const;
            std::optional<std::pair<DissasmCodeZone*, DissasmCommentAnchor>> ResolvePlace(const CursorState& state) const;
            // DissasmReplayHost
            DissasmCodeZone* FindZone(uint64 fileOffset) override;
            bool MoveCursor(DissasmCodeZone& zone, const DissasmCommentAnchor& anchor) override;
            void ZoneLinesChanged(DissasmCodeZone& zone) override;
            void Reanalyze(DissasmCodeZone& zone, std::optional<uint64> keepAddress) override;

          public:
            Instance(Reference<GView::Object> obj, Settings* settings);
            virtual ~Instance() override;

            // the course work of the window (Learning mode): an edit / an event of the journal since the last MarkCourseWorkSaved
            bool HasUnsavedCourseChanges() const;
            void MarkCourseWorkSaved(uint64 revision);
            // saves the cache now (names, comments, the journal): a window closed by GView itself (Reset the task file) does not
            // save it on its own; Solution / Replay windows never write it
            void SaveCacheNow()
            {
                SaveCacheData();
            }
            uint64 GetCourseWorkRevision() const
            {
                return courseWorkRevision;
            }
            // nothing to lose when a saved work is loaded into the window: no cache file was loaded, the journal is empty, no edit was made
            bool IsCourseStateEmpty() const;
            DissasmReplayRecorder* GetReplayRecorder()
            {
                return replay.get();
            }
            // the user acted on this window (a key / mouse event of the view, an explicit Save / Submit / Publish of the course): the
            // replay journal marks the pauses (DissasmReplayRecorder::NoteActivity)
            void NoteReplayActivity();
            GView::Security::Learning::WorkspaceRole GetWorkspaceRole() const
            {
                return role;
            }
            // a window of a teacher's solution (Solution / Replay): the annotations are read only, nothing is written to a cache
            bool IsReadOnlyRole() const
            {
                return role == GView::Security::Learning::WorkspaceRole::Solution || role == GView::Security::Learning::WorkspaceRole::Replay;
            }
            // the analysis of a zone runs in the frame updates (the replay buttons wait for it)
            bool HasPendingDeepScans() const;
            // at least one code zone is analysed (its lines were drawn once): a work document can be built / applied now
            bool HasAnalysedCodeZones() const;
            // a work document applied once the zones are analysed (as the one handed to the window when it was opened: ApplyPendingWorkDocument,
            // the window is clean afterwards); it replaces a document that was waiting
            void QueueWorkDocument(std::string json);
            bool HasQueuedWorkDocument() const
            {
                return pendingWorkDocument.has_value();
            }
            // the replay journal editor (the course menu runs it as the viewer command does)
            void EditReplayJournal()
            {
                ShowReplayJournalEditor();
            }
            // the work document of the analysed zones (DissasmWorkDocument.hpp) with the journal of the recorder (includeReplay), compact JSON;
            // empty when no zone is analysed yet (the pending deep scans end first)
            std::string BuildWorkDocumentText(const DissasmWorkMeta& meta, bool includeReplay = true);
            // a work document applied as ImportAnnotations does (the document wins, nothing is deleted), then its journal replaces the journal
            // of the recorder and an Import event is recorded; the Replay role keeps only the journal. False and the reason in `summary` when it
            // is not a work document / no zone is analysed; `summary`: what was imported
            bool ApplyWorkDocument(std::string_view json, DissasmReplayImportSource source, std::string* summary = nullptr);
            // the document handed to the window when it was opened, once the zones are analysed; true when it was applied now (the window
            // is then clean: it shows what the server has). No dialog from here (it runs in the frame updates): GetWorkDocumentError
            bool ApplyPendingWorkDocument();

            // "Resume where I left off" (Learning mode, LearningResume.cpp): the place of the cursor - its zone (0xFFFFFFFF: an absolute
            // line), its line in the zone and its row on the screen - and the same place applied once the zones are analysed
            struct ResumePlace {
                uint32 zone{ 0xFFFFFFFFu };
                uint32 lineInZone{ 0 };
                uint32 rowInView{ 0 };
            };
            ResumePlace GetResumePlace() const;
            void QueueResumePlace(const ResumePlace& place);
            // while held, the queued place is not applied (the annotations of the window are still being chosen)
            void HoldResumePlace(bool hold)
            {
                resumePlaceHeld = hold;
            }
            // a local draft of the annotations (resume): applied as a queued work document, but the window stays unsaved (the draft is
            // not on the course server)
            void QueueLocalDraft(std::string json);
            // the queued place, once it is not held, a queued work document is applied and its own zone is analysed (the cursor goes there
            // first, which analyses it); true when the cursor moved now
            bool ApplyPendingResumePlace();
            const std::string& GetWorkDocumentError() const
            {
                return workDocumentError;
            }
            // the playback of a journal in this view (owned by the view, it replaces the previous one): the recorder is suspended while it
            // exists; CloseReplayController ends it
            DissasmReplayController* CreateReplayController(DissasmReplayJournal journal);
            DissasmReplayController* GetReplayController()
            {
                return replayController.get();
            }
            void CloseReplayController();

            virtual void Paint(AppCUI::Graphics::Renderer& renderer) override;
            // IDA's navigation band in the last column of the view (the functions colored by what their APIs do, the shown lines marked); a
            // click / a drag on it shows the lines of the row (a click is a jump: Ctrl+Q comes back)
            void PaintNavigationBand(AppCUI::Graphics::Renderer& renderer);
            bool ShowNavigationBandRow(int x, int y, bool recordJump);
            std::vector<uint8> navigationBand; // BuildDissasmNavigationBand, built again when navigationBandKey changes
            uint64 navigationBandKey = 0;
            virtual void OnAfterResize(int newWidth, int newHeight) override;
            virtual void OnStart() override;

            virtual bool GoTo(uint64 offset) override;
            virtual bool Select(uint64 offset, uint64 size) override;
            virtual bool ShowGoToDialog() override;
            virtual bool ShowFindDialog() override;
            virtual bool ShowCopyDialog() override;

            virtual void PaintCursorInformation(AppCUI::Graphics::Renderer& renderer, uint32 width, uint32 height) override;
            virtual bool UpdateKeys(KeyboardControlsInterface* interface) override;
            bool ExecuteNavigationCommand(uint32 commandId, bool select);

            // Mouse events
            virtual void OnMousePressed(int x, int y, Input::MouseButton button, Input::Key) override;
            virtual bool OnMouseDrag(int x, int y, Input::MouseButton button, Input::Key) override;
            virtual void OnMouseReleased(int x, int y, Input::MouseButton button, Input::Key) override;
            virtual bool OnMouseWheel(int x, int y, Input::MouseWheel direction, Input::Key) override;
            bool OnMouseOver(int x, int y) override;
            bool OnMouseLeave() override;

            // Events
            virtual bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 characterCode) override;
            bool OnFrameUpdate() override;
            virtual bool OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar) override;
            virtual bool OnEvent(Reference<Control>, Event eventType, int ID) override;

            // Property interface
            virtual bool GetPropertyValue(uint32 propertyID, PropertyValue& value) override;
            virtual bool SetPropertyValue(uint32 propertyID, const PropertyValue& value, String& error) override;
            virtual void SetCustomPropertyValue(uint32 propertyID) override;
            virtual bool IsPropertyValueReadOnly(uint32 propertyID) override;
            virtual const vector<Property> GetPropertiesList() override;
            virtual std::string_view GetCategoryNameForSerialization() const override
            {
                return "View.Dissasm";
            }
            virtual bool AddCategoryBeforePropertyNameWhenSerializing() const override
            {
                return true;
            }

            // takes the colors of the current theme if it changed since the last paint (the theme picker previews every theme
            // while this view has no focus; Apply / Cancel switch again)
            void RefreshColorsAfterThemeChange();
            // the shared configuration (colors registered with the theme manager), at start-up: no view needed
            static void RegisterThemeColors();
            void OnFocus() override;
            void OnLoseFocus() override;

            friend DissasmTestInstance;
        }; // Instance

        class SingleLineEditWindow : public Window
        {
            std::string data;
            Reference<TextField> textField;

            bool allowEmpty = false; // an empty text is a valid answer (it removes what the text was)
            void Validate();

          public:
            SingleLineEditWindow(std::string initialText, const char* title, bool allowEmptyText = false);
            virtual bool OnEvent(Reference<Control>, Event eventType, int ID) override;
            inline std::string GetResult() const
            {
                return data;
            }
        };

        // GoTo an address or a label name (ParseDissasmGoToText); the resolver tells if the text can be reached (or why not)
        class GoToDialog : public Window
        {
          public:
            using Resolver = std::function<bool(std::string_view text, std::string& error)>;

          private:
            Reference<TextField> textField;
            Resolver resolver;
            std::string resultText;

            void Validate();

          public:
            GoToDialog(std::string_view shownAddressType, Resolver resolver);

            virtual bool OnEvent(Reference<Control>, Event eventType, int ID) override;
            inline const std::string& GetResultText() const
            {
                return resultText;
            }
        };

    } // namespace DissasmViewer
} // namespace View
}; // namespace GView

namespace GView::View::DissasmViewer
{
// HDF vocabulary declared by this viewer (generator "SmartViewer:Dissasm", see GViewCore/src/HDF/CoreVocabulary.cpp)
void RegisterHDFVocabulary(GView::HDF::VocabularyBuilderInterface& builder);
} // namespace GView::View::DissasmViewer
