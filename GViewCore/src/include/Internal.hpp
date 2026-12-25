#pragma once

#include "GView.hpp"
#include "../App/KeyBindings.hpp"

#include <set>
#include <span>
#include <array>
#include <filesystem>
#include <map>
#include <optional>
#include <chrono>

using namespace AppCUI::Controls;
using namespace AppCUI::Graphics;
using namespace AppCUI::Utils;

namespace GView
{
namespace HDF
{
    class Engine; // GViewCore/src/HDF/Engine.hpp
}
namespace Utils
{
    class Selection
    {
        static constexpr uint32 MAX_SELECTION_ZONES = 4;
        struct
        {
            uint64 start, end, originalPoint;
            FixSizeString<64> stringRepresentation;
        } zones[MAX_SELECTION_ZONES];
        bool singleSelectionZone;

      public:
        Selection();
        void Clear();
        bool Clear(int index);
        inline constexpr bool HasSelection(uint32 index) const
        {
            if (index < MAX_SELECTION_ZONES)
                return zones[index].start != INVALID_OFFSET;
            return false;
        }
        inline constexpr bool HasAnySelection() const
        {
            for (uint32 index = 0; index < MAX_SELECTION_ZONES; index++)
                if (zones[index].start != INVALID_OFFSET)
                    return true;
            return false;
        }
        inline constexpr uint32 GetCount() const
        {
            return MAX_SELECTION_ZONES;
        }
        bool GetSelection(uint32 index, uint64& Start, uint64& End);
        inline uint64 GetSelectionStart(uint32 index) const
        {
            if (index < MAX_SELECTION_ZONES)
                return zones[index].start;
            return INVALID_OFFSET;
        }
        inline uint64 GetSelectionEnd(uint32 index) const
        {
            if (index < MAX_SELECTION_ZONES)
                return zones[index].end;
            return INVALID_OFFSET;
        }
        void EnableMultiSelection(bool enable);
        inline void InvertMultiSelectionMode()
        {
            EnableMultiSelection(singleSelectionZone);
        }
        inline bool IsMultiSelectionEnabled() const
        {
            return !singleSelectionZone;
        }
        inline bool IsSingleSelectionEnabled() const
        {
            return singleSelectionZone;
        }
        int OffsetToSelection(uint64 offset, uint64& Start, uint64& End);
        bool Contains(uint64 offset) const;
        bool UpdateSelection(int index, uint64 offset);
        int BeginSelection(uint64 offset);
        bool SetSelection(uint32 index, uint64 start, uint64 end);
        string_view GetStringRepresentation(uint32 index);
    };

    class CharacterSet
    {
        bool Ascii[256];

      public:
        CharacterSet();
        CharacterSet(bool asciiMask[256]);
        void ClearAll();
        void SetAll();
        bool Set(uint32 start, uint32 end, bool value);
        void Set(uint8 position, bool value);
        bool Set(std::string_view stringRepresentation, bool value);
        bool GetStringRepresentation(String& str) const;
        void CopySetTo(bool ascii[256]);
    };

    struct UnicodeString
    {
        char16* text;
        uint32 size;
        uint32 allocated;

        UnicodeString() : text(nullptr), size(0), allocated(0)
        {
        }
        UnicodeString(char16* txt, uint32 sz, uint32 alloc) : text(txt), size(sz), allocated(alloc)
        {
        }
        inline UnicodeString Clone()
        {
            if (text == nullptr)
                return UnicodeString();
            auto* tmp = new char16[size];
            memcpy(tmp, text, this->size * sizeof(char16));
            return UnicodeString(tmp, size, size);
        }
        inline void Destroy()
        {
            if (text != nullptr)
                delete[] text;
            text      = nullptr;
            size      = 0;
            allocated = 0;
        }
    };

    namespace CharacterEncoding
    {
        enum class Encoding : uint8
        {
            Binary      = 0,
            Ascii       = 1,
            UTF8        = 2,
            Unicode16LE = 3,
            Unicode16BE = 4
        };
        // shown (or written) instead of a character that can not be represented
        constexpr char16 UNICODE_REPLACEMENT_CHARACTER = 0xFFFD;
        constexpr uint32 UNICODE_MAX_CODE_POINT        = 0x10FFFF;
        inline constexpr bool IsHighSurrogate(uint32 value)
        {
            return (value >= 0xD800) && (value <= 0xDBFF);
        }
        inline constexpr bool IsLowSurrogate(uint32 value)
        {
            return (value >= 0xDC00) && (value <= 0xDFFF);
        }

        // One decoded character: a Unicode code point (U+0000..U+10FFFF) and the number of source bytes it was decoded from.
        // Code points above U+FFFF (e.g. emoji) do not fit in one char16:
        //   - GetChar() / operator char16 return U+FFFD for them; this is for consumers that keep one char16 per character
        //     (an AppCUI Character cell holds a single char16, so the TextViewer shows U+FFFD for such a character)
        //   - ToUTF16() writes the surrogate pair; this is for consumers that produce UTF-16 text (e.g. ConvertToUnicode16)
        class ExpandedCharacter
        {
            uint32 codePoint;
            uint16 length;

            static inline uint32 ReadUTF16Unit(const uint8* p, bool bigEndian)
            {
                return bigEndian ? ((static_cast<uint32>(p[0]) << 8) | p[1]) : (p[0] | (static_cast<uint32>(p[1]) << 8));
            }
            inline bool FromUTF16Buffer(const uint8* start, const uint8* end, bool bigEndian)
            {
                if (start + 1 >= end)
                {
                    codePoint = 0;
                    length    = 0;
                    return false;
                }
                const auto first = ReadUTF16Unit(start, bigEndian);
                if (IsHighSurrogate(first) && (start + 3 < end))
                {
                    const auto second = ReadUTF16Unit(start + 2, bigEndian);
                    if (IsLowSurrogate(second))
                    {
                        codePoint = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                        length    = 4;
                        return true;
                    }
                }
                // BMP character (an unpaired surrogate is kept as it is)
                codePoint = first;
                length    = 2;
                return true;
            }

          public:
            ExpandedCharacter() : codePoint(0), length(0)
            {
            }
            // the character as a single char16 (U+FFFD for code points above U+FFFF)
            inline operator char16() const
            {
                return GetChar();
            }
            // the character as a single char16 (U+FFFD for code points above U+FFFF)
            inline char16 GetChar() const
            {
                return codePoint <= 0xFFFF ? static_cast<char16>(codePoint) : UNICODE_REPLACEMENT_CHARACTER;
            }
            inline uint32 GetCodePoint() const
            {
                return codePoint;
            }
            // true if the character needs two UTF-16 units (a surrogate pair)
            inline bool IsSurrogatePair() const
            {
                return codePoint > 0xFFFF;
            }
            // writes the UTF-16 form of the character (1 unit, or 2 for a surrogate pair) to 'output' (room for 2 units is required)
            // and returns the number of units written
            inline uint32 ToUTF16(char16* output) const
            {
                if (codePoint <= 0xFFFF)
                {
                    output[0] = static_cast<char16>(codePoint);
                    return 1;
                }
                const auto value = codePoint - 0x10000;
                output[0]        = static_cast<char16>(0xD800 + (value >> 10));
                output[1]        = static_cast<char16>(0xDC00 + (value & 0x3FF));
                return 2;
            }
            inline uint32 Length() const
            {
                return length;
            }
            inline bool IsValid() const
            {
                return length > 0;
            }
            bool FromUTF8Buffer(const uint8* start, const uint8* end);
            inline bool FromEncoding(Encoding e, const uint8* start, const uint8* end)
            {
                if (start >= end)
                {
                    codePoint = 0;
                    length    = 0;
                    return false;
                }
                switch (e)
                {
                case Encoding::Ascii:
                case Encoding::Binary:
                    codePoint = *start;
                    length    = 1;
                    return true;
                case Encoding::Unicode16LE:
                    return FromUTF16Buffer(start, end, false);
                case Encoding::Unicode16BE:
                    return FromUTF16Buffer(start, end, true);
                case Encoding::UTF8:
                    if ((*start) < 0x80)
                    {
                        codePoint = *start;
                        length    = 1;
                        return true;
                    }
                    return FromUTF8Buffer(start, end);
                default:
                    codePoint = 0;
                    length    = 0;
                    return false;
                }
            }
        };

        // Encodes text one char16 at a time.
        // For UTF-8 a surrogate pair becomes one 4-byte sequence: a high surrogate is held back (Encode returns an empty view)
        // until the next call; if that is not a low surrogate the held one is written as U+FFFD. An unpaired low surrogate is
        // also written as U+FFFD. Call Flush() after the last character so a trailing unpaired high surrogate is not lost.
        // The other encodings write every char16 as it is (a pair stays a pair in UTF-16).
        class EncodedCharacter
        {
            uint8 internalBuffer[16];
            char16 pendingHighSurrogate;

            BufferView ToUTF8(char16 ch);

          public:
            EncodedCharacter() : pendingHighSurrogate(0)
            {
            }
            inline bool HasPendingData() const
            {
                return pendingHighSurrogate != 0;
            }
            BufferView Flush();
            inline BufferView Encode(char16 ch, Encoding encoding)
            {
                switch (encoding)
                {
                case Encoding::UTF8:
                    if ((ch < 0x80) && (pendingHighSurrogate == 0))
                    {
                        internalBuffer[0] = static_cast<uint8>(ch);
                        return BufferView(internalBuffer, 1);
                    }
                    return ToUTF8(ch);
                case Encoding::Ascii:
                    internalBuffer[0] = ch < 256 ? static_cast<uint8>(ch) : '?';
                    return BufferView(internalBuffer, 1);
                case Encoding::Binary:
                case Encoding::Unicode16LE:
                    *(char16*) &internalBuffer = ch;
                    return BufferView(internalBuffer, 2);
                case Encoding::Unicode16BE:
                    internalBuffer[0] = ch >> 8;
                    internalBuffer[1] = ch & 0xFF;
                    return BufferView(internalBuffer, 2);
                }
                return BufferView{};
            }
        };
        Encoding AnalyzeBufferForEncoding(BufferView buf, bool checkForBOM, uint32& BOMLength);
        UnicodeString ConvertToUnicode16(BufferView buf);
        BufferView GetBOMForEncoding(Encoding encoding);
    }; // namespace CharacterEncoding

    class JsonBuilderImpl : public JsonBuilderInterface
    {
    public:
        JsonBuilderImpl();
        ~JsonBuilderImpl() override;

        virtual void AddInt(std::string_view key, int64_t value, JsonNode parent = nullptr) override;
        virtual void AddUInt(std::string_view key, uint64_t value, JsonNode parent = nullptr) override;
        virtual void AddBool(std::string_view key, bool value, JsonNode parent = nullptr) override;
        virtual void AddString(std::string_view key, std::string_view value, JsonNode parent = nullptr) override;
        virtual void AddU16String(std::string_view key, std::u16string_view value, JsonNode parent = nullptr) override;
        virtual void AddStringArray(std::string_view key, const std::vector<std::string>& values, JsonNode parent = nullptr) override;
        virtual void AddU16StringArray(std::string_view key, const std::vector<std::u16string>& values, JsonNode parent = nullptr) override;

        virtual JsonNode StartObject(std::string_view key, JsonNode parent = nullptr) override;

        virtual JsonNode StartArray(std::string_view key, JsonNode parent = nullptr) override;
        virtual void AddStringToArray(std::string_view value, JsonNode arrayNode) override;
        virtual void AddU16StringToArray(std::u16string_view value, JsonNode arrayNode) override;
        virtual void AddBoolToArray(bool value, JsonNode arrayNode) override;
        virtual void AddIntToArray(int64_t value, JsonNode arrayNode) override;
        virtual void AddUIntToArray(uint64_t value, JsonNode arrayNode) override;

        virtual std::string ToString() const override;
        void* GetData() const override
        {
            return data;
        }
    };
} // namespace Utils

namespace Generic
{
    constexpr uint32 MAX_PLUGINS_COMMANDS = 8;
    class Plugin
    {
        FixSizeString<29> Name;
        struct
        {
            FixSizeString<25> Name;
            Input::Key ShortKey;   // effective key (key bindings registry)
            Input::Key DefaultKey; // key declared by the plugin (Command.<name>)
        } Commands[MAX_PLUGINS_COMMANDS];
        uint32 CommandsCount;
        bool (*fnRun)(const string_view command, Reference<GView::Object> currentObject);
        void (*fnRegisterPlugin)(Reference<GView::PluginRegistry> registry); // optional static metadata (HDF vocabulary)

      public:
        Plugin();
        bool Init(AppCUI::Utils::IniSection section);
        void UpdateCommandBar(AppCUI::Application::CommandBar& commandBar, uint32 commandID);
        void Run(uint32 commandIndex, Reference<GView::Object> currentObject);
        void ApplyKeyBindings(const App::Keys::Registry& registry);
        std::string GetKeysSection() const;

        inline std::string_view GetName() const
        {
            return Name;
        }
        inline uint32 GetCommandsCount() const
        {
            return CommandsCount;
        }
        inline std::string_view GetCommandName(uint32 index) const
        {
            return index < CommandsCount ? std::string_view(Commands[index].Name) : std::string_view();
        }
        inline Input::Key GetCommandKey(uint32 index) const
        {
            return index < CommandsCount ? Commands[index].ShortKey : Input::Key::None;
        }
        inline Input::Key GetCommandDefaultKey(uint32 index) const
        {
            return index < CommandsCount ? Commands[index].DefaultKey : Input::Key::None;
        }
    };
}; // namespace Generic

namespace Type
{
    namespace DefaultTypePlugin
    {
        bool Validate(const AppCUI::Utils::BufferView& buf, const std::string_view& extension);
        TypeInterface* CreateInstance();
        bool PopulateWindow(Reference<GView::View::WindowInterface> win);
    } // namespace DefaultTypePlugin

    namespace InterfaceTabs
    {
        bool PopulateWindowSmartAssistantsTab(Reference<GView::View::WindowInterface> win);
    } // namespace InterfaceTabs

    namespace FolderViewPlugin
    {
        TypeInterface* CreateInstance(const std::filesystem::path& path);
        bool PopulateWindow(Reference<GView::View::WindowInterface> win);
    } // namespace FolderViewPlugin

    namespace Matcher
    {
        class TextParser
        {
            struct
            {
                const char16* text;
                uint32 size;
            } Raw;
            struct
            {
                const char16* text;
                uint32 size;
            } Text;
            struct
            {
                uint32 offsets[10];
                uint32 count;
                bool computed;
            } Lines;
            void ComputeLineOffsets();

          public:
            TextParser(const char16* text, uint32 size);
            inline std::u16string_view GetText() const
            {
                return { Text.text, static_cast<size_t>(Text.size) };
            }
            inline std::span<uint32> GetLines()
            {
                if (!Lines.computed)
                    ComputeLineOffsets();
                return std::span<uint32>(this->Lines.offsets, static_cast<size_t>(this->Lines.count));
            }
        };
        struct Interface
        {
            virtual ~Interface()                                                = default;
            virtual bool Init(std::string_view text)                            = 0;
            virtual bool Match(AppCUI::Utils::BufferView buf, TextParser& text) = 0;
        };
        class MagicMatcher : public Interface
        {
            union
            {
                uint8 u8[16];
                uint16 u16[8];
                uint32 u32[4];
                uint64 u64[2];
            };
            uint8 count;

          public:
            MagicMatcher() : count(0)
            {
            }
            virtual bool Init(std::string_view text) override;
            virtual bool Match(AppCUI::Utils::BufferView buf, TextParser& text) override;
        };
        class StartsWithMatcher : public Interface
        {
            FixSizeString<61> value;

          public:
            virtual bool Init(std::string_view text) override;
            virtual bool Match(AppCUI::Utils::BufferView buf, TextParser& text) override;
        };
        class LineStartsWithMatcher : public Interface
        {
            FixSizeString<61> value;
            bool CheckStartsWith(TextParser& text, uint32 offset);

          public:
            virtual bool Init(std::string_view text) override;
            virtual bool Match(AppCUI::Utils::BufferView buf, TextParser& text) override;
        };
        Interface* CreateFromString(std::string_view stringRepresentation);
    } // namespace Matcher

    // the order of the viewers of a window ("Viewers" key of a [Type.<name>] section)
    namespace ViewerOrder
    {
        constexpr uint32 MAX_ENTRIES     = 32; // the other entries of the list are ignored
        constexpr size_t MAX_NAME_LENGTH = 64; // a longer entry is ignored

        struct Viewer {
            std::string_view kind; // FileWindow::GetViewerKind
            std::string_view name; // ViewControl::GetName
        };
        // the names of the list, each one once, in the form used by Sort (empty: no list)
        std::vector<std::string> Read(const AppCUI::Utils::IniValue& value);
        // the indexes of the viewers in the wanted order: the listed ones, then the others as they were
        std::vector<uint32> Sort(const std::vector<std::string>& order, std::span<const Viewer> viewers);
    } // namespace ViewerOrder

    struct PluginCommand
    {
        FixSizeString<25> name;
        Input::Key key;        // effective key (key bindings registry)
        Input::Key defaultKey; // key declared by the plugin (Command.<name>)
    };

    class Plugin
    {
        Matcher::Interface* pattern;
        std::vector<Matcher::Interface*> patterns;
        std::vector<PluginCommand> commands;
        std::vector<std::string> viewersOrder;
        uint64 extension;
        std::set<uint64> extensions;
        FixSizeString<27> name;
        FixSizeString<124> description;
        uint16 priority;
        bool Loaded, Invalid;

        bool (*fnValidate)(const AppCUI::Utils::BufferView& buf, const std::string_view& extension);
        TypeInterface* (*fnCreateInstance)();
        bool (*fnPopulateWindow)(Reference<GView::View::WindowInterface> win);
        void (*fnRegisterPlugin)(Reference<GView::PluginRegistry> registry); // optional static metadata (HDF vocabulary)

        bool LoadPlugin();

      public:
        Plugin();
        bool Init(AppCUI::Utils::IniSection section);
        void InitDefaultPlugin();
        bool MatchExtension(uint64 extensionHash);
        bool MatchContent(AppCUI::Utils::BufferView buf, Matcher::TextParser& textParser);
        bool IsOfType(AppCUI::Utils::BufferView buf, GView::Type::Matcher::TextParser& textParser, const std::string_view& extension = "");
        bool PopulateWindow(Reference<GView::View::WindowInterface> win) const;
        TypeInterface* CreateInstance() const;
        inline bool operator<(const Plugin& plugin) const
        {
            return priority > plugin.priority;
        }
        inline std::string_view GetName() const
        {
            return name;
        }
        inline std::string_view GetDescription() const
        {
            return description;
        }
        inline const std::vector<PluginCommand>& GetCommands() const
        {
            return commands;
        }
        // see ViewerOrder (empty: the order of the plugin)
        inline const std::vector<std::string>& GetViewersOrder() const
        {
            return viewersOrder;
        }
        void ApplyKeyBindings(const App::Keys::Registry& registry);
        std::string GetKeysSection() const;

        static uint64 ExtensionToHash(std::string_view ext);
        static uint64 ExtensionToHash(std::u16string_view ext);
    };
} // namespace Type

namespace View::DissasmViewer
{
    class Instance;
}

namespace App
{
    // the key bindings are applied again to every viewer (a viewer changed the default keys: its key profile)
    void ReapplyKeyBindings();

    namespace MenuCommands
    {
        constexpr int ARRANGE_VERTICALLY       = 100000;
        constexpr int ARRANGE_HORIZONTALLY     = 100001;
        constexpr int ARRANGE_CASCADE          = 100002;
        constexpr int ARRANGE_GRID             = 100003;
        constexpr int CLOSE                    = 100004;
        constexpr int CLOSE_ALL                = 100005;
        constexpr int CLOSE_ALL_EXCEPT_CURRENT = 100006;
        constexpr int SHOW_WINDOW_MANAGER      = 100007;
        constexpr int EXIT_GVIEW               = 100008;

        constexpr int CHECK_FOR_UPDATES = 110000;
        constexpr int ABOUT             = 110001;
        constexpr int AVAILABLE_KEYS    = 110002;
        constexpr int SHOW_TUTORIAL     = 110003;
        constexpr int COURSE_GUIDE      = 110004; // the quick guide of Learning and Evaluation Mode
        constexpr int COURSE_SCORE      = 110005; // the score details of Learning and Evaluation Mode
        constexpr int TUTORIAL_EDITOR   = 110006;

        constexpr int OPEN_FILE         = 120000;
        constexpr int OPEN_FOLDER       = 120001;
        constexpr int OPEN_PID          = 120002;
        constexpr int OPEN_PROCESS_TREE = 120003;
        constexpr int REMOTE_CONNECT    = 120004;
        constexpr int REMOTE_LISTEN     = 120005;
        constexpr int STORED_FILES      = 120006; // web build only

        constexpr int CHANGE_THEME         = 130000;
        constexpr int OPEN_THEME_EDITOR    = 130001;
        constexpr int OPEN_RESTRICTED_MODE = 130002;

    }; // namespace MenuCommands

    namespace InstanceCommands
    {
        constexpr int CMD_NEXT_VIEW             = 30012345;
        constexpr int CMD_GOTO                  = 30012346;
        constexpr int CMD_FIND                  = 30012347;
        constexpr int CMD_CHOSE_NEW_TYPE        = 30012348;
        constexpr int CMD_SHOW_KEY_CONFIGURATOR = 30012349;
        constexpr int CMD_COPY_DIALOG           = 30012350;
        constexpr int CMD_SWITCH_TO_VIEW        = 30012351;
        constexpr int CMD_OPEN_ADD_NOTE         = 30012352;
        constexpr int CMD_LEARNING_SUBMIT_FLAG  = 30012353;
        constexpr int CMD_LEARNING_COURSE_MENU  = 30012354;
        constexpr int CMD_HDF                   = 30012355;
        constexpr int CMD_LEARNING_REQUIREMENT  = 30012356;

        using KF = GView::KeyboardControlFlags;
        // GView (window level) keys. `inline` -> one object shared by every translation unit (the key bindings
        // registry writes the configured key into them). The captions are the settings names (keep them stable).
        inline GView::KeyboardControl INSTANCE_CHANGE_VIEW       = { Input::Key::F4, "ChangeView", "Switch to the next viewer", CMD_NEXT_VIEW };
        inline GView::KeyboardControl INSTANCE_SWITCH_TO_VIEW    = { Input::Key::Alt | Input::Key::F, "SwitchToView", "Move the focus back to the viewer", CMD_SWITCH_TO_VIEW };
        inline GView::KeyboardControl INSTANCE_COMMAND_GOTO      = { Input::Key::F5, "GoToDialog", "Open the GoTo dialog", CMD_GOTO };
        inline GView::KeyboardControl FILE_WINDOW_COMMAND_GOTO   = { Input::Key::Ctrl | Input::Key::G, "GoToDialogAlt", "Open the GoTo dialog (alternative key)", CMD_GOTO };
        inline GView::KeyboardControl FILE_WINDOW_COMMAND_FIND   = { Input::Key::Ctrl | Input::Key::F, "FindDialog", "Open the Find dialog", CMD_FIND };
        inline GView::KeyboardControl INSTANCE_COMMAND_FIND      = { Input::Key::Alt | Input::Key::F7, "FindDialogAlt", "Open the Find dialog (alternative key)", CMD_FIND };
        inline GView::KeyboardControl FILE_WINDOW_COMMAND_COPY   = { Input::Key::Ctrl | Input::Key::C, "CopyDialog", "Open the Copy dialog", CMD_COPY_DIALOG };
        inline GView::KeyboardControl FILE_WINDOW_COMMAND_INSERT = { Input::Key::Ctrl | Input::Key::Insert, "CopyDialogAlt", "Open the Copy dialog (alternative key)", CMD_COPY_DIALOG };
        inline GView::KeyboardControl INSTANCE_CHOOSE_TYPE       = { Input::Key::Alt | Input::Key::F1, "ChooseType", "Reopen the file with another type plugin", CMD_CHOSE_NEW_TYPE };
        inline GView::KeyboardControl INSTANCE_KEY_CONFIGURATOR  = { Input::Key::F1, "ShowKeys", "Show and edit the keyboard shortcuts", CMD_SHOW_KEY_CONFIGURATOR };
        inline GView::KeyboardControl INSTANCE_OPEN_ADD_NOTE     = { Input::Key::Ctrl | Input::Key::F11, "AddNote", "Add a note to the current window", CMD_OPEN_ADD_NOTE };
        inline GView::KeyboardControl INSTANCE_NEXT_WINDOW       = { Input::Key::Tab, "NextWindow", "Switch to the next window (when the viewer has the focus)", 0 };
        inline GView::KeyboardControl INSTANCE_PREVIOUS_WINDOW   = { Input::Key::Shift | Input::Key::Tab, "PreviousWindow", "Switch to the previous window (when the viewer has the focus)", 0 };
        inline GView::KeyboardControl INSTANCE_FOCUS_VIEWER      = { Input::Key::Escape, "FocusViewer", "Move the focus from a panel back to the viewer", 0 };
        inline GView::KeyboardControl INSTANCE_WINDOWS_MANAGER   = { Input::Key::Alt | Input::Key::N0, "WindowsManager", "Show the windows manager", MenuCommands::SHOW_WINDOW_MANAGER, KF::RequiresRestart };
        inline GView::KeyboardControl INSTANCE_HDF = { Input::Key::Alt | Input::Key::F11, "HDF", "Show the Hybrid Disclosure Framework window", CMD_HDF };
        // the course keys: bare F-keys (a terminal shows only the keys without a modifier on the command bar), handled only by a window
        // of the course, before the command bar keys of its type plugin / panels (KeyBindings.cpp does not report those as conflicts; a
        // viewer handles its keys first: a conflict). F11 is not used: Windows Terminal, conhost, GNOME Terminal and macOS keep it
        inline GView::KeyboardControl INSTANCE_LEARNING_SUBMIT_FLAG = {
            Input::Key::F10, "LearningSubmitFlag", "Submit the flag for the current learning task", CMD_LEARNING_SUBMIT_FLAG
        };
        // the commands of a window of the course (save / resume the work, the teacher's solution, publish, replay journal); with no
        // window opened, the same key opens the window of the course server (GViewDesktop.cpp)
        inline GView::KeyboardControl INSTANCE_LEARNING_COURSE = {
            Input::Key::F12,
            "LearningCourse",
            "Course commands of a learning task window (save, resume, solution); with no window opened: the course server window",
            CMD_LEARNING_COURSE_MENU
        };
        // the requirement (description) of the problem of a window of the course; unlike the two keys above it yields to a focused
        // viewer that uses the same key (F9: the buffer and lexical viewers): there the Course menu (F12) has it
        inline GView::KeyboardControl INSTANCE_LEARNING_REQUIREMENT = {
            Input::Key::F9, "LearningRequirement", "Show the requirement of the current learning task", CMD_LEARNING_REQUIREMENT
        };
        inline GView::KeyboardControl INSTANCE_EXIT              = { Input::Key::Shift | Input::Key::Escape, "Exit", "Close GView", MenuCommands::EXIT_GVIEW, KF::RequiresRestart };
        // remote windows send every key to the remote GView; after this key the next one is handled locally
        inline GView::KeyboardControl REMOTE_LOCAL_KEY = {
            Input::Key::Ctrl | Input::Key::F12, "RemoteLocalKey", "Remote window: handle the next key in this GView (not in the remote one)", 0
        };

        inline const std::array<GView::KeyboardControl*, 20> GViewKeys = {
            &INSTANCE_KEY_CONFIGURATOR,     &INSTANCE_CHANGE_VIEW,     &INSTANCE_SWITCH_TO_VIEW,       &INSTANCE_COMMAND_GOTO,
            &FILE_WINDOW_COMMAND_GOTO,      &FILE_WINDOW_COMMAND_FIND, &INSTANCE_COMMAND_FIND,         &FILE_WINDOW_COMMAND_COPY,
            &FILE_WINDOW_COMMAND_INSERT,    &INSTANCE_CHOOSE_TYPE,     &INSTANCE_OPEN_ADD_NOTE,        &INSTANCE_NEXT_WINDOW,
            &INSTANCE_PREVIOUS_WINDOW,      &INSTANCE_FOCUS_VIEWER,    &INSTANCE_WINDOWS_MANAGER,      &INSTANCE_EXIT,
            &INSTANCE_LEARNING_SUBMIT_FLAG, &INSTANCE_LEARNING_COURSE, &INSTANCE_LEARNING_REQUIREMENT, &INSTANCE_HDF,
        };
        // registers the GView keys (section "GView")
        void RegisterGViewKeys(KeyboardControlsInterface* interface);
    } // namespace InstanceCommands

    class FileWindow;
    // HDF (GViewCore/src/HDF): the engine of the running application (invalid in the unit tests and the CLI tooling)
    Reference<GView::HDF::Engine> GetHDFEngine();
    // <ReanalyzeSelection>(x) for the subject of the current file window: open() opens the selected range [offset, offset+size)
    // as a new object whose window attaches to the subject created by the step (falls back to open() alone)
    bool ReanalyzeSelection(uint64 offset, uint64 size, std::string_view name, const std::function<bool()>& open);
    // GView desktop (App/GViewDesktop.cpp): drives the auto-updater from OnFrameUpdate
    AppCUI::Controls::Desktop* CreateDesktop();

    namespace Browser::Storage
    {
        // Persistent storage of the web build (App/BrowserStorage.cpp): what changed in GView's home folder since the
        // last scan. Pure logic, compiled in every build (unit tests). Paths are relative to the home folder.
        struct Stamp {
            uint64 size{ 0 };
            int64 mtimeMs{ 0 };
            bool operator==(const Stamp&) const = default;
        };
        using Snapshot = std::map<std::string, Stamp>;
        struct Changes {
            std::vector<std::string> persist; // new or modified, unchanged for two scans in a row
            std::vector<std::string> remove;  // stored, and missing from two scans in a row
        };
        constexpr size_t MAX_PATH_LENGTH = 1024;
        // previousScan / currentScan: the last two scans; stored: what the store holds for the files of the folder
        Changes Diff(const Snapshot& previousScan, const Snapshot& currentScan, const Snapshot& stored);
        // relative, '/' separated, no empty / "." / ".." component, no control character or backslash
        bool IsStorablePath(std::string_view relativePath) noexcept;
    } // namespace Browser::Storage

    namespace Browser::DownloadGate
    {
        // Download gate of the web build (App/BrowserDownloadGate.cpp): what a browser download may not hand to the
        // machine of the user. Pure logic, compiled in every build (unit tests); the glue is under BUILD_FOR_WASM.
        enum class TaskFileMatch : uint8 {
            None,  // no regular file under the root holds these bytes (or the root does not exist)
            Match, // a regular file under the root holds exactly these bytes (same size and SHA-256)
            Error, // the scan failed or reached its bounds: the caller refuses (fail closed)
        };
        constexpr uint32 MAX_SCANNED_ENTRIES = 20000;
        constexpr int MAX_SCAN_DEPTH         = 16;
        // whether a regular file under `root` holds exactly `data`; symbolic links under the root are never followed
        // and only files of the same size are hashed
        TaskFileMatch FindFileWithContent(const std::filesystem::path& root, BufferView data);
        // relativePath and roots: relative to the same folder (the home folder), '/' separated; "" or "." = that folder
        // itself. True when relativePath is one of the roots or lies under one of them.
        bool IsUnderRoot(std::string_view relativePath, const std::vector<std::string>& roots);
        // the folders under `home` that hold a regular file named `fileName` (e.g. the manifest of a task folder);
        // links are never followed. Best effort: what was found before a bound (entries, depth) or an error.
        std::vector<std::filesystem::path> FindFoldersWithFile(const std::filesystem::path& home, std::string_view fileName);

        // Denylist of the SHA-256 (64 lowercase hex characters) of every Learning item delivered in this browser, oldest
        // first. The web build keeps it encrypted as a secret of the page (Browser::Secrets::LEARNING_TASK_HASHES); the
        // oldest entries are dropped beyond MAX_TASK_HASHES, so that the serialized list stays under the 64 KiB a secret
        // may hold. Serialized form: the hashes separated by '\n'.
        constexpr size_t MAX_TASK_HASHES = 900;
        // malformed entries and duplicates are ignored (uppercase hex is accepted and lowered); keeps the newest
        // MAX_TASK_HASHES
        std::vector<std::string> ParseTaskHashes(std::string_view text);
        std::string SerializeTaskHashes(const std::vector<std::string>& hashes);
        // true when the list changed; false for a malformed hash or one already in the list
        bool AddTaskHash(std::vector<std::string>& hashes, std::string_view sha256Hex);
        bool ContainsTaskHash(const std::vector<std::string>& hashes, std::string_view sha256Hex);
    } // namespace Browser::DownloadGate

#ifdef BUILD_FOR_WASM
    // GView inside a web page (App/BrowserHost.cpp, App/BrowserStorage.cpp): the files given to the page (file picker /
    // drag & drop) are copied into the in-memory file system and opened from the desktop's OnFrameUpdate. Everything
    // under the home folder is kept across visits in the storage of the browser (OPFS, see GView/web/gview-storage.js).
    namespace Browser
    {
        void PrepareFilesFolder(); // creates $HOME/Files (where the files are copied) and makes it the current folder
        void RestoreSettings();    // writes the settings kept in the localStorage of the page to the settings file
        void RestoreStorage();     // copies the files kept by the previous visits back into the home folder (bounded)
        bool OnFrame(bool desktopHasFocus);
        // BrowserStorage.cpp: keeps the home folder in the persistent storage; pageHidden: the page was just hidden
        bool StorageOnFrame(bool pageHidden);
        // a file was copied into the home folder by the page, which keeps it itself (no copy through the module)
        void NoteFileStoredByPage(const std::filesystem::path& file);
        // the store holds this version of a file of the home folder (BrowserStorage.cpp)
        void StorageMarkStored(const std::string& relativePath, const Storage::Stamp& stamp);
        std::filesystem::path HomeFolder();
        void ShowStoredFilesWindow();
        // BrowserDownloadGate.cpp: the folders that hold (or held) Learning task files - <home>/Documents/GView (the
        // default, also the files of earlier sessions), the configured [GView] LearningDownloadFolder and every folder
        // of the home folder that holds a task manifest (.gview-items.json)
        std::vector<std::filesystem::path> LearningTaskRoots();
        // adds the SHA-256 of a delivered Learning item to the denylist of the download gate (kept encrypted by the page)
        void RecordDeliveredTaskHash(std::string_view sha256Hex);
        // the same, relative to the home folder ('/' separated); roots outside the home folder are left out
        std::vector<std::string> LearningTaskRootsRelativeToHome();
        // whether the page may hand this file (FileDialog Download, the download after a Save, OS::DownloadFile) to the
        // machine of the user; refusalReason: why not, for the status line of the page
        bool IsBrowserDownloadAllowed(BufferView data, std::string& refusalReason);
        struct StoredFile {
            std::string path; // relative to the home folder
            uint64 size{ 0 };
            int64 storedAtMs{ 0 };
            bool materialized{ false }; // also in the in-memory file system
        };
        // BrowserLaunch.cpp: one-click launch of Learning and Evaluation Mode (<page>#launch=<code>&server=<url>), as
        // redeemed by the page (GView/web/gview-page.js). Polled from OnFrame; handled once, when the desktop has focus.
        struct LearningLaunch {
            std::string serverOrigin;     // the server the code was redeemed at (URL.origin)
            std::string connectionString; // empty on error (wiped after use)
            std::string error;            // human readable, for the student
        };
        bool LaunchOnFrame(bool desktopHasFocus);
        bool StorageAvailable();
        std::vector<StoredFile> StoredFiles();
        bool IsStoredPath(const std::string& relativePath); // in the store, even if not loaded into memory
        std::string StorageStatus();
        // copies a stored file into the home folder (suspends GView until it is there)
        bool MaterializeStoredFile(const std::string& relativePath, std::filesystem::path& outPath);
        void ForgetStoredFile(const std::string& relativePath); // removes it from the store and from memory
        void ForgetAllStoredFiles();
        // Secrets kept by the page, encrypted in the persistent storage (never in GView.ini, which is mirrored in clear
        // into the localStorage of the page): e.g. the Learning connection string
        namespace Secrets
        {
            // Learning and Evaluation Mode keeps its connection string (it contains the access token) under this name
            constexpr std::string_view LEARNING_CONNECTION = "learning.connectionString";
            // the SHA-256 of every delivered Learning item: never downloaded by the browser (BrowserDownloadGate.cpp)
            constexpr std::string_view LEARNING_TASK_HASHES = "learning.taskHashes";
            std::optional<std::string> Get(std::string_view name);
            void Set(std::string_view name, std::string_view value);
            void Remove(std::string_view name);
        } // namespace Secrets
    } // namespace Browser
#endif

    class Instance : public AppCUI::Utils::PropertiesInterface,
                     public AppCUI::Controls::Handlers::OnEventInterface,
                     public AppCUI::Controls::Handlers::OnStartInterface
    {
        AppCUI::Controls::Menu* mnuWindow;
        AppCUI::Controls::Menu* mnuHelp;
        AppCUI::Controls::Menu* mnuFile;
        AppCUI::Controls::Menu* mnuOptions;
        std::vector<GView::Type::Plugin> typePlugins;
        std::vector<GView::Generic::Plugin> genericPlugins;
        Pointer<GView::HDF::Engine> hdf;
        GView::Type::Plugin defaultPlugin;
        GView::Utils::ErrorList errList;
        uint32 defaultCacheSize;
        std::filesystem::path lastOpenedFolderLocation;
        Keys::Registry keyBindings;

        bool BuildMainMenus();
        bool LoadSettings();
        void OpenFile();
        void OpenFolder();
        void ShowErrors();
        void ShowTutorial();
        void ShowTutorialEditor();
        void ShowAboutWindow();
        void ShowRestrictedModeWindow();
        void ShowKeyboardShortcuts();

        Reference<Type::Plugin> IdentifyTypePlugin_FirstMatch(
              const std::string_view& extension,
              AppCUI::Utils::BufferView buf,
              GView::Type::Matcher::TextParser& textParser,
              uint64 extensionHash);
        Reference<Type::Plugin> IdentifyTypePlugin_BestMatch(
              const AppCUI::Utils::ConstString& name,
              const AppCUI::Utils::ConstString& path,
              uint64 dataSize,
              AppCUI::Utils::BufferView buf,
              GView::Type::Matcher::TextParser& textParser,
              uint64 extensionHash,
              std::u16string& newName);
        Reference<Type::Plugin> IdentifyTypePlugin_Select(
              const AppCUI::Utils::ConstString& name,
              const AppCUI::Utils::ConstString& path,
              uint64 dataSize,
              AppCUI::Utils::BufferView buf,
              GView::Type::Matcher::TextParser& textParser,
              uint64 extensionHash,
              std::u16string& newName);
        Reference<Type::Plugin> IdentifyTypePlugin_WithSelectedType(
              const AppCUI::Utils::ConstString& name,
              const AppCUI::Utils::ConstString& path,
              uint64 dataSize,
              AppCUI::Utils::BufferView buf,
              GView::Type::Matcher::TextParser& textParser,
              uint64 extensionHash,
              std::string_view typeName,
              std::u16string& newName);
        Reference<Type::Plugin> IdentifyTypePlugin(
              const AppCUI::Utils::ConstString& name,
              const AppCUI::Utils::ConstString& path,
              GView::Utils::DataCache& cache,
              uint64 extensionHash,
              OpenMethod method,
              std::string_view typeName,
              std::u16string& newName);
        bool Add(
              GView::Object::Type objType,
              std::unique_ptr<AppCUI::OS::DataObject> data,
              const AppCUI::Utils::ConstString& name,
              const AppCUI::Utils::ConstString& path,
              uint32 PID,
              OpenMethod method,
              std::string_view typeName,
              Reference<Window> parent = nullptr,
              const ConstString& creationProcess = "");
        bool AddFolder(const std::filesystem::path& path, const ConstString& creationProcess = "", Reference<Window> parent = nullptr);

      public:
        Instance();
        virtual ~Instance();
        bool Init(bool isTestingEnabled);
        bool AddFileWindow(
              const std::filesystem::path& path,
              OpenMethod method,
              string_view typeName,
              Reference<Window> parent           = nullptr,
              const ConstString& creationProcess = "");
        // GView analyze: the analysis of the disassembly of a file as JSON, without a window (HeadlessAnalysis.cpp)
        bool AnalyzeFile(const std::filesystem::path& path, const AnalyzeOptions& options, std::string& json, std::string& error);
        bool AddBufferWindow(
              BufferView buf,
              const ConstString& name,
              const ConstString& path,
              OpenMethod method,
              string_view typeName,
              Reference<Window> parent,
              const ConstString& creationProcess = "");
        // opens a memory object that owns its storage (e.g. learning-mode content kept in locked memory)
        bool AddDataObjectWindow(
              std::unique_ptr<AppCUI::OS::DataObject> data,
              const ConstString& name,
              const ConstString& path,
              OpenMethod method,
              string_view typeName,
              Reference<Window> parent,
              const ConstString& creationProcess = "");
        void UpdateCommandBar(AppCUI::Application::CommandBar& commandBar);

        // key bindings
        inline Keys::Registry& GetKeyBindings()
        {
            return keyBindings;
        }
        inline const std::vector<GView::Type::Plugin>& GetTypePlugins() const
        {
            return typePlugins;
        }
        inline const std::vector<GView::Generic::Plugin>& GetGenericPlugins() const
        {
            return genericPlugins;
        }
        // pushes the registry keys into GView, every viewer, every plugin command and every open file window
        void ApplyKeyBindings();
        Reference<FileWindow> GetCurrentFileWindow();

        // inline getters
        constexpr inline uint32 GetDefaultCacheSize() const
        {
            return this->defaultCacheSize;
        }

        // property interface
        virtual bool GetPropertyValue(uint32 propertyID, PropertyValue& value) override;
        virtual bool SetPropertyValue(uint32 propertyID, const PropertyValue& value, String& error) override;
        virtual void SetCustomPropertyValue(uint32 propertyID) override;
        virtual bool IsPropertyValueReadOnly(uint32 propertyID) override;
        virtual const vector<Property> GetPropertiesList() override;
        virtual std::string_view GetCategoryNameForSerialization() const override
        {
            return "GView";
        }
        virtual bool AddCategoryBeforePropertyNameWhenSerializing() const override
        {
            return true;
        }

        // AppCUI Handlers
        virtual bool OnEvent(Reference<Control> control, Event eventType, int ID) override;
        virtual void OnStart(Reference<Control> control) override;

        // infos
        uint32 GetObjectsCount();
        Reference<GView::Object> GetObject(uint32 index);
        Reference<GView::Object> GetCurrentObject();
        uint32 GetTypePluginsCount();
        std::string_view GetTypePluginName(uint32 index);
        std::string_view GetTypePluginDescription(uint32 index);
        Reference<GView::HDF::Engine> GetHDF() const
        {
            return hdf.get();
        }
    };

    class SelectTypeDialog : public Window
    {
        Reference<CanvasViewer> canvas;
        Reference<ComboBox> cbView, cbType;

        AppCUI::Utils::BufferView buf;
        GView::Type::Matcher::TextParser& textParser;
        std::vector<GView::Type::Plugin>& typePlugins;

        GView::Type::Plugin* result;

        Reference<TextField> txName;

        void PaintHex();
        void PaintBuffer();
        void PaintText(bool wrap);

        void Validate();
        void UpdateView(uint64 mode);
        void PopulateViewModes();
        void PopulateTypes(
              std::vector<GView::Type::Plugin>& typePlugins, AppCUI::Utils::BufferView buf, GView::Type::Matcher::TextParser& textParser, uint64 extensionHash);

      public:
        SelectTypeDialog(
              const AppCUI::Utils::ConstString& name,
              const AppCUI::Utils::ConstString& path,
              uint64 dataSize,
              std::vector<GView::Type::Plugin>& typePlugins,
              AppCUI::Utils::BufferView buf,
              GView::Type::Matcher::TextParser& textParser,
              uint64 extensionHash);
        bool OnEvent(Reference<Control>, Event eventType, int) override;
        inline Reference<GView::Type::Plugin> GetSelectedPlugin(Reference<GView::Type::Plugin> errorValue) const
        {
            return result ? result : errorValue;
        }

        inline const std::u16string GetFilename()
        {
            std::u16string filename;
            if (txName.IsValid())
            {
                txName->GetText().ToString(filename);
            }

            return filename;
        }
    };

    class FileWindowProperties : public Window
    {
      public:
        FileWindowProperties(Reference<Tab> viewContainer, AppCUI::Utils::PropertiesInterface* gviewProperties);
        bool OnEvent(Reference<Control>, Event eventType, int) override;
    };

    class FileWindow;

    namespace QueryInterfaceImpl
    {
        using namespace GView::CommonInterfaces::SmartAssistants;

        struct SmartAssistantPromptInterfaceProxy : SmartAssistantPromptInterface
        {
            uint32 promptRetriesCount;
            std::vector<Pointer<SmartAssistantRegisterInterface>> smartAssistants;
            std::vector<bool> validSmartAssistants;
            std::vector<void*> smartAssistantEntryTabUIPointers;
            uint32 validAssistants = 0;
            uint16 prefferedIndex = UINT16_MAX, prefferedChatIndex = UINT16_MAX;
            Reference<TypeInterface> typePlugin;

            virtual std::string AskSmartAssistant(std::string_view prompt, std::string_view displayPrompt, bool& isSuccess);
            bool RegisterSmartAssistantInterface(Pointer<SmartAssistantRegisterInterface> registerInterface);
            SmartAssistantPromptInterface* GetSmartAssistantInterface();
            std::string BuildChatContext(std::string_view prompt, std::string_view displayPrompt, uint32 assistantIndex);

            void Start(Reference<FileWindow> fileWindow);
        };

        struct GViewQueryInterface : public CommonInterfaces::QueryInterface {
            Reference<FileWindow> fileWindow;
            SmartAssistantPromptInterfaceProxy smartAssistantProxy;

            bool RegisterSmartAssistantInterface(Pointer<SmartAssistantRegisterInterface> registerInterface) override;
            SmartAssistantPromptInterface* GetSmartAssistantInterface() override;
            uint32 GetPromptRetriesCount() const override;

            void Start();
        };   
    }

    class FileWindow : public Window, public GView::View::WindowInterface
    {
        Reference<GView::App::Instance> gviewApp;
        Reference<Splitter> vertical, horizontal;
        Reference<Tab> view, verticalPanels, horizontalPanels;
        Reference<Type::Plugin> typePlugin;
        ItemHandle cursorInfoHandle;
        std::unique_ptr<GView::Object> obj;
        unsigned int defaultCursorViewSize;
        unsigned int defaultVerticalPanelsSize;
        unsigned int defaultHorizontalPanelsSize;
        int32 lastHorizontalPanelID;
        QueryInterfaceImpl::GViewQueryInterface queryInterface;
        GView::HDF::Subject subject;

        void ShowFilePropertiesDialog();
        void ShowGoToDialog();
        void ShowFindDialog();
        void ShowCopyDialog();
        void SortViewers(); // as the settings of the type plugin ask

      public:
        FileWindow(std::unique_ptr<GView::Object> obj, Reference<GView::App::Instance> gviewApp, Reference<Type::Plugin> typePlugin);
        // the HDF subject of the window: attaches to the subject created by a running step, to a child of parent, or starts a new
        // disclosure session; EndHDFAttach closes the initial extraction Init_T(subject) once PopulateWindow returned
        void AttachToHDF(Reference<Window> parent, bool hasContent);
        void EndHDFAttach();
        void Start();

        Reference<Object> GetObject() override;
        bool AddPanel(Pointer<TabPage> page, bool vertical) override;
        bool CreateViewer(View::BufferViewer::Settings& settings) override;
        bool CreateViewer(View::ImageViewer::Settings& settings) override;
        bool CreateViewer(View::GridViewer::Settings& settings) override;
        bool CreateViewer(View::DissasmViewer::Settings& settings) override;
        bool CreateViewer(View::TextViewer::Settings& settings) override;
        bool CreateViewer(View::ContainerViewer::Settings& settings) override;
        bool CreateViewer(View::LexicalViewer::Settings& settings) override;
        Reference<CommonInterfaces::QueryInterface> GetQueryInterface() override;
        Reference<GView::HDF::EngineInterface> GetHDF() override;
        GView::HDF::Subject GetSubject() const override;

        Reference<GView::Utils::SelectionZoneInterface> GetSelectionZoneInterfaceFromViewerCreation(View::BufferViewer::Settings& settings) override;

        Reference<View::ViewControl> GetCurrentView() override;
        uint32 GetViewsCount() override;
        Reference<View::ViewControl> GetViewByIndex(uint32 index) override;
        bool SetViewByIndex(uint32 index) override;

        bool OnKeyEvent(AppCUI::Input::Key keyCode, char16_t unicode) override;
        bool OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar) override;
        bool OnEvent(Reference<Control>, Event eventType, int) override;
        bool OnFrameUpdate() override;
        void Paint(AppCUI::Graphics::Renderer& renderer) override;
        ~FileWindow() override;

        // title = object name [+ " - Teacher solution[ (replay)]"] [+ " - " + course watermark]
        void RefreshTitle();
        std::string_view GetCurrentViewerKind();
        static std::string_view GetViewerKind(Reference<View::ViewControl> viewer);
        // the disassembly view of the window (any tab), nullptr when it has none
        View::DissasmViewer::Instance* FindDissasmView();
        // makes the disassembly view the shown one; false when the window has none
        bool ShowDissasmView();
        // the requirement key is for this window now (assigned, and not kept by the focused viewer, which uses it itself)
        bool IsRequirementKeyFree();
        // the object of the window (never null while the window exists)
        GView::Object* GetObjectPtr() const
        {
            return obj.get();
        }

        // key bindings
        inline Reference<Type::Plugin> GetTypePlugin() const
        {
            return typePlugin;
        }
        // section of the type plugin keys ("Type.<Name>"), empty for objects without a type plugin
        std::string GetTypePluginKeysSection() const;
        // writes the registry keys into the keys registered by the type plugin instance
        void ApplyKeyBindings(const Keys::Registry& registry);
    };

    // registers the color categories of the viewers with the theme manager (BufferColors, LexicalColors, DissamColors), at
    // start-up: the theme editor lists them, a kept theme saves them, and a built-in theme gives its own values for them
    // whether or not such a view was opened yet (ViewerKeys.cpp)
    void RegisterViewerThemeColors();

    // A window of the desktop already shows this file or folder: it is brought to the front and gets the focus (true), instead of
    // a second window of the same file over it. Used where the user opens a file (File > Open / Open folder, a folder view, the
    // stored files of the web version); a file opened with an explicitly chosen type still gets its own window.
    bool FocusFileWindow(const std::filesystem::path& path);

    // when the last file, folder or buffer started to open (Instance::Add): the load times of the disassembly view count from it
    // (Config.TimingLog)
    std::chrono::steady_clock::time_point LastOpenStartedAt();

    // Learning and Evaluation Mode UI (LearningModeWindow.cpp / LearningSubmitDialog.cpp)
    // Course -> Course commands / Submit flag with no task window of the course focused: says how to open one
    void ShowNoCourseTaskWindowNotice();
    // Help / Course -> Course quick guide: how to connect, find a problem, work on it, submit, and the keys that matter
    void ShowCourseQuickGuide();
    // selectItem: the catalogue item to select once the catalogue is shown (the task window it was opened from); resetItem: then
    // reset its task file to the original (asks, closes its windows, downloads it again, replaces the local copy, reopens it)
    void ShowLearningModeWindow(std::string_view prefilledConnectionString, bool autoConnect, std::string_view selectItem = {}, bool resetItem = false);
#ifdef BUILD_FOR_WASM
    // launch link of the web build: validates the connection string, asks once per server origin, ends the current
    // connection if it is another one, then connects as if the string had been pasted (stored after a verified connect)
    void RunLearningLaunch(const Browser::LearningLaunch& launch);
#endif
    void ShowLearningSubmitDialog(std::string_view problemName);
    // Score details (LearningScoreDialog.cpp): the student's points per problem and week, from the catalogue and the optional
    // GetScore history of the server; a notice when no course is connected
    void ShowLearningScoreDialog();
    // Course work and teacher solutions of a task window (LearningCourseDialogs.cpp, spec §10.12)
    // the "Course" menu (F12) of a window bound to a problem of the course
    void ShowLearningCourseMenu(FileWindow* window);
    // the requirement (description) of the problem of a window of the course, word wrapped, in a window sized to it; closed by
    // Esc, Enter and the requirement key (F9)
    void ShowTaskRequirement(FileWindow* window);
    void ShowTaskRequirement(const GView::Object* obj);
    // the close prompt of a student's task window with unsaved course changes: true when the window may close (saved, or the
    // user chose to close without saving), false to keep it open
    bool ConfirmCloseCourseWorkWindow(FileWindow* window);
    // the teacher's solution of the problem of the student's window in a window of its own (role Solution, or Replay: a window
    // without the annotations that plays back the journal of the solution), tiled side by side with it (student left), the
    // focus back on the student's window. The standalone variant (Learning window): App/LearningCourse.hpp
    bool OpenSolutionCompare(FileWindow* studentWindow, std::string_view problem, bool replay);
    // Course notes (LearningNotesWindow.cpp). focusItem: the open catalogue item (its notes first, preselected scope),
    // "" for none; taskObject: the task window it was opened from (note_add telemetry) or nullptr; openNoteForItem:
    // open the newest note of focusItem, or start a new one.
    void ShowLearningNotesWindow(std::string_view focusItem, bool focusIsProblem, const void* taskObject, bool openNoteForItem);
    void RefreshAllFileWindowTitles();
    bool TakeStartupLearningConnection(std::string& out);
    // Next Init uses this frontend instead of a terminal (remote server); the desktop stays open without windows.
    void SetHeadlessFrontend(AppCUI::Application::CustomFrontendInterface* frontend);
    bool OpenDataObject(
          std::unique_ptr<AppCUI::OS::DataObject> data,
          const ConstString& name,
          const ConstString& path,
          OpenMethod method,
          std::string_view typeName,
          Reference<Window> parent,
          const ConstString& creationProcess);

    // Private temporary folder (TemporaryFolder.cpp). No policy checks here: plugins go through DropToTemporaryFile.
    struct TemporaryFolderAccess {
        // empty => the system temporary directory; only affects a folder that was not created yet
        static void SetBaseFolder(const std::filesystem::path& base);
        // creates the folder on first use (fails closed when the configured base folder is unusable)
        static std::optional<std::filesystem::path> GetFolder(std::string& error);
        static Utils::GStatus Write(Utils::DataCache& cache, std::u16string_view nameHint, TemporaryFile& output);
        // last path component of an untrusted name, restricted to [A-Za-z0-9._-], at most MAX_NAME_LENGTH characters
        static std::string SanitizeFileName(std::u16string_view name);
        // removes the folder and everything in it (application exit); the next GetFolder creates a new one
        static void RemoveFolder() noexcept;

        static constexpr size_t MAX_NAME_LENGTH = 64;
    };

    // Location of the cache files (FileCache.cpp): next to the analysed file or in the cache folder of the user.
    struct FileCacheAccess {
        static void SetSameLocation(bool value);
        static bool GetSameLocation();
        // empty => the default folder of the user (the tests use another one)
        static void SetUserFolder(const std::filesystem::path& folder);
        // [GView] Config.CacheSameLocationAsAnalyzedFile, or its old place [View.Dissasm]
        static bool ReadSameLocation(AppCUI::Utils::IniObject& ini);
        // moves the value to [GView] (written with its default when it does not exist)
        static void UpdateSettings(AppCUI::Utils::IniObject& ini);
        // FileCache::Open with a given location
        static FileCacheStatus Open(FileCache& cache, Reference<GView::Object> object, std::string_view owner, bool acceptChangedFile, bool sameLocation);
        // empty when the cache is not opened
        static const std::filesystem::path& GetPath(const FileCache& cache);
    };

    class ErrorDialog : public AppCUI::Controls::Window
    {
      public:
        ErrorDialog(const GView::Utils::ErrorList& errList);
        bool OnEvent(Reference<Control> control, Event eventType, int ID) override;
    };

    namespace Keys
    {
        // key bindings of a core viewer (all viewer keys are static -> they can be listed without a viewer instance)
        struct ViewerKeys
        {
            std::string_view section; // "View.Buffer", ...
            std::string_view title;   // "Buffer viewer", ...
            void (*registerKeys)(KeyboardControlsInterface* interface);
            void (*onKeysChanged)(); // rebuilds the viewer key map after the keys were changed
        };
        std::span<const ViewerKeys> GetAllViewerKeys();
        const ViewerKeys* GetViewerKeys(Reference<View::ViewControl> view);
        // the keys of a viewer as the last key bindings pass left them (Instance::ApplyKeyBindings)
        void SetViewerKeySet(std::string_view section, KeySet keys);
        // the viewer handles `key` itself (before its window); false for a viewer whose keys are not known
        bool ViewerUsesKey(Reference<View::ViewControl> view, Key key);
    } // namespace Keys

    // "Keyboard shortcuts" window (fileWindow may be null -> only the "All keys" scope is available)
    void ShowKeyboardShortcutsWindow(Reference<Instance> instance, Reference<FileWindow> fileWindow);
} // namespace App

namespace Security
{
    namespace RestrictedMode::Internal
    {
        // Result of applying a validated policy (plans/PLAN_GVIEW_CLIENT.md Task 1)
        struct ActivationReport {
            bool screenProtectRequested{ false };
            bool screenProtectApplied{ false }; // capture exclusion applied to at least one GView-owned window
            bool keyboardHookInstalled{ false }; // PrintScreen / Win+Shift+S blocker (Windows only)
            std::vector<RestrictedMode::Feature> applied;
            std::string platformNote;
        };

        // Internal API - called by GViewCore components (UI thread)
        // Re-entrant: an active policy is replaced atomically by a newer validated one.
        Utils::GStatus Activate(const RestrictedMode::Policy& policy, ActivationReport& report) noexcept;
        void Deactivate() noexcept;
        bool IsFeatureDisabled(RestrictedMode::Feature feature) noexcept;
        bool IsPluginAllowed(std::string_view pluginName) noexcept;
        std::string GetWatermark();

        // Window-level screen protection (call with HWND on Windows, or nullptr on other platforms)
        // Uses SetWindowDisplayAffinity on Windows 10 2004+ to prevent screen capture
        Utils::GStatus EnableWindowScreenProtection(void* nativeWindowHandle) noexcept;
        void DisableWindowScreenProtection(void* nativeWindowHandle) noexcept;

        // Building blocks (exposed for unit tests)
        Utils::GStatus VerifyEd25519(BufferView message, BufferView signature, BufferView publicKey) noexcept;
        Utils::GStatus ParsePolicyDocument(BufferView json, bool requireSchema2, RestrictedMode::Policy& out) noexcept;
        Utils::GStatus VerifyPolicyDigest(BufferView rawJson, std::string_view digestHex) noexcept;
        bool ParseFeature(std::string_view name, RestrictedMode::Feature& out) noexcept;
    } // namespace RestrictedMode::Internal

    namespace Learning
    {
        // What a window shows in a course: Normal (not a window of the course), Student (the task of the student: its work is saved to the
        // course server), Solution (a solution of the teacher, read only, never written to a cache), Replay (the replay journal of a solution
        // played back in a window of its own, read only)
        enum class WorkspaceRole : uint8 { Normal, Student, Solution, Replay };
    } // namespace Learning

    namespace Learning::Hooks
    {
        // Thin, UI-thread facade used by viewers/windows to report learning-relevant actions.
        // Every function is a cheap no-op when no learning session is active and never throws.
        enum class SimpleEvent : uint8 {
            JumpBack,
            JumpForward,
            GotoEntrypoint,
            GotoDialog,
            CommentAdd,
            CommentEdit,
            CommentRemove,
            LabelRename,
            NoteAdd,
        };
        bool IsSessionActive() noexcept;
        void OnSimpleEvent(const GView::Object* obj, SimpleEvent ev) noexcept;
        void OnJumpFollow(const GView::Object* obj, uint64 from, uint64 to, std::string_view mnemonic) noexcept;
        void OnFileWindowCreated(const GView::Object* obj) noexcept;
        void OnFileWindowClosed(const GView::Object* obj) noexcept;
        // called from FileWindow::OnFrameUpdate (~30 Hz); viewerKind is one of the closed telemetry viewer names
        void OnFileWindowFrame(const GView::Object* obj, std::string_view viewerKind, bool focused) noexcept;
        void NoteUserActivity() noexcept;
        // true for objects delivered in memory-only mode: nothing derived from them may be written to disk
        bool IsMemoryOnlyObject(const GView::Object* obj) noexcept;
        bool IsLearningProblem(const GView::Object* obj) noexcept;
        // the title and the description (the requirement) of the problem of a window of the course (any role); false when the object
        // is not bound to a problem or the catalogue does not have it
        bool GetTaskRequirement(const GView::Object* obj, std::string& title, std::string& description) noexcept;
        void ReportClientError(std::string_view constantMessage, bool fatal) noexcept;
        void ShowSubmitDialogForObject(const GView::Object* obj);
        // every frame of the desktop (GViewDesktop::OnFrameUpdate, called before AppCUI walks the windows): runs the
        // session's completions and timers; returns true when something was applied (repaint)
        bool OnDesktopFrame() noexcept;
        // AddNote (Ctrl+F11) in a window opened from the course catalogue: opens the server-backed course note of that
        // item and returns true; false when the window is not a course window (or the server has no notes): the caller
        // then shows the local note as outside Learning mode
        bool OpenNoteForObject(const GView::Object* obj);
        // the role of the window of the object (its binding); Normal when it is not a window of the course
        WorkspaceRole GetWorkspaceRole(const GView::Object* obj) noexcept;
        // the work document (JSON) handed to the window of the object when it was opened (LearningSession::SetPendingWorkDocument), taken
        // once; `role` is the role of the window
        std::optional<std::string> TakePendingWorkDocument(const GView::Object* obj, WorkspaceRole& role) noexcept;
        // a teacher solution (or its replay) is shown: annotations are read only and never written to a cache
        bool IsReadOnlyAnnotations(const GView::Object* obj) noexcept;
        // the student's own task window of a problem: its work may be saved to / resumed from the course server
        bool IsCourseWorkWindow(const GView::Object* obj) noexcept;
        // the session's token is course staff (publishes solutions or edits teacher notes)
        bool IsCourseStaff() noexcept;
        void Shutdown() noexcept;
#ifdef BUILD_FOR_WASM
        // every frame of the desktop (BrowserHost.cpp); pageHidden: the page has just been hidden
        void OnBrowserFrame(bool pageHidden) noexcept;
#endif

        // convenience overloads for viewers that hold a Reference<GView::Object>
        inline void OnSimpleEvent(Reference<GView::Object> obj, SimpleEvent ev) noexcept
        {
            OnSimpleEvent(static_cast<const GView::Object*>(obj.operator->()), ev);
        }
        inline void OnJumpFollow(Reference<GView::Object> obj, uint64 from, uint64 to, std::string_view mnemonic) noexcept
        {
            OnJumpFollow(static_cast<const GView::Object*>(obj.operator->()), from, to, mnemonic);
        }
        inline bool IsMemoryOnlyObject(Reference<GView::Object> obj) noexcept
        {
            return IsMemoryOnlyObject(static_cast<const GView::Object*>(obj.operator->()));
        }
        inline WorkspaceRole GetWorkspaceRole(Reference<GView::Object> obj) noexcept
        {
            return GetWorkspaceRole(static_cast<const GView::Object*>(obj.operator->()));
        }
        inline std::optional<std::string> TakePendingWorkDocument(Reference<GView::Object> obj, WorkspaceRole& role) noexcept
        {
            return TakePendingWorkDocument(static_cast<const GView::Object*>(obj.operator->()), role);
        }
        inline bool IsReadOnlyAnnotations(Reference<GView::Object> obj) noexcept
        {
            return IsReadOnlyAnnotations(static_cast<const GView::Object*>(obj.operator->()));
        }
        inline bool IsCourseWorkWindow(Reference<GView::Object> obj) noexcept
        {
            return IsCourseWorkWindow(static_cast<const GView::Object*>(obj.operator->()));
        }
    } // namespace Learning::Hooks

    namespace Crypto
    {
        // EncryptedBlob definition for internal use
        struct EncryptedBlob {
            std::vector<uint8_t> iv;
            std::vector<uint8_t> ciphertext;
            std::vector<uint8_t> tag;
            std::vector<uint8_t> aad;
        };

        namespace Internal
        {
            // Encryption/Decryption
            Utils::GStatus EncryptAES256GCM(
                  const std::vector<uint8_t>& plaintext,
                  const std::vector<uint8_t>& key,
                  const std::vector<uint8_t>& aad,
                  EncryptedBlob& outBlob) noexcept;

            Utils::GStatus DecryptAES256GCM(
                  const EncryptedBlob& blob,
                  const std::vector<uint8_t>& key,
                  std::vector<uint8_t>& outPlaintext) noexcept;

            // Hashing
            Utils::GStatus ComputeSHA256(
                  const std::vector<uint8_t>& data,
                  std::vector<uint8_t>& outHash) noexcept;

            Utils::GStatus ComputeFileSHA256(
                  const std::filesystem::path& filePath,
                  std::vector<uint8_t>& outHash) noexcept;

            // Key derivation
            Utils::GStatus DeriveKeyHKDF(
                  const std::vector<uint8_t>& inputKey,
                  const std::vector<uint8_t>& salt,
                  const std::vector<uint8_t>& info,
                  size_t outputLength,
                  std::vector<uint8_t>& outKey) noexcept;

            // Random generation
            Utils::GStatus GenerateRandomBytes(size_t length, std::vector<uint8_t>& outBytes) noexcept;
            Utils::GStatus GenerateRandomBytes(uint8_t* out, size_t length) noexcept;

            // Memory security
            void SecureErase(void* ptr, size_t size) noexcept;

            // Span-based variants: never allocate, so plaintext/key material can live in caller-locked memory.
            // outCapacity must be >= ciphertext size; outLen receives the plaintext size.
            Utils::GStatus DecryptAES256GCMInto(
                  BufferView iv,
                  BufferView ciphertext,
                  BufferView tag,
                  BufferView key,
                  BufferView aad,
                  uint8_t* out,
                  size_t outCapacity,
                  size_t& outLen) noexcept;
            Utils::GStatus ComputeSHA256(BufferView data, uint8_t (&outHash)[32]) noexcept;
            Utils::GStatus DeriveKeyHKDF(BufferView inputKey, BufferView salt, BufferView info, uint8_t* outKey, size_t outLen) noexcept;
            bool ConstantTimeEquals(const void* a, const void* b, size_t size) noexcept;
        } // namespace Internal
    } // namespace Crypto

    namespace PluginVerification
    {
        struct PluginHash {
            std::string pluginName;
            std::vector<uint8_t> expectedHash; // SHA-256
        };

        // Verify all loaded plugins against expected hashes
        Utils::GStatus VerifyPlugins(
              const std::vector<PluginHash>& expectedHashes,
              std::vector<std::string>& failedPlugins) noexcept;

        // Compute hash of a plugin file
        Utils::GStatus ComputePluginHash(
              const std::filesystem::path& pluginPath,
              std::vector<uint8_t>& outHash) noexcept;
    } // namespace PluginVerification
} // namespace Security

} // namespace GView
