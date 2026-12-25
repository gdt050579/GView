#pragma once

// Version MUST be in the following format <Major>.<Minor>.<Patch>
#define GVIEW_VERSION "0.417.0"

#include <AppCUI/include/AppCUI.hpp>
#include <filesystem>
#include <vector>
#include <cstdint>
#include <span>
#include <type_traits>

using namespace AppCUI::Controls;
using namespace AppCUI::Utils;
using namespace AppCUI::Graphics;
using namespace AppCUI;

#ifdef CORE_EXPORTABLE
#    ifdef BUILD_FOR_WINDOWS
#        define CORE_EXPORT __declspec(dllexport)
#    else
#        define CORE_EXPORT
#    endif
#else
#    define CORE_EXPORT
#endif

#if defined(BUILD_FOR_WINDOWS) && !defined(GVIEW_STATIC_PLUGINS)
#    define PLUGIN_EXPORT __declspec(dllexport)
#else
#    define PLUGIN_EXPORT
#endif

// Opens the block that holds the entry points of a plugin (Validate / CreateInstance / PopulateWindow / Run /
// UpdateSettings). Plugins are normally shared libraries and the entry points are C symbols resolved at runtime.
// With GVIEW_STATIC_PLUGINS (WebAssembly builds) every plugin is linked into the executable: the block becomes a
// namespace unique to the plugin (GVIEW_PLUGIN_ID is set by the build) and the entry points are found through
// GView::StaticPlugins (see GViewCore/include/GView/StaticPlugins.hpp).
#ifdef GVIEW_STATIC_PLUGINS
#    define GVIEW_PLUGIN_NAMESPACE_CONCAT(id)    GViewStaticPlugin_##id
#    define GVIEW_PLUGIN_NAMESPACE_OF(id)        GVIEW_PLUGIN_NAMESPACE_CONCAT(id)
#    define GVIEW_PLUGIN_ENTRY_POINTS            namespace GVIEW_PLUGIN_NAMESPACE_OF(GVIEW_PLUGIN_ID)
#else
#    define GVIEW_PLUGIN_ENTRY_POINTS extern "C"
#endif

namespace GView
{

namespace Utils
{
    class JsonBuilderInterface;
}

// A named, rebindable shortcut: { key, "Caption" (stable id, used in the settings), "Explanation", commandId [, flags] }.
// Declare them as `inline` (or `inline static` members) so every translation unit shares the same object: the key
// bindings registry writes the user's configured key into `Key` (`DefaultKey` keeps the built-in one).
// Always compare with `binding.Matches(keyCode)` (an unassigned binding has Key::None and never matches).
using KeyboardControl      = AppCUI::Input::KeyBinding;
using KeyboardControlFlags = AppCUI::Input::KeyBindingFlags;

struct CORE_EXPORT KeyboardControlsInterface {
    // registers a rebindable key (the object must outlive the call; the registry may update `key->Key`)
    virtual bool RegisterKey(KeyboardControl* key) = 0;
    // starts a group of keys in the "Keyboard shortcuts" window (e.g. "Panels", "Navigation & editing")
    virtual bool BeginCategory(std::string_view name) = 0;
    // registers a display-only entry for keys that can not be expressed as a single key (e.g. "0-9", "[ / ]")
    virtual bool RegisterKeyText(std::string_view keys, std::string_view caption, std::string_view explanation) = 0;
    virtual ~KeyboardControlsInterface() = default;
};

// Standard keys of the list panels (Sections, Symbols, Objects, ...) of a type plugin.
// Every plugin declares its own instance in its own namespace (`inline GView::StandardPanelKeys PANEL_KEYS;`), uses
// `PANEL_KEYS.Select.Key` / `PANEL_KEYS.ChangeBase.Key` in the panels command bar and registers it from UpdateKeys.
struct StandardPanelKeys {
    KeyboardControl Select{ Input::Key::F9, "PanelSelect", "Select the current item in the viewer (panels)", 0 };
    KeyboardControl ChangeBase{ Input::Key::F2, "PanelChangeBase", "Switch between decimal and hexadecimal values (panels)", 0 };

    void Register(KeyboardControlsInterface* interface, bool hasSelect = true, bool hasChangeBase = true)
    {
        interface->BeginCategory("Panels");
        interface->RegisterKeyText("Enter", "PanelGoTo", "Go to the current item in the viewer (panels)");
        if (hasSelect)
            interface->RegisterKey(&Select);
        if (hasChangeBase)
            interface->RegisterKey(&ChangeBase);
    }
};
class CORE_EXPORT Object;
struct CORE_EXPORT TypeInterface {
    Object* obj{ nullptr };

    virtual std::string_view GetTypeName()                        = 0;
    virtual void RunCommand(std::string_view commandName)         = 0;
    virtual bool UpdateKeys(KeyboardControlsInterface* interface) = 0;
    /**
     * \brief Function to retrieve the context of the smart assistant for user's prompt based on the current type plugin
     * To return the object use the Create function from GView::Utils::JsonBuilderInterface
     * \param prompt The actual prompt (question) that the smart assistant will be asked
     * \param displayPrompt The information that will be seen by the user (summarised version)
     * \return JsonBuilderInterface that has a json textual information with minimal information: {"Name": obj->GetName(), "ContentSize": obj->GetData().GetSize()} 
     */
    virtual Utils::JsonBuilderInterface* GetSmartAssistantContext(const std::string_view& prompt, std::string_view displayPrompt) = 0;

    virtual ~TypeInterface()
    {
    }

    struct SelectionZone {
        uint64 start, end;
    };
    virtual uint32 GetSelectionZonesCount()
    {
        return 0;
    }
    virtual SelectionZone GetSelectionZone(uint32)
    {
        return { 0, 0 };
    }

    template <typename T>
    Reference<T> To()
    {
        return static_cast<T*>(this);
    }
};
namespace Utils
{
    constexpr uint64 INVALID_OFFSET       = 0xFFFFFFFFFFFFFFFFULL;
    constexpr int INVALID_SELECTION_INDEX = -1;

    class CORE_EXPORT ErrorList
    {
        void* data;

      public:
        ErrorList();
        ~ErrorList();
        ErrorList(const ErrorList&)            = delete; // owns 'data' (a copy would double free it)
        ErrorList& operator=(const ErrorList&) = delete;

        void Clear();
        bool AddError(const char* format, ...);
        bool AddWarning(const char* format, ...);
        bool Empty() const;

        uint32 GetErrorsCount() const;
        uint32 GetWarningsCount() const;

        std::string_view GetError(uint32 index) const;
        std::string_view GetWarning(uint32 index) const;

        void PopulateListView(AppCUI::Utils::Reference<AppCUI::Controls::ListView> listView) const;
    };
    class CORE_EXPORT DataCache
    {
        AppCUI::OS::DataObject* fileObj;
        uint64 fileSize, start, end, currentPos;
        uint8* cache;
        uint32 cacheSize;

        bool CopyObject(void* buffer, uint64 offset, uint32 requestedSize);

      public:
        DataCache();
        DataCache(DataCache&& obj);
        ~DataCache();

        bool Init(std::unique_ptr<AppCUI::OS::DataObject> file, uint32 cacheSize);
        BufferView Get(uint64 offset, uint32 requestedSize, bool failIfRequestedSizeCanNotBeRead);
        inline BufferView GetEntireFile()
        {
            return fileSize < 0xFFFFFFFF ? Get(0, (uint32) fileSize, true) : BufferView();
        }

        Buffer CopyToBuffer(uint64 offset, uint32 requestedSize, bool failIfRequestedSizeCanNotBeRead = true);
        inline Buffer CopyEntireFile(bool failIfRequestedSizeCanNotBeRead = true)
        {
            return CopyToBuffer(0, (uint32) fileSize, failIfRequestedSizeCanNotBeRead);
        }
        inline uint8 GetFromCache(uint64 offset, uint8 defaultValue = 0) const
        {
            if ((offset >= start) && (offset < end))
                return cache[offset - start];
            return defaultValue;
        }
        inline uint32 GetCacheSize() const
        {
            return cacheSize;
        }

        inline uint64 GetSize() const
        {
            return fileSize;
        }
        inline uint64 GetCurrentPos() const
        {
            return currentPos;
        }
        inline void SetCurrentPos(uint64 value)
        {
            currentPos = value;
        }

        template <typename T>
        inline bool Copy(uint64 offset, T& object)
        {
            return CopyObject(&object, offset, sizeof(T));
        }

        bool WriteTo(Reference<AppCUI::OS::DataObject> output, uint64 offset, uint32 size);
    };

    enum class DemangleKind : uint8 {
        Auto,
        Microsoft,
        Itanium,
        Rust,
    };
    CORE_EXPORT bool Demangle(std::string_view input, String& output, DemangleKind format = DemangleKind::Auto);

    // ELF packed relocations. RELR (SHT_RELR, -z pack-relative-relocs): the addresses of the relative relocations (their addend is the
    // value in place). Android APS2 (SHT_ANDROID_REL / SHT_ANDROID_RELA, --pack-dyn-relocs=android): the relocations (r_info as in the
    // file: ELF32_R_SYM / ELF64_R_SYM). False when the data is malformed (the relocations found until then are kept)
    struct ElfRelocation {
        uint64 offset;
        uint64 info;
        int64 addend;
    };
    CORE_EXPORT bool DecodeElfRelr(BufferView data, bool is64, std::vector<uint64>& addresses);
    CORE_EXPORT bool DecodeAndroidPackedRelocations(BufferView data, bool isRela, std::vector<ElfRelocation>& relocations);

    struct CORE_EXPORT SelectionZoneInterface {
        virtual uint32 GetSelectionZonesCount() const                                    = 0;
        virtual GView::TypeInterface::SelectionZone GetSelectionZone(uint32 index) const = 0;
    };

    // Structure to represent an interval
    struct CORE_EXPORT Zone {
        struct Interval {
            uint64 low{ INVALID_OFFSET }, high{ INVALID_OFFSET };
        } interval{};

        AppCUI::Graphics::ColorPair color{ NoColorPair };
        AppCUI::Utils::FixSizeString<25> name{};

        Zone(uint64 low, uint64 high) : interval{ low, high }
        {
        }
        Zone(uint64 low, uint64 high, ColorPair cp, std::string_view name) : interval{ low, high }, color(cp), name(name)
        {
        }
        Zone() : interval{ INVALID_OFFSET, INVALID_OFFSET }, color(NoColorPair), name() {};
    };

    class CORE_EXPORT ZonesList
    {
        void* context{ nullptr };

      public:
        ZonesList();
        ~ZonesList();
        ZonesList(const ZonesList&)            = delete; // owns 'context' (a copy would double free it)
        ZonesList& operator=(const ZonesList&) = delete;

        bool Add(uint64 start, uint64 end, AppCUI::Graphics::ColorPair c, std::string_view txt);
        bool Add(const Zone& zone);
        std::optional<Zone> OffsetToZone(uint64 offset) const;
        bool SetCache(const Zone::Interval& interval);
        void Clear();
        uint32 GetCount() const;
        std::optional<Zone> GetZone(uint32 index) const;
    };

    struct CORE_EXPORT ObjectHighlightingZonesInterface {
        virtual uint32 GetObjectsZonesCount() const                    = 0;
        virtual std::optional<Zone> GetObjectsZone(uint32 index) const = 0;
        virtual bool SetZones(const ZonesList& zones)                  = 0;
    };

    template <typename ListType, typename ValueType>
    class CORE_EXPORT ListIterator
    {
        const ListType& iteratorList;
        uint32_t index;

      public:
        ListIterator(const ListType& listParam, uint32_t index = 0) : iteratorList(listParam), index(index)
        {
        }

        ValueType operator*() const
        {
            return iteratorList[index];
        }

        ListIterator& operator++()
        {
            ++index;
            return *this;
        }

        bool operator!=(const ListIterator& other) const
        {
            return index != other.index;
        }
    };

    class CORE_EXPORT JsonBuilderInterface
    {
    protected:
        void* data;
        JsonBuilderInterface() = default;
      public:
        using JsonNode = void*;
        static JsonBuilderInterface* Create();
        static void Destroy(JsonBuilderInterface* instance);

        virtual ~JsonBuilderInterface() = default;

        virtual void AddInt(std::string_view key, int64_t value, JsonNode parent = nullptr)                                        = 0;
        virtual void AddUInt(std::string_view key, uint64_t value, JsonNode parent = nullptr)                                      = 0;
        virtual void AddBool(std::string_view key, bool value, JsonNode parent = nullptr)                                          = 0;
        virtual void AddString(std::string_view key, std::string_view value, JsonNode parent = nullptr)                            = 0;
        virtual void AddU16String(std::string_view key, std::u16string_view value, JsonNode parent = nullptr)                      = 0;
        virtual void AddStringArray(std::string_view key, const std::vector<std::string>& values, JsonNode parent = nullptr)       = 0;
        virtual void AddU16StringArray(std::string_view key, const std::vector<std::u16string>& values, JsonNode parent = nullptr) = 0;

        virtual JsonNode StartObject(std::string_view key, JsonNode parent = nullptr) = 0;

        virtual JsonNode StartArray(std::string_view key, JsonNode parent = nullptr) = 0;
        virtual void AddStringToArray(std::string_view value, JsonNode arrayNode)    = 0;
        virtual void AddU16StringToArray(std::u16string_view value, JsonNode arrayNode) = 0;
        virtual void AddBoolToArray(bool value, JsonNode arrayNode)                  = 0;
        virtual void AddIntToArray(int64_t value, JsonNode arrayNode)                = 0;
        virtual void AddUIntToArray(uint64_t value, JsonNode arrayNode)              = 0;

        virtual std::string ToString() const = 0;
        virtual void* GetData() const        = 0;
    };

    struct GStatus {
        bool ok{ true };
        std::string message;
        static GStatus Ok()
        {
            return GStatus{};
        }
        static GStatus Error(std::string msg)
        {
            return { .ok = false, .message = std::move(msg) };
        }
    };

    // UTF-16 -> UTF-8 that never throws
    // Unpaired surrogates are replaced with U+FFFD so the output is always valid UTF-8.
    inline std::string UTF16ToUTF8(std::u16string_view text)
    {
        std::string result;
        result.reserve(text.size());

        const size_t count = text.size();
        for (size_t i = 0; i < count; i++) {
            uint32 cp = text[i];
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < count && text[i + 1] >= 0xDC00 && text[i + 1] <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (static_cast<uint32>(text[i + 1]) - 0xDC00);
                i++;
            } else if (cp >= 0xD800 && cp <= 0xDFFF) {
                cp = 0xFFFD;
            }

            if (cp < 0x80) {
                result.push_back(static_cast<char>(cp));
            } else if (cp < 0x800) {
                result.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                result.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp < 0x10000) {
                result.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                result.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else {
                result.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                result.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                result.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }
        }
        return result;
    }

    // Builds a filesystem path from UTF-16 without going through the narrow (ANSI on Windows) code page.
    inline std::filesystem::path UTF16ToPath(std::u16string_view text)
    {
        const auto utf8 = UTF16ToUTF8(text);
        return std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
    }
} // namespace Utils

namespace CommonInterfaces
{
    namespace SmartAssistants
    {
        struct CORE_EXPORT SmartAssistantPromptInterface
        {
            virtual std::string AskSmartAssistant(std::string_view prompt, std::string_view displayPrompt, bool& isSuccess) = 0;
            virtual ~SmartAssistantPromptInterface()                                                                        = default;
        };
        struct CORE_EXPORT SmartAssistantRegisterInterface : SmartAssistantPromptInterface
        {
            virtual std::string_view GetSmartAssistantName() const                                = 0;
            virtual std::string_view GetSmartAssistantDescription() const                         = 0;
            virtual void ReceiveConfigToken(std::string_view config_data)                         = 0;
            virtual uint32 GetCharacterLimit()                                                    = 0;
        };
    }// namespace SmartAssistants

    struct CORE_EXPORT QueryInterface
    {
        virtual bool RegisterSmartAssistantInterface(Pointer<SmartAssistants::SmartAssistantRegisterInterface> smartAssistantInterface) = 0;
        virtual SmartAssistants::SmartAssistantPromptInterface* GetSmartAssistantInterface()                                            = 0;
        virtual uint32 GetPromptRetriesCount() const                                                                                    = 0;
        virtual ~QueryInterface()                                                                                                       = default;
    };
} // namespace CommonInterfaces

namespace Hashes
{
    class CORE_EXPORT Adler32
    {
      private:
        uint16 a;
        uint16 b;

        bool init;

      public:
        bool Init();
        bool Update(const unsigned char* input, uint32 length);
        bool Update(const Buffer& buffer);
        bool Update(const BufferView& buffer);
        bool Final(uint32& hash);
        static std::string_view GetName();
        const std::string_view GetHexValue();

      public:
        inline static const uint32 ResultBytesLength = sizeof(a) + sizeof(b);

      private:
        char hexDigest[ResultBytesLength * 2];
    };

    class CORE_EXPORT CRC16
    {
      private:
        uint32 value;
        bool init;

      public:
        bool Init();
        bool Update(const unsigned char* input, uint32 length);
        bool Update(const Buffer& buffer);
        bool Update(const BufferView& buffer);
        bool Final(uint16& hash);
        static std::string_view GetName();
        const std::string_view GetHexValue();

      public:
        inline static const uint32 ResultBytesLength = sizeof(value);

      private:
        char hexDigest[ResultBytesLength * 2];
    };

    enum class CRC32Type : uint32 { JAMCRC = 0xFFFFFFFF, JAMCRC_0 = 0x00000000 };

    class CORE_EXPORT CRC32
    {
      private:
        uint32 value;
        CRC32Type type;

        bool init;

      public:
        bool Init(CRC32Type type);
        bool Update(const unsigned char* input, uint32 length);
        bool Update(const Buffer& buffer);
        bool Update(const BufferView& buffer);
        bool Final(uint32& hash);
        static std::string_view GetName(CRC32Type type);
        const std::string_view GetHexValue();

      public:
        inline static const uint32 ResultBytesLength = sizeof(value);

      private:
        char hexDigest[ResultBytesLength * 2];
    };

    enum class CRC64Type : uint64 { WE = 0xFFFFFFFFFFFFFFFF, ECMA_182 = 0x0000000000000000 };

    class CORE_EXPORT CRC64
    {
      private:
        uint64 value;
        CRC64Type type;

        bool init;

      private:
        bool Final();

      public:
        bool Init(CRC64Type type);
        bool Update(const unsigned char* input, uint32 length);
        bool Update(const Buffer& buffer);
        bool Update(const BufferView& buffer);
        bool Final(uint64& hash);
        static std::string_view GetName(CRC64Type type);
        const std::string_view GetHexValue();

      public:
        inline static const uint32 ResultBytesLength = sizeof(value);

      private:
        char hexDigest[ResultBytesLength * 2];
    };

    enum class OpenSSLHashKind : uint8 {
        Md5,
        Blake2s256,
        Blake2b512,
        Sha1,
        Sha224,
        Sha256,
        Sha384,
        Sha512,
        Sha512_224,
        Sha512_256,
        Sha3_224,
        Sha3_256,
        Sha3_384,
        Sha3_512,
        Shake128,
        Shake256
    };

    class CORE_EXPORT OpenSSLHash
    {
      public:
        OpenSSLHash(OpenSSLHashKind kind);
        ~OpenSSLHash();

        bool Update(const void* input, uint32 length);
        bool Final();
        std::string_view GetHexValue();
        const uint8* Get() const;
        uint32 GetSize() const;

      private:
        void* handle;
        uint8 hash[64]{ 0 };
        uint32 size;

      private:
        char hexDigest[(sizeof(hash) / sizeof(hash[0])) * 2];
    };
} // namespace Hashes

namespace DigitalSignature
{
    enum class ASN1TYPE {
        EOC               = 0,
        BOOLEAN           = 1,
        INTEGER           = 2,
        BIT_STRING        = 3,
        OCTET_STRING      = 4,
        NULL_ASN          = 5,
        OBJECT            = 6,
        OBJECT_DESCRIPTOR = 7,
        EXTERNAL          = 8,
        REAL              = 9,
        ENUMERATED        = 10,
        UTF8STRING        = 12,
        SEQUENCE          = 16,
        SET               = 17,
        NUMERICSTRING     = 18,
        PRINTABLESTRING   = 19,
        T61STRING         = 20,
        TELETEXSTRING     = 20,
        VIDEOTEXSTRING    = 21,
        IA5STRING         = 22,
        UTCTIME           = 23,
        GENERALIZEDTIME   = 24,
        GRAPHICSTRING     = 25,
        ISO64STRING       = 26,
        VISIBLESTRING     = 26,
        GENERALSTRING     = 27,
        UNIVERSALSTRING   = 28,
        BMPSTRING         = 30
    };

    struct CORE_EXPORT Certificate {
        int32 version{ 0 };
        String serialNumber;
        String signatureAlgorithm;
        String publicKeyAlgorithm;
        String validityNotBefore;
        String validityNotAfter;
        String issuer;
        String subject;
        int32 verify{ 0 };
        String errorVerify{};

        int32 signerVerify{ 0 }; //  compares the certificate cert against the signer identifier si
        String errorSignerVerify{};
    };

    constexpr auto ERR_SIGNER            = -1;
    constexpr auto MAX_SIZE_IN_CONTAINER = 32U;

    struct CORE_EXPORT SignerAttributes {
        String name{};
        ASN1TYPE types[MAX_SIZE_IN_CONTAINER]{}; // usually one value unless (attribute.contentType == "1.2.840.113635.100.9.2") //
                                                 // V_ASN1_SEQUENCE
        String contentType{};
        String contentTypeData{};
        int32 count{ 0 };

        String CDHashes[MAX_SIZE_IN_CONTAINER]; // optional -> (attribute.contentType == "1.2.840.113635.100.9.2") // V_ASN1_SEQUENCE
    };

    struct CORE_EXPORT Signer {
        int32 count{ 0 };
        SignerAttributes attributes[MAX_SIZE_IN_CONTAINER]{};
        uint32 attributesCount{ 0 };
    };

    struct CORE_EXPORT SignatureMachO {
        int32 isDetached{ 0 };
        String sn;
        Buffer snContent;

        Certificate certificates[MAX_SIZE_IN_CONTAINER];
        uint32 certificatesCount = 0;
        Signer signers[MAX_SIZE_IN_CONTAINER];
        uint32 signersCount = 0;

        String errorMessage;
        bool error = true;
    };

    CORE_EXPORT bool CMSToHumanReadable(const Buffer& buffer, String& ouput);
    CORE_EXPORT bool CMSToPEMCerts(const Buffer& buffer, String output[32], uint32& count);
    CORE_EXPORT bool CMSToStructure(const Buffer& buffer, SignatureMachO& output);

    enum class SignatureType { Unknown = 0, Signature = 1, CounterSignature = 2 };

    enum class CounterSignatureType { Unknown = 0, Authenticode = 1, RFC3161 = 2 };

    struct CORE_EXPORT AuthenticodeMS {
        struct {
            bool callSuccessful{ false };
            uint32 errorCode{ 0 };
            String errorMessage;
            uint32 chainErrorCode{ 0 };
            String chainErrorMessage;
            uint32 policyErrorCode{ 0 };
            String policyErrorMessage;
        } winTrust;

        struct {
            bool verified{ false };
            String errorMessage;
        } openssl;

        struct Data {
            struct Signature {
                uint32 statusCode{ 0 };
                String status;

                struct Signer {
                    String programName;
                    String publishLink;
                    String moreInfoLink;
                } signer;

                struct Certificate {
                    uint32 version;
                    String issuer;
                    String subject;
                    String email;
                    String serialNumber;
                    String digestAlgorithm;
                    String notAfter;
                    String notBefore;

                    String crlPoint;

                    String revocationResult;
                };
                std::vector<Certificate> certificates; // if it has bundled certs in counter signature / timestamp

                SignatureType signatureType{ SignatureType ::Unknown };

                // if is counter signature / timestamp
                String signingTime;
                CounterSignatureType counterSignatureType{ CounterSignatureType::Unknown };
            };
            std::vector<Signature> signatures;

            String humanReadable;
            std::vector<String> pemCerts;
        } data;
    };

    CORE_EXPORT bool AuthenticodeToHumanReadable(const Buffer& buffer, String& output);

    CORE_EXPORT bool VerifyEmbeddedSignature(AuthenticodeMS& data, Utils::DataCache& cache);
} // namespace DigitalSignature

namespace Golang
{
    constexpr auto ELF_GO_BUILD_ID_TAG = 4U;
    constexpr auto GNU_BUILD_ID_TAG    = 3U;

    constexpr auto ELF_GO_NOTE  = std::string_view("Go\x00\x00", 4);
    constexpr auto ELF_GNU_NOTE = std::string_view("GNU\x00", 4);

    // version of the pclntab (Program Counter Line Table) -: https://go.dev/src/debug/gosym/pclntab.go
    enum class PclntabVersion : int32 {
        Unknown = -1,
        _11     = 0,
        _12     = 1,
        _116    = 2,
        _118    = 3,
    };

    enum class GoMagic : uint32 // https://go.dev/src/debug/gosym/pclntab.go
    {
        _12  = 0xfffffffb,
        _116 = 0xfffffffa,
        _118 = 0xfffffff0,
    };

    struct CORE_EXPORT GoFunctionHeader {
        GoMagic magic;
        uint16 padding;
        uint8 instructionSizeQuantum; // (1 for x86, 4 for ARM)
        uint8 sizeOfUintptr;          // in bytes
    };

    enum class Architecture : uint8 { Unknown = 0, x86 = 1, x64 = 2 };

    struct CORE_EXPORT FstEntry32 {
        uint32 pc;
        uint32 functionOffset;
    };

    struct FstEntry64 {
        uint64 pc;
        uint32 functionOffset;
    };

    struct CORE_EXPORT Func32 {
        uint32 entry;    // start pc
        int32 name;      // name (offset to C string)
        int32 args;      // size of arguments passed to function
        int32 frame;     // size of function frame, including saved caller PC
        int32 pcsp;      // pcsp table (offset to pcvalue table)
        int32 pcfile;    // pcfile table (offset to pcvalue table)
        int32 pcln;      // pcln table (offset to pcvalue table)
        int32 nfuncdata; // number of entries in funcdata list
        int32 npcdata;   // number of entries in pcdata list
    };

    struct CORE_EXPORT Func64 {
        uint64 entry;    // start pc
        int32 name;      // name (offset to C string)
        int32 args;      // size of arguments passed to function
        int32 frame;     // size of function frame, including saved caller PC
        int32 pcsp;      // pcsp table (offset to pcvalue table)
        int32 pcfile;    // pcfile table (offset to pcvalue table)
        int32 pcln;      // pcln table (offset to pcvalue table)
        int32 nfuncdata; // number of entries in funcdata list
        int32 npcdata;   // number of entries in pcdata list
    };

    struct CORE_EXPORT Function {
        char* name{ nullptr };
        Func64 func{};
        union FstEntry {
            FstEntry32* _32;
            FstEntry64* _64;
        } fstEntry{ nullptr };
    };

    struct CORE_EXPORT PcLnTab {
      private:
        void* context{ nullptr };
        void Reset();

      public:
        PcLnTab();
        ~PcLnTab();
        PcLnTab(const PcLnTab&)            = delete; // owns 'context' (a copy would double free it)
        PcLnTab& operator=(const PcLnTab&) = delete;
        bool Process(const Buffer& buffer, Architecture arch);
        GoFunctionHeader* GetHeader() const;
        uint64 GetFilesCount() const;
        bool GetFile(uint64 index, std::string_view& file) const;
        uint64 GetFunctionsCount() const;
        bool GetFunction(uint64 index, Function& func) const;
        uint64 GetEntriesCount() const;
        void SetBuildId(std::string_view buildId);
        const std::string& GetBuildId() const;
        void SetRuntimeBuildVersion(std::string_view runtimeBuildVersion);
        const std::string& GetRuntimeBuildVersion() const;
        void SetRuntimeBuildModInfo(std::string_view runtimeBuildModInfo);
        const std::string& GetRuntimeBuildModInfo() const;
    };

    CORE_EXPORT const char* GetNameForGoMagic(GoMagic magic);
} // namespace Golang

namespace Decoding
{
    namespace Base64
    {
        CORE_EXPORT void Encode(BufferView view, Buffer& output);
        CORE_EXPORT bool Decode(BufferView view, Buffer& output, bool& hasWarning, String& warningMessage);
        CORE_EXPORT bool Decode(BufferView view, Buffer& output);
    } // namespace Base64

    namespace LZXPRESS::Huffman
    {
        CORE_EXPORT bool Decompress(const BufferView& compressed, Buffer& uncompressed);
    } // namespace LZXPRESS::Huffman

    namespace QuotedPrintable
    {
        CORE_EXPORT void Encode(BufferView view, Buffer& output);
        CORE_EXPORT bool Decode(BufferView view, Buffer& output);
    } // namespace QuotedPrintable

    namespace HexCharactersToAscii
    {
        CORE_EXPORT void Encode(BufferView view, Buffer& output);
        CORE_EXPORT bool Decode(BufferView view, Buffer& output);
    } // namespace HexCharactersToAscii

    namespace VBSEncoding
    {
        CORE_EXPORT void Encode(BufferView view, Buffer& output);
        CORE_EXPORT bool Decode(BufferView view, Buffer& output);
    } // namespace VBSEncoding

    namespace XOREncoding
    {
        CORE_EXPORT void Encode(BufferView view, Buffer& output);
        CORE_EXPORT bool Decode(BufferView view, Buffer& output);
    } // namespace XOREncoding

    namespace HTMLCharactersEncoding
    {
        CORE_EXPORT void Encode(BufferView view, Buffer& output);
        CORE_EXPORT bool Decode(BufferView view, Buffer& output);
    } // namespace HTMLCharactersEncoding

    namespace ZLIB
    {
        CORE_EXPORT bool Decompress(const Buffer& input, uint64 inputSize, Buffer& output, uint64 outputSize);
        CORE_EXPORT bool DecompressStream(const BufferView& input, Buffer& output, String& message, uint64& sizeConsumed);
    } // namespace ZLIB

    namespace ZIP
    {
        enum class EntryType { Unknown = 0, Directory = 1, Symlink = 2, File = 3 };

        struct CORE_EXPORT Entry {
            void* context{ nullptr };

            std::u8string_view GetFilename() const;
            uint16 GetFlags() const;
            std::string GetFlagNames() const;
            int64 GetCompressedSize() const;
            int64 GetUncompressedSize() const;
            int64 GetCompressionMethod() const;
            std::string GetCompressionMethodName() const;
            uint32 GetDiskNumber() const;
            int64 GetDiskOffset() const;
            EntryType GetType() const;
            std::string_view GetTypeName() const;
            bool IsEncrypted() const;
        };

        struct CORE_EXPORT Info {
            void* context{ nullptr };

            uint32 GetCount() const;
            bool GetEntry(uint32 index, Entry& entry) const;
            bool Decompress(Buffer& output, uint32 index, const std::string& password) const;
            bool Decompress(const BufferView& input, Buffer& output, uint32 index, const std::string& password) const;

            Info();
            ~Info();
            Info(const Info&)            = delete; // owns 'context' (a copy would double free it)
            Info& operator=(const Info&) = delete;
        };
        CORE_EXPORT bool GetInfo(std::u16string_view path, Info& info);
        CORE_EXPORT bool GetInfo(Utils::DataCache& cache, Info& info);
    } // namespace ZIP
} // namespace Decoding

namespace Dissasembly
{
    enum class Opcodes : uint32 { Header = 1, Call = 2, Jmp = 8, Breakpoint = 32, FunctionStart = 64, FunctionEnd = 128, All = 0xFFFFFFFF };

    enum class GroupType : uint8 // this is "inspired" from capstone cs_group_type
    {
        Invalid        = 0,
        Jump           = 1,
        Call           = 2,
        Ret            = 3,
        Int            = 4,
        Iret           = 5,
        Pivilege       = 6,
        BranchRelative = 7,
    };

    enum class Architecture : uint8 {
        Invalid = 0,
        x86     = 1,
        x64     = 2,
    };

    enum class Design : uint8 {
        Invalid = 0,
        Intel   = 1,
        ARM     = 2,
    };

    enum class Endianess : uint8 {
        Invalid = 0,
        Little  = 1,
        Big     = 2,
    };

    constexpr auto BYTES_SIZE    = 24U;
    constexpr auto MNEMONIC_SIZE = 32U;
    constexpr auto OP_STR_SIZE   = 160U;

    struct CORE_EXPORT Instruction // this is "inspired" from capstone cs_insn & cs_detail
    {
        uint32 id;
        uint64 address;
        uint16 size;
        uint8 bytes[BYTES_SIZE];
        char mnemonic[MNEMONIC_SIZE];
        char opStr[OP_STR_SIZE];
        GroupType groups[8];
        uint8 groupsCount;
    };

    class CORE_EXPORT DissasemblerIntel
    {
      private:
        size_t handle{ 0 };
        Design design{ Design::Invalid };
        Architecture architecture{ Architecture ::Invalid };
        Endianess endianess{ Endianess::Invalid };

      public:
        DissasemblerIntel() = default;
        // owns a capstone handle
        DissasemblerIntel(const DissasemblerIntel&)            = delete;
        DissasemblerIntel& operator=(const DissasemblerIntel&) = delete;

        bool Init(Design design, Architecture architecture, Endianess endianess);
        bool DissasembleInstruction(BufferView buf, uint64 va, Instruction& instruction);
        bool DissasembleInstructions(BufferView buf, uint64 va, std::vector<Instruction>& instruction);
        std::string_view GetInstructionGroupName(uint8 groupID) const;
        bool IsCallInstruction(const Instruction& instruction) const;
        bool IsLCallInstruction(const Instruction& instruction) const;
        bool IsJmpInstruction(const Instruction& instruction) const;
        bool IsLJmpInstruction(const Instruction& instruction) const;
        bool IsBreakpointInstruction(const Instruction& instruction) const;
        bool AreFunctionStartInstructions(const Instruction& instruction1, const Instruction& instruction2) const;
        bool IsFunctionEndInstruction(const Instruction& instruction) const;
        ~DissasemblerIntel();
    };
} // namespace Dissasembly

namespace SQLite3
{
    class CORE_EXPORT Column
    {
      public:
        // enum class Type { Integer = SQLITE_INTEGER, Float = SQLITE_FLOAT, Text = SQLITE_TEXT, Blob = SQLITE_BLOB, Null = SQLITE_NULL }
        enum class Type { Integer = 1, Float = 2, Text = 3, Blob = 4, Null = 5 };

        Type type{ Type::Null };
        String name;
        void* values{ nullptr };

        String ValueToString(uint32 index);

        Column();
        Column(const Column& other);                // copy constructor
        Column(Column&& other) noexcept;            // move constructor
        Column& operator=(const Column& other);     // copy assignment
        Column& operator=(Column&& other) noexcept; // move assignment
        ~Column();
    };

    class CORE_EXPORT Database
    {
        void* handle{ nullptr };
        String errorMessage;

      public:
        Database() = default;
        Database(const std::u16string_view& filePath);
        Database& operator=(Database&& other) noexcept;
        ~Database();

        std::vector<String> GetTables();
        std::vector<std::vector<String>> GetTableMetadata(std::string_view tableName);
        AppCUI::int64 GetTableCount(std::string_view tableName);
        String GetLibraryVersion();
        std::vector<std::pair<String, String>> GetTableInfo();
        std::pair<std::vector<String>, std::vector<std::vector<String>>> GetTableData(std::string_view name);
        std::pair<std::vector<String>, std::vector<std::vector<String>>> GetStatementData(const std::string_view& statement);
        std::vector<Column> ExecuteQuery(const char* query);
    };
} // namespace SQLite3

namespace Regex
{
    struct CORE_EXPORT Matcher {
      private:
        void* context{ nullptr };

      public:
        bool Init(std::string_view expression, bool isUnicode, bool isCaseSensitive);
        Matcher() = default;
        ~Matcher();
        Matcher(const Matcher&)            = delete; // owns 'context' (a copy would double free it)
        Matcher& operator=(const Matcher&) = delete;

        bool Match(BufferView buffer, uint64& start, uint64& end);
    };
} // namespace Regex

namespace Entropy
{
    CORE_EXPORT double ShannonEntropy(const BufferView& buffer);
    CORE_EXPORT double RenyiEntropy(const BufferView& buffer, double alpha);
} // namespace Entropy

namespace Security
{
    namespace RestrictedMode
    {
        enum class Feature : uint32 {
            Copy        = 1u << 0,
            Export      = 1u << 1,
            SaveAs      = 1u << 2,
            Plugins     = 1u << 3,
            LLMHints    = 1u << 4,
            Clipboard   = 1u << 5,
            Screenshots = 1u << 6
        };

        // Where task content may live on the student's machine (see plans/LEARNING_MODE_PROTOCOL_SPEC.md §0)
        enum class StorageMode : uint8 { File, Memory };

        struct TelemetrySettings {
            bool enabled{ false }; // privacy-preserving default: nothing is collected unless the signed policy asks for it
            uint32 flushIntervalSeconds{ 60 };
            uint32 maxBatchEvents{ 500 };
            uint32 idleThresholdSeconds{ 120 };
            bool eventLevel{ true };
        };

        struct SubmissionSettings {
            bool allowInTool{ true };
            bool requireExplanation{ false };
            uint32 explanationMaxChars{ 2000 };
            // the work of the task (annotations + replay journal) goes with every SubmitFlag (spec §10, LearningWork.hpp)
            bool attachWork{ false };
            uint32 attachWorkMaxBytes{ 2 * 1024 * 1024 }; // clamped to [64 KiB, 16 MiB]
        };

        // Course notes (spec §2.2 / §10.11). Absent object = a server without notes: the client shows no Notes UI.
        struct NotesSettings {
            bool present{ false }; // the policy carries a "notes" object
            bool enabled{ false };
            uint32 maxChars{ 20000 }; // longest note body the server accepts, clamped to [100, 100000]
        };

        // Course work documents and teacher solutions (spec §10.12). Absent object = a server without them: no Save /
        // Resume / Compare UI. enabled = students may save their work (course staff are never gated).
        struct WorkSettings {
            bool present{ false }; // the policy carries a "work" object
            bool enabled{ false };
            uint32 maxBytes{ 2 * 1024 * 1024 }; // largest work document the server accepts, clamped to [64 KiB, 16 MiB]
        };

        struct Policy {
            uint32 schema{ 1 };
            std::string id;
            std::string digest; // hex sha256 of the document with "digest":"" (schema 2)
            std::string purpose;

            // seconds since epoch
            uint64_t issuedAt{ 0 };
            uint64_t startsAt{ 0 };
            uint64_t endsAt{ 0 };

            std::string subject;   // hex(sha256(token))[0:16] (schema 2)
            std::string serverUrl; // schema 2

            std::vector<Feature> disabledFeatures;
            std::vector<std::string> allowedPlugins;

            StorageMode storageMode{ StorageMode::File };
            std::string watermark;
            bool bestEffortScreenProtect{ true };
            bool requireScreenProtect{ false };

            TelemetrySettings telemetry;
            SubmissionSettings submission;
            NotesSettings notes;
            WorkSettings work;

            std::vector<uint8_t> contentKeyId; // 8 bytes when present
            std::string contentEncryption;     // "" or "aes-256-gcm-hkdf-v1"
        };

        // Maximum clock skew (seconds) tolerated when validating startsAt/endsAt
        constexpr uint64_t POLICY_CLOCK_SKEW_SECONDS = 120;

        CORE_EXPORT Utils::GStatus LoadPolicyFromFiles(
              const std::filesystem::path& jsonPath,
              const std::filesystem::path& signaturePath,
              const std::vector<uint8_t>& publicKey,
              Policy& outPolicy) noexcept;

        /**
         * Verifies and parses a schema-2 policy delivered by a course server.
         * Validation order (spec §2.2): Ed25519 signature over the raw bytes -> schema -> digest -> subject -> server URL ->
         * time window (POLICY_CLOCK_SKEW_SECONDS). Nothing is parsed before the signature verifies. Any failure leaves
         * outPolicy untouched and returns an error whose message starts with a stable code (e.g. "POLICY_EXPIRED: ...").
         */
        CORE_EXPORT Utils::GStatus VerifyAndParsePolicy(
              BufferView rawJson,
              BufferView signature,
              BufferView publicKey,
              std::string_view expectedSubjectHex,
              std::string_view expectedServerUrl,
              uint64_t nowSeconds,
              Policy& outPolicy) noexcept;

        CORE_EXPORT bool IsActive() noexcept;
        // Returns a snapshot of the active policy (empty when restricted mode is inactive)
        CORE_EXPORT std::optional<Policy> GetCurrentPolicy();
        // Lock-free query usable from any thread and from plugins
        CORE_EXPORT bool IsFeatureDisabled(Feature feature) noexcept;
        CORE_EXPORT std::string_view FeatureToString(Feature feature) noexcept;
    } // namespace RestrictedMode

    namespace Crypto
    {
        struct EncryptedBlob; 
    }
} // namespace Security

/*
 * Object can be:
 *   - a file
 *   - a folder
 *   - a process
 *   - a memory buffer
 */
class CORE_EXPORT Object
{
  public:
    enum class Type : uint32 { File, Folder, MemoryBuffer, Process };

  private:
    Utils::DataCache cache;
    TypeInterface* contentType;
    AppCUI::Utils::UnicodeStringBuilder name;
    AppCUI::Utils::UnicodeStringBuilder filePath;
    uint32 PID;
    Type objectType;

  public:
    Object(Type objType, Utils::DataCache&& dataCache, TypeInterface* contType, ConstString objName, ConstString objFilePath, uint32 pid)
        : cache(std::move(dataCache)), contentType(contType), name(objName), filePath(objFilePath), PID(pid), objectType(objType)
    {
        if (contentType)
            contentType->obj = this;
    }
    inline Utils::DataCache& GetData()
    {
        return cache;
    }
    inline u16string_view GetName() const
    {
        return name.ToStringView();
    }
    inline u16string_view GetPath() const
    {
        return filePath.ToStringView();
    }
    inline Reference<TypeInterface> GetContentType() const
    {
        return contentType;
    }
    template <typename T>
    inline Reference<T> GetContentType() const
    {
        return (T*) contentType;
    }
    inline uint32 GetPID() const
    {
        return PID;
    }
    inline Type GetObjectType() const
    {
        return objectType;
    }
};

// Hybrid Disclosure Framework (docs/source/hdf.rst). The vocabulary (sorts, predicate and action symbols) and the rules
// live in HDF.json; plugins disclose ground assertions about subjects and execute ground actions selected by the analyst.
namespace HDF
{
    using SortId      = uint16;
    using PredicateId = uint32;
    using ActionId    = uint32;
    using SubjectId   = uint32;
    using ConstantId  = uint32;

    constexpr PredicateId INVALID_PREDICATE_ID = 0xFFFFFFFFu;
    constexpr ActionId INVALID_ACTION_ID       = 0xFFFFFFFFu;
    constexpr SubjectId INVALID_SUBJECT_ID     = 0xFFFFFFFFu;
    constexpr ConstantId INVALID_CONSTANT_ID   = 0; // slot 0 of the constant pool is reserved
    constexpr SortId INVALID_SORT_ID           = 0xFFFFu;
    constexpr uint32 MAX_ARITY                 = 8;

    class DisclosureSession; // GViewCore internal
    class ConstantPool;      // GViewCore internal

    // a constant of sort Subject (a file, a buffer, a connection, ...); trivially copyable, plugins may store it
    struct Subject {
        SubjectId id{ INVALID_SUBJECT_ID };
        inline bool IsValid() const
        {
            return id != INVALID_SUBJECT_ID;
        }
        inline bool operator==(const Subject& other) const
        {
            return id == other.id;
        }
    };

    // a transient argument value; converted to a constant of the declared sort when the assertion is disclosed
    // (signed integers -> Int, unsigned -> Int if it fits, floating point -> Real, text -> String-kind sorts)
    struct ArgValue {
        enum class Kind : uint8 { Subject, String, Int, UInt, Real, Bool };
        Kind kind;
        union {
            SubjectId subject;
            int64 i;
            uint64 u;
            double d;
            bool b;
        };
        std::string_view s;

        ArgValue(Subject value) : kind(Kind::Subject), subject(value.id)
        {
        }
        ArgValue(std::string_view value) : kind(Kind::String), u(0), s(value)
        {
        }
        ArgValue(const char* value) : kind(Kind::String), u(0), s(value ? std::string_view(value) : std::string_view())
        {
        }
        ArgValue(const std::string& value) : kind(Kind::String), u(0), s(value)
        {
        }
        ArgValue(bool value) : kind(Kind::Bool), b(value)
        {
        }
        ArgValue(double value) : kind(Kind::Real), d(value)
        {
        }
        ArgValue(float value) : kind(Kind::Real), d(static_cast<double>(value))
        {
        }
        template <typename T>
            requires(std::is_integral_v<T> && !std::is_same_v<T, bool>)
        ArgValue(T value)
        {
            if constexpr (std::is_signed_v<T>) {
                kind = Kind::Int;
                i    = static_cast<int64>(value);
            } else {
                kind = Kind::UInt;
                u    = static_cast<uint64>(value);
            }
        }
    };

    enum class ActionStatus : uint8 { Success = 0, Failed = 1, Cancelled = 2 };

    // execution input of a ground action (not a rule argument), e.g. the selected range for ReanalyzeSelection
    struct ActionInput {
        uint64 selectionOffset{ 0 };
        uint64 selectionSize{ 0 };
    };

    // a ground action beta = <a>(c1..ck) as seen by the executor (members exported one by one: an exported struct would
    // export its std::string_view / std::span members, C4251)
    struct GroundActionView {
        ActionId action{ INVALID_ACTION_ID };
        std::string_view name;
        std::span<const ConstantId> args;
        const ConstantPool* pool{ nullptr };

        CORE_EXPORT Subject SubjectArg(uint32 index) const;
        CORE_EXPORT std::string_view StringArg(uint32 index) const;
        CORE_EXPORT int64 IntArg(uint32 index) const;
        CORE_EXPORT double RealArg(uint32 index) const;
        CORE_EXPORT bool BoolArg(uint32 index) const;
    };

    // collects the assertions disclosed by the execution of a ground action (Gamma_beta)
    class CORE_EXPORT DisclosureSink
    {
        DisclosureSession* session;
        Subject self;

      public:
        DisclosureSink(DisclosureSession* session, Subject self);
        DisclosureSink(const DisclosureSink&)            = delete;
        DisclosureSink& operator=(const DisclosureSink&) = delete;

        // false (and LOG_ERROR) on unknown predicate, wrong arity, value not representable in the declared sort, invalid subject
        bool Assert(PredicateId p, std::initializer_list<ArgValue> args, std::string_view explanation = {});
        bool Assert(PredicateId p, std::span<const ArgValue> args, std::string_view explanation = {});
        // the same with a base certainty in [0, 1] (how much the tool trusts the observation; an assertion asserted
        // without a certainty has certainty 1); an assertion asserted twice keeps the largest certainty reported for it
        bool Assert(PredicateId p, std::initializer_list<ArgValue> args, double certainty, std::string_view explanation = {});
        bool Assert(PredicateId p, std::span<const ArgValue> args, double certainty, std::string_view explanation = {});
        // a fresh Subject constant y with ExtractedFrom(y, parent), HasName(y, name) and HasContent(y); a window opened for
        // it by the executor (OpenBuffer / OpenItem) attaches to y
        Subject CreateSubject(std::string_view name, Subject parent);
        // the same; hasContent = false for a subject that has no byte content of its own (e.g. a network connection):
        // no HasContent(y), so the actions that read content are not enabled for it
        Subject CreateSubject(std::string_view name, Subject parent, bool hasContent);
        // the subject the step was selected on (the first Subject argument of beta)
        Subject Self() const;
    };

    struct CORE_EXPORT ActionExecutorInterface {
        virtual ActionStatus Execute(const GroundActionView& action, const ActionInput* input, DisclosureSink& out) = 0;
        virtual ~ActionExecutorInterface()                                                                          = default;
    };

    // RAII observation scope: everything disclosed until it is destroyed is one transition (closure runs once at the end)
    class CORE_EXPORT ObservationScope
    {
        DisclosureSession* session{ nullptr };

      public:
        ObservationScope() = default;
        explicit ObservationScope(DisclosureSession* session);
        ObservationScope(const ObservationScope&)            = delete;
        ObservationScope& operator=(const ObservationScope&) = delete;
        ObservationScope(ObservationScope&& other) noexcept;
        ObservationScope& operator=(ObservationScope&& other) noexcept;
        ~ObservationScope();
        inline bool IsActive() const
        {
            return session != nullptr;
        }
    };

    struct CORE_EXPORT EngineInterface {
        virtual PredicateId Predicate(std::string_view name) const = 0;
        virtual ActionId Action(std::string_view name) const       = 0;
        // one executor per (action symbol, owner subject); a ground action is executed by the executor whose owner is its
        // first Subject argument, or, for a subject without content of its own (CreateSubject(.., false), e.g. a
        // connection), the closest ancestor (via ExtractedFrom) that has one; else by a global executor (owner Subject{}).
        // Executors are dropped when the window of their owner subject closes.
        virtual bool RegisterActionExecutor(ActionId a, Subject owner, Reference<ActionExecutorInterface> executor) = 0;
        virtual void UnregisterActionExecutor(Reference<ActionExecutorInterface> executor)                          = 0;
        // an observation of subject s (inside the current scope, or a one-call observation when no scope is open); the
        // second form attaches a base certainty in [0, 1] (the first form discloses at certainty 1)
        virtual bool Disclose(Subject s, PredicateId p, std::initializer_list<ArgValue> args, std::string_view explanation = {})                   = 0;
        virtual bool Disclose(Subject s, PredicateId p, std::initializer_list<ArgValue> args, double certainty, std::string_view explanation = {}) = 0;
        virtual ObservationScope BeginObservation(Subject s, std::string_view label)                                                               = 0;
        virtual void ShowWindow()                                                                                                                  = 0;
        virtual ~EngineInterface()                                                                                                                 = default;

        static inline bool IsValid(PredicateId id)
        {
            return id != INVALID_PREDICATE_ID;
        }
        // convenience: resolve many names at once and report the missing ones
        struct Lookup {
            std::vector<std::string> missing;
        };
        bool LookupPredicates(std::span<const std::string_view> names, std::span<PredicateId> out, Lookup* report = nullptr) const;
        bool LookupActions(std::span<const std::string_view> names, std::span<ActionId> out, Lookup* report = nullptr) const;
        // convenience for the type observations of an initial extraction: discloses p(s) for every unary predicate p
        // named in `names` (e.g. IsPicture, IsBMP); a name HDF.json does not declare is logged and skipped. Returns the
        // number of assertions disclosed.
        uint32 DiscloseUnary(Subject s, std::span<const std::string_view> names, std::string_view explanation = {});
    };

    // static vocabulary declared by a module (see RegisterPlugin); checked against HDF.json by "GView hdf validate"
    struct CORE_EXPORT VocabularyBuilderInterface {
        struct Argument {
            std::string_view name;
            std::string_view sort;
        };
        // false (and an error is recorded) on a duplicate name within the module, an unknown sort or arity > MAX_ARITY
        virtual bool Predicate(std::string_view name, std::initializer_list<Argument> arity, std::string_view denotation)                       = 0;
        virtual bool Action(std::string_view name, std::initializer_list<Argument> arity, std::string_view denotation, bool repeatable = false) = 0;
        // optional domain sort (kind is one of Subject|String|Int|Real|Bool); the first declaration wins, conflicting kinds are an error
        virtual bool Sort(std::string_view name, std::string_view kind) = 0;
        virtual ~VocabularyBuilderInterface()                           = default;
    };
} // namespace HDF

// Static metadata of a plugin, filled by its optional `RegisterPlugin(Reference<GView::PluginRegistry>)` export
// (mandatory for in-tree plugins). Sections are obtained on demand; new sections are appended here (ABI: append-only).
struct CORE_EXPORT PluginRegistry {
    virtual HDF::VocabularyBuilderInterface& HDFVocabulary() = 0;
    virtual ~PluginRegistry()                                = default;
};

namespace View
{
    typedef uint8 MethodID;

    constexpr int32 VIEW_COMMAND_ACTIVATE_COMPARE{ 0xBF10 };
    constexpr int32 VIEW_COMMAND_DEACTIVATE_COMPARE{ 0xBF11 };
    constexpr int32 VIEW_COMMAND_ACTIVATE_SYNC{ 0xBF12 };
    constexpr int32 VIEW_COMMAND_DEACTIVATE_SYNC{ 0xBF13 };
    constexpr int32 VIEW_COMMAND_ACTIVATE_CODE_EXECUTION{ 0xBF14 };
    constexpr int32 VIEW_COMMAND_DEACTIVATE_CODE_EXECUTION{ 0xBF15 };
    constexpr int32 VIEW_COMMAND_ACTIVATE_OBJECT_HIGHLIGHTING{ 0xBF16 };
    constexpr int32 VIEW_COMMAND_DEACTIVATE_OBJECT_HIGHLIGHTING{ 0xBF17 };

    struct ViewData {
        uint64 viewStartOffset{ GView::Utils::INVALID_OFFSET };
        uint64 viewSize{ GView::Utils::INVALID_OFFSET };
        uint64 cursorStartOffset{ GView::Utils::INVALID_OFFSET };
        unsigned char byte{ 0 };
    };

    struct CORE_EXPORT BufferColorInterface {
        virtual bool GetColorForByteAt(uint64 offset, const ViewData& vd, ColorPair& cp) = 0;
    };

    struct CORE_EXPORT OnStartViewMoveInterface {
        virtual bool GenerateActionOnMove(Reference<Control> sender, int64 deltaStartView, const ViewData& vd) = 0;
    };

    struct CORE_EXPORT ViewControl : public AppCUI::Controls::UserControl, public AppCUI::Utils::PropertiesInterface {
      protected:
        const AppCUI::Application::Config& Cfg;
        String name;

      public:
        virtual bool GoTo(uint64 offset)                = 0;
        virtual bool Select(uint64 offset, uint64 size) = 0;
        virtual bool ShowGoToDialog()                   = 0;
        virtual bool ShowFindDialog()                   = 0;
        virtual bool ShowCopyDialog()                   = 0;
        virtual bool UpdateKeys(KeyboardControlsInterface*)
        {
            return true;
        }

        inline std::string_view GetName() const
        {
            return name.ToStringView();
        }

        bool SetName(const std::string_view& name)
        {
            return this->name.Set(name);
        }

        virtual void PaintCursorInformation(AppCUI::Graphics::Renderer& renderer, uint32 width, uint32 height) = 0;

        int WriteCursorInfo(AppCUI::Graphics::Renderer& renderer, int x, int y, int width, std::string_view key, std::string_view value);
        int WriteCursorInfo(AppCUI::Graphics::Renderer& renderer, int x, int y, int width, std::string_view key, std::u16string_view value);
        void WriteCusorInfoLine(AppCUI::Graphics::Renderer& renderer, int x, int y, std::string_view key, const ConstString& value);

        virtual bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 charCode) override;

        virtual bool SetBufferColorProcessorCallback(Reference<BufferColorInterface>);
        virtual bool SetOnStartViewMoveCallback(Reference<OnStartViewMoveInterface>);
        virtual bool GetViewData(ViewData&, uint64);
        virtual bool AdvanceStartView(int64);
        virtual bool SetObjectsHighlightingZonesList(GView::Utils::ZonesList& zones);
        virtual GView::Utils::ZonesList& GetObjectsHighlightingZonesList();

        ViewControl(const std::string_view& name, UserControlFlags flags = UserControlFlags::None)
            : UserControl("d:c", flags), Cfg(*AppCUI::Application::GetAppConfig()), name(name)
        {
        }
    };

    namespace BufferViewer
    {
        struct BufferColor {
            uint64 start;
            uint64 end;
            ColorPair color;
            constexpr inline void Reset()
            {
                start = end = GView::Utils::INVALID_OFFSET;
            }
            constexpr inline bool IsValue() const
            {
                return start != GView::Utils::INVALID_OFFSET;
            }
            constexpr inline bool Empty() const
            {
                return start == GView::Utils::INVALID_OFFSET;
            }
        };

        struct CORE_EXPORT PositionToColorInterface {
            virtual bool GetColorForBuffer(uint64 offset, BufferView buf, BufferColor& result) = 0;
        };

        struct CORE_EXPORT OffsetTranslateInterface {
            virtual uint64_t TranslateToFileOffset(uint64 value, uint32 fromTranslationIndex) = 0;
            virtual uint64_t TranslateFromFileOffset(uint64 value, uint32 toTranslationIndex) = 0;
        };

        struct CORE_EXPORT Settings {
            void* data;

            Settings();
            ~Settings();
            void AddZone(uint64 start, uint64 size, ColorPair col, std::string_view name);
            void SetZonesListForObjectHighlighting(const GView::Utils::ZonesList& zones);
            void AddBookmark(uint8 bookmarkID, uint64 fileOffset);
            void SetOffsetTranslationList(std::initializer_list<std::string_view> list, Reference<OffsetTranslateInterface> cbk);
            void SetPositionToColorCallback(Reference<PositionToColorInterface> cbk);
            void SetEntryPointOffset(uint64 offset);
            bool SetName(std::string_view name);

            // dissasm related settings
            void SetArchitecture(GView::Dissasembly::Architecture architecture);
            void SetDesign(GView::Dissasembly::Design design);
            void SetEndianess(GView::Dissasembly::Endianess endianess);
        };
    }; // namespace BufferViewer

    namespace ImageViewer
    {
        struct CORE_EXPORT LoadImageInterface {
            virtual bool LoadImageToObject(Image& img, uint32 index) = 0;
        };
        struct CORE_EXPORT Settings {
            void* data;

            Settings();
            void SetLoadImageCallback(Reference<LoadImageInterface> cbk);
            void AddImage(uint64 offset, uint64 size);
            bool SetName(std::string_view name);
        };
    }; // namespace ImageViewer

    namespace ContainerViewer
    {
        struct CORE_EXPORT EnumerateInterface {
            virtual bool BeginIteration(std::u16string_view path, AppCUI::Controls::TreeViewItem parent) = 0;
            virtual bool PopulateItem(AppCUI::Controls::TreeViewItem item)                               = 0;
        };
        struct CORE_EXPORT OpenItemInterface {
            virtual void OnOpenItem(std::u16string_view path, AppCUI::Controls::TreeViewItem item) = 0;
        };
        // what a plugin says about one item (filled by ItemDetailsInterface::OnItemDetails, owned by the viewer)
        struct CORE_EXPORT ItemDetails {
            static constexpr uint32 MAX_FIELDS             = 64;      // more fields are refused
            static constexpr uint32 MAX_TEXT_LENGTH        = 1024;    // longer names and values are cut
            static constexpr uint32 MAX_COMPRESSED_PREVIEW = 0x10000; // SetDeflatedPreview reads at most this many bytes

            void* data;

            ItemDetails();
            ~ItemDetails();
            ItemDetails(const ItemDetails&)            = delete; // owns 'data'
            ItemDetails& operator=(const ItemDetails&) = delete;

            bool AddField(string_view name, const ConstString& value, ListViewItem::Type itemType = ListViewItem::Type::Normal);
            // the first bytes of the content (copied, cut at the maxPreviewSize received by OnItemDetails)
            bool SetPreview(const AppCUI::Utils::BufferView& content);
            // the same, from the first bytes of a raw deflate stream (no zlib / gzip header); false if nothing can be decompressed
            bool SetDeflatedPreview(const AppCUI::Utils::BufferView& compressed);
        };
        struct CORE_EXPORT ItemDetailsInterface {
            // Called for the item that became current (never for the root of the tree). Must be fast and silent: no dialogs, no
            // password prompts. Without SetPreview / SetDeflatedPreview there is no preview; if it returns false nothing is shown.
            virtual bool OnItemDetails(std::u16string_view path, AppCUI::Controls::TreeViewItem item, uint32 maxPreviewSize, ItemDetails& details) = 0;
        };
        struct CORE_EXPORT Settings {
            void* data;

            Settings();
            bool SetIcon(string_view imageStringFormat16x16);
            bool SetPathSeparator(char16 separator);
            bool AddProperty(string_view name, const ConstString& value, ListViewItem::Type itemType = ListViewItem::Type::Normal);
            void SetColumns(std::initializer_list<ConstString> columns);
            void SetEnumerateCallback(Reference<EnumerateInterface> callback);
            void SetOpenItemCallback(Reference<OpenItemInterface> callback);
            void SetItemDetailsCallback(Reference<ItemDetailsInterface> callback);
            bool SetName(std::string_view name);
        };
    }; // namespace ContainerViewer

    namespace TextViewer
    {
        enum class WrapMethod : uint8 {
            None       = 0,
            LeftMargin = 1,
            Padding    = 2,
            Bullets    = 3,
        };
        struct CORE_EXPORT Settings {
            void* data;

            Settings();
            void SetWrapMethod(WrapMethod method);
            void SetTabSize(uint32 tabSize);
            void ShowTabCharacter(bool show);
            void HightlightCurrentLine(bool highlight);
            bool SetName(std::string_view name);
        };
    }; // namespace TextViewer

    namespace LexicalViewer
    {
        enum class SpaceType : uint8 {
            All          = 0,
            NewLine      = 1,
            Space        = 2,
            Tabs         = 3,
            SpaceAndTabs = 4,
        };
        enum class StringFormat : uint32 {
            SingleQuotes                = 0x00000001, // '...'
            DoubleQuotes                = 0x00000002, // "..."
            Apostrophe                  = 0x00000004, // `...`
            TripleQuotes                = 0x00000008, // '''...''' or """...""" or ```...``` (pending on the SingleQuotes..Apostrophe flag)
            AllowEscapeSequences        = 0x00000010, // "...\n..."
            MultiLine                   = 0x00000020, // string accross mulitple lines
            LineContinuityWithBackslash = 0x00000040, // "   \<newline>   "
            All                         = 0xFFFFFFFF, // all possible forms of strings
        };
        enum class NumberFormat : uint32 {
            DecimalOnly           = 0,
            HexFormat0x           = 0x00000001,
            BinFormat0b           = 0x00000002,
            OctFormatOo           = 0x00000004,
            FloatingPoint         = 0x00000008,
            AllowSignBeforeNumber = 0x00000010,
            AllowUnderline        = 0x00000020,
            AllowSingleQuote      = 0x00000040,
            ExponentFormat        = 0x00000080,
            All                   = 0xFFFFFFFF, // all possible forms of numbers
        };
        class CORE_EXPORT TextParser
        {
            const char16* text;
            uint32 size;

          public:
            TextParser(const char16* text, uint32 size);
            TextParser(u16string_view text);

            inline uint32 Len() const
            {
                return size;
            }
            inline char16 operator[](uint32 index) const
            {
                if (index < size)
                    return text[index];
                return 0;
            }
            inline u16string_view GetSubString(uint32 start, uint32 end) const
            {
                if ((start < end) && (end <= size))
                    return u16string_view{ text + start, (size_t) (end - start) };
                return u16string_view();
            }
            uint32 ParseUntilEndOfLine(uint32 index) const;
            uint32 ParseUntilStartOfNextLine(uint32 index) const;
            uint32 Parse(uint32 index, bool (*validate)(char16 character)) const;
            uint32 ParseBackwards(uint32 index, bool (*validate)(char16 character)) const;
            uint32 ParseSameGroupID(uint32 index, uint32 (*charToID)(char16 character)) const;
            uint32 ParseSpace(uint32 index, SpaceType type = SpaceType::SpaceAndTabs) const;
            uint32 ParseString(uint32 index, StringFormat format = StringFormat::All) const;
            uint32 ParseNumber(uint32 index, NumberFormat format = NumberFormat::All) const;
            uint32 ParseUntilText(uint32 index, string_view textToFind, bool ignoreCase) const;
            uint32 ParseUntilNextCharacterAfterText(uint32 index, string_view textToFind, bool ignoreCase) const;
            uint64 ComputeHash64(uint32 start, uint32 end, bool ignoreCase) const;
            uint32 ComputeHash32(uint32 start, uint32 end, bool ignoreCase) const;
            static uint32 ComputeHash32(u16string_view txt, bool ignoreCase);
            static uint64 ComputeHash64(u16string_view txt, bool ignoreCase);
            static bool ExtractContentFromString(u16string_view string, AppCUI::Utils::UnicodeStringBuilder& result, StringFormat format);
        };
        class CORE_EXPORT TextEditor
        {
          protected:
            bool Grow(size_t size);

          protected:
            char16* text;
            uint32 size;
            uint32 allocated;

            TextEditor();

          public:
            bool Insert(uint32 offset, std::string_view text);
            bool Insert(uint32 offset, std::u16string_view text);
            bool InsertChar(uint32 offset, char16 ch);
            std::optional<uint32> Find(uint32 startOffset, std::string_view textToSearch, bool ignoreCase = false);
            bool Replace(uint32 offset, uint32 size, std::string_view text);
            bool Replace(uint32 offset, uint32 size, std::u16string_view text);
            bool ReplaceAll(std::string_view textToSearch, std::string_view textToReplaceWith, bool ignoreCase = false);
            bool DeleteChar(uint32 offset);
            bool Delete(uint32 offset, uint32 charactersCount);
            bool Add(std::string_view text);
            bool Add(std::u16string_view text);
            bool Set(std::string_view text);
            bool Set(std::u16string_view text);
            bool Resize(uint32 charactersCount, char16 fillChar = ' ');
            void Clear();
            bool Reserve(uint32 charactersCount);

            char16& operator[](uint32 index);

            inline uint32 Len() const
            {
                return size;
            }
            inline operator u16string_view() const
            {
                return { text, (size_t) size };
            }
        };
        enum class TokenDataType : uint8 { None, String, Number, MetaInformation, Boolean };
        enum class TokenAlignament : uint32 {
            None            = 0,
            AddSpaceBefore  = 0x00000001,            // adds a space on left (except when current token is already at left-most position)
            AddSpaceAfter   = 0x00000002,            // adds a space on right of the current token
            NewLineAfter    = 0x00000004,            // adds a new line after the current token
            NewLineBefore   = 0x00000008,            // makes sure that there is a new (empty) line before previous token and current one
            StartsOnNewLine = 0x00000010,            // makes sure that current token starts on new line. If already on new line, nothing happens.
                                                     // otherwise adds a new line.
            AfterPreviousToken = 0x00000020,         // make sure that there any space or new line (within the block) between current token
                                                     // and previous token is removed. Both tokens are at on the same line.
            IncrementIndentBeforePaint = 0x00000040, // increments the indent of the current line (before painting the token)
            DecrementIndentBeforePaint = 0x00000080, // decrement the indent of the current line (before painting the token)
            ClearIndentBeforePaint     = 0x00000100, // resets current indent to 0 (before painting the token)
            IncrementIndentAfterPaint  = 0x00000200, // increments the indent of the current line (after painting the token)
            DecrementIndentAfterPaint  = 0x00000400, // decrement the indent of the current line (after painting the token)
            ClearIndentAfterPaint      = 0x00000800, // resets current indent to 0 (after painting the token)

            SameColumn     = 0x00001000, // make sure that first token with this flag from each line from a block has the same X-offste
            WrapToNextLine = 0x00002000, // if the "X" coordonate of a token is after a specific with, move to the next
                                         // line and reset the "X" coordonate acording to the block rules.

        };
        enum class TokenColor : uint8 {
            Comment,
            Number,
            String,
            Operator,
            Keyword,
            Keyword2,
            Constant,
            Word,
            Preprocesor,
            Datatype,
            Error,
        };
        enum class TokenFlags : uint8 {
            None                    = 0,
            DisableSimilaritySearch = 0x01,
            Sizeable                = 0x02,
        };
        enum class BlockAlignament : uint8 {
            ParentBlock,
            ParentBlockWithIndent,
            CurrentToken,
            CurrentTokenWithIndent,
        };
        enum class BlockFlags : uint16 {
            None           = 0,
            EndMarker      = 0x0001,
            ManualCollapse = 0x0002,
        };
        class CORE_EXPORT Token;
        class CORE_EXPORT Block
        {
            void* data;
            uint32 index;

          public:
            Block(void* _data, uint32 _idx) : data(_data), index(_idx)
            {
            }
            Block() : data(nullptr), index(INVALID_INDEX)
            {
            }
            inline bool IsValid() const
            {
                return data != nullptr;
            }
            inline uint32 GetIndex() const
            {
                return index;
            }
            Token GetStartToken() const;
            Token GetEndToken() const;

            bool SetFoldMessage(std::string_view message);

            constexpr static uint32 INVALID_INDEX = 0xFFFFFFFF;
        };
        class CORE_EXPORT Token
        {
            void* data;
            uint32 index;

          public:
            Token(void* _data, uint32 _idx) : data(_data), index(_idx)
            {
            }
            Token() : data(nullptr), index(INVALID_INDEX)
            {
            }
            inline bool IsValid() const
            {
                return data != nullptr;
            }
            inline uint32 GetIndex() const
            {
                return index;
            }

            uint32 GetTypeID(uint32 errorValue) const;
            TokenAlignament GetAlignament() const;
            TokenDataType GetDataType() const;
            bool SetAlignament(TokenAlignament align);
            bool UpdateAlignament(TokenAlignament flagsToAdd, TokenAlignament flagsToRemove = TokenAlignament::None);
            bool SetTokenColor(TokenColor col);
            bool SetBlock(Block block);
            bool SetBlock(uint32 blockIndex);
            bool SetTypeID(uint32 typeID);
            bool DisableSimilartyHighlight();
            bool SetText(const ConstString& text);
            bool SetError(const ConstString& error);
            bool Delete();

            std::optional<uint32> GetTokenStartOffset() const;
            std::optional<uint32> GetTokenEndOffset() const;

            Token Next() const;
            Token Precedent() const;

            Token& operator++();
            Token& operator--();
            Token operator+(uint32 offset) const;
            Token operator-(uint32 offset) const;

            u16string_view GetText() const;
            Block GetBlock() const;

            constexpr static uint32 INVALID_INDEX = 0xFFFFFFFF;
        };
        class CORE_EXPORT TokensList
        {
          protected:
            void* data;
            uint32 lastTokenID;

            TokensList() : data(nullptr), lastTokenID(0xFFFFFFFF)
            {
            }

          public:
            void ResetLastTokenID(uint32 value)
            {
                lastTokenID = value;
            }
            Token operator[](uint32 index) const;
            Token GetLastToken() const;
            uint32 GetLastTokenID() const
            {
                return lastTokenID;
            }
            uint32 Len() const;
            Token Add(uint32 typeID, uint32 start, uint32 end, TokenColor color);
            Token Add(uint32 typeID, uint32 start, uint32 end, TokenColor color, TokenDataType dataType);
            Token Add(uint32 typeID, uint32 start, uint32 end, TokenColor color, TokenAlignament align);
            Token Add(uint32 typeID, uint32 start, uint32 end, TokenColor color, TokenDataType dataType, TokenAlignament align);
            Token Add(uint32 typeID, uint32 start, uint32 end, TokenColor color, TokenDataType dataType, TokenAlignament align, TokenFlags flags);
            // Token AddErrorToken(uint32 start, uint32 end, ConstString error);

            Utils::ListIterator<TokensList, Token> begin() const
            {
                return { *this, 0 };
            }
            Utils::ListIterator<TokensList, Token> end() const
            {
                return { *this, Len() };
            }
        };
        class CORE_EXPORT BlocksList
        {
          protected:
            void* data;

            BlocksList() : data(nullptr)
            {
            }

          public:
            uint32 Len() const;
            Block operator[](uint32 index) const;
            Block Add(uint32 start, uint32 end, BlockAlignament align, BlockFlags flags = BlockFlags::None);
            Block Add(Token start, Token end, BlockAlignament align, BlockFlags flags = BlockFlags::None);

            Utils::ListIterator<BlocksList, Block> begin() const
            {
                return { *this, 0 };
            }
            Utils::ListIterator<BlocksList, Block> end() const
            {
                return { *this, Len() };
            }
        };
        struct SyntaxManager {
            const TextParser& text;
            TokensList& tokens;
            BlocksList& blocks;
            SyntaxManager(const TextParser& _text, TokensList& _tokens, BlocksList& _blocks) : text(_text), tokens(_tokens), blocks(_blocks)
            {
            }
        };
        class CORE_EXPORT TokenIndexStack
        {
            constexpr static uint32 LOCAL_SIZE = 8;
            uint32 count, allocated;
            uint32* stack;
            uint32 local[LOCAL_SIZE];

          public:
            TokenIndexStack();
            ~TokenIndexStack();
            bool Push(uint32 index);
            uint32 Pop(uint32 errorValue = Token::INVALID_INDEX);
            inline bool Empty() const
            {
                return count == 0;
            }
        };
        struct CORE_EXPORT ParseInterface {
            virtual void GetTokenIDStringRepresentation(uint32 id, AppCUI::Utils::String& str)                         = 0;
            virtual void PreprocessText(TextEditor& editor)                                                            = 0;
            virtual void AnalyzeText(SyntaxManager& syntax)                                                            = 0;
            virtual bool StringToContent(std::u16string_view stringValue, AppCUI::Utils::UnicodeStringBuilder& result) = 0;
            virtual bool ContentToString(std::u16string_view content, AppCUI::Utils::UnicodeStringBuilder& result)     = 0;
        };
        struct PluginData {
            TextEditor& editor;
            TokensList& tokens;
            BlocksList& blocks;
            uint32 currentTokenIndex;
            uint32 startIndex;
            uint32 endIndex;
            PluginData(TextEditor& _editor, TokensList& _tokens, BlocksList& _blocks)
                : editor(_editor), tokens(_tokens), blocks(_blocks), currentTokenIndex(0), startIndex(0), endIndex(0)
            {
            }
        };
        enum class PluginAfterActionRequest {
            None,
            Refresh,
            Rescan,
        };
        struct CORE_EXPORT Plugin {
            virtual std::string_view GetName()                                                   = 0;
            virtual std::string_view GetDescription()                                            = 0;
            virtual bool CanBeAppliedOn(const PluginData& data)                                  = 0;
            virtual PluginAfterActionRequest Execute(PluginData& data, Reference<Window> parent) = 0;
        };
        struct CORE_EXPORT Settings {
            void* data;

            Settings();
            void SetParser(Reference<ParseInterface> parser);
            void AddPlugin(Reference<Plugin> plugin);
            void SetCaseSensitivity(bool ignoreCase);
            void SetMaxWidth(uint32 width);
            void SetMaxTokenSize(Size sz);
            bool SetName(std::string_view name);
        };
    }; // namespace LexicalViewer

    namespace GridViewer
    {
        struct CORE_EXPORT Settings {
            void* data;

            Settings();

            void SetSeparator(char separator[2]);
            bool SetName(std::string_view name);
        };
    }; // namespace GridViewer

    namespace DissasmViewer // StructureViewer
    {
        using TypeID = uint32;

        // ARM / Thumb: 32 bit ARM code, the mode of the zone start (AddArmCodeMode changes it at other places: ARM and Thumb code mix)
        enum class DisassemblyLanguage : uint32 { Default, x86, x64, JavaByteCode, ARM64, ARM, Thumb, Count };
        enum class ArmCodeMode : uint8 { Arm, Thumb, Data }; // Data: a literal pool / a table inside the code (ELF $d)

        enum class VariableType : uint32 { UInt8, UInt16, UInt32, UInt64, Int8, Int16, Int32, Int64, AsciiZ, Utf16Z, Utf32Z };

        // how the fields of a structure are aligned (AddType): the value is the largest alignment of a field. Packed: every field starts right
        // after the previous one; PackN: #pragma pack(N); Natural: every field is aligned to its own size, as C does without a pragma. The
        // other values are not valid
        enum class StructureAlignment : uint32 { Packed = 1, Pack2 = 2, Pack4 = 4, Pack8 = 8, Pack16 = 16, Natural = 0xFFFFFFFF };

        enum class MemoryMappingType { FunctionMapping, TextMapping };
        // a field of a structure of the data (AddDataField): a value, a pointer (a VA), an RVA (the image base plus the value), a 32 bit
        // offset from the field itself (the relative method lists of Objective-C), a C string
        enum class DataFieldType : uint8 { Value, Pointer, RVA, Relative, String };
        enum class FunctionEntryType : uint8 { Export, ExceptionData, TlsCallback, Symbol }; // Symbol: a symbol table (an export name wins)
        // a __try scope of x64 structured exception handling (the scope table of __C_specific_handler), file offsets: the guarded code
        // [begin, end), the filter or the __finally funclet (handler; 0: the constant filter EXCEPTION_EXECUTE_HANDLER), the __except block
        // (target; 0: a __finally)
        struct ExceptionScope {
            uint64 begin;
            uint64 end;
            uint64 handler;
            uint64 target;
        };
        // a funclet of the C++ exception handling of x64 (the FuncInfo of __CxxFrameHandler3 / 4), file offsets: a catch block (the type
        // it catches: "std::bad_alloc &", "..."; the code its try guards, one range or several) or an unwind funclet (the destructors of
        // the objects of a state: no type, no range)
        struct ExceptionFunclet {
            uint64 fileOffset;
            bool isCatch;
            std::string catchType;
            std::vector<std::pair<uint64, uint64>> tryRanges; // [begin, end)
        };
        // an object the C++ exception handling destroys when it unwinds the function (x64 FH4: the unwind map entries with a destructor):
        // its offset from the establisher frame, its destructor (file offset; 0: not in the file), the slot a pointer to it (the
        // destructor gets the value of the slot) or the object (its address)
        struct ExceptionObject {
            int32 frameOffset;
            uint64 destructor;
            bool isPointer;
        };
        // a call site of the exception handling of GCC / clang (ELF: the call-site table of the LSDA of an FDE, .gcc_except_table), file
        // offsets: the code [begin, end) whose exceptions go to the landing pad `pad`, a place inside the function; a cleanup (the
        // destructors, the cleanup attributes of C, then _Unwind_Resume) and / or the types its catches take, in the order they are tried
        // ("std::runtime_error", "..." for a catch-all; empty: a type not known)
        struct LandingPad {
            uint64 begin;
            uint64 end;
            uint64 pad;
            bool isCleanup;
            std::vector<std::string> catchTypes;
        };

        constexpr TypeID TypeIDError = static_cast<TypeID>(-1);
        // the entry point of a code zone that has none (an executable section that is not the one of the entry point)
        constexpr uint64 NO_ENTRY_POINT = static_cast<uint64>(-1);

        struct CORE_EXPORT Settings {
            void* data;

            bool SetName(std::string_view name);

            /**
             * \brief Sets the default disassembly language that will be used when an assembly zone will be used with the default option.
             * \param lang The DissasemblyLanguage to use when the Default option will be met.
             */
            void SetDefaultDisassemblyLanguage(DisassemblyLanguage lang);
            void AddDisassemblyZone(uint64 zoneStart, uint64 zoneSize, uint64 zoneDissasmStartPoint, DisassemblyLanguage lang = DisassemblyLanguage::Default);
            // a code zone with a name shown in its title (a section: .text, PAGE, UPX1); zoneDissasmStartPoint: the entry point when it is
            // inside the zone, NO_ENTRY_POINT otherwise
            void AddDisassemblyZone(uint64 zoneStart, uint64 zoneSize, uint64 zoneDissasmStartPoint, DisassemblyLanguage lang, std::string_view name);
            // a data zone (a section of initialized data: .rdata, .data): its bytes are shown as strings, pointers (the size of the pointers
            // of `lang`, the language of the code) and rows of bytes, with labels where the code refers to them
            void AddDataZone(uint64 zoneStart, uint64 zoneSize, DisassemblyLanguage lang, std::string_view name);

            void AddMemoryMapping(uint64 address, std::string_view name, MemoryMappingType mappingType);
            /**
             * \brief Adds a known start of a function (an export, an exception data entry, a TLS callback): the deep scan labels it.
             * \param fileOffset The file offset of the first instruction of the function.
             * \param name The name of the label; empty: an automatic name (sub_..., TlsCallback_N).
             * \param type Where the function was found. An export keeps its name over the other names found at the same offset.
             * \param size The size of the function in bytes when it is known (exception data); 0: unknown.
             */
            void AddFunctionEntry(uint64 fileOffset, std::string_view name, FunctionEntryType type, uint64 size = 0);
            /**
             * \brief x64 structured exception handling: the __try scopes of the function at `functionFileOffset` (the scope table of
             * __C_specific_handler in its unwind data) and its frame from the unwind data (the size of the prologue, the frame register and
             * its scaled offset: the establisher frame its filters / __finally funclets receive in rdx). The viewer marks the scopes and
             * names the funclets after the function (sub_X$fin$0, sub_X$filt$0); their accesses to the frame of the function use its
             * variables.
             */
            void AddExceptionScopes(uint64 functionFileOffset, uint8 prologSize, uint8 frameRegister, uint8 frameOffset, const std::vector<ExceptionScope>& scopes);
            /**
             * \brief The C++ exception handling of x64 (the FuncInfo of __CxxFrameHandler3 / __CxxFrameHandler4): the catch blocks and the
             * unwind funclets of the function at `functionFileOffset`, its frame from the unwind data (as AddExceptionScopes). The viewer
             * marks the try ranges and the catch blocks (catch(std::bad_alloc &)), names the funclets after the function (sub_X$catch$0,
             * sub_X$dtor$0); their accesses to the frame of the function use its variables.
             */
            void AddExceptionFunclets(uint64 functionFileOffset, uint8 prologSize, uint8 frameRegister, uint8 frameOffset, const std::vector<ExceptionFunclet>& funclets);
            /**
             * \brief The objects the C++ exception handling destroys when it unwinds the function at `functionFileOffset` (FH4: the
             * destructor and the frame offset of each), its frame from the unwind data (as AddExceptionScopes). The viewer makes their
             * slots variables: destroyed by the destructor, typed after it when it tells the type (PropVariantClear: PROPVARIANT, a C++
             * destructor X::~X: X).
             */
            void AddExceptionObjects(uint64 functionFileOffset, uint8 prologSize, uint8 frameRegister, uint8 frameOffset, const std::vector<ExceptionObject>& objects);
            /**
             * \brief A chunk of the function at `functionFileOffset` (its cold code elsewhere: x64 chained unwind data): `size` bytes at
             * `chunkFileOffset`. The chunk runs on the frame of the function after its prologue (`functionPrologSize` bytes): its stack
             * slots are the variables of the function.
             */
            void AddFunctionChunk(uint64 chunkFileOffset, uint64 size, uint64 functionFileOffset, uint8 functionPrologSize);
            /**
             * \brief A place inside a function where its code goes on, never the start of a function: the targets of the EH continuation
             * table of the load config (an __except block, the code after a local unwind: _local_unwind receives its address) and of the
             * longjmp target table. The code that takes its address is its function.
             */
            void AddCodeLocation(uint64 fileOffset);
            /**
             * \brief The exception handling of GCC / clang (ELF: .eh_frame, .gcc_except_table): the call sites with a landing pad. The
             * viewer labels the landing pads (places inside their function, never function starts: AddCodeLocation) and marks, as IDA,
             * the code of each call site (try {, } // starts at) and its landing pad (cleanup() / catch(type), owned by the call site).
             */
            void AddLandingPads(const std::vector<LandingPad>& pads);
            /**
             * \brief The code of one function or of one fragment of it (ELF: an FDE of .eh_frame): `size` bytes at `fileOffset`. The
             * viewer starts no function strictly inside it by the prologue rules (a stripped file: the frame GCC sets up after the early
             * exits); it starts none at it either (a fragment is a chunk of its function).
             */
            void AddCodeRange(uint64 fileOffset, uint64 size);
            /**
             * \brief The name of an import by ordinal (Ordinal:357 of certcli.dll): the name the DLL exports that ordinal under, from its
             * export table. The DLL is the one in the folder of the file (`filePath`), else the one of the system (Windows: SysWOW64 for a
             * 32 bit image on a 64 bit Windows, System32): the names of another version of the DLL may differ. Empty when the DLL is not
             * found or does not name the ordinal. The export tables read are kept by the settings.
             */
            std::string GetImportOrdinalName(std::string_view dllName, uint32 ordinal, std::u16string_view filePath, bool is32BitImage);
            /**
             * rief Adds a file offset where an instruction starts (the start of a code section): the disassembly never decodes an
             * instruction across it (the padding between two sections does not hide the code that follows). The function entries are
             * boundaries as well.
             */
            void AddInstructionBoundary(uint64 fileOffset);
            // the ARM64EC code of an ARM64X image (the code map of its CHPE metadata): its calls pass the variadic arguments after the fourth
            // through x4 (their address) and x5 (their size), not in x4 .. x7
            void AddArm64ECCode(uint64 fileOffset, uint64 size);
            // 32 bit x86 position independent code (an ELF shared object / PIE): the address of the global offset table, the value of ebx
            // in the PLT stubs (jmp dword ptr [ebx + 0xc])
            void SetGlobalOffsetTable(uint64 address);
            /**
             * \brief The value (a VA) of a pointer that the loader writes at a file offset: the relocations of a position independent
             * image (ELF R_X86_64_RELATIVE / R_AARCH64_RELATIVE, a 64 bit pointer to a symbol of the file) whose bytes in the file are 0 or
             * the addend. The pointer tables (.data.rel.ro, .init_array, the vtables) are read with these values.
             */
            void AddRelocatedPointer(uint64 fileOffset, uint64 value);
            /**
             * \brief Mach-O: the payload of LC_DYLD_CHAINED_FIXUPS (from its dyld_chained_fixups_header) and the VA of the mach header.
             * The viewer follows the chains in the segments: a rebase becomes a relocated pointer, a bind an import slot named after its
             * symbol (the pointers of __const, __objc_*, __got that dyld writes).
             */
            void AddChainedFixups(BufferView data, uint64 imageBase);
            /**
             * \brief Mach-O LC_DYLD_INFO(_ONLY): the bind (or weak bind) opcodes and the VA of every segment, in the order of the load
             * commands (the opcodes refer to them by index). The viewer names every bound pointer after its symbol: the ones outside
             * __got / __la_symbol_ptr (the superclass of an Objective-C class, __objc_empty_cache, a pointer to an imported function or
             * variable in __data) have no indirect symbol. `imageBase`: the VA of the mach header.
             */
            void AddDyldBindInfo(BufferView opcodes, const std::vector<uint64>& segmentAddresses, uint8 pointerSize, uint64 imageBase);
            /**
             * \brief A pointer that the loader binds to a symbol of another module (ELF R_X86_64_64 / R_AARCH64_ABS64 / GLOB_DAT to an
             * undefined symbol), at the RVA `rva`; `name` is its symbol, with the addend (_ZTVN10__cxxabiv117__class_type_infoE+0x10).
             * The line of the pointer shows it even when a structure that starts there names the place (the vptr of a typeinfo).
             */
            void AddBoundSymbol(uint64 rva, std::string_view name);
            /**
             * \brief A data zone without bytes in the file: the uninitialized data of the program at the VA `address` (ELF .bss, Mach-O
             * zero fill sections, the part of a PE section past its raw data). Its lines are the variables the code uses (dd ?), placed
             * after the end of the file.
             */
            void AddUninitializedDataZone(uint64 address, uint64 size, DisassemblyLanguage lang, std::string_view name);
            /**
             * \brief A field of a structure of the data at the VA `address` (the load config directory, ...): its own line in the data zone
             * (`size` bytes: 1, 2, 4, 8, or a row), its name as the comment, a pointer / an RVA / an offset shown as the name of what it
             * points to.
             */
            void AddDataField(uint64 address, uint32 size, DataFieldType type, std::string_view name);
            /**
             * \brief 32 bit ARM: the code from the file offset is decoded in `mode` (until the next mode change); the ELF mapping symbols
             * ($a, $t, $d), the Thumb bit of the function symbols, the ARM .plt of a Thumb file. A later call for the same offset wins.
             */
            void AddArmCodeMode(uint64 fileOffset, ArmCodeMode mode);
            void AddCollapsibleZone(uint64 offset, uint64 size);

            /**
             * Add a new data type with its definition. Default data types: UInt8-64, Int8-64, AsciiZ, Utf16Z, Utf32Z (zero terminated
             * strings, little endian; the fields after a string start after its terminator). A field can be an array: "UInt16 a[4];" or
             * "UInt8 m[2][3];" (2 rows of 3 cells).
             *
             * @param[in] name Name of the new type
             * @param[in] definition Multiple statements in the form DataType variableName followed by semicolon. Example: name="Point",
             * definition="UInt32 x;UInt32 y;"
             * @returns The id of the new data type generated or TypeIDError if there are errors.
             */
            TypeID AddType(std::string_view name, std::string_view definition);
            /**
             * Add a new data type whose fields are aligned as a C compiler does it: a field starts at a multiple of min(its own alignment,
             * `alignment`) counted from the start of the structure (not of the file), the size of the structure is padded to a multiple of its
             * largest field alignment. A string is aligned to its code unit, the fields after it from its real end. The padding is not shown.
             * The version without an alignment is packed. Example: "UInt8 a;UInt32 b;" with StructureAlignment::Natural has b at 4 and 8 bytes.
             *
             * @param[in] name Name of the new type
             * @param[in] definition The same statements as above, checked strictly: the last semicolon can not be missing, the names are made of
             * letters, digits and _. The blanks between the statements are ignored
             * @param[in] alignment Packed, Natural or PackN (a power of two up to 16)
             * @returns The id of the new data type generated or TypeIDError if there are errors (an invalid alignment too).
             */
            TypeID AddType(std::string_view name, std::string_view definition, StructureAlignment alignment);
            void SetOffsetTranslationList(std::initializer_list<std::string_view> list, Reference<BufferViewer::OffsetTranslateInterface> cbk);

            // structure view
            void AddVariable(uint64 offset, std::string_view name, VariableType type);
            void AddArray(uint64 offset, std::string_view name, VariableType type, uint32 count);
            void AddBidimensionalArray(uint64 offset, std::string_view name, VariableType type, uint32 width, uint32 height);

            void AddVariable(uint64 offset, std::string_view name, TypeID type);
            void AddArray(uint64 offset, std::string_view name, TypeID type, uint32 count);
            void AddBidimensionalArray(uint64 offset, std::string_view name, TypeID type, uint32 width, uint32 height);

            /*
             * types: UInt8-64, Int8-64, AsciiZ, Utf16Z, Utf32Z
             * auto point_id = AddType("Point","UInt32 x;UInt32 y;");
             * AddVariable(0x1234, "MyPoint", point_id);
             */

            Settings();
        };
    }; // namespace DissasmViewer

    struct CORE_EXPORT WindowInterface {
        virtual Reference<Object> GetObject()                                   = 0;
        virtual bool AddPanel(Pointer<TabPage> page, bool vertical)             = 0;
        virtual bool CreateViewer(BufferViewer::Settings& settings)             = 0;
        virtual bool CreateViewer(ImageViewer::Settings& settings)              = 0;
        virtual bool CreateViewer(GridViewer::Settings& settings)               = 0;
        virtual bool CreateViewer(DissasmViewer::Settings& settings)            = 0;
        virtual bool CreateViewer(TextViewer::Settings& settings)               = 0;
        virtual bool CreateViewer(ContainerViewer::Settings& settings)          = 0;
        virtual bool CreateViewer(LexicalViewer::Settings& settings)            = 0;
        virtual Reference<ViewControl> GetCurrentView()                         = 0;
        virtual uint32 GetViewsCount()                                          = 0;
        virtual Reference<ViewControl> GetViewByIndex(uint32 index)             = 0;
        virtual bool SetViewByIndex(uint32 index)                               = 0;
        virtual Reference<CommonInterfaces::QueryInterface> GetQueryInterface() = 0;
        // the Hybrid Disclosure Framework engine and the subject of this window (the constant of sort Subject the type plugin
        // discloses about in PopulateWindow)
        virtual Reference<HDF::EngineInterface> GetHDF() = 0;
        virtual HDF::Subject GetSubject() const          = 0;

        template <typename T>
        inline bool CreateViewer(const std::optional<std::string_view> name = {})
        {
            T settings{};
            if (name.has_value()) {
                CHECK(settings.SetName(*name), false, "");
            }
            return CreateViewer(settings);
        }

        virtual Reference<GView::Utils::SelectionZoneInterface> GetSelectionZoneInterfaceFromViewerCreation(View::BufferViewer::Settings& settings) = 0;
    };
}; // namespace View
namespace App
{
    enum class OpenMethod { FirstMatch, BestMatch, Select, ForceType };
    bool CORE_EXPORT Init(bool isTestingEnabled);
    void CORE_EXPORT Run(std::string_view testing_script);
    bool CORE_EXPORT ResetConfiguration();
    // CLI "GView hdf validate|augment ..." (arguments after the sub-command, UTF-8); returns the process exit code.
    // Neither initializes the application: only the plugins' RegisterPlugin exports are called.
    int CORE_EXPORT HDFValidate(const std::vector<std::string>& arguments);
    int CORE_EXPORT HDFAugment(const std::vector<std::string>& arguments);
    struct AnalyzeOptions {
        std::string_view typeName;              // forces the type of the file (empty: the first type that matches)
        std::filesystem::path annotations;      // a JSON annotations file (ExportAnnotations) added to the data of the user
        std::filesystem::path signatures;       // a JSON signatures file (CreateSignatures): the sub_ functions that match get their names
        std::filesystem::path signaturesOutput; // the signatures of the named functions are written to this file
        std::filesystem::path listingOutput;    // the listing of every disassembly zone (the text of the Ctrl+F8 export) is written to this file
    };
    // the analysis of the disassembly of a file (functions, calls, strings, switches, the data of the user) as JSON, without a window;
    // Init must be called first
    bool CORE_EXPORT AnalyzeFile(const std::filesystem::path& path, const AnalyzeOptions& options, std::string& json, std::string& error);
    // Auto-updater: the command line is reused to restart GView after an update; call FinishPendingUpdate after Run
    // (it installs an update accepted by the user, restarts GView and returns the exit code to use, 0 when idle).
#ifdef BUILD_FOR_WINDOWS
    void CORE_EXPORT SetCommandLineArguments(int argc, const wchar_t** argv);
#else
    void CORE_EXPORT SetCommandLineArguments(int argc, const char** argv);
#endif
    int CORE_EXPORT FinishPendingUpdate();
    void CORE_EXPORT OpenFile(
          const std::filesystem::path& path,
          OpenMethod method,
          std::string_view typeName          = "",
          Reference<Window> parent           = nullptr,
          const ConstString& creationProcess = "");
    void CORE_EXPORT
    OpenFile(const std::filesystem::path& path, std::string_view typeName, Reference<Window> parent = nullptr, const ConstString& creationProcess = "");
    void CORE_EXPORT OpenBuffer(
          BufferView buf,
          const ConstString& name,
          const ConstString& path,
          OpenMethod method,
          std::string_view typeName = "",
          Reference<Window> parent  = nullptr,
          const ConstString& creationProcess = "");
    Reference<GView::Object> CORE_EXPORT GetObject(uint32 index);
    uint32 CORE_EXPORT GetObjectsCount();
    std::string_view CORE_EXPORT GetTypePluginName(uint32 index);
    std::string_view CORE_EXPORT GetTypePluginDescription(uint32 index);
    uint32 CORE_EXPORT GetTypePluginsCount();
    bool CORE_EXPORT ShowAddNoteDialog();
    // CLI "GView learn <connectionString>": opens the Learning and Evaluation Mode window at startup and connects
    void CORE_EXPORT OpenLearningModeOnStart(std::string_view connectionString);

    /**
     * Policy gate for features restricted by Learning and Evaluation Mode.
     * Returns true when the feature is blocked by the active course policy; in that case the user receives a
     * rate-limited "Blocked by course policy" notification and a feature_blocked telemetry event is recorded.
     * Returns false (allowed) when no policy is active. Must be called from the UI thread.
     */
    bool CORE_EXPORT IsBlockedByPolicy(Security::RestrictedMode::Feature feature, std::string_view what);

    /**
     * Side-effect free variant of IsBlockedByPolicy (no notification, no telemetry), e.g. to hide commands.
     * Export and SaveAs are also restricted while a memory-only storage policy is active.
     */
    bool CORE_EXPORT IsFeatureRestricted(Security::RestrictedMode::Feature feature) noexcept;

    /**
     * True when the object holds Learning and Evaluation Mode content delivered in memory-only mode (or any object while
     * a memory-only storage policy is active): nothing derived from it may be written to disk.
     */
    bool CORE_EXPORT IsLearningMemoryOnly(Reference<GView::Object> object) noexcept;

    /**
     * Gate for every operation that writes content derived from an object to disk (save as, export, drop, dump):
     * blocked when the object is memory-only learning content or when the policy restricts Export.
     * Notifies the user and records feature_blocked exactly once per attempt.
     */
    bool CORE_EXPORT IsExportBlockedFor(Reference<GView::Object> object, std::string_view what);

    /**
     * Writes text to the system clipboard unless the active policy disables Clipboard (or Copy, when
     * isSelectionCopy is true). Use this instead of AppCUI::OS::Clipboard::SetText everywhere in GView.
     */
    bool CORE_EXPORT SetClipboardText(const ConstString& text, bool isSelectionCopy = true);

    struct TemporaryFolderAccess; // GViewCore internal

    /**
     * A file in GView's private temporary folder, for APIs that only work on a real file (WinVerifyTrust, minizip-ng for
     * archives that do not fit in the cache, ...). The folder is created on first use under [GView] Config.TemporaryFolder
     * (default: the system temporary directory), is accessible only to the current user and is removed when GView exits.
     * Move-only: the file is deleted when the handle is destroyed (callers must close it first).
     */
    class TemporaryFile // members exported one by one: an exported class would export its std::filesystem::path (C4251)
    {
        std::filesystem::path path;
        friend struct TemporaryFolderAccess;

      public:
        TemporaryFile()                                = default;
        TemporaryFile(const TemporaryFile&)            = delete;
        TemporaryFile& operator=(const TemporaryFile&) = delete;
        CORE_EXPORT TemporaryFile(TemporaryFile&& other) noexcept;
        CORE_EXPORT TemporaryFile& operator=(TemporaryFile&& other) noexcept;
        CORE_EXPORT ~TemporaryFile();

        CORE_EXPORT void Remove() noexcept;
        inline bool IsValid() const
        {
            return !path.empty();
        }
        inline const std::filesystem::path& GetPath() const
        {
            return path;
        }
    };

    /**
     * Writes the content of the object to a new TemporaryFile (named after the sanitized object name; never after its
     * path). Fails closed when nothing derived from the object may be written to disk (memory-only Learning and Evaluation
     * Mode content, Export restricted by policy). The check is silent (no notification, no telemetry): callers are expected
     * to fall back to in-memory processing. UI thread only. Moves the object's DataCache window, so BufferViews obtained
     * from it before the call must not be used afterwards.
     */
    Utils::GStatus CORE_EXPORT DropToTemporaryFile(Reference<GView::Object> object, TemporaryFile& output);

    enum class FileCacheStatus : uint32 {
        Closed,    // not opened: invalid arguments, a folder / a process, no place for the cache file
        Blocked,   // the policy (Learning and Evaluation Mode) does not allow a cache for this object
        NoRecords, // there is no cache file, or it has no records of this owner
        Loaded,    // the records of the owner were read
        OtherFile, // the records were saved for another content of the analysed file: not loaded
        Rejected,  // the cache file can not be used (corrupted, too big, written by a newer version, not readable): nothing was loaded
    };

    struct FileCacheAccess; // GViewCore internal

    /**
     * A persistent cache of an analysed file: named binary records, grouped by owner (a viewer, a plugin), in one file per analysed
     * file. The cache file is "<file>.gview.cache", or it is in the cache folder of the user when [GView]
     * Config.CacheSameLocationAsAnalyzedFile is false (always for an object that is not a file, for example an extracted one).
     *
     *     FileCache cache;
     *     if (cache.Open(obj, "MyPlugin") == FileCacheStatus::Loaded)
     *         ReadNotes(cache.Get("Notes")); // untrusted
     *     cache.Set("Notes", BufferView(notes.data(), notes.size()));
     *     cache.Save();
     *
     * The records are UNTRUSTED: a cache file can come with the analysed file. Only the structure of the file is checked here, the owner
     * validates the content of its records. UI thread only.
     */
    class CORE_EXPORT FileCache
    {
        void* context{ nullptr };
        friend struct FileCacheAccess;

      public:
        static constexpr uint32 MAX_OWNER_SIZE       = 64;         // [A-Za-z0-9._-]
        static constexpr uint32 MAX_RECORD_NAME_SIZE = 255;        // printable ASCII characters
        static constexpr uint32 MAX_RECORD_SIZE      = 0x08000000; // 128 MiB
        static constexpr uint32 MAX_FILE_SIZE        = 0x10000000; // 256 MiB, the records of every owner
        static constexpr uint32 MAX_RECORDS_COUNT    = 0x00040000; // of one owner
        static constexpr uint32 MAX_OWNERS_COUNT     = 64;

        FileCache();
        ~FileCache();
        FileCache(FileCache&& other) noexcept;
        FileCache& operator=(FileCache&& other) noexcept;
        FileCache(const FileCache&)            = delete;
        FileCache& operator=(const FileCache&) = delete;

        /**
         * Reads the records of `owner`. The object must stay alive until the last Save.
         * The records are bound to the size and to a hash of the first and of the last 64 KiB of the file. An owner that needs more
         * keeps its own hash in a record; one that checks its records itself can accept them for a changed file (acceptChangedFile).
         * Moves the object's DataCache window, so BufferViews obtained from it before the call must not be used afterwards.
         */
        FileCacheStatus Open(Reference<GView::Object> object, std::string_view owner, bool acceptChangedFile = false);
        FileCacheStatus GetStatus() const;
        // why the status is Closed, Blocked, OtherFile or Rejected
        std::string_view GetErrorText() const;

        uint32 GetRecordsCount() const;
        // ordered by name; an empty view for an invalid index
        std::string_view GetRecordName(uint32 index) const;
        bool Contains(std::string_view name) const;
        // valid until the record is changed; an empty view for an empty record too (see Contains)
        BufferView Get(std::string_view name) const;

        // in memory, until Save; false when a limit is exceeded or the cache is not opened
        bool Set(std::string_view name, BufferView data);
        bool Remove(std::string_view name);
        void Clear();
        // the owner found that its records are not usable: the next Save copies the cache file to "<cache file>.bak" first (as for
        // OtherFile and Rejected)
        void KeepBackupOnSave();

        /**
         * Writes the records of the owner; the records of the other owners are kept. The cache file is replaced only once the new one is
         * complete. Fails (silently: no notification) when nothing derived from the object may be written to disk: memory-only Learning
         * and Evaluation Mode content, a read-only course window, Export restricted by policy.
         */
        Utils::GStatus Save();
    };

    /**
     * Remote TUI (docs/source/remote_protocol.rst): runs one of the "serve", "connect", "listen" or "remote-certs"
     * command line commands (arguments in UTF-8) and returns the process exit code. The remote mode is compiled only
     * when GView is configured with -DGVIEW_ENABLE_REMOTE=ON; otherwise IsRemoteSupported() returns false and
     * RunRemoteCommand reports the missing feature.
     */
    bool CORE_EXPORT IsRemoteSupported();
    int CORE_EXPORT RunRemoteCommand(std::string_view command, const std::vector<std::string>& arguments);

}; // namespace App
}; // namespace GView

ADD_FLAG_OPERATORS(GView::View::LexicalViewer::StringFormat, AppCUI::uint32);
ADD_FLAG_OPERATORS(GView::View::LexicalViewer::NumberFormat, AppCUI::uint32);
ADD_FLAG_OPERATORS(GView::View::LexicalViewer::TokenAlignament, AppCUI::uint32);
ADD_FLAG_OPERATORS(GView::View::LexicalViewer::BlockFlags, AppCUI::uint16);
ADD_FLAG_OPERATORS(GView::View::LexicalViewer::TokenFlags, AppCUI::uint8);
