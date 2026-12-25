#pragma once

#include "GView.hpp"

namespace GView::Type::ZIP
{
// keys of the panels (configurable from the "Keyboard shortcuts" window)
inline GView::StandardPanelKeys PANEL_KEYS;
// the HDF symbols of an Office Open XML Word document (resolved when the window discloses IsWord)
struct WordDocumentHDF {
    GView::HDF::Subject owner; // the subject of this window: the executor answers only for it
    GView::HDF::PredicateId HasMacros{ GView::HDF::INVALID_PREDICATE_ID }, HasScript{ GView::HDF::INVALID_PREDICATE_ID };
    GView::HDF::ActionId CheckMacros{ GView::HDF::INVALID_ACTION_ID }, CheckScripts{ GView::HDF::INVALID_ACTION_ID };
};

class ZIPFile : public TypeInterface,
                public View::ContainerViewer::EnumerateInterface,
                public View::ContainerViewer::OpenItemInterface,
                public View::ContainerViewer::ItemDetailsInterface,
                public GView::HDF::ActionExecutorInterface
{
  public:
    WordDocumentHDF word;
    uint32 currentItemIndex{ 0 };
    // declared before 'info': the minizip-ng reader (in 'info') closes the copy before the copy is deleted
    GView::App::TemporaryFile tempCopy{};
    GView::Decoding::ZIP::Info info{};
    std::vector<uint32> curentChildIndexes{};
    bool isTopContainer{ true }; // true: the reader owns a file (the archive itself or tempCopy); false: in-memory archive
    std::string password;

  public:
    ZIPFile();
    virtual ~ZIPFile()
    {
    }

    bool Update();
    // an entry with exactly this path exists (paths use '/', as stored in the archive)
    bool HasEntry(std::u8string_view path) const;
    // the path of the first file entry whose name ends with one of the extensions (case-insensitive, e.g. ".js")
    std::optional<std::string> FindEntryWithExtension(std::initializer_list<std::string_view> extensions) const;
    // the decompressed content of a (not encrypted) entry of at most maxSize bytes
    bool ReadEntry(uint32 index, Buffer& output, uint64 maxSize);
    // a script packaged in an embedded OLE object of a Word document (word/embeddings/*.bin): "entry (name.ext)"
    std::optional<std::string> FindEmbeddedScript(std::initializer_list<std::string_view> extensions);
    // <CheckMacros>(x) and <CheckScripts>(x) for a Word document (.docx / .docm)
    GView::HDF::ActionStatus Execute(
          const GView::HDF::GroundActionView& action, const GView::HDF::ActionInput* input, GView::HDF::DisclosureSink& out) override;

    std::string_view GetTypeName() override
    {
        return "ZIP";
    }

    void RunCommand(std::string_view) override
    {
    }

    virtual bool BeginIteration(std::u16string_view path, AppCUI::Controls::TreeViewItem parent) override;
    virtual bool PopulateItem(TreeViewItem item) override;
    virtual void OnOpenItem(std::u16string_view path, AppCUI::Controls::TreeViewItem item) override;
    virtual bool OnItemDetails(
          std::u16string_view path, AppCUI::Controls::TreeViewItem item, uint32 maxPreviewSize, View::ContainerViewer::ItemDetails& details) override;

  public:
    Reference<GView::Utils::SelectionZoneInterface> selectionZoneInterface;

    uint32 GetSelectionZonesCount() override
    {
        CHECK(selectionZoneInterface.IsValid(), 0, "");
        return selectionZoneInterface->GetSelectionZonesCount();
    }

    TypeInterface::SelectionZone GetSelectionZone(uint32 index) override
    {
        static auto d = TypeInterface::SelectionZone{ 0, 0 };
        CHECK(selectionZoneInterface.IsValid(), d, "");
        CHECK(index < selectionZoneInterface->GetSelectionZonesCount(), d, "");

        return selectionZoneInterface->GetSelectionZone(index);
    }

    virtual bool UpdateKeys(KeyboardControlsInterface* interface) override
    {
        PANEL_KEYS.Register(interface);
        return true;
    }

    GView::Utils::JsonBuilderInterface* GetSmartAssistantContext(const std::string_view& prompt, std::string_view displayPrompt) override;
};

namespace Panels
{
    class Information : public AppCUI::Controls::TabPage
    {
        Reference<Object> object;
        Reference<GView::Type::ZIP::ZIPFile> zip;
        Reference<AppCUI::Controls::ListView> general;
        Reference<AppCUI::Controls::ListView> issues;

        inline static const auto dec = NumericFormat{ NumericFormatFlags::None, 10, 3, ',' };
        inline static const auto hex = NumericFormat{ NumericFormatFlags::HexPrefix, 16 };

        void UpdateGeneralInformation();
        void RecomputePanelsPositions();

        template <typename T>
        void AddDecAndHexElement(std::string_view name, std::string_view format, T value)
        {
            LocalString<1024> ls;
            NumericFormatter nf;
            NumericFormatter nf2;

            const auto v    = nf.ToString(value, dec);
            const auto hexV = nf2.ToString(value, hex);
            general->AddItem({ name, ls.Format(format.data(), v.data(), hexV.data()) });
        }

        template <typename T>
        void AddNameAndHexElement(std::string_view name, std::string_view format, const T& value)
        {
            LocalString<1024> ls;
            LocalString<1024> ls2;

            constexpr auto size = sizeof(value) / sizeof(value[0]);
            ls2.Format("0x");
            for (auto i = 0ULL; i < size; i++)
            {
                ls2.AddFormat("%.2x", value[i]);
            }
            const auto vHex = ls2.GetText();
            general->AddItem({ name, ls.Format(format.data(), std::string{ value, sizeof(value) }.c_str(), vHex) });
        }

      public:
        Information(Reference<Object> _object, Reference<GView::Type::ZIP::ZIPFile> _zip);

        void Update();
        virtual void OnAfterResize(int newWidth, int newHeight) override
        {
            RecomputePanelsPositions();
        }
    };

    class Objects : public AppCUI::Controls::TabPage
    {
        Reference<ZIPFile> zip;
        Reference<GView::View::WindowInterface> win;
        Reference<AppCUI::Controls::ListView> list;
        int32 Base;

        std::string_view GetValue(NumericFormatter& n, uint64 value);
        void GoToSelectedSection();
        void SelectCurrentSection();

      public:
        Objects(Reference<ZIPFile> zip, Reference<GView::View::WindowInterface> win);

        void Update();
        bool OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar) override;
        bool OnEvent(Reference<Control>, Event evnt, int controlID) override;
    };
}; // namespace Panels
} // namespace GView::Type::ZIP
