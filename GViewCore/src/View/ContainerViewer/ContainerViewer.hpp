#pragma once

#include "Internal.hpp"
#include "ItemDetails.hpp"

namespace GView
{
namespace View
{
    namespace ContainerViewer
    {
        using namespace AppCUI;

        namespace Commands
        {
            constexpr int32 CMD_ID_OPEN_ITEM = 0xBF10;

            // Enter is also handled by the tree view itself (expand / collapse, or open an item without children); the
            // binding makes the command visible in the command bar and lets the user assign another key to it
            inline KeyboardControl OpenItem = {
                Input::Key::Enter, "OpenItem", "Open the current item (expand / collapse it if it has children)", CMD_ID_OPEN_ITEM
            };
        } // namespace Commands

        struct SettingsData {
            static constexpr uint32 MAX_COLUMNS    = 32;
            static constexpr uint32 MAX_PROPERTIES = 32;
            struct {
                LocalUnicodeStringBuilder<256> layout;
            } columns[MAX_COLUMNS];
            uint32 columnsCount;
            struct {
                AppCUI::Utils::String key;
                AppCUI::Utils::UnicodeStringBuilder value;
                ListViewItem::Type itemType;
            } properties[MAX_PROPERTIES];
            uint32 propertiesCount;
            AppCUI::Graphics::Image icon;
            Reference<EnumerateInterface> enumInterface;
            Reference<OpenItemInterface> openItemInterface;
            Reference<ItemDetailsInterface> itemDetailsInterface;
            char16 pathSeparator{ (char16_t) std::filesystem::path::preferred_separator };
            String name;
            SettingsData();
        };

        struct Config {
            bool Loaded;

            static void Update(IniSection sect);
            void Initialize();
        };

        class Instance;

        // tells the viewer when an input event is over: one event can change the current item many times (e.g. a search), and
        // the details are needed only for the last one
        class ItemsTree : public TreeView
        {
            Reference<Instance> viewer;

          public:
            ItemsTree(Reference<Instance> viewer, string_view layout, TreeViewFlags flags);
            bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 characterCode) override;
            bool OnMouseWheel(int x, int y, AppCUI::Input::MouseWheel direction, AppCUI::Input::Key keyCode) override;
            void OnMousePressed(int x, int y, AppCUI::Input::MouseButton button, AppCUI::Input::Key keyCode) override;
            void OnFocus() override;
        };

        // the fields of the current item
        class MetadataArea : public ListView
        {
          public:
            MetadataArea(string_view layout);
            void SetFields(const std::vector<ItemField>& fields);
            bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 characterCode) override;
        };

        // the first bytes of the current item, as text or as a hex dump
        class PreviewArea : public UserControl
        {
            ItemPreview preview;
            std::vector<std::u16string> lines;
            std::string title;
            uint32 linesWidth;
            uint32 topLine;

            uint32 GetVisibleLines() const;
            void UpdateLines();
            void ScrollTo(uint32 line);
            void ScrollBy(int32 count);

          public:
            PreviewArea(string_view layout);
            void SetContent(ItemPreview&& content);
            void Paint(AppCUI::Graphics::Renderer& renderer) override;
            bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 characterCode) override;
            bool OnMouseWheel(int x, int y, AppCUI::Input::MouseWheel direction, AppCUI::Input::Key keyCode) override;
            void OnAfterResize(int newWidth, int newHeight) override;
        };

        class Instance : public View::ViewControl,
                         public Controls::Handlers::OnTreeViewItemToggleInterface,
                         public Controls::Handlers::OnTreeViewCurrentItemChangedInterface,
                         public Controls::Handlers::OnTreeViewItemPressedInterface
        {
            Pointer<SettingsData> settings;
            Reference<AppCUI::Controls::ImageView> imgView;
            Reference<AppCUI::Controls::ListView> propList;
            Reference<ItemsTree> items;
            Reference<MetadataArea> metadata; // only when the plugin has an item details callback
            Reference<PreviewArea> preview;   // same
            Reference<GView::Object> obj;
            TreeViewItem root;
            UnicodeStringBuilder currentPath;
            uint32 tempCountRecursiveItems;
            ItemHandle detailsItem;  // the item the areas are about
            bool currentItemChanged; // since the last OnItemsTreeEvent
            bool hasMetadata;
            bool hasPreview;

            static Config config;
            void BuildPath(TreeViewItem item);
            void UpdatePathForItem(TreeViewItem item);
            bool PopulateItem(TreeViewItem item);
            void OpenItem(TreeViewItem item);
            void OpenCurrentItem();
            void UpdateItemDetails();
            void UpdateItemAreas();

          public:
            Instance(Reference<GView::Object> obj, Settings* settings);

            void OnItemsTreeEvent();
            virtual void OnAfterResize(int newWidth, int newHeight) override;

            virtual bool OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar) override;
            virtual bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 characterCode) override;
            bool UpdateKeys(KeyboardControlsInterface* interface) override;
            virtual bool OnEvent(Reference<Control>, Event eventType, int ID) override;

            virtual bool GoTo(uint64 offset) override;
            virtual bool Select(uint64 offset, uint64 size) override;
            virtual bool ShowGoToDialog() override;
            virtual bool ShowFindDialog() override;
            virtual bool ShowCopyDialog() override;

            virtual void PaintCursorInformation(AppCUI::Graphics::Renderer& renderer, uint32 width, uint32 height) override;

            // tree item toggle
            virtual bool OnTreeViewItemToggle(Reference<TreeView>, TreeViewItem& item, bool recursiveCall) override;
            virtual void OnTreeViewItemPressed(Reference<TreeView>, TreeViewItem& item) override;
            virtual void OnTreeViewCurrentItemChanged(Reference<TreeView>, TreeViewItem& item) override;

            // property interface
            bool GetPropertyValue(uint32 id, PropertyValue& value) override;
            bool SetPropertyValue(uint32 id, const PropertyValue& value, String& error) override;
            void SetCustomPropertyValue(uint32 propertyID) override;
            bool IsPropertyValueReadOnly(uint32 propertyID) override;
            const vector<Property> GetPropertiesList() override;
            std::string_view GetCategoryNameForSerialization() const override
            {
                return "View.Container";
            }
            bool AddCategoryBeforePropertyNameWhenSerializing() const override
            {
                return true;
            }
        };

        // most of the container keys are handled by the AppCUI tree view control (listed, not configurable)
        void RegisterKeys(KeyboardControlsInterface* interface);
    } // namespace ContainerViewer
} // namespace View

}; // namespace GView

namespace GView::View::ContainerViewer
{
// HDF vocabulary declared by this viewer (generator "SmartViewer:Container", see GViewCore/src/HDF/CoreVocabulary.cpp)
void RegisterHDFVocabulary(GView::HDF::VocabularyBuilderInterface& builder);
} // namespace GView::View::ContainerViewer
