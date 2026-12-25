#include "ContainerViewer.hpp"

using namespace GView::View::ContainerViewer;
using namespace AppCUI::Input;

Config Instance::config;

[[maybe_unused]] constexpr int32 CMD_ID_ZOOMIN     = 0xBF00;
[[maybe_unused]] constexpr int32 CMD_ID_ZOOMOUT    = 0xBF01;
[[maybe_unused]] constexpr int32 CMD_ID_NEXT_IMAGE = 0xBF02;
[[maybe_unused]] constexpr int32 CMD_ID_PREV_IMAGE = 0xBF03;

Instance::Instance(Reference<GView::Object> _obj, Settings* _settings)
    : ViewControl("Container View"), settings(nullptr)
{
    this->obj                     = _obj;
    this->tempCountRecursiveItems = 0;
    this->detailsItem             = InvalidItemHandle;
    this->currentItemChanged      = false;
    this->hasMetadata             = false;
    this->hasPreview              = false;

    // settings
    if ((_settings) && (_settings->data))
    {
        // move settings data pointer
        this->settings.reset((SettingsData*) _settings->data);
        _settings->data = nullptr;
    }
    else
    {
        // default setup
        this->settings.reset(new SettingsData());
    }

    if (config.Loaded == false)
        config.Initialize();

    if (this->settings->name.Len() > 0)
    {
        this->name.Set(this->settings->name);
    }

    this->currentPath.Resize(256);
    this->currentPath.Clear();

    // create some object
    imgView = Factory::ImageView::Create(this, "x:0,y:0,w:16,h:8", ViewerFlags::HideScrollBar);
    if ((this->settings->icon.GetWidth() == 16) && (this->settings->icon.GetHeight() == 16))
        imgView->SetImage(this->settings->icon, ImageRenderingMethod::PixelTo16ColorsSmallBlock, ImageScaleMethod::NoScale);
    this->propList = Factory::ListView::Create(this, "l:17,t:0,r:0,h:8", { "n:Field,w:20", "n:Value,w:200" }, ListViewFlags::HideColumns);

    if (this->settings->itemDetailsInterface.IsValid()) {
        this->metadata = this->CreateChildControl<MetadataArea>("l:17,t:0,r:0,h:8");
        this->metadata->SetVisible(false);
        this->preview = this->CreateChildControl<PreviewArea>("l:17,t:0,r:0,h:8");
        this->preview->SetVisible(false);
    }

    this->items = this->CreateChildControl<ItemsTree>(
          Reference<Instance>(this), "l:0,t:8,r:0,b:0", TreeViewFlags::DynamicallyPopulateNodeChildren | TreeViewFlags::Searchable);
    this->items->Handlers()->OnItemToggle         = this;
    this->items->Handlers()->OnItemPressed        = this;
    this->items->Handlers()->OnCurrentItemChanged = this;
    for (uint32 idx = 0; idx < settings->columnsCount; idx++)
    {
        const auto& col = settings->columns[idx];
        std::string layout; // TODO: GRX - unicode layout parsing seems to be having an issue
        col.layout.ToString(layout);
        this->items->AddColumn(layout);
    }
    for (uint32 idx = 0; idx < settings->propertiesCount; idx++)
    {
        auto item = this->propList->AddItem(settings->properties[idx].key);
        item.SetText(1, settings->properties[idx].value);
        item.SetType(settings->properties[idx].itemType);
        settings->properties[idx].key.Destroy();
        settings->properties[idx].value.Destroy();
    }
    if (settings->enumInterface)
    {
        const std::u16string sep{ char16_t(std::filesystem::path::preferred_separator) };
        this->root = this->items->AddItem(sep, true);
        this->root.Unfold();
    }
    this->items->Sort(0, SortDirection::Ascendent);
    this->items->SetFocus();
    UpdatePathForItem(this->items->GetCurrentItem());
}
void Instance::BuildPath(TreeViewItem item)
{
    if (item == this->root)
        return;
    if (item.IsValid())
    {
        BuildPath(item.GetParent());
        if (this->currentPath.Len() > 0)
        {
            this->currentPath.AddChar(this->settings->pathSeparator);
        }
        this->currentPath.Add(item.GetText(0));
    }
}
void Instance::UpdatePathForItem(TreeViewItem item)
{
    this->currentPath.Clear();
    BuildPath(item);
}
bool Instance::PopulateItem(TreeViewItem item)
{
    UpdatePathForItem(item);

    LocalString<128> temp;
    if (this->settings->enumInterface->BeginIteration(this->currentPath, item))
    {
        while (this->settings->enumInterface->PopulateItem(item.AddChild("")))
        {
            tempCountRecursiveItems++;
            if (AppCUI::Graphics::ProgressStatus::Update(tempCountRecursiveItems, temp.Format("Items: %u", tempCountRecursiveItems)))
                return false;
        }
    }
    return true;
}
bool Instance::OnTreeViewItemToggle(Reference<TreeView>, TreeViewItem& item, bool recursiveCall)
{
    if (!recursiveCall)
    {
        AppCUI::Graphics::ProgressStatus::Init("Reading folder");
        tempCountRecursiveItems = 0;
    }
    if (!item.IsFolded())
    {
        return PopulateItem(item);
    }
    return true;
}
void Instance::OnTreeViewItemPressed(Reference<TreeView>, TreeViewItem& item)
{
    OpenItem(item);
}
void Instance::OpenCurrentItem()
{
    auto item = this->items->GetCurrentItem();
    if (item.IsValid() == false) {
        Dialogs::MessageBox::ShowNotification("Open item", "Select an item first !");
        return;
    }
    if (item.IsExpandable()) {
        // same behavior as Enter in the tree (expand / collapse + refresh of the visible items)
        this->items->OnKeyEvent(Key::Enter, 0);
        return;
    }
    if (this->settings->openItemInterface.IsValid() == false) {
        Dialogs::MessageBox::ShowNotification("Open item", "This container does not support opening its items !");
        return;
    }
    OpenItem(item);
}
void Instance::OpenItem(TreeViewItem item)
{
    if ((item.GetChildrenCount() == 0) && (this->settings->openItemInterface))
    {
        UpdatePathForItem(item);

        // TODO: investigate this:
        /*

            std::u16string newPath(this->obj->GetPath());
            newPath.append(u".").append(this->currentPath);
            this->settings->openItemInterface->OnOpenItem(newPath, item);
        */

        this->settings->openItemInterface->OnOpenItem(this->currentPath, item);
    }
}
void Instance::OnTreeViewCurrentItemChanged(Reference<TreeView>, TreeViewItem& item)
{
    UpdatePathForItem(item);
    this->currentItemChanged = true;
}
void Instance::OnItemsTreeEvent()
{
    if (this->currentItemChanged) {
        this->currentItemChanged = false;
        UpdateItemDetails();
    }
}
void Instance::UpdateItemDetails()
{
    if ((this->metadata.IsValid() == false) || (this->preview.IsValid() == false))
        return; // the plugin does not describe its items

    auto item = this->items->GetCurrentItem();
    if (item.GetHandle() == this->detailsItem)
        return;
    this->detailsItem = item.GetHandle();

    ItemDetails details;
    if (item.IsValid() && (item.GetHandle() != InvalidItemHandle) && ((item == this->root) == false)) {
        UpdatePathForItem(item);
        QueryItemDetails(this->settings->itemDetailsInterface, this->currentPath, item, details);
    }
    auto& content     = GetItemDetailsData(details);
    this->hasMetadata = content.fields.empty() == false;
    this->hasPreview  = content.preview.content.empty() == false;
    this->metadata->SetFields(content.fields);
    this->preview->SetContent(std::move(content.preview));
    UpdateItemAreas();
}
void Instance::UpdateItemAreas()
{
    if ((this->metadata.IsValid() == false) || (this->preview.IsValid() == false) || (this->items.IsValid() == false))
        return;
    const auto layout = ComputeItemAreasLayout(this->GetWidth(), this->settings->propertiesCount > 0, this->hasMetadata, this->hasPreview);
    const auto update = [this](Reference<Control> area, const ItemAreasLayout::Area& position) {
        if ((position.width == 0) && area->HasFocus())
            this->items->SetFocus();
        area->SetVisible(position.width > 0);
        if (position.width > 0) {
            area->MoveTo(position.x, 0);
            area->Resize(position.width, ITEM_AREAS_HEIGHT);
        }
    };
    update(this->propList.ToBase<Control>(), layout.properties);
    update(this->metadata.ToBase<Control>(), layout.metadata);
    update(this->preview.ToBase<Control>(), layout.preview);
}
void Instance::OnAfterResize(int newWidth, int newHeight)
{
    ViewControl::OnAfterResize(newWidth, newHeight);
    UpdateItemAreas();
}
bool Instance::OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar)
{
    commandBar.SetCommand(Commands::OpenItem.Key, Commands::OpenItem.Caption, Commands::OpenItem.CommandId);
    return false;
}
bool Instance::OnKeyEvent(AppCUI::Input::Key keyCode, char16 characterCode)
{
    // only reached when the key is not handled by the tree (e.g. the command was assigned to another key)
    if (Commands::OpenItem.Matches(keyCode)) {
        OpenCurrentItem();
        return true;
    }
    return ViewControl::OnKeyEvent(keyCode, characterCode);
}
bool Instance::OnEvent(Reference<Control>, Event eventType, int ID)
{
    if ((eventType == Event::Command) && (ID == Commands::CMD_ID_OPEN_ITEM)) {
        OpenCurrentItem();
        return true;
    }
    return false;
}
bool Instance::GoTo(uint64 offset)
{
    return false;
}
bool Instance::Select(uint64 offset, uint64 size)
{
    return false; // no selection is possible in this mode
}
bool Instance::ShowGoToDialog()
{
    NOT_IMPLEMENTED(false);
}
bool Instance::ShowFindDialog()
{
    NOT_IMPLEMENTED(false);
}
bool Instance::ShowCopyDialog()
{
    NOT_IMPLEMENTED(false);
}
//======================================================================[Cursor information]==================

void Instance::PaintCursorInformation(AppCUI::Graphics::Renderer& r, uint32 width, uint32 height)
{
    this->WriteCusorInfoLine(r, 0, 0, "Path: ", this->currentPath);
}

//======================================================================[PROPERTY]============================
namespace
{
enum class PropertyID : uint32
{
    // display
    None
};
}
#define BT(t) static_cast<uint32>(t)

bool Instance::GetPropertyValue(uint32, PropertyValue&)
{
    return false;
}
bool Instance::SetPropertyValue(uint32 id, const PropertyValue& value, String& error)
{
    CHECK(error.SetFormat("Unknown internat ID: %u", id), false, "");
    return false;
}
void Instance::SetCustomPropertyValue(uint32 propertyID)
{
}
bool Instance::IsPropertyValueReadOnly(uint32 propertyID)
{
    return false;
}
const vector<Property> Instance::GetPropertiesList()
{
    return {};
}
#undef BT
bool Instance::UpdateKeys(KeyboardControlsInterface* interface)
{
    RegisterKeys(interface);
    return true;
}
void GView::View::ContainerViewer::RegisterKeys(KeyboardControlsInterface* interface)
{
    interface->BeginCategory("Navigation & editing");
    interface->RegisterKeyText("Up / Down / PageUp / PageDown / Home / End", "Move", "Move in the tree");
    interface->RegisterKey(&Commands::OpenItem);
    interface->RegisterKeyText("Space", "ToggleOrOpen", "Expand / collapse the current item (or open it if it has no children)");
    interface->RegisterKeyText("Shift+Space / Shift+Enter", "Open", "Open the current item");
    interface->RegisterKeyText("Ctrl+Space", "ToggleRecursive", "Expand / collapse the current item and all its children");
    interface->RegisterKeyText("<type text>", "Search", "Search in the tree (Escape clears the search)");
    interface->RegisterKeyText("Ctrl+Enter / Ctrl+Shift+Enter", "SearchNextPrevious", "Go to the next / previous search match");
    interface->RegisterKeyText("Ctrl+Insert", "CopyRow", "Copy the current row");
    interface->RegisterKeyText("Shift+Tab", "PreviousArea", "Move from the tree to the areas above it (preview, metadata)");
}
