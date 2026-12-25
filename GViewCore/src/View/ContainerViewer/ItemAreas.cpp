#include "ContainerViewer.hpp"

using namespace GView::View::ContainerViewer;
using namespace AppCUI::Input;

ItemsTree::ItemsTree(Reference<Instance> _viewer, string_view layout, TreeViewFlags flags) : TreeView(layout, {}, flags), viewer(_viewer)
{
}
bool ItemsTree::OnKeyEvent(Key keyCode, char16 characterCode)
{
    const auto result = TreeView::OnKeyEvent(keyCode, characterCode);
    viewer->OnItemsTreeEvent();
    return result;
}
bool ItemsTree::OnMouseWheel(int x, int y, MouseWheel direction, Key keyCode)
{
    const auto result = TreeView::OnMouseWheel(x, y, direction, keyCode);
    viewer->OnItemsTreeEvent();
    return result;
}
void ItemsTree::OnMousePressed(int x, int y, MouseButton button, Key keyCode)
{
    TreeView::OnMousePressed(x, y, button, keyCode);
    viewer->OnItemsTreeEvent();
}
void ItemsTree::OnFocus()
{
    TreeView::OnFocus();
    viewer->OnItemsTreeEvent();
}

MetadataArea::MetadataArea(string_view layout)
    : ListView(layout, { "n:Field,w:16", "n:Value,w:200" }, ListViewFlags::HideColumns | ListViewFlags::HideSearchBar)
{
}
void MetadataArea::SetFields(const std::vector<ItemField>& fields)
{
    this->DeleteAllItems();
    for (const auto& field : fields) {
        auto item = this->AddItem({ field.name, field.value });
        item.SetType(field.type);
    }
}
bool MetadataArea::OnKeyEvent(Key keyCode, char16 characterCode)
{
    switch (keyCode) {
    case Key::Ctrl | Key::C:
    case Key::Ctrl | Key::Insert:
    case Key::Ctrl | Key::Alt | Key::Insert:
        // the list view writes to the clipboard without asking the active policy
        if (auto item = this->GetCurrentItem(); item.IsValid() && (this->GetItemsCount() > 0)) {
            UnicodeStringBuilder text;
            text.Set(item.GetText(0));
            text.Add(": ");
            text.Add(item.GetText(1));
            GView::App::SetClipboardText(text);
        }
        return true;
    default:
        return ListView::OnKeyEvent(keyCode, characterCode);
    }
}

PreviewArea::PreviewArea(string_view layout) : UserControl(layout), linesWidth(0), topLine(0)
{
}
uint32 PreviewArea::GetVisibleLines() const
{
    return static_cast<uint32>((std::max)(this->GetHeight() - 2, 1));
}
void PreviewArea::SetContent(ItemPreview&& content)
{
    this->preview    = std::move(content);
    this->topLine    = 0;
    this->linesWidth = 0;
    UpdateLines();
}
void PreviewArea::UpdateLines()
{
    const auto width = static_cast<uint32>((std::max)(this->GetWidth() - 2, 1));
    if (width == this->linesWidth)
        return;
    this->linesWidth = width;

    std::u16string text;
    const bool isText = DecodePreviewText(this->preview, text);
    this->lines       = isText ? FormatTextLines(text, width) : FormatHexLines(this->preview.content, width);
    this->title       = isText ? " Preview (text" : " Preview (hex";
    this->title += this->preview.cut ? ", first " : ", ";
    this->title += std::to_string(this->preview.content.size()) + " bytes) ";
    ScrollTo(this->topLine);
}
void PreviewArea::ScrollTo(uint32 line)
{
    const auto count   = static_cast<uint32>(this->lines.size());
    const auto visible = GetVisibleLines();
    this->topLine      = (std::min)(line, count > visible ? count - visible : 0U);
}
void PreviewArea::ScrollBy(int32 count)
{
    // at most MAX_PREVIEW_SIZE lines: no overflow
    ScrollTo(static_cast<uint32>((std::max)(static_cast<int32>(this->topLine) + count, 0)));
}
void PreviewArea::OnAfterResize(int newWidth, int newHeight)
{
    UserControl::OnAfterResize(newWidth, newHeight);
    UpdateLines();
    ScrollTo(this->topLine);
}
void PreviewArea::Paint(Graphics::Renderer& renderer)
{
    auto config       = this->GetConfig();
    const auto width  = this->GetWidth();
    const auto height = this->GetHeight();
    const auto border = this->HasFocus() ? config->Border.Focused : config->Border.Normal;

    renderer.DrawRectSize(0, 0, static_cast<uint32>(width), static_cast<uint32>(height), border, LineType::Single);
    if (width > 6)
        renderer.WriteSingleLineText(2, 0, static_cast<uint32>(width - 4), this->title, config->Text.Normal);
    for (int32 y = 1; y < height - 1; y++) {
        const auto index = static_cast<size_t>(this->topLine) + static_cast<size_t>(y - 1);
        if (index >= this->lines.size())
            break;
        renderer.WriteSingleLineText(1, y, static_cast<uint32>(width - 2), this->lines[index], config->Text.Normal);
    }
}
bool PreviewArea::OnKeyEvent(Key keyCode, char16)
{
    const auto page = static_cast<int32>(GetVisibleLines());
    switch (keyCode) {
    case Key::Up:
        ScrollBy(-1);
        return true;
    case Key::Down:
        ScrollBy(1);
        return true;
    case Key::PageUp:
        ScrollBy(-page);
        return true;
    case Key::PageDown:
        ScrollBy(page);
        return true;
    case Key::Home:
        ScrollTo(0);
        return true;
    case Key::End:
        ScrollTo(static_cast<uint32>(this->lines.size()));
        return true;
    default:
        return false;
    }
}
bool PreviewArea::OnMouseWheel(int, int, MouseWheel direction, Key)
{
    switch (direction) {
    case MouseWheel::Up:
        ScrollBy(-1);
        return true;
    case MouseWheel::Down:
        ScrollBy(1);
        return true;
    default:
        return false;
    }
}
