#pragma once

#include "Internal.hpp"

namespace GView::View::ContainerViewer
{
// the bytes of an item asked for (and kept) by the viewer, whatever its size
constexpr uint32 MAX_PREVIEW_SIZE = 4096;

// the areas share the 8 lines above the tree with the icon and the properties of the container: the tree never moves
constexpr int32 ITEM_AREAS_LEFT          = 17; // after the icon
constexpr int32 ITEM_AREAS_HEIGHT        = 8;
constexpr int32 ITEM_AREA_MIN_WIDTH      = 30;
constexpr int32 ITEM_METADATA_MAX_WIDTH  = 60;
constexpr int32 ITEM_PROPERTIES_MIN_ROOM = 125; // width of a viewer that shows the properties next to the areas

struct ItemField {
    std::u16string name;
    std::u16string value;
    AppCUI::Controls::ListViewItem::Type type{ AppCUI::Controls::ListViewItem::Type::Normal };
};

struct ItemPreview {
    std::vector<uint8> content; // at most MAX_PREVIEW_SIZE bytes
    bool cut{ false };          // the item can have more bytes: the last character may be incomplete
};

struct ItemDetailsData {
    std::vector<ItemField> fields;
    ItemPreview preview;
};
ItemDetailsData& GetItemDetailsData(ItemDetails& details);

// asks the plugin for the details of an item (nothing is left in 'details' if it has none); false if there is nothing to show
bool QueryItemDetails(Reference<ItemDetailsInterface> callback, std::u16string_view path, AppCUI::Controls::TreeViewItem item, ItemDetails& details);

struct ItemAreasLayout {
    struct Area {
        int32 x{ 0 };
        int32 width{ 0 }; // 0: not visible
    };
    Area properties, metadata, preview;
};
// where the areas are for a viewer of this width
ItemAreasLayout ComputeItemAreasLayout(int32 width, bool hasProperties, bool hasMetadata, bool hasPreview);

// a text from the file on one line: control, format (e.g. right-to-left override) and invalid characters become '.'
std::u16string ToDisplayableText(std::u16string_view text);

// the preview as text (UTF-8 or UTF-16); false if any byte of it is not text
bool DecodePreviewText(const ItemPreview& preview, std::u16string& text);
// splits a text in lines of at most 'width' characters
std::vector<std::u16string> FormatTextLines(std::u16string_view text, uint32 width);
// "0000  48 65 6C 6C  Hell": 16, 8 or 4 bytes on a line, as many as fit in 'width'
std::vector<std::u16string> FormatHexLines(const std::vector<uint8>& content, uint32 width);
} // namespace GView::View::ContainerViewer
