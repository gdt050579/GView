#include "ItemDetails.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstring>

namespace GView::View::ContainerViewer
{
using namespace GView::Utils::CharacterEncoding;

constexpr uint32 TAB_SIZE = 4;

static bool IsDisplayable(uint32 ch)
{
    if ((ch < 0x20) || ((ch >= 0x7F) && (ch < 0xA0)) || (ch == 0xAD) || (ch == 0x61C))
        return false;
    if (((ch >= 0x200B) && (ch <= 0x200F)) || ((ch >= 0x2028) && (ch <= 0x202E)) || ((ch >= 0x2060) && (ch <= 0x206F)))
        return false; // zero width characters, line separators, text direction
    if ((ch >= 0xD800) && (ch <= 0xDFFF))
        return false;
    return (ch != 0xFEFF) && ((ch < 0xFFF9) || (ch > 0xFFFB)) && (ch != 0xFFFE) && (ch != 0xFFFF);
}

std::u16string ToDisplayableText(std::u16string_view text)
{
    std::u16string result(text);
    for (size_t i = 0; i < result.size(); i++) {
        if (IsHighSurrogate(result[i]) && (i + 1 < result.size()) && IsLowSurrogate(result[i + 1])) {
            i++;
            continue;
        }
        if (!IsDisplayable(result[i]))
            result[i] = u'.';
    }
    return result;
}

// ItemDetails (the public API)
ItemDetails::ItemDetails() : data(new ItemDetailsData())
{
}
ItemDetails::~ItemDetails()
{
    delete reinterpret_cast<ItemDetailsData*>(this->data);
    this->data = nullptr;
}
ItemDetailsData& GetItemDetailsData(ItemDetails& details)
{
    return *reinterpret_cast<ItemDetailsData*>(details.data);
}
static std::u16string ToFieldText(const ConstString& text)
{
    AppCUI::Utils::UnicodeStringBuilder builder;
    if (!builder.Set(text))
        return {};
    return ToDisplayableText(builder.ToStringView().substr(0, ItemDetails::MAX_TEXT_LENGTH));
}
bool ItemDetails::AddField(string_view name, const ConstString& value, ListViewItem::Type itemType)
{
    auto& fields = GetItemDetailsData(*this).fields;
    CHECK(fields.size() < MAX_FIELDS, false, "Too many fields");
    fields.push_back({ ToFieldText(name), ToFieldText(value), itemType });
    return true;
}
bool ItemDetails::SetPreview(const BufferView& content)
{
    auto& preview = GetItemDetailsData(*this).preview;
    preview       = {};
    if ((!content.IsValid()) || (content.GetLength() == 0))
        return false;
    const auto size = (std::min<size_t>) (content.GetLength(), MAX_PREVIEW_SIZE);
    preview.content.assign(content.GetData(), content.GetData() + size);
    preview.cut = size == MAX_PREVIEW_SIZE;
    return true;
}
bool ItemDetails::SetDeflatedPreview(const BufferView& compressed)
{
    auto& preview = GetItemDetailsData(*this).preview;
    preview       = {};
    if ((!compressed.IsValid()) || (compressed.GetLength() == 0))
        return false;

    // both the input and the output are bounded, so is the work (an endless series of empty blocks stops with the input)
    std::vector<uint8> output(MAX_PREVIEW_SIZE);
    z_stream stream;
    memset(&stream, 0, sizeof(stream));
    stream.next_in   = const_cast<Bytef*>(compressed.GetData());
    stream.avail_in  = static_cast<uInt>((std::min<size_t>) (compressed.GetLength(), MAX_COMPRESSED_PREVIEW));
    stream.next_out  = output.data();
    stream.avail_out = MAX_PREVIEW_SIZE;
    CHECK(inflateInit2(&stream, -MAX_WBITS) == Z_OK, false, "");
    const auto result   = inflate(&stream, Z_SYNC_FLUSH);
    const auto produced = MAX_PREVIEW_SIZE - stream.avail_out;
    inflateEnd(&stream);

    if (((result != Z_OK) && (result != Z_STREAM_END) && (result != Z_BUF_ERROR)) || (produced == 0))
        return false;
    output.resize(produced);
    preview.content = std::move(output);
    preview.cut     = result != Z_STREAM_END;
    return true;
}

bool QueryItemDetails(Reference<ItemDetailsInterface> callback, std::u16string_view path, AppCUI::Controls::TreeViewItem item, ItemDetails& details)
{
    auto& data = GetItemDetailsData(details);
    data       = {};
    if (!callback.IsValid())
        return false;
    if (!callback->OnItemDetails(path, item, MAX_PREVIEW_SIZE, details))
        data = {};
    return (!data.fields.empty()) || (!data.preview.content.empty());
}

ItemAreasLayout ComputeItemAreasLayout(int32 width, bool hasProperties, bool hasMetadata, bool hasPreview)
{
    ItemAreasLayout layout;
    int32 left = ITEM_AREAS_LEFT;
    int32 room = (std::max)(width - left, 0);

    if ((room < ITEM_AREA_MIN_WIDTH) || ((!hasMetadata) && (!hasPreview))) {
        layout.properties = { left, (std::max)(room, 1) }; // the viewer of a container without item details
        return layout;
    }
    if (hasProperties && (width >= ITEM_PROPERTIES_MIN_ROOM)) {
        layout.properties = { left, room / 3 };
        left += layout.properties.width;
        room -= layout.properties.width;
    }
    if (hasMetadata && hasPreview && (room >= 2 * ITEM_AREA_MIN_WIDTH)) {
        layout.metadata = { left, std::clamp(room * 2 / 5, ITEM_AREA_MIN_WIDTH, ITEM_METADATA_MAX_WIDTH) };
        layout.preview  = { left + layout.metadata.width, room - layout.metadata.width };
    } else if (hasMetadata) {
        layout.metadata = { left, room };
    } else {
        layout.preview = { left, room };
    }
    return layout;
}

bool DecodePreviewText(const ItemPreview& preview, std::u16string& text)
{
    text.clear();
    if (preview.content.empty())
        return false;

    uint32 bomLength = 0;
    auto encoding    = AnalyzeBufferForEncoding(BufferView(preview.content.data(), preview.content.size()), true, bomLength);
    if (encoding == Encoding::Binary)
        return false;
    if (encoding == Encoding::Ascii)
        encoding = Encoding::UTF8; // the only multi-byte character can be the one cut at the end

    auto p         = preview.content.data() + bomLength;
    const auto end = preview.content.data() + preview.content.size();
    text.reserve(preview.content.size());
    while (p < end) {
        ExpandedCharacter ch;
        const bool valid = ch.FromEncoding(encoding, p, end) && (!((ch.GetCodePoint() >= 0xD800) && (ch.GetCodePoint() <= 0xDFFF)));
        if (!valid) {
            // the longest character has 4 bytes: anything shorter at the end can be a character that was cut
            if (preview.cut && (end - p < 4) && ((encoding != Encoding::UTF8) || (*p >= 0xC2)))
                break;
            text.clear();
            return false;
        }
        const auto codePoint = ch.GetCodePoint();
        const bool control   = (codePoint < 0x20) || (codePoint == 0x7F);
        if (control && (codePoint != '\n') && (codePoint != '\r') && (codePoint != '\t')) {
            text.clear();
            return false;
        }
        text.push_back(control ? static_cast<char16_t>(codePoint) : (IsDisplayable(codePoint) ? ch.GetChar() : u'.'));
        p += ch.Length();
    }
    return !text.empty();
}

std::vector<std::u16string> FormatTextLines(std::u16string_view text, uint32 width)
{
    std::vector<std::u16string> lines;
    std::u16string line;
    if (width == 0)
        return lines;

    const auto add = [&](char16_t ch) {
        if (line.size() == width) {
            lines.push_back(std::move(line));
            line.clear();
        }
        line.push_back(ch);
    };
    for (size_t i = 0; i < text.size(); i++) {
        const auto ch = text[i];
        if ((ch == u'\r') || (ch == u'\n')) {
            if ((ch == u'\r') && (i + 1 < text.size()) && (text[i + 1] == u'\n'))
                i++;
            lines.push_back(std::move(line));
            line.clear();
        } else if (ch == u'\t') {
            for (auto count = TAB_SIZE - (line.size() % TAB_SIZE); count > 0; count--)
                add(u' ');
        } else {
            add(ch);
        }
    }
    if (!line.empty())
        lines.push_back(std::move(line));
    return lines;
}

std::vector<std::u16string> FormatHexLines(const std::vector<uint8>& content, uint32 width)
{
    constexpr std::u16string_view digits = u"0123456789ABCDEF";
    // 4 digits, "xx " for each byte with one more space before and after them, one character for each byte
    size_t perLine = 16;
    while ((perLine > 4) && (7 + 4 * perLine > width))
        perLine /= 2;

    std::vector<std::u16string> lines;
    lines.reserve(content.size() / perLine + 1);
    for (size_t offset = 0; offset < content.size(); offset += perLine) {
        std::u16string line;
        line.reserve(7 + 4 * perLine);
        for (int32 shift = 12; shift >= 0; shift -= 4)
            line.push_back(digits[(offset >> shift) & 0xF]);
        line += u"  ";
        const auto count = (std::min)(perLine, content.size() - offset);
        for (size_t i = 0; i < perLine; i++) {
            if (i < count) {
                line.push_back(digits[content[offset + i] >> 4]);
                line.push_back(digits[content[offset + i] & 0xF]);
                line.push_back(u' ');
            } else {
                line += u"   ";
            }
        }
        line.push_back(u' ');
        for (size_t i = 0; i < count; i++) {
            const auto value = content[offset + i];
            line.push_back(((value >= 0x20) && (value < 0x7F)) ? static_cast<char16_t>(value) : u'.');
        }
        lines.push_back(std::move(line));
    }
    return lines;
}
} // namespace GView::View::ContainerViewer
