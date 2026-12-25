// Unit tests for the item details of the container viewer: what is kept from a plugin, the preview (text or hex) and the layout
// of the areas. The content of an item comes from a file: malformed and oversized input is exercised.

#include "ContainerViewer.hpp"

#include <catch.hpp>
#include <zlib.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

using namespace GView::View::ContainerViewer;

namespace
{
class DetailsCallback : public ItemDetailsInterface
{
  public:
    std::function<bool(ItemDetails&)> fill;
    uint32 calls{ 0 };
    uint32 maxPreviewSize{ 0 };
    std::u16string path;

    bool OnItemDetails(std::u16string_view itemPath, AppCUI::Controls::TreeViewItem, uint32 maxSize, ItemDetails& details) override
    {
        calls++;
        maxPreviewSize = maxSize;
        path           = itemPath;
        return fill(details);
    }
};

BufferView View(std::string_view bytes)
{
    return BufferView(reinterpret_cast<const uint8*>(bytes.data()), bytes.size());
}

ItemPreview MakePreview(std::string_view bytes, bool cut = false)
{
    ItemPreview preview;
    preview.content.assign(bytes.begin(), bytes.end());
    preview.cut = cut;
    return preview;
}

bool IsText(std::string_view bytes, bool cut = false)
{
    std::u16string text;
    return DecodePreviewText(MakePreview(bytes, cut), text);
}

std::u16string Decode(std::string_view bytes, bool cut = false)
{
    std::u16string text;
    REQUIRE(DecodePreviewText(MakePreview(bytes, cut), text));
    return text;
}

std::string Deflate(const std::string& input)
{
    z_stream stream;
    memset(&stream, 0, sizeof(stream));
    REQUIRE(deflateInit2(&stream, Z_BEST_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK);
    std::string output(deflateBound(&stream, static_cast<uLong>(input.size())), '\0');
    stream.next_in   = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
    stream.avail_in  = static_cast<uInt>(input.size());
    stream.next_out  = reinterpret_cast<Bytef*>(output.data());
    stream.avail_out = static_cast<uInt>(output.size());
    REQUIRE(deflate(&stream, Z_FINISH) == Z_STREAM_END);
    output.resize(output.size() - stream.avail_out);
    deflateEnd(&stream);
    return output;
}

// the right end of the last visible area is the right end of the viewer, and the areas do not overlap
void CheckAreas(const ItemAreasLayout& layout, int32 width)
{
    int32 x = ITEM_AREAS_LEFT;
    for (const auto& area : { layout.properties, layout.metadata, layout.preview }) {
        if (area.width == 0)
            continue;
        REQUIRE(area.width > 0);
        REQUIRE(area.x == x);
        x += area.width;
    }
    if (width > ITEM_AREAS_LEFT)
        REQUIRE(x == width);
}
} // namespace

TEST_CASE("Container item details: callback paths", "[ContainerViewer]")
{
    ItemDetails details;
    auto& data = GetItemDetailsData(details);

    SECTION("no callback")
    {
        REQUIRE_FALSE(QueryItemDetails(nullptr, u"a", {}, details));
        REQUIRE(data.fields.empty());
        REQUIRE(data.preview.content.empty());
    }
    SECTION("metadata only")
    {
        DetailsCallback callback;
        callback.fill = [](ItemDetails& d) { return d.AddField("Name", "a.txt"); };
        REQUIRE(QueryItemDetails(&callback, u"dir/a.txt", {}, details));
        REQUIRE(callback.calls == 1);
        REQUIRE(callback.path == u"dir/a.txt");
        REQUIRE(callback.maxPreviewSize == MAX_PREVIEW_SIZE);
        REQUIRE(data.fields.size() == 1);
        REQUIRE(data.fields[0].name == u"Name");
        REQUIRE(data.fields[0].value == u"a.txt");
        REQUIRE(data.preview.content.empty());
    }
    SECTION("preview only")
    {
        DetailsCallback callback;
        callback.fill = [](ItemDetails& d) { return d.SetPreview(View("abc")); };
        REQUIRE(QueryItemDetails(&callback, u"a", {}, details));
        REQUIRE(data.fields.empty());
        REQUIRE(data.preview.content.size() == 3);
        REQUIRE_FALSE(data.preview.cut);
    }
    SECTION("nothing is kept when the plugin has no details, nor from the previous item")
    {
        DetailsCallback callback;
        REQUIRE(details.AddField("Previous", "item"));
        callback.fill = [](ItemDetails& d) {
            d.AddField("Name", "a");
            d.SetPreview(View("abc"));
            return false;
        };
        REQUIRE_FALSE(QueryItemDetails(&callback, u"a", {}, details));
        REQUIRE(data.fields.empty());
        REQUIRE(data.preview.content.empty());
        callback.fill = [](ItemDetails&) { return true; };
        REQUIRE_FALSE(QueryItemDetails(&callback, u"a", {}, details));
    }
}

TEST_CASE("Container item details: bounds", "[ContainerViewer]")
{
    ItemDetails details;
    auto& data = GetItemDetailsData(details);

    for (uint32 i = 0; i < ItemDetails::MAX_FIELDS; i++)
        REQUIRE(details.AddField("Name", "value"));
    REQUIRE_FALSE(details.AddField("Name", "value"));
    REQUIRE(data.fields.size() == ItemDetails::MAX_FIELDS);

    data = {};
    REQUIRE(details.AddField("Name", std::string_view(std::string(70000, 'x'))));
    REQUIRE(data.fields[0].value.size() == ItemDetails::MAX_TEXT_LENGTH);

    REQUIRE_FALSE(details.SetPreview(BufferView()));
    const std::string large(MAX_PREVIEW_SIZE * 3, 'x');
    REQUIRE(details.SetPreview(View(large)));
    REQUIRE(data.preview.content.size() == MAX_PREVIEW_SIZE);
    REQUIRE(data.preview.cut);
    // an empty content replaces the previous one
    REQUIRE_FALSE(details.SetPreview(BufferView()));
    REQUIRE(data.preview.content.empty());
}

TEST_CASE("Container item details: names can not disturb the screen", "[ContainerViewer]")
{
    REQUIRE(ToDisplayableText(u"a\r\nb\x1b[31m") == u"a..b.[31m");
    REQUIRE(ToDisplayableText(u"invoice\u202Efdp.exe") == u"invoice.fdp.exe");
    REQUIRE(ToDisplayableText(u"\xD83D\xDE00") == u"\xD83D\xDE00");
    REQUIRE(ToDisplayableText(std::u16string(1, static_cast<char16_t>(0xD83D))) == u".");
    REQUIRE(ToDisplayableText(u"\x0219i") == u"\x0219i");
}

TEST_CASE("Container item details: deflated preview", "[ContainerViewer]")
{
    ItemDetails details;
    auto& preview = GetItemDetailsData(details).preview;

    SECTION("complete stream")
    {
        const auto stream = Deflate("hello, hello, hello");
        REQUIRE(details.SetDeflatedPreview(View(stream)));
        REQUIRE(std::string(preview.content.begin(), preview.content.end()) == "hello, hello, hello");
        REQUIRE_FALSE(preview.cut);
    }
    SECTION("a stream of exactly the maximum size and a much larger one")
    {
        REQUIRE(details.SetDeflatedPreview(View(Deflate(std::string(MAX_PREVIEW_SIZE, 'a')))));
        REQUIRE(preview.content.size() == MAX_PREVIEW_SIZE);
        const auto bomb = Deflate(std::string(32 * 1024 * 1024, 'a'));
        REQUIRE(details.SetDeflatedPreview(View(bomb)));
        REQUIRE(preview.content.size() == MAX_PREVIEW_SIZE);
        REQUIRE(preview.cut);
    }
    SECTION("truncated stream: what is before the end")
    {
        std::string text;
        for (uint32 i = 0; i < 400; i++)
            text += std::to_string(i * 7919) + " ";
        const auto stream = Deflate(text);
        REQUIRE(details.SetDeflatedPreview(View(std::string_view(stream).substr(0, stream.size() / 2))));
        REQUIRE(preview.cut);
        REQUIRE(text.compare(0, preview.content.size(), std::string(preview.content.begin(), preview.content.end())) == 0);
    }
    SECTION("no output")
    {
        REQUIRE_FALSE(details.SetDeflatedPreview(BufferView()));
        REQUIRE_FALSE(details.SetDeflatedPreview(View(Deflate(""))));
        REQUIRE_FALSE(details.SetDeflatedPreview(View("\xFF\xFF\xFF\xFF")));
        // a series of empty stored blocks longer than what is read, then a block with data
        std::string blocks;
        while (blocks.size() <= ItemDetails::MAX_COMPRESSED_PREVIEW)
            blocks += std::string("\x00\x00\x00\xFF\xFF", 5);
        blocks += Deflate("data");
        REQUIRE_FALSE(details.SetDeflatedPreview(View(blocks)));
        REQUIRE(preview.content.empty());
    }
    SECTION("any input is bounded")
    {
        uint32 state = 12345;
        for (uint32 round = 0; round < 500; round++) {
            std::string noise(1 + round, '\0');
            for (auto& ch : noise) {
                state = state * 1103515245u + 12345u;
                ch    = static_cast<char>(state >> 16);
            }
            details.SetDeflatedPreview(View(noise));
            REQUIRE(preview.content.size() <= MAX_PREVIEW_SIZE);
        }
    }
}

TEST_CASE("Container item preview: text or binary", "[ContainerViewer]")
{
    REQUIRE(Decode("line 1\r\n\tline 2\n") == u"line 1\r\n\tline 2\n");
    REQUIRE(
          Decode("\xEF\xBB\xBF"
                 "abc") == u"abc");
    REQUIRE(Decode("\xC8\x99i") == u"\x0219i");
    REQUIRE(
          Decode(std::string_view(
                "\xFF\xFE"
                "a\0b\0",
                6)) == u"ab");
    // text direction characters are not written to the screen
    REQUIRE(
          Decode("a\xE2\x80\xAE"
                 "b") == u"a.b");
    REQUIRE(Decode("\xF0\x9F\x98\x80") == u"\xFFFD");

    REQUIRE_FALSE(IsText(""));
    REQUIRE_FALSE(IsText(std::string_view("MZ\x90\0\x03\0\0\0", 8)));
    REQUIRE_FALSE(IsText(std::string_view("mostly text with one zero\0", 26)));
    REQUIRE_FALSE(IsText("mostly text with an escape \x1b[31m"));
    REQUIRE_FALSE(IsText("mostly text with an invalid byte \xFF and more"));
    REQUIRE_FALSE(IsText("\xEF\xBB\xBF")); // a mark and no text

    // a character cut by the limit of the preview, and the same bytes at the end of a complete item
    REQUIRE(Decode("some text \xE2\x80", true) == u"some text ");
    REQUIRE_FALSE(IsText("some text \xE2\x80", false));
    REQUIRE_FALSE(IsText("some text \x80", true));
    REQUIRE_FALSE(IsText("some \xE2\x80 text after it", true));
}

TEST_CASE("Container item preview: text lines", "[ContainerViewer]")
{
    using Lines = std::vector<std::u16string>;
    REQUIRE(FormatTextLines(u"a\r\nb\rc\n\nd", 10) == Lines{ u"a", u"b", u"c", u"", u"d" });
    REQUIRE(FormatTextLines(u"a\n", 10) == Lines{ u"a" });
    REQUIRE(FormatTextLines(u"abcdefgh", 4) == Lines{ u"abcd", u"efgh" });
    REQUIRE(FormatTextLines(u"abcd\nx", 4) == Lines{ u"abcd", u"x" });
    REQUIRE(FormatTextLines(u"a\tb\t\tc", 20) == Lines{ u"a   b       c" });
    REQUIRE(FormatTextLines(u"", 10).empty());
    REQUIRE(FormatTextLines(u"abc", 0).empty());
    for (uint32 width = 1; width < 12; width++)
        for (const auto& line : FormatTextLines(u"\t\t\tab\tcdefghijkl\t", width))
            REQUIRE(line.size() <= width);
}

TEST_CASE("Container item preview: hex lines", "[ContainerViewer]")
{
    const std::vector<uint8> content = { 0x4D, 0x5A, 0x90, 0x00, 0x7E, 0x7F };
    REQUIRE(FormatHexLines(content, 23) == std::vector<std::u16string>{ u"0000  4D 5A 90 00  MZ..", u"0004  7E 7F        ~." });
    REQUIRE(FormatHexLines(content, 39) == std::vector<std::u16string>{ u"0000  4D 5A 90 00 7E 7F        MZ..~." });
    REQUIRE(FormatHexLines({}, 80).empty());

    const std::vector<uint8> full(MAX_PREVIEW_SIZE, 0x41);
    REQUIRE(FormatHexLines(full, 71).size() == MAX_PREVIEW_SIZE / 16);
    REQUIRE(FormatHexLines(full, 70).size() == MAX_PREVIEW_SIZE / 8);
    REQUIRE(FormatHexLines(full, 38).size() == MAX_PREVIEW_SIZE / 4);
    REQUIRE(FormatHexLines(full, 71).back().substr(0, 4) == u"0FF0");
    for (const auto width : { 23u, 39u, 50u, 71u, 200u })
        for (const auto& line : FormatHexLines(full, width))
            REQUIRE(line.size() <= width);
}

TEST_CASE("Container item areas: layout", "[ContainerViewer]")
{
    for (int32 width = 0; width < 300; width++) {
        for (uint32 mask = 0; mask < 8; mask++) {
            const bool properties = (mask & 1) != 0, metadata = (mask & 2) != 0, preview = (mask & 4) != 0;
            const auto layout = ComputeItemAreasLayout(width, properties, metadata, preview);
            CheckAreas(layout, width);
            REQUIRE((metadata || layout.metadata.width == 0));
            REQUIRE((preview || layout.preview.width == 0));
            REQUIRE((layout.metadata.width == 0 || layout.metadata.width >= ITEM_AREA_MIN_WIDTH));
            REQUIRE((layout.preview.width == 0 || layout.preview.width >= ITEM_AREA_MIN_WIDTH));
            // something is always there
            REQUIRE(layout.properties.width + layout.metadata.width + layout.preview.width > 0);
        }
    }
    // 80 columns: both areas; narrow: the metadata, then only the properties
    auto layout = ComputeItemAreasLayout(78, true, true, true);
    REQUIRE((layout.properties.width == 0 && layout.metadata.width > 0 && layout.preview.width > 0));
    layout = ComputeItemAreasLayout(60, true, true, true);
    REQUIRE((layout.properties.width == 0 && layout.metadata.width == 43 && layout.preview.width == 0));
    layout = ComputeItemAreasLayout(40, true, true, true);
    REQUIRE((layout.properties.width == 23 && layout.metadata.width == 0 && layout.preview.width == 0));
    // wide: all three
    layout = ComputeItemAreasLayout(200, true, true, true);
    REQUIRE((layout.properties.width > 0 && layout.metadata.width > 0 && layout.preview.width > 0));
}
