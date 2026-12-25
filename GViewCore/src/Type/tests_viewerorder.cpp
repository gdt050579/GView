#include "Internal.hpp"
#include <catch.hpp>

#include <memory>
#include <string>
#include <vector>

using namespace GView::Type;
using AppCUI::Utils::IniObject;

namespace
{
using Names   = std::vector<std::string>;
using Indexes = std::vector<uint32>;
using Viewers = std::vector<ViewerOrder::Viewer>;

// the order read from the value of the key, as it is written in the settings file
Names ReadOrder(std::string_view value)
{
    IniObject ini;
    REQUIRE(ini.CreateFromString(std::string("[Type.TEST]\nPriority = 1\nViewers = ").append(value).append("\n")));
    return ViewerOrder::Read(ini.GetSection("Type.TEST").GetValue("Viewers"));
}
Indexes SortBy(std::string_view value, const Viewers& viewers)
{
    return ViewerOrder::Sort(ReadOrder(value), viewers);
}

const Viewers PE = { { "Buffer", "Buffer View" }, { "Dissasm", "Dissasm View" } };
} // namespace

TEST_CASE("Viewers order: the names of the setting", "[ViewerOrder]")
{
    REQUIRE(ReadOrder("[DissasmViewer, BufferViewer]") == Names{ "dissasm", "buffer" });
    REQUIRE(ReadOrder("[\"Dissasm View\",'buffer_view' , TEXT]") == Names{ "dissasm", "buffer", "text" });
    REQUIRE(ReadOrder("DissasmViewer") == Names{ "dissasm" }); // one name, no brackets
    REQUIRE(ReadOrder("[StreamView]") == Names{ "stream" });
    REQUIRE(ReadOrder("[Buffer, BufferViewer, buffer]") == Names{ "buffer" }); // duplicates
    REQUIRE(ReadOrder("[View, Viewer]") == Names{ "view", "viewer" });         // never an empty name

    REQUIRE(ReadOrder("[]").empty());
    REQUIRE(ReadOrder("\"\"").empty());
    REQUIRE(ReadOrder("[\"\", \" \", \"-_\"]").empty());

    // no key
    IniObject ini;
    REQUIRE(ini.CreateFromString("[Type.TEST]\nPriority = 1\n"));
    REQUIRE(ViewerOrder::Read(ini.GetSection("Type.TEST").GetValue("Viewers")).empty());
}

TEST_CASE("Viewers order: the setting is bounded", "[ViewerOrder]")
{
    std::string list = "[";
    for (uint32 i = 0; i < ViewerOrder::MAX_ENTRIES + 10; i++)
        list.append("name").append(std::to_string(i)).append(",");
    list.append("Buffer]");
    const auto order = ReadOrder(list);
    REQUIRE(order.size() == ViewerOrder::MAX_ENTRIES);
    REQUIRE(order.back() == "name31");

    const std::string longest(ViewerOrder::MAX_NAME_LENGTH, 'a');
    REQUIRE(ReadOrder("[" + longest + "a, Buffer]") == Names{ "buffer" });
    REQUIRE(ReadOrder("[" + longest + ", Buffer]") == Names{ longest, "buffer" });
}

TEST_CASE("Viewers order: the listed viewers come first", "[ViewerOrder]")
{
    REQUIRE(SortBy("[DissasmViewer, BufferViewer]", PE) == Indexes{ 1, 0 });
    REQUIRE(SortBy("[BufferViewer, DissasmViewer]", PE) == Indexes{ 0, 1 });
    REQUIRE(SortBy("dissasm", PE) == Indexes{ 1, 0 });

    // the others stay as they were, after them
    const Viewers four = { { "Buffer", "Buffer View" }, { "Text", "Text View" }, { "Image", "Image View" }, { "Dissasm", "Dissasm View" } };
    REQUIRE(SortBy("[Image]", four) == Indexes{ 2, 0, 1, 3 });
    REQUIRE(SortBy("[Dissasm, Text]", four) == Indexes{ 3, 1, 0, 2 });
}

TEST_CASE("Viewers order: nothing to change", "[ViewerOrder]")
{
    REQUIRE(ViewerOrder::Sort({}, PE) == Indexes{ 0, 1 });
    REQUIRE(SortBy("[]", PE) == Indexes{ 0, 1 });
    REQUIRE(SortBy("[NoSuchViewer, Grid]", PE) == Indexes{ 0, 1 });
    REQUIRE(SortBy("[Dissasm]", {}).empty());
    REQUIRE(SortBy("[Dissasm]", { { "Buffer", "Buffer View" } }) == Indexes{ 0 });

    // unknown names and duplicates do not count
    REQUIRE(SortBy("[NoSuchViewer, Dissasm, Grid, Dissasm, Buffer]", PE) == Indexes{ 1, 0 });
}

TEST_CASE("Viewers order: viewers of the same kind", "[ViewerOrder]")
{
    const Viewers viewers = { { "Buffer", "Buffer View" }, { "Dissasm", "Dissasm View" }, { "Buffer", "Raw Data" }, { "Container", "StreamView" } };
    // the kind is for all of them
    REQUIRE(SortBy("[Dissasm, Buffer]", viewers) == Indexes{ 1, 0, 2, 3 });
    // the name given by the plugin is for one of them, wherever the kind is
    REQUIRE(SortBy("[\"raw data\"]", viewers) == Indexes{ 2, 0, 1, 3 });
    REQUIRE(SortBy("[RawData, Buffer]", viewers) == Indexes{ 2, 0, 1, 3 });
    REQUIRE(SortBy("[Buffer, Dissasm, RawData]", viewers) == Indexes{ 0, 1, 2, 3 });
    REQUIRE(SortBy("[Container, Dissasm]", viewers) == Indexes{ 3, 1, 0, 2 });
    REQUIRE(SortBy("[StreamView, Dissasm]", viewers) == Indexes{ 3, 1, 0, 2 });

    // same kind and same name: the order of the plugin
    REQUIRE(SortBy("[Grid]", { { "Buffer", "A" }, { "Grid", "B" }, { "Grid", "B" } }) == Indexes{ 1, 2, 0 });
    // a kind is not the name of a viewer of another kind
    REQUIRE(SortBy("[Text]", { { "Lexical", "Text View" }, { "Text", "Notes" } }) == Indexes{ 1, 0 });
}

TEST_CASE("Viewers order: a type plugin reads its setting", "[ViewerOrder]")
{
    IniObject ini;
    REQUIRE(ini.CreateFromString("[Type.A]\nDescription = A\nviewers = [DissasmViewer, BufferViewer]\n[Type.B]\nDescription = B\nPriority = 1\n"));
    Plugin a, b;
    REQUIRE(a.Init(ini.GetSection("Type.A")));
    REQUIRE(b.Init(ini.GetSection("Type.B")));
    REQUIRE(a.GetViewersOrder() == Names{ "dissasm", "buffer" });
    REQUIRE(b.GetViewersOrder().empty());
}

namespace
{
class OrderTestType : public GView::TypeInterface
{
  public:
    std::string_view GetTypeName() override
    {
        return "TEST";
    }
    void RunCommand(std::string_view) override
    {
    }
    bool UpdateKeys(GView::KeyboardControlsInterface*) override
    {
        return true;
    }
    GView::Utils::JsonBuilderInterface* GetSmartAssistantContext(const std::string_view&, std::string_view) override
    {
        return nullptr;
    }
    uint32 GetSelectionZonesCount() override
    {
        return 0;
    }
    SelectionZone GetSelectionZone(uint32) override
    {
        return {};
    }
};

// a container without items
struct NoItems : GView::View::ContainerViewer::EnumerateInterface {
    bool BeginIteration(std::u16string_view, AppCUI::Controls::TreeViewItem) override
    {
        return false;
    }
    bool PopulateItem(AppCUI::Controls::TreeViewItem) override
    {
        return false;
    }
};

// the names of the viewers of a started file window: the one that is shown first, then in the order of the "next view" command
Names WindowViewers(std::string_view setting)
{
    REQUIRE(AppCUI::Application::InitForTests(100, 30));
    Names names;
    {
        IniObject ini;
        REQUIRE(ini.CreateFromString(std::string("[Type.TEST]\nDescription = test\nPriority = 1\n").append(setting)));
        Plugin plugin;
        REQUIRE(plugin.Init(ini.GetSection("Type.TEST")));

        const std::string text = "some text\nof a file\n";
        auto file              = std::make_unique<AppCUI::OS::MemoryFile>();
        REQUIRE(file->Create(text.data(), text.size()));
        GView::Utils::DataCache cache;
        REQUIRE(cache.Init(std::move(file), 0x10000));
        OrderTestType contentType; // not released by the object
        NoItems noItems;
        auto object = std::make_unique<GView::Object>(GView::Object::Type::MemoryBuffer, std::move(cache), &contentType, "test", "test", 0);

        GView::App::FileWindow window(std::move(object), nullptr, &plugin);
        GView::View::BufferViewer::Settings buffer;
        GView::View::ContainerViewer::Settings container, streams;
        GView::View::DissasmViewer::Settings dissasm;
        for (auto* settings : { &container, &streams }) {
            settings->SetColumns({ "n:Name,w:20" });
            settings->SetEnumerateCallback(&noItems);
        }
        REQUIRE(streams.SetName("StreamView"));
        REQUIRE(window.CreateViewer(buffer));
        REQUIRE(window.CreateViewer(container));
        REQUIRE(window.CreateViewer(streams));
        REQUIRE(window.CreateViewer(dissasm));
        window.Start();

        const uint32 count = window.GetViewsCount();
        REQUIRE(count == 4);
        for (uint32 i = 0; i < count; i++) {
            REQUIRE((window.GetCurrentView() == window.GetViewByIndex(i)));
            for (uint32 j = 0; j < count; j++)
                REQUIRE(window.GetViewByIndex(j)->IsVisible() == (i == j)); // one viewer is shown
            names.emplace_back(window.GetCurrentView()->GetName());
            window.OnEvent(nullptr, AppCUI::Controls::Event::Command, GView::App::InstanceCommands::CMD_NEXT_VIEW);
        }
        REQUIRE((window.GetCurrentView() == window.GetViewByIndex(0))); // and around
    }
    (void) AppCUI::Application::RunTestScript(""); // no events: it ends the application
    return names;
}
} // namespace

TEST_CASE("Viewers order: the viewers of a file window", "[ViewerOrder]")
{
    const Names original = { "Buffer View", "Container View", "StreamView", "Dissasm View" };
    REQUIRE(WindowViewers("") == original);
    REQUIRE(WindowViewers("Viewers = []\n") == original);
    REQUIRE(WindowViewers("Viewers = [NoSuchViewer]\n") == original);
    REQUIRE(WindowViewers("Viewers = [DissasmViewer, BufferViewer]\n") == Names{ "Dissasm View", "Buffer View", "Container View", "StreamView" });
    REQUIRE(WindowViewers("Viewers = ContainerViewer\n") == Names{ "Container View", "StreamView", "Buffer View", "Dissasm View" });
    REQUIRE(WindowViewers("Viewers = StreamView\n") == Names{ "StreamView", "Buffer View", "Container View", "Dissasm View" });
}
