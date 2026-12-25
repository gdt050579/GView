#include "zip.hpp"

using namespace AppCUI;
using namespace AppCUI::Utils;
using namespace AppCUI::Application;
using namespace AppCUI::Controls;
using namespace GView::Utils;
using namespace GView;
using namespace GView::View;

constexpr uint32 PK{ 0x04034B50 };
constexpr uint32 PK_EMPTY{ 0x06054B50 };
constexpr uint32 PK_SPANNED{ 0x08074B50 };

constexpr string_view ZIP_ICON = "................"  // 1
                                 "...WWW.........."  // 2
                                 "..WYYYW........."  // 3
                                 ".WYYYYYWWWWWWW.."  // 4
                                 ".WbbbbybybbbbyW."  // 5
                                 ".WyyybyyybyybyW."  // 6
                                 ".WyybyybybbbbyW."  // 7
                                 ".WybyyybybyyyyW."  // 8
                                 ".WbbbbybybyyyyW."  // 9
                                 ".WyyyyyyyyyyyyW."  // 10
                                 "..WWWWWWWWWWWW.."  // 11
                                 "................"  // 12
                                 "................"  // 13
                                 "................"  // 14
                                 "................"  // 15
                                 "................"; // 16

GVIEW_PLUGIN_ENTRY_POINTS {
PLUGIN_EXPORT bool Validate(const AppCUI::Utils::BufferView& buf, const std::string_view& extension)
{
    CHECK(buf.GetLength() >= sizeof(PK), false, "");

    struct Magic {
        uint32 value;
    };
    auto magic = buf.GetObject<Magic>(0);
    CHECK(magic.IsValid(), false, "");

    if (magic->value == PK) {
        return true;
    }

    if (magic->value == PK_EMPTY) {
        return true;
    }

    if (magic->value == PK_SPANNED) {
        return true;
    }

    RETURNERROR(false, "Unknown ZIP format/standard!");
}

PLUGIN_EXPORT TypeInterface* CreateInstance()
{
    return new GView::Type::ZIP::ZIPFile();
}

void CreateBufferView(Reference<GView::View::WindowInterface> win, Reference<GView::Type::ZIP::ZIPFile> zip)
{
    BufferViewer::Settings settings{};
    zip->selectionZoneInterface = win->GetSelectionZoneInterfaceFromViewerCreation(settings);
}

void CreateContainerView(Reference<GView::View::WindowInterface> win, Reference<GView::Type::ZIP::ZIPFile> zip)
{
    ContainerViewer::Settings settings;

    settings.SetPathSeparator((char16) '/');
    settings.SetIcon(ZIP_ICON);
    settings.SetColumns({
          "n:&Filename,a:l,w:80",
          "n:&Type,a:l,w:20",
          "n:&Flags,a:r,w:40",
          "n:&Compressed Size,a:r,w:20",
          "n:&Uncompressed Size,a:r,w:20",
          "n:&Compression Method,a:r,w:20",
          "n:&Disk Number,a:r,w:20",
          "n:&Disk Offset,a:r,w:20",
    });

    settings.SetEnumerateCallback(win->GetObject()->GetContentType<GView::Type::ZIP::ZIPFile>().ToObjectRef<ContainerViewer::EnumerateInterface>());
    settings.SetOpenItemCallback(win->GetObject()->GetContentType<GView::Type::ZIP::ZIPFile>().ToObjectRef<ContainerViewer::OpenItemInterface>());
    settings.SetItemDetailsCallback(win->GetObject()->GetContentType<GView::Type::ZIP::ZIPFile>().ToObjectRef<ContainerViewer::ItemDetailsInterface>());

    win->CreateViewer(settings);
}

PLUGIN_EXPORT bool PopulateWindow(Reference<GView::View::WindowInterface> win)
{
    auto zip = win->GetObject()->GetContentType<GView::Type::ZIP::ZIPFile>();
    zip->Update();

    // add views
    CreateContainerView(win, zip);
    CreateBufferView(win, zip);

    // add panels
    win->AddPanel(Pointer<TabPage>(new GView::Type::ZIP::Panels::Information(win->GetObject(), zip)), true);
    win->AddPanel(Pointer<TabPage>(new GView::Type::ZIP::Panels::Objects(zip, win)), false);

    // HDF: the type observations of Init_T(x) (the chapter's implicit CheckType); an Office Open XML word processing
    // document (.docx, .docm) is a ZIP archive with a word/document.xml part, so it is both an archive and a Word document
    if (auto hdf = win->GetHDF(); hdf.IsValid()) {
        const auto subject               = win->GetSubject();
        const std::string_view archive[] = { "IsArchive" };
        hdf->DiscloseUnary(subject, archive, "parsed the ZIP central directory");
        if (zip->HasEntry(u8"word/document.xml")) {
            const std::string_view word[] = { "IsWord" };
            hdf->DiscloseUnary(subject, word, "the archive has the main part of a Word document (word/document.xml)");
            // the tool of a Word document: <CheckMacros>(x) and <CheckScripts>(x)
            zip->word.owner        = subject;
            zip->word.HasMacros    = hdf->Predicate("HasMacros");
            zip->word.HasScript    = hdf->Predicate("HasScript");
            zip->word.CheckMacros  = hdf->Action("CheckMacros");
            zip->word.CheckScripts = hdf->Action("CheckScripts");
            for (const auto action : { zip->word.CheckMacros, zip->word.CheckScripts })
                if (action != HDF::INVALID_ACTION_ID)
                    hdf->RegisterActionExecutor(action, subject, Reference<HDF::ActionExecutorInterface>(zip.operator->()));
        }
    }

    return true;
}

// static metadata: the HDF vocabulary the ZIP plugin discloses (checked against HDF.json by "GView hdf validate")
PLUGIN_EXPORT void RegisterPlugin(Reference<GView::PluginRegistry> registry)
{
    auto& v = registry->HDFVocabulary();
    v.Predicate("IsArchive", { { "x", "Subject" } }, "{x} is an archive");
    v.Predicate("IsWord", { { "x", "Subject" } }, "{x} is a Word document");
    v.Predicate("HasMacros", { { "x", "Subject" } }, "{x} has macros");
    v.Predicate("HasScript", { { "x", "Subject" } }, "{x} contains a script");
    v.Action("CheckMacros", { { "x", "Subject" } }, "Check {x} for macros");
    v.Action("CheckScripts", { { "x", "Subject" } }, "Check {x} for scripts");
}

PLUGIN_EXPORT void UpdateSettings(IniSection sect)
{
    static const std::initializer_list<std::string> patterns = {
        "magic:50 4b 03 04",
        "magic:50 4b 05 06", // empty archive
        "magic:50 4b 07 08", // spanned archive
    };

    sect["Pattern"]     = patterns;
    sect["Extension"]   = "zip";
    sect["Priority"]    = 1;
    sect["Description"] = "Archive file format (*.zip)";
}
}
