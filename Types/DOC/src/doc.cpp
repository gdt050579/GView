#include "doc.hpp"
#include <string>
#include <locale>
#include <codecvt>

using namespace AppCUI;
using namespace AppCUI::Utils;
using namespace AppCUI::Application;
using namespace AppCUI::Controls;
using namespace GView::Utils;
using namespace GView::Type;
using namespace GView;
using namespace GView::View;

                                 
constexpr string_view DOC_ICON = "1111111111111111" // 5
                                 "1wwwwwwwww111111"  // 6
                                 "1w11111111w11111"  // 7
                                 "1w111111111w1111"  // 8
                                 "1w1111111111w111"  // 9
                                 "1w11111111111w11"  // 9
                                 "1w111111111111w1"  // 9
                                 "1w1www1www1111w1"  // 9
                                 "1w111111111111w1"  // 10
                                 "1w1wwwww1wwww1w1"  // 11
                                 "1w111111111111w1"  // 12
                                 "1w1wwwwwwwww11w1"  // 12
                                 "1w111111111111w1"  // 13
                                 "1w111111111111w1"  // 14
                                 "1wwwwwwwwwwwwww1"  // 15
                                 "1111111111111111"; // 16

void CreateContainerView(Reference<GView::View::WindowInterface> win, Reference<DOC::DOCFile> doc)
{
    ContainerViewer::Settings settings;

    const auto hex = NumericFormat{ NumericFormatFlags::HexPrefix, 16 };

    NumericFormatter nf; // should not use the same numerical formatter for multiple operations, but AddProperty owns the given string so it's fine
    settings.AddProperty("Sector size", nf.ToString(doc->sectorSize, hex));
    settings.AddProperty("Mini sector size", nf.ToString(doc->miniSectorSize, hex));
    settings.AddProperty("Mini stream cutoff", nf.ToString(doc->miniStreamCutoffSize, hex));

    settings.SetIcon(DOC_ICON);
    settings.SetColumns({
          "n:&Module name,a:l,w:30",
          "n:&Stream name,a:c,w:40",
          "n:&Size,a:c,w:15",
          "n:&Doc String,a:c,w:100",
    });

    settings.SetEnumerateCallback(win->GetObject()->GetContentType<DOC::DOCFile>().ToObjectRef<ContainerViewer::EnumerateInterface>());
    settings.SetOpenItemCallback(win->GetObject()->GetContentType<DOC::DOCFile>().ToObjectRef<ContainerViewer::OpenItemInterface>());

    win->CreateViewer(settings);
}

GVIEW_PLUGIN_ENTRY_POINTS {
PLUGIN_EXPORT bool Validate(const AppCUI::Utils::BufferView& buf, const std::string_view& extension)
{
    return true;
}
PLUGIN_EXPORT TypeInterface* CreateInstance()
{
    return new DOC::DOCFile();
}

PLUGIN_EXPORT bool PopulateWindow(Reference<WindowInterface> win)
{
    auto doc = win->GetObject()->GetContentType<DOC::DOCFile>();

    if (!doc->ProcessData()) {
        AppCUI::Dialogs::MessageBox::ShowError("Error", "Incorrect format!");
        return false;
    }

    CreateContainerView(win, doc);
    win->AddPanel(Pointer<TabPage>(new DOC::Panels::Information(doc)), true);

    // HDF: the type observation of Init_T(x) (the chapter's implicit CheckType): a compound file with a WordDocument
    // stream is a Word 97-2003 document (this plugin opens only compound files that contain a VBA project)
    if (auto hdf = win->GetHDF(); hdf.IsValid()) {
        if (doc->HasRootEntry(u"WordDocument")) {
            const std::string_view types[] = { "IsWord" };
            hdf->DiscloseUnary(win->GetSubject(), types, "the compound file has a WordDocument stream");
            // the tool of a Word document with a VBA project: <CheckMacros>(x)
            doc->hdfOwner       = win->GetSubject();
            doc->hdfHasMacros   = hdf->Predicate("HasMacros");
            doc->hdfCheckMacros = hdf->Action("CheckMacros");
            if (doc->hdfCheckMacros != HDF::INVALID_ACTION_ID)
                hdf->RegisterActionExecutor(doc->hdfCheckMacros, win->GetSubject(), Reference<HDF::ActionExecutorInterface>(doc.operator->()));
        }
    }

    return true;
}
// static metadata: the HDF vocabulary the DOC plugin discloses (checked against HDF.json by "GView hdf validate")
PLUGIN_EXPORT void RegisterPlugin(Reference<GView::PluginRegistry> registry)
{
    auto& v = registry->HDFVocabulary();
    v.Predicate("IsWord", { { "x", "Subject" } }, "{x} is a Word document");
    v.Predicate("HasMacros", { { "x", "Subject" } }, "{x} has macros");
    v.Action("CheckMacros", { { "x", "Subject" } }, "Check {x} for macros");
}

PLUGIN_EXPORT void UpdateSettings(IniSection sect)
{
    sect["Pattern"]     = "magic:D0 CF 11 E0 A1 B1 1A E1";
    sect["Priority"]    = 1;
    sect["Description"] = "Compound file containing VBA macros (vbaProject.bin)";
}
}
