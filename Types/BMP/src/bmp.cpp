#include "bmp.hpp"

using namespace AppCUI;
using namespace AppCUI::Utils;
using namespace AppCUI::Application;
using namespace AppCUI::Controls;
using namespace GView::Utils;
using namespace GView::Type;
using namespace GView;
using namespace GView::View;

GVIEW_PLUGIN_ENTRY_POINTS
{
    PLUGIN_EXPORT bool Validate(const AppCUI::Utils::BufferView& buf, const std::string_view& extension)
    {
        if (buf.GetLength() < sizeof(BMP::Header) + sizeof(BMP::InfoHeader))
            return false;
        auto header = buf.GetObject<BMP::Header>();
        if ((header->magic != BMP::BITMAP_WINDOWS_MAGIC))
            return false;
        // all good
        return true;
    }

    PLUGIN_EXPORT TypeInterface* CreateInstance()
    {
        return new BMP::BMPFile();
    }

    void CreateBufferView(Reference<GView::View::WindowInterface> win, Reference<BMP::BMPFile> bmp)
    {
        BufferViewer::Settings settings;

        settings.AddZone(0, sizeof(BMP::Header), ColorPair{ Color::Magenta, Color::DarkBlue }, "Header");
        settings.AddZone(sizeof(BMP::Header), sizeof(BMP::InfoHeader), ColorPair{ Color::Olive, Color::DarkBlue }, "Image entries");

        bmp->selectionZoneInterface = win->GetSelectionZoneInterfaceFromViewerCreation(settings);
    }

    void CreateImageView(Reference<GView::View::WindowInterface> win, Reference<BMP::BMPFile> bmp)
    {
        GView::View::ImageViewer::Settings settings;
        settings.SetLoadImageCallback(bmp.ToBase<View::ImageViewer::LoadImageInterface>());
        settings.AddImage(0, bmp->obj->GetData().GetSize());
        win->CreateViewer(settings);
    }

    PLUGIN_EXPORT bool PopulateWindow(Reference<GView::View::WindowInterface> win)
    {
        auto bmp = win->GetObject()->GetContentType<BMP::BMPFile>();
        bmp->Update();

        // add viewer
        CreateImageView(win, bmp);
        CreateBufferView(win, bmp);

        // add panels
        win->AddPanel(Pointer<TabPage>(new BMP::Panels::Information(bmp)), true);

        // HDF: the type observation of Init_T(x) (the chapter's implicit CheckType)
        if (auto hdf = win->GetHDF(); hdf.IsValid()) {
            const std::string_view types[] = { "IsPicture", "IsBMP" };
            hdf->DiscloseUnary(win->GetSubject(), types, "parsed the bitmap header");
        }

        return true;
    }

    // static metadata: the HDF vocabulary the BMP plugin discloses (checked against HDF.json by "GView hdf validate")
    PLUGIN_EXPORT void RegisterPlugin(Reference<GView::PluginRegistry> registry)
    {
        auto& v = registry->HDFVocabulary();
        v.Predicate("IsPicture", { { "x", "Subject" } }, "{x} is a picture");
        v.Predicate("IsBMP", { { "x", "Subject" } }, "{x} is a BMP image");
    }

    PLUGIN_EXPORT void UpdateSettings(IniSection sect)
    {
        sect["Pattern"]     = "magic:42 4D";
        sect["Priority"]    = 1;
        sect["Description"] = "Bitmap image file (*.bmp)";
    }
}
