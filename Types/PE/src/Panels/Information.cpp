#include "pe.hpp"

using namespace AppCUI::Controls;

namespace GView::Type::PE::Panels
{
constexpr int32 GENERAL_MIN_HEIGHT           = 4;  // borders, header and one item
constexpr int32 GENERAL_MIN_HEIGHT_WITH_ICON = 12; // the icon never shrinks the list below this
constexpr int32 GENERAL_MAX_HEIGHT           = 18; // only when the issues list is visible
constexpr int32 GENERAL_MAX_ITEMS            = 15;
constexpr int32 ISSUES_MIN_HEIGHT            = 3; // borders and one item
constexpr int32 ISSUES_PREFERRED_HEIGHT      = 5;
constexpr int32 ICON_MIN_HEIGHT              = 8;
constexpr int32 ICON_MAX_HEIGHT              = 26;

// heights, from top to bottom (0 = the control is hidden)
struct PanelsLayout {
    int32 general;
    int32 icon;
    int32 issues;
};

// generalHeight, iconHeight and issuesHeight are the heights needed to show everything (0 if there is no icon / no issue)
static PanelsLayout ComputePanelsLayout(int32 available, int32 generalHeight, int32 iconHeight, int32 issuesHeight)
{
    PanelsLayout layout{ 0, 0, 0 };

    // the icon only gets what is left after the lists have their minimum
    const auto generalMin = std::max<>(std::min<>(generalHeight, GENERAL_MIN_HEIGHT_WITH_ICON), GENERAL_MIN_HEIGHT);
    const auto issuesMin  = std::min<>(issuesHeight, ISSUES_PREFERRED_HEIGHT);
    const auto iconSpace  = available - generalMin - issuesMin;
    if (iconHeight > 0 && iconSpace >= std::min<>(iconHeight, ICON_MIN_HEIGHT))
        layout.icon = std::min<>(iconHeight, iconSpace);

    const auto listsSpace = available - layout.icon;
    if (issuesHeight > 0 && listsSpace >= GENERAL_MIN_HEIGHT + ISSUES_MIN_HEIGHT) {
        const auto wanted = generalHeight > GENERAL_MAX_ITEMS + 3 ? GENERAL_MAX_HEIGHT : generalHeight;
        layout.general    = std::max<>(std::min<>(wanted, listsSpace - issuesMin), GENERAL_MIN_HEIGHT);
        layout.issues     = listsSpace - layout.general;
    } else {
        // below the minimum the list is clipped by the panel
        layout.general = std::max<>(std::min<>(generalHeight, listsSpace), GENERAL_MIN_HEIGHT);
    }

    return layout;
}

Information::Information(Reference<Object> _object, Reference<GView::Type::PE::PEFile> _pe) : TabPage("Informa&Tion")
{
    object = _object;
    pe     = _pe;

    general   = Factory::ListView::Create(this, "x:0,y:0,w:100%,h:10", { "n:Field,w:30", "n:Value,w:100" }, ListViewFlags::None);
    imageView = Factory::ImageView::Create(this, "Icon", "x:0,y:11,w:100%,h:16", ViewerFlags::Border);
    imageView->SetVisible(false);
    issues = Factory::ListView::Create(this, "x:0,y:21,w:100%,h:10", { "n:Info,w:200" }, ListViewFlags::HideColumns);

    Update();
}

void Information::UpdateGeneralInformation()
{
    LocalString<1024> tmp;
    NumericFormatter n;

    general->DeleteAllItems();
    auto item = general->AddItem("PE Info");
    item.SetType(ListViewItem::Type::Category);
    general->AddItem({ "File", object->GetName() });

    general->AddItem(
          { "Size", tmp.Format("%s bytes", n.ToString(pe->obj->GetData().GetSize(), { NumericFormatFlags::None, 10, 3, ',' }).data()) });
    general->AddItem({ "Computed", tmp.Format("%llu (0x%llX) bytes", pe->computedSize, pe->computedSize) });
    general->AddItem({ "Computed(Cert)", tmp.Format("%llu (0x%llX) bytes", pe->computedWithCertificate, pe->computedWithCertificate) });
    general->AddItem({ "Memory", tmp.Format("%llu (0x%llX) bytes", pe->virtualComputedSize, pe->virtualComputedSize) });

    if (pe->computedSize < pe->obj->GetData().GetSize()) // overlay
    {
        const auto sz = pe->obj->GetData().GetSize() - pe->computedSize;
        item          = general->AddItem(
              { "Overlay", tmp.Format("%lld (0x%llX) [%3d%%] bytes", sz, sz, (uint64_t) ((sz * 100) / pe->obj->GetData().GetSize())) });
        item.SetXOffset(2);
        item.SetType(ListViewItem::Type::Emphasized_1);
    }

    if (pe->computedSize > pe->obj->GetData().GetSize()) // Missing
    {
        const auto sz = pe->computedSize - pe->obj->GetData().GetSize();
        item          = general->AddItem(
              { "Missing", tmp.Format("%lld (0x%llX) [%3d%%] bytes", sz, sz, (uint64_t) ((sz * 100) / pe->obj->GetData().GetSize())) });
        item.SetXOffset(2);
        item.SetType(ListViewItem::Type::ErrorInformation);
    }

    std::string_view format;
    if (pe->isMetroApp)
    {
        format = "Metro APP (%s)";
    }
    else if ((pe->nth32.FileHeader.Characteristics & __IMAGE_FILE_DLL) != 0)
    {
        format = "DLL (%s)";
    }
    else
    {
        format = "EXE (%s)";
    }
    general->AddItem({ "Type", tmp.Format(format.data(), pe->GetSubsystem().data()) });

    general->AddItem({ "Machine", pe->GetMachine() });

    if (pe->IsReproducibleBuild()) {
        general->AddItem({ "Compiled", tmp.Format("0x%08X (reproducible build hash)", pe->nth32.FileHeader.TimeDateStamp) });
    } else {
        PEFile::TimeDateStampToString(pe->nth32.FileHeader.TimeDateStamp, tmp);
        general->AddItem({ "Compiled", tmp });
    }
    general->AddItem({ "Linker", tmp.Format("%u.%u", pe->nth32.OptionalHeader.MajorLinkerVersion, pe->nth32.OptionalHeader.MinorLinkerVersion) });
    if (pe->rich.Present) {
        const bool valid = pe->rich.ComputedChecksum == pe->rich.Key;
        item = general->AddItem({ "Rich Header", tmp.Format("%u entries, checksum %s", (uint32) pe->rich.Entries.size(), valid ? "valid" : "invalid") });
        if (!valid)
            item.SetType(ListViewItem::Type::ErrorInformation);
    } else {
        general->AddItem({ "Rich Header", "Not present" });
    }

    if (pe->dllName)
    {
        general->AddItem({ "ExportName", pe->dllName }).SetType(ListViewItem::Type::Emphasized_1);
    }

    if (pe->pdbName)
    {
        general->AddItem({ "PDB File", (const char8_t*) pe->pdbName.GetText() }).SetType(ListViewItem::Type::Emphasized_3);
    }

    SetLanguage();
    SetCertificate();
    SetStringTable();
    ChooseIcon();
}

void Information::SetLanguage()
{
    for (const auto& r : pe->res)
    {
        if (r.Type == ResourceType::Version)
        {
            general->AddItem({ "Language", PEFile::LanguageIDToName(r.Language) });
            break;
        }
    }
}

void Information::SetCertificate()
{
    LocalString<256> tmp;
    NumericFormatter n;

    const auto secVA = pe->dirs[(uint8) DirectoryType::Security].VirtualAddress;
    if ((pe->dirs[(uint8) DirectoryType::Security].Size > sizeof(WinCertificate)) && (secVA > 0))
    {
        WinCertificate cert{};
        if (pe->obj->GetData().Copy<WinCertificate>(secVA, cert))
        {
            switch (cert.wCertificateType)
            {
            case __WIN_CERT_TYPE_X509:
                tmp.Set("X.509");
                break;
            case __WIN_CERT_TYPE_PKCS_SIGNED_DATA:
                tmp.Set("PKCS SignedData");
                break;
            case __WIN_CERT_TYPE_RESERVED_1:
                tmp.Set("Reserved");
                break;
            case __WIN_CERT_TYPE_TS_STACK_SIGNED:
                tmp.Set("Terminal Server Protocol Stack");
                break;
            default:
                tmp.Set("Unknown !!");
                break;
            };

            tmp.AddFormat(" (0x%s)", n.ToString(cert.wCertificateType, { NumericFormatFlags::None, 10, 3, ',' }).data());
            tmp.AddFormat(", Revision: 0x%s", n.ToString(cert.wRevision, { NumericFormatFlags::None, 10, 3, ',' }).data());
            general->AddItem({ "Certificate", tmp }).SetType(ListViewItem::Type::Emphasized_1);
        }
    }
}

void Information::SetStringTable()
{
    CHECKRET(pe->Ver.GetNrItems() > 0, "No string table to be set!");

    general->AddItem("Version").SetType(ListViewItem::Type::Category);
    // description/Copyright/Company/Comments/IntName/OrigName/FileVer/ProdName/ProdVer
    for (int i = 0; i < pe->Ver.GetNrItems(); i++)
    {
        auto itemID = general->AddItem(pe->Ver.GetKey(i)->ToStringView());
        itemID.SetText(1, u16string_view{ (char16_t*) pe->Ver.GetUnicode(i) });
    }
}

void Information::ChooseIcon()
{
    CHECKRET(imageView.IsValid() && iconSize == 0, "");

    std::vector<PEFile::ResourceInformation*> resources;
    for (auto& r : pe->res)
    {
        if (r.Type != ResourceType::Icon)
            continue;

        if (r.Image.type != PEFile::ImageType::DIB)
            continue;

        if (r.Image.width >= 20 && r.Image.width <= 64 && r.Image.height >= 20 && r.Image.height <= 64)
        {
            resources.push_back(&r);
        }
    }

    if (resources.empty() == false)
    {
        std::sort(
              resources.begin(),
              resources.end(),
              [](PEFile::ResourceInformation* a, PEFile::ResourceInformation* b)
              {
                  if (a->Image.width == b->Image.width)
                  {
                      return a->Image.bitsPerPixel < b->Image.bitsPerPixel;
                  }

                  return a->Image.width < b->Image.width;
              });

        const auto r = resources.at(0);
        SetIcon(*r);
    }
    else
    {
        for (auto& r : pe->res)
        {
            if (r.Type != ResourceType::Icon)
                continue;

            if (r.Image.type != PEFile::ImageType::DIB)
                continue;

            SetIcon(r);
            break;
        }
    }
}

void Information::UpdateIssues()
{
    pe->errList.PopulateListView(this->issues);
    issues->SetVisible(!pe->errList.Empty());
}

void Information::RecomputePanelsPositions()
{
    if ((!general.IsValid()) || (!issues.IsValid()) || (!imageView.IsValid())) {
        return;
    }

    const auto w             = this->GetWidth();
    const auto generalHeight = (int32) general->GetItemsCount() + 3;
    const auto issuesHeight  = pe->errList.Empty() ? 0 : (int32) issues->GetItemsCount() + 2;
    const auto layout        = ComputePanelsLayout(this->GetHeight(), generalHeight, iconSize, issuesHeight);

    // a control that is about to be hidden must not keep the focus
    if ((layout.icon == 0 && imageView->HasFocus()) || (layout.issues == 0 && issues->HasFocus()))
        general->SetFocus();

    general->MoveTo(0, 0);
    general->Resize(w, layout.general);

    imageView->SetVisible(layout.icon > 0);
    if (layout.icon > 0) {
        imageView->MoveTo(0, layout.general);
        imageView->Resize(w, layout.icon);
    }

    issues->SetVisible(layout.issues > 0);
    if (layout.issues > 0) {
        issues->MoveTo(0, layout.general + layout.icon);
        issues->Resize(w, layout.issues);
    }
}

void Information::Update()
{
    UpdateGeneralInformation();
    UpdateIssues();
    RecomputePanelsPositions();
}

void Information::SetIcon(const PEFile::ResourceInformation& ri)
{
    AppCUI::Graphics::Image img;
    if (pe->LoadIcon(ri, img))
    {
        CHECKRET(this->imageView->SetImage(img, ImageRenderingMethod::PixelTo16ColorsSmallBlock, ImageScaleMethod::NoScale), "");
        // the rows of the rendered image and the border
        const auto rows = std::min<uint32>(this->imageView->GetCanvas()->GetHeight(), ICON_MAX_HEIGHT);
        iconSize        = std::min<>((int32) rows + 2, ICON_MAX_HEIGHT);
    }
}
} // namespace GView::Type::PE::Panels
