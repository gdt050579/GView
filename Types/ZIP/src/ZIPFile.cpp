#include <map>
#include <queue>

#include "zip.hpp"

namespace GView::Type::ZIP
{

ZIPFile::ZIPFile()
{
}

bool ZIPFile::Update()
{
    // top container: minizip-ng reads the file itself
    // (decided by the object type: the logical path of a child may also exist on disk and be a different file)
    if (obj->GetObjectType() == GView::Object::Type::File) {
        isTopContainer = true;
        CHECK(GView::Decoding::ZIP::GetInfo(obj->GetPath(), this->info), false, "");
        return true;
    }

    // child container that fits in the cache: read in memory (nothing written to disk)
    if (obj->GetData().GetSize() <= obj->GetData().GetCacheSize()) {
        isTopContainer = false;
        CHECK(GView::Decoding::ZIP::GetInfo(obj->GetData(), this->info), false, "");
        return true;
    }

    // larger child container: read from a copy in GView's private temporary folder (refused for Learning and Evaluation
    // Mode memory-only content and when the policy restricts Export)
    GView::App::TemporaryFile copy;
    const auto dropped = GView::App::DropToTemporaryFile(obj, copy);
    CHECK(dropped.ok, false, "Archive larger than the cache that can not be copied to the temporary folder: %s", dropped.message.c_str());
    const bool opened = GView::Decoding::ZIP::GetInfo(copy.GetPath().u16string(), this->info);
    // kept even on failure (the reader may still have it open); GetInfo closed the previous copy, which is removed here
    tempCopy = std::move(copy);
    CHECK(opened, false, "");
    isTopContainer = true; // the reader owns a file
    return true;
}

bool ZIPFile::HasEntry(std::u8string_view path) const
{
    const auto count = info.GetCount();
    for (uint32 i = 0; i < count; i++) {
        GView::Decoding::ZIP::Entry entry;
        if (info.GetEntry(i, entry) && entry.GetFilename() == path)
            return true;
    }
    return false;
}

std::optional<std::string> ZIPFile::FindEntryWithExtension(std::initializer_list<std::string_view> extensions) const
{
    const auto count = info.GetCount();
    for (uint32 i = 0; i < count; i++) {
        GView::Decoding::ZIP::Entry entry;
        if (!info.GetEntry(i, entry) || entry.GetType() != GView::Decoding::ZIP::EntryType::File)
            continue;
        const auto name = entry.GetFilename();
        const std::string_view path(reinterpret_cast<const char*>(name.data()), name.size());
        for (const auto extension : extensions) {
            if (path.size() <= extension.size())
                continue;
            const auto tail = path.substr(path.size() - extension.size());
            if (std::equal(tail.begin(), tail.end(), extension.begin(), [](char a, char b) {
                    return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
                }))
                return std::string(path);
        }
    }
    return std::nullopt;
}

namespace
{
    constexpr uint64 MAX_HDF_ENTRY_SIZE = 16ULL * 1024 * 1024; // the parts a Word action reads (content types, embedded objects)

    bool ContainsI(std::string_view text, std::string_view what)
    {
        if (what.empty() || text.size() < what.size())
            return false;
        for (size_t i = 0; i + what.size() <= text.size(); i++) {
            size_t k = 0;
            while (k < what.size() && std::tolower(static_cast<unsigned char>(text[i + k])) == std::tolower(static_cast<unsigned char>(what[k])))
                k++;
            if (k == what.size())
                return true;
        }
        return false;
    }
} // namespace

bool ZIPFile::ReadEntry(uint32 index, Buffer& output, uint64 maxSize)
{
    GView::Decoding::ZIP::Entry entry;
    if (!info.GetEntry(index, entry) || entry.GetType() != GView::Decoding::ZIP::EntryType::File || entry.IsEncrypted())
        return false;
    if (entry.GetUncompressedSize() < 0 || static_cast<uint64>(entry.GetUncompressedSize()) > maxSize)
        return false;
    if (isTopContainer)
        return info.Decompress(output, index, "");
    const auto cache = obj->GetData().GetEntireFile();
    return cache.IsValid() && info.Decompress(cache, output, index, "");
}

std::optional<std::string> ZIPFile::FindEmbeddedScript(std::initializer_list<std::string_view> extensions)
{
    // an OLE "Package" object (Ole10Native) stores the name of the packaged file as a 0-terminated ANSI string
    const auto count = info.GetCount();
    for (uint32 i = 0; i < count; i++) {
        GView::Decoding::ZIP::Entry entry;
        if (!info.GetEntry(i, entry))
            continue;
        const auto name = entry.GetFilename();
        const std::string_view path(reinterpret_cast<const char*>(name.data()), name.size());
        if (!path.starts_with("word/embeddings/") || !path.ends_with(".bin"))
            continue;
        Buffer data;
        if (!ReadEntry(i, data, MAX_HDF_ENTRY_SIZE))
            continue;
        const std::string_view bytes(reinterpret_cast<const char*>(data.GetData()), data.GetLength());
        for (const auto extension : extensions) {
            const std::string needle = std::string(extension) + '\0';
            for (size_t at = 0; (at = bytes.find(needle, at)) != std::string_view::npos; at++) {
                // the file name: printable characters before the extension
                size_t begin = at;
                while (begin > 0 && at - begin < 260 && static_cast<unsigned char>(bytes[begin - 1]) >= 0x20 &&
                       static_cast<unsigned char>(bytes[begin - 1]) < 0x7F)
                    begin--;
                if (begin < at)
                    return std::string(path) + " (" + std::string(bytes.substr(begin, at - begin + extension.size())) + ")";
            }
        }
    }
    return std::nullopt;
}

GView::HDF::ActionStatus ZIPFile::Execute(const GView::HDF::GroundActionView& action, const GView::HDF::ActionInput*, GView::HDF::DisclosureSink& out)
{
    using GView::HDF::ActionStatus;
    const auto self = out.Self();
    if (self.id != word.owner.id)
        return ActionStatus::Failed; // this tool reads this archive only
    if (action.action == word.CheckMacros) {
        // the VBA project of a macro-enabled Word document: the part word/vbaProject.bin, or a part of that content type
        if (HasEntry(u8"word/vbaProject.bin")) {
            out.Assert(word.HasMacros, { self }, "the document has a VBA project (word/vbaProject.bin)");
            return ActionStatus::Success;
        }
        const auto count = info.GetCount();
        for (uint32 i = 0; i < count; i++) {
            GView::Decoding::ZIP::Entry entry;
            Buffer types;
            if (!info.GetEntry(i, entry) || entry.GetFilename() != u8"[Content_Types].xml" || !ReadEntry(i, types, MAX_HDF_ENTRY_SIZE))
                continue;
            if (ContainsI(std::string_view(reinterpret_cast<const char*>(types.GetData()), types.GetLength()), "application/vnd.ms-office.vbaProject"))
                out.Assert(word.HasMacros, { self }, "the package declares a VBA project part ([Content_Types].xml)");
            break;
        }
        return ActionStatus::Success; // nothing found is a result too: no negative assertion
    }
    if (action.action == word.CheckScripts) {
        // a script stored as a file of the package, or packaged in an embedded OLE object
        const std::initializer_list<std::string_view> scripts = {
            ".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".ps1", ".psm1", ".bat", ".cmd", ".hta", ".sct"
        };
        if (const auto file = FindEntryWithExtension(scripts); file.has_value())
            out.Assert(word.HasScript, { self }, "the document contains the script " + *file);
        else if (const auto packaged = FindEmbeddedScript(scripts); packaged.has_value())
            out.Assert(word.HasScript, { self }, "an embedded object packages a script: " + *packaged);
        return ActionStatus::Success;
    }
    return ActionStatus::Failed;
}

bool ZIPFile::BeginIteration(std::u16string_view path, AppCUI::Controls::TreeViewItem parent)
{
    const auto count = this->info.GetCount();
    CHECK(count > 0, false, "");

    currentItemIndex = 0;
    curentChildIndexes.clear();

    if (path.empty()) {
        for (uint32 i = 0; i < count; i++) {
            GView::Decoding::ZIP::Entry entry{};
            CHECK(this->info.GetEntry(i, entry), false, "");

            auto filename        = entry.GetFilename();
            const auto entryType = entry.GetType();

            const auto f = filename.find_first_of('/');

            if ((entryType == GView::Decoding::ZIP::EntryType::Directory && f == filename.size() - 1) ||
                (entryType != GView::Decoding::ZIP::EntryType::Directory && f == std::string::npos)) {
                curentChildIndexes.push_back(i);
            }
        }

        if (this->curentChildIndexes.size() > 0) {
            return currentItemIndex != this->curentChildIndexes.size();
        }
    }

    UnicodeStringBuilder usb;
    for (uint32 i = 0; i < count; i++) {
        GView::Decoding::ZIP::Entry entry{};
        CHECK(this->info.GetEntry(i, entry), false, "");

        auto filename        = entry.GetFilename();
        const auto entryType = entry.GetType();

        if (entryType == GView::Decoding::ZIP::EntryType::Directory) {
            if (filename[filename.size() - 1] == '/') {
                filename = { filename.data(), filename.size() - 1 };
            }
        }
        CHECK(usb.Set(filename), false, "");

        const auto sv = usb.ToStringView();
        if (sv.size() > path.size() && sv.starts_with(path) && sv[path.size()] == '/') {
            const auto tmpSV = std::u16string_view{ sv.data() + path.size(), sv.size() - path.size() };
            if (tmpSV.find_first_of('/') == tmpSV.find_last_of('/')) {
                curentChildIndexes.push_back(i);
            }
        }
    }

    return currentItemIndex != this->curentChildIndexes.size();
}

bool ZIPFile::PopulateItem(TreeViewItem item)
{
    LocalString<128> tmp;
    NumericFormatter n;

    const static NumericFormat NUMERIC_FORMAT{ NumericFormatFlags::HexPrefix, 16 };

    const auto realIndex = curentChildIndexes.at(currentItemIndex);
    GView::Decoding::ZIP::Entry entry{};
    CHECK(this->info.GetEntry(realIndex, entry), false, "");

    auto filename = entry.GetFilename();

    const auto entryType = entry.GetType();
    item.SetPriority(entryType == GView::Decoding::ZIP::EntryType::Directory);
    item.SetExpandable(entryType == GView::Decoding::ZIP::EntryType::Directory);

    if (entryType == GView::Decoding::ZIP::EntryType::Directory) {
        if (filename[filename.size() - 1] == '/') {
            filename = { filename.data(), filename.size() - 1 };
        }
    }

    const auto f = filename.find_last_of('/');
    if (f != std::string::npos) {
        filename = { filename.data() + f + 1, filename.size() - f - 1 };
    }

    item.SetText(filename);
    item.SetText(1, tmp.Format("%s (%s)", entry.GetTypeName().data(), n.ToString((uint32) entryType, NUMERIC_FORMAT).data()));
    item.SetText(2, tmp.Format("%s (%s)", entry.GetFlagNames().c_str(), n.ToString(entry.GetFlags(), NUMERIC_FORMAT).data()));
    item.SetText(3, tmp.Format("%s", n.ToString(entry.GetCompressedSize(), NUMERIC_FORMAT).data()));
    item.SetText(4, tmp.Format("%s", n.ToString(entry.GetUncompressedSize(), NUMERIC_FORMAT).data()));
    item.SetText(5, tmp.Format("%s (%s)", entry.GetCompressionMethodName().data(), n.ToString(entry.GetCompressedSize(), NUMERIC_FORMAT).data()));
    item.SetText(6, tmp.Format("%s", n.ToString(entry.GetDiskNumber(), NUMERIC_FORMAT).data()));
    item.SetText(7, tmp.Format("%s", n.ToString(entry.GetDiskOffset(), NUMERIC_FORMAT).data()));

    item.SetData(realIndex);

    currentItemIndex++;

    return currentItemIndex != this->curentChildIndexes.size();
}

constexpr int32 CMD_BUTTON_CLOSE  = 1;
constexpr int32 CMD_BUTTON_OK     = 2;
constexpr int32 CMD_BUTTON_CANCEL = 3;

class PasswordDialog : public Window, public Handlers::OnButtonPressedInterface
{
  private:
    Reference<Password> input;
    Reference<CheckBox> savePasswordAsDefault;

    Reference<Button> close;
    Reference<Button> cancel;
    Reference<Button> ok;

    std::string password;

  public:
    PasswordDialog() : Window("Enter Password", "d:c,w:60,h:9", WindowFlags::ProcessReturn)
    {
        input = Factory::Password::Create(this, "", "x:1,y:1,w:56,h:1");

        savePasswordAsDefault = Factory::CheckBox::Create(this, "Save password as default", "x:1,y:3,w:100%,h:1%", 1);
        savePasswordAsDefault->SetChecked(true);

        ok                              = Factory::Button::Create(this, "&Ok", "x:25%,y:100%,a:b,w:12", CMD_BUTTON_OK);
        ok->Handlers()->OnButtonPressed = this;
        ok->SetFocus();

        cancel                              = Factory::Button::Create(this, "&Cancel", "x:75%,y:100%,a:b,w:12", CMD_BUTTON_CANCEL);
        cancel->Handlers()->OnButtonPressed = this;

        input->SetFocus();
    }

    void OnButtonPressed(Reference<Button> b) override
    {
        if (b->GetControlID() == CMD_BUTTON_CLOSE || b->GetControlID() == CMD_BUTTON_CANCEL) {
            Exit(Dialogs::Result::Cancel);
            return;
        }

        if (b->GetControlID() == CMD_BUTTON_OK) {
            CHECKRET(input.IsValid(), "");
            CHECKRET(input->GetText().ToString(password), "");

            Exit(Dialogs::Result::Ok);
            return;
        }

        Exit(Dialogs::Result::Cancel);
    }

    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (Window::OnEvent(c, eventType, id)) {
            return true;
        }

        if (eventType == Event::WindowAccept || eventType == Event::PasswordValidate) {
            OnButtonPressed(ok);
            return true;
        }

        return false;
    }

    bool SavePasswordAsDefault()
    {
        CHECK(savePasswordAsDefault.IsValid(), false, "");
        return savePasswordAsDefault->IsChecked();
    }

    const std::string& GetPassword() const
    {
        return password;
    }
};

void ZIPFile::OnOpenItem(std::u16string_view path, AppCUI::Controls::TreeViewItem item)
{
    CHECKRET(item.GetParent().GetHandle() != InvalidItemHandle, "");

    const auto index = item.GetData(static_cast<uint64>(-1));
    CHECKRET(index != static_cast<uint64>(-1), "");
    GView::Decoding::ZIP::Entry entry{};
    CHECKRET(this->info.GetEntry((uint32) index, entry), "");

    Buffer buffer{};
    bool decompressed{ false };

    if (entry.IsEncrypted() == false || password.empty() == false) {
        if (isTopContainer) {
            decompressed = this->info.Decompress(buffer, (uint32) index, password);
        } else {
            const auto cache = obj->GetData().GetEntireFile();
            if (cache.IsValid()) {
                decompressed = this->info.Decompress(cache, buffer, (uint32) index, password);
            }
        }

        if (decompressed) {
            std::u16string path{ obj->GetPath() };
            path.append(u".drop");
            path.push_back((char16_t) std::filesystem::path::preferred_separator);

            LocalUnicodeStringBuilder<1024> ub;
            const auto name = entry.GetFilename();
            CHECKRET(ub.Set(name), "");

            path.append(ub.ToStringView());

            if (std::filesystem::path::preferred_separator == u'\\') // if on windows
            {
                std::replace(path.begin(), path.end(), u'/', u'\\');
            }
            GView::App::OpenBuffer(buffer, name, path, GView::App::OpenMethod::BestMatch,"",Application::GetCurrentWindow(),"extraction and decompression");

            return;
        }

        if (entry.IsEncrypted()) {
            Dialogs::MessageBox::ShowError("Error!", "Wrong default password!");
        } else {
            Dialogs::MessageBox::ShowError("Error!", "Failed to decompress!");
            return;
        }
    }

    PasswordDialog pd;
    while (pd.Show() == Dialogs::Result::Ok) {
        if (isTopContainer) {
            decompressed = this->info.Decompress(buffer, (uint32) index, pd.GetPassword());
        } else {
            const auto cache = obj->GetData().GetEntireFile();
            if (cache.IsValid()) {
                decompressed = this->info.Decompress(cache, buffer, (uint32) index, pd.GetPassword());
            }
        }

        if (decompressed) {
            if (pd.SavePasswordAsDefault()) {
                this->password = pd.GetPassword();
            }

            const auto name = entry.GetFilename();
            GView::App::OpenBuffer(buffer, name, name, GView::App::OpenMethod::BestMatch, "", Application::GetCurrentWindow(), "extraction");
            return;
        }

        Dialogs::MessageBox::ShowError("Error!", "Wrong password!");
    }

    Dialogs::MessageBox::ShowError("Error!", "Unable to decompress without a password!");
}

GView::Utils::JsonBuilderInterface* ZIPFile::GetSmartAssistantContext(const std::string_view& prompt, std::string_view displayPrompt)
{
    auto builder = GView::Utils::JsonBuilderInterface::Create();
    builder->AddU16String("Name", obj->GetName());
    builder->AddUInt("ContentSize", obj->GetData().GetSize());
    builder->AddUInt("EntriesCount", info.GetCount());
    return builder;
}
} // namespace GView::Type::ZIP
