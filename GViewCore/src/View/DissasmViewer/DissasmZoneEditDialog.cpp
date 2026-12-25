#include "DissasmZoneEditDialog.hpp"

using namespace GView::View::DissasmViewer;

constexpr int32 BTN_ID_OK     = 1;
constexpr int32 BTN_ID_CANCEL = 2;

static std::string_view GetLanguageCaption(DisassemblyLanguage language)
{
    switch (language) {
    case DisassemblyLanguage::x86:
        return "x86";
    case DisassemblyLanguage::x64:
        return "x64";
    case DisassemblyLanguage::ARM64:
        return "ARM64";
    case DisassemblyLanguage::ARM:
        return "ARM";
    case DisassemblyLanguage::Thumb:
        return "Thumb";
    case DisassemblyLanguage::JavaByteCode:
        return "Java bytecode";
    default:
        return "Unknown";
    }
}

static std::string FormatHexadecimal(uint64 value)
{
    LocalString<32> text;
    text.SetFormat("0x%llX", static_cast<unsigned long long>(value));
    return text.GetText();
}

void EditZoneDialog::Validate()
{
    DissasmZoneText text;
    text.name = nameField->GetText();
    if (text.name == shownName)
        text.name = zone.name; // a name of the file can have characters the field does not keep
    text.start           = startField->GetText();
    text.size            = sizeField->GetText();
    text.entryPoint      = entryPointField->GetText();
    const uint32 current = languageCombo->GetCurrentItemIndex();
    text.language        = current < languages.size() ? languages[current] : zone.language;

    DisassemblyZone edited{};
    auto status = ParseDissasmZoneText(text, zone, edited);
    if (status.ok)
        status = check(edited);
    if (!status.ok) {
        Dialogs::MessageBox::ShowError("Error", status.message);
        return; // the dialog stays open
    }
    zone = std::move(edited);
    Exit(Dialogs::Result::Ok);
}

EditZoneDialog::EditZoneDialog(const DisassemblyZone& currentZone, std::string_view addresses, Check checkZone)
    : Window("Edit zone", "d:c,w:70,h:16", WindowFlags::ProcessReturn), zone(currentZone), check(std::move(checkZone))
{
    Factory::Label::Create(this, "&Name:", "x:1,y:1,w:18");
    nameField = Factory::TextField::Create(this, zone.name, "x:20,y:1,w:46");
    nameField->SetHotKey('N');
    shownName = nameField->GetText();
    Factory::Label::Create(this, "&Start (offset):", "x:1,y:3,w:18");
    startField = Factory::TextField::Create(this, FormatHexadecimal(zone.startingZonePoint), "x:20,y:3,w:46");
    startField->SetHotKey('S');
    Factory::Label::Create(this, "Si&ze:", "x:1,y:5,w:18");
    sizeField = Factory::TextField::Create(this, FormatHexadecimal(zone.size), "x:20,y:5,w:46");
    sizeField->SetHotKey('Z');
    Factory::Label::Create(this, "&Entry point:", "x:1,y:7,w:18");
    entryPointField = Factory::TextField::Create(this, zone.entryPoint == NO_ENTRY_POINT ? std::string() : FormatHexadecimal(zone.entryPoint), "x:20,y:7,w:46");
    entryPointField->SetHotKey('E');
    Factory::Label::Create(this, "&Language:", "x:1,y:9,w:18");
    languageCombo = Factory::ComboBox::Create(this, "x:20,y:9,w:46");
    languageCombo->SetHotKey('L');
    languages = { DisassemblyLanguage::x86, DisassemblyLanguage::x64, DisassemblyLanguage::ARM64, DisassemblyLanguage::ARM, DisassemblyLanguage::Thumb };
    if (std::find(languages.begin(), languages.end(), zone.language) == languages.end())
        languages.push_back(zone.language);
    for (uint32 index = 0; index < static_cast<uint32>(languages.size()); index++) {
        languageCombo->AddItem(GetLanguageCaption(languages[index]));
        if (languages[index] == zone.language)
            languageCombo->SetCurentItemIndex(index);
    }
    Factory::Label::Create(this, "Hexadecimal file offsets; no entry point: leave it empty", "x:1,y:11,w:66");
    if (!addresses.empty())
        Factory::Label::Create(this, addresses, "x:1,y:12,w:66");
    if (zone.isData || zone.isUninitialized) { // only its name can be changed
        startField->SetEnabled(false);
        sizeField->SetEnabled(false);
        entryPointField->SetEnabled(false);
        languageCombo->SetEnabled(false);
    }

    Factory::Button::Create(this, "&OK", "l:21,b:0,w:13", BTN_ID_OK);
    Factory::Button::Create(this, "&Cancel", "l:36,b:0,w:13", BTN_ID_CANCEL);

    nameField->SetFocus();
}

bool EditZoneDialog::OnEvent(Reference<Control>, Event eventType, int ID)
{
    if (eventType == Event::ButtonClicked) {
        switch (ID) {
        case BTN_ID_CANCEL:
            Exit(Dialogs::Result::Cancel);
            return true;
        case BTN_ID_OK:
            Validate();
            return true;
        }
    }

    switch (eventType) {
    case Event::WindowAccept:
        Validate();
        return true;
    case Event::WindowClose:
        Exit(Dialogs::Result::Cancel);
        return true;
    default:
        return false;
    }
}

void SplitZoneDialog::Validate()
{
    auto edited        = change;
    const auto setName = [](const std::string& text, const std::string& shown, DisassemblyZone& zone) {
        // a name of the file can have characters the field does not keep
        return text == shown ? Utils::GStatus::Ok() : SetDissasmZoneName(text, zone);
    };
    auto status = setName(firstField->GetText(), shownFirst, edited.zones[0]);
    if (status.ok)
        status = setName(secondField->GetText(), shownSecond, edited.zones[1]);
    if (status.ok && edited.zones[0].name == edited.zones[1].name)
        status = Utils::GStatus::Error("The zones must have different names!");
    if (status.ok)
        status = check(edited);
    if (!status.ok) {
        Dialogs::MessageBox::ShowError("Error", status.message);
        return; // the dialog stays open
    }
    change = std::move(edited);
    Exit(Dialogs::Result::Ok);
}

SplitZoneDialog::SplitZoneDialog(DissasmZoneChange zoneChange, std::string_view address, Check checkChange)
    : Window("Split zone", "d:c,w:70,h:12", WindowFlags::ProcessReturn), change(std::move(zoneChange)), check(std::move(checkChange))
{
    std::string split = "The second zone starts at the file offset " + FormatHexadecimal(change.zones[1].startingZonePoint);
    if (!address.empty())
        split.append(", ").append(address);
    Factory::Label::Create(this, split, "x:1,y:1,w:66");
    Factory::Label::Create(this, "&First zone:", "x:1,y:3,w:18");
    firstField = Factory::TextField::Create(this, change.zones[0].name, "x:20,y:3,w:46");
    firstField->SetHotKey('F');
    shownFirst = firstField->GetText();
    Factory::Label::Create(this, "&Second zone:", "x:1,y:5,w:18");
    secondField = Factory::TextField::Create(this, change.zones[1].name, "x:20,y:5,w:46");
    secondField->SetHotKey('S');
    shownSecond = secondField->GetText();
    Factory::Label::Create(
          this, "Sizes: " + FormatHexadecimal(change.zones[0].size) + " and " + FormatHexadecimal(change.zones[1].size) + " bytes", "x:1,y:7,w:66");

    Factory::Button::Create(this, "&OK", "l:21,b:0,w:13", BTN_ID_OK);
    Factory::Button::Create(this, "&Cancel", "l:36,b:0,w:13", BTN_ID_CANCEL);

    secondField->SetFocus();
}

bool SplitZoneDialog::OnEvent(Reference<Control>, Event eventType, int ID)
{
    if (eventType == Event::WindowAccept || (eventType == Event::ButtonClicked && ID == BTN_ID_OK)) {
        Validate();
        return true;
    }
    if (eventType == Event::WindowClose || (eventType == Event::ButtonClicked && ID == BTN_ID_CANCEL)) {
        Exit(Dialogs::Result::Cancel);
        return true;
    }
    return false;
}
