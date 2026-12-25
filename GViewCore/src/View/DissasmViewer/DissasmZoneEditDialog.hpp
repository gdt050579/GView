#pragma once

#include "DissasmZoneEdit.hpp"

namespace GView::View::DissasmViewer
{
// The properties of a code zone (Edit zone); `check` tells if the new ones can be applied (or why not): the dialog stays open until then
class EditZoneDialog : public Window
{
  public:
    using Check = std::function<Utils::GStatus(const DisassemblyZone&)>;

  private:
    DisassemblyZone zone; // the current one, then the edited one
    Check check;
    Reference<TextField> nameField, startField, sizeField, entryPointField;
    Reference<ComboBox> languageCombo;
    std::string shownName; // the text of the name before it was edited
    std::vector<DisassemblyLanguage> languages;

    void Validate();

  public:
    // `addresses`: the range of the zone in the other address modes (empty: there are none)
    EditZoneDialog(const DisassemblyZone& zone, std::string_view addresses, Check check);

    virtual bool OnEvent(Reference<Control>, Event eventType, int ID) override;
    inline const DisassemblyZone& GetZone() const
    {
        return zone;
    }
};

// The names of the two parts of a zone (Split zone); `check` as for EditZoneDialog
class SplitZoneDialog : public Window
{
  public:
    using Check = std::function<Utils::GStatus(const DissasmZoneChange&)>;

  private:
    DissasmZoneChange change; // the names are the edited ones once the dialog is closed with OK
    Check check;
    Reference<TextField> firstField, secondField;
    std::string shownFirst, shownSecond; // the texts of the names before they were edited

    void Validate();

  public:
    // `change`: the two parts (SplitDissasmZone); `address`: the split in the address mode of the view (empty: only its file offset)
    SplitZoneDialog(DissasmZoneChange change, std::string_view address, Check check);

    virtual bool OnEvent(Reference<Control>, Event eventType, int ID) override;
};
} // namespace GView::View::DissasmViewer
