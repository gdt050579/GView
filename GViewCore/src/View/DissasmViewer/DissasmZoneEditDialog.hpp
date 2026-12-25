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
} // namespace GView::View::DissasmViewer
