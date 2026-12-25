#pragma once

#include "DissasmStructureEdit.hpp"

#include <functional>

namespace GView::View::DissasmViewer
{
// A structure placed at runtime (New structure, Edit structure); `apply` makes the change or tells why it can not: the dialog stays open until
// then
class EditStructureDialog : public Window
{
  public:
    struct Request {
        uint64 offset = 0;
        DissasmStructureText text;
        bool restore = false; // the structure of the plugin at the offset, the texts are not used
    };
    using Apply = std::function<Utils::GStatus(const Request&)>;

  private:
    Request request; // the initial one, then the applied one
    bool isNew;
    Apply apply;
    Reference<TextField> nameField, offsetField;
    Reference<ComboBox> alignmentCombo;
    Reference<TextArea> definitionArea;

    void Validate(bool restore);

  public:
    // isNew: the offset can be changed; canRestore: the plugin has a structure that was edited or deleted
    EditStructureDialog(Request request, bool isNew, bool canRestore, Apply apply);

    virtual bool OnEvent(Reference<Control>, Event eventType, int ID) override;
    inline uint64 GetOffset() const
    {
        return request.offset;
    }
};
} // namespace GView::View::DissasmViewer
