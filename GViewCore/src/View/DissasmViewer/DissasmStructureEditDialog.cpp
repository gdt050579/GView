#include "DissasmStructureEditDialog.hpp"
#include "DissasmReplayRecorder.hpp"

using namespace GView::View::DissasmViewer;

constexpr int32 BTN_ID_OK      = 1;
constexpr int32 BTN_ID_CANCEL  = 2;
constexpr int32 BTN_ID_RESTORE = 3;

struct AlignmentCaption {
    StructureAlignment alignment;
    std::string_view caption;
};
constexpr AlignmentCaption ALIGNMENTS[] = {
    { StructureAlignment::Packed, "Packed (no padding)" }, { StructureAlignment::Pack2, "At most 2 bytes" },
    { StructureAlignment::Pack4, "At most 4 bytes" },      { StructureAlignment::Pack8, "At most 8 bytes" },
    { StructureAlignment::Pack16, "At most 16 bytes" },    { StructureAlignment::Natural, "Natural (the one of each type)" },
};

static std::string FormatOffset(uint64 offset)
{
    LocalString<32> text;
    text.SetFormat("0x%llX", static_cast<unsigned long long>(offset));
    return text.GetText();
}

// a field on a line
static std::string SplitDefinition(const std::string& definition)
{
    std::string result;
    for (size_t index = 0; index < definition.size(); index++) {
        result += definition[index];
        if (definition[index] == ';' && index + 1 < definition.size())
            result += '\n';
    }
    return result;
}

void EditStructureDialog::Validate(bool restore)
{
    Request edited = request;
    edited.restore = restore;
    if (isNew && !ParseHexadecimal(static_cast<std::string>(offsetField->GetText()), edited.offset)) {
        Dialogs::MessageBox::ShowError("Error", "The offset must be a hexadecimal file offset!");
        return;
    }
    edited.text.name       = static_cast<std::string>(nameField->GetText());
    edited.text.definition = static_cast<std::string>(definitionArea->GetText());
    const uint32 current   = alignmentCombo->GetCurrentItemIndex();
    if (current < std::size(ALIGNMENTS))
        edited.text.alignment = ALIGNMENTS[current].alignment;

    if (const auto status = apply(edited); !status.ok) {
        Dialogs::MessageBox::ShowError("Error", status.message);
        return; // the dialog stays open
    }
    request = std::move(edited);
    Exit(Dialogs::Result::Ok);
}

EditStructureDialog::EditStructureDialog(Request initialRequest, bool isNewStructure, bool canRestore, Apply applyRequest)
    : Window(isNewStructure ? "New structure" : "Edit structure", "d:c,w:74,h:22", WindowFlags::ProcessReturn), request(std::move(initialRequest)),
      isNew(isNewStructure), apply(std::move(applyRequest))
{
    Factory::Label::Create(this, "&Name:", "x:1,y:1,w:18");
    nameField = Factory::TextField::Create(this, request.text.name, "x:20,y:1,w:50");
    nameField->SetHotKey('N');
    Factory::Label::Create(this, "O&ffset (hex):", "x:1,y:3,w:18");
    offsetField = Factory::TextField::Create(this, FormatOffset(request.offset), "x:20,y:3,w:50");
    offsetField->SetHotKey('F');
    offsetField->SetEnabled(isNew);
    Factory::Label::Create(this, "&Alignment:", "x:1,y:5,w:18");
    alignmentCombo = Factory::ComboBox::Create(this, "x:20,y:5,w:50");
    alignmentCombo->SetHotKey('A');
    for (uint32 index = 0; index < static_cast<uint32>(std::size(ALIGNMENTS)); index++) {
        alignmentCombo->AddItem(ALIGNMENTS[index].caption);
        if (ALIGNMENTS[index].alignment == request.text.alignment)
            alignmentCombo->SetCurentItemIndex(index);
    }
    Factory::Label::Create(this, "&Definition, as: UInt32 a;UInt16 b[4];AsciiZ s;", "x:1,y:7,w:70");
    definitionArea =
          Factory::TextArea::Create(this, SplitDefinition(request.text.definition), "x:1,y:8,w:70,h:7", TextAreaFlags::Border | TextAreaFlags::ScrollBars);
    definitionArea->SetHotKey('D');
    Factory::Label::Create(this, "UInt8..UInt64, Int8..Int64, AsciiZ, Utf16Z, Utf32Z; x[4], x[2][4]", "x:1,y:16,w:71");

    Factory::Button::Create(this, "&OK", "l:14,b:0,w:13", BTN_ID_OK);
    Factory::Button::Create(this, "&Cancel", "l:29,b:0,w:13", BTN_ID_CANCEL);
    // the structure the file type gave at the offset
    Factory::Button::Create(this, "&Restore", "l:44,b:0,w:13", BTN_ID_RESTORE)->SetEnabled(canRestore);

    nameField->SetFocus();
}

bool EditStructureDialog::OnEvent(Reference<Control>, Event eventType, int ID)
{
    if (eventType == Event::ButtonClicked) {
        switch (ID) {
        case BTN_ID_CANCEL:
            Exit(Dialogs::Result::Cancel);
            return true;
        case BTN_ID_OK:
            Validate(false);
            return true;
        case BTN_ID_RESTORE:
            Validate(true);
            return true;
        }
    }

    switch (eventType) {
    case Event::WindowAccept:
        Validate(false);
        return true;
    case Event::WindowClose:
        Exit(Dialogs::Result::Cancel);
        return true;
    default:
        return false;
    }
}

const DissasmParseStructureZone* Instance::GetCursorStructure() const
{
    const auto zonesFound = GetZonesIndexesFromLinePosition(Cursor.ToLinePosition().line);
    if (zonesFound.size() != 1 || settings->parseZones[zonesFound[0].zoneIndex]->zoneType != DissasmParseZoneType::StructureParseZone)
        return nullptr;
    return static_cast<const DissasmParseStructureZone*>(settings->parseZones[zonesFound[0].zoneIndex].get());
}

void Instance::ShowEditedStructures(uint64 offset)
{
    DissasmReplaySuspendScope suspendRecording(replay.get()); // the cursor goes to the structure: not a jump of the user
    RecomputeDissasmZones();
    // hidden (a deleted structure without the file content): the cursor stays on the closest zone
    if (auto place = FindStructurePlace(*settings, offset, Layout.textSize); place.has_value()) {
        place->lineInView = Cursor.lineInView;
        RestoreCursorState(*place);
    }
}

void Instance::NewStructure()
{
    EditStructureDialog::Request request;
    if (const auto status = GetNewStructureOffset(*settings, SaveCursorState(), Layout.textSize, obj, request.offset); !status.ok) {
        Dialogs::MessageBox::ShowNotification("New structure", status.message);
        return;
    }
    // Restore: the deleted structures of the plugin, by their offset
    const bool canRestore = std::any_of(settings->structureEdits.begin(), settings->structureEdits.end(), [](const auto& entry) {
        return entry.second.original.has_value() && !entry.second.structure.has_value();
    });
    EditStructureDialog dialog(request, true, canRestore, [this](const EditStructureDialog::Request& edited) {
        if (!edited.restore)
            return AddStructure(*settings, edited.offset, edited.text, obj);
        if (settings->dissasmTypeMapped.contains(edited.offset))
            return Utils::GStatus::Error("There is already a structure at this offset: edit it!");
        return RestoreStructure(*settings, edited.offset, obj);
    });
    if (dialog.Show() == Dialogs::Result::Ok)
        ShowEditedStructures(dialog.GetOffset());
}

void Instance::EditStructure()
{
    const auto* zone = GetCursorStructure();
    if (!zone) {
        Dialogs::MessageBox::ShowNotification("Edit structure", "Please move the cursor on a structure to edit it!");
        return;
    }
    const uint64 offset = zone->textFileOffset;
    EditStructureDialog dialog(
          { offset, DescribeStructure(zone->dissasmType), false },
          false,
          CanRestoreStructure(*settings, offset),
          [this](const EditStructureDialog::Request& edited) {
              return edited.restore ? RestoreStructure(*settings, edited.offset, obj) : ReplaceStructure(*settings, edited.offset, edited.text, obj);
          });
    if (dialog.Show() == Dialogs::Result::Ok)
        ShowEditedStructures(offset);
}

void Instance::DeleteStructure()
{
    const auto* zone = GetCursorStructure();
    if (!zone) {
        Dialogs::MessageBox::ShowNotification("Delete structure", "Please move the cursor on a structure to delete it!");
        return;
    }
    const uint64 offset  = zone->textFileOffset;
    const auto edit      = settings->structureEdits.find(offset);
    const bool isPlugin  = edit == settings->structureEdits.end() || edit->second.original.has_value();
    std::string question = "The structure " + std::string(zone->dissasmType.name) + " at " + FormatOffset(offset) + " will be deleted.";
    if (isPlugin)
        question += " It comes from the file type: New structure, then Restore at the same offset brings it back.";
    if (Dialogs::MessageBox::ShowOkCancel("Delete structure", question + " Continue?") != Dialogs::Result::Ok)
        return;
    if (const auto status = GView::View::DissasmViewer::DeleteStructure(*settings, offset, obj); !status.ok) {
        Dialogs::MessageBox::ShowError("Error", status.message);
        return;
    }
    ShowEditedStructures(offset);
}
