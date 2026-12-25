#include "TutorialWindows.hpp"

#include <algorithm>

#undef MessageBox // Windows header conflict with AppCUI

using namespace GView::App;
using namespace AppCUI::Controls;
using namespace AppCUI::Dialogs;
using namespace AppCUI::Graphics;
using namespace AppCUI::Input;
using namespace AppCUI::Utils;

namespace GView::App::Tutorial
{
namespace
{
    constexpr std::string_view WINDOW_TITLE = "Tutorial editor";
    constexpr std::string_view FILE_FILTER  = "GView tutorials:tutorial";

    constexpr int CMD_NEW             = 1;
    constexpr int CMD_OPEN            = 2;
    constexpr int CMD_SAVE            = 3;
    constexpr int CMD_SAVE_AS         = 4;
    constexpr int CMD_OPEN_ACTIVE     = 5;
    constexpr int CMD_USE             = 6;
    constexpr int CMD_RESTORE_BUILTIN = 7;
    constexpr int CMD_CLOSE           = 8;
    constexpr int CMD_STEP_ADD        = 20;
    constexpr int CMD_STEP_DUPLICATE  = 21;
    constexpr int CMD_STEP_DELETE     = 22;
    constexpr int CMD_STEP_UP         = 23;
    constexpr int CMD_STEP_DOWN       = 24;
    constexpr int CMD_PREVIEW         = 25;
    constexpr int CMD_RECOLOR         = 40;
    constexpr int CMD_FILL            = 41;
    constexpr int CMD_BOX             = 42;
    constexpr int CMD_DOUBLE_BOX      = 43;
    constexpr int CMD_CLEAR           = 44;
    constexpr int CMD_SELECT_ALL      = 45;

    // the same key works as a shortcut of the menu and is shown on the command bar
    struct Command {
        std::string_view caption; // empty: a separator
        int id;
        Key key;
        std::string_view barCaption; // empty: not on the command bar
    };
    constexpr Command FILE_COMMANDS[] = {
        { "&New", CMD_NEW, Key::None, "" },
        { "&Open", CMD_OPEN, Key::None, "" },
        { "&Save", CMD_SAVE, Key::F2, "Save" },
        { "Save &as", CMD_SAVE_AS, Key::None, "" },
        { "", 0, Key::None, "" },
        { "Open the tutorial &GView shows", CMD_OPEN_ACTIVE, Key::None, "" },
        { "&Use as the GView tutorial", CMD_USE, Key::None, "" },
        { "&Restore the built-in tutorial", CMD_RESTORE_BUILTIN, Key::None, "" },
        { "", 0, Key::None, "" },
        { "&Close", CMD_CLOSE, Key::None, "" },
    };
    constexpr Command STEP_COMMANDS[] = {
        { "&Add", CMD_STEP_ADD, Key::None, "" },
        { "D&uplicate", CMD_STEP_DUPLICATE, Key::None, "" },
        { "&Delete", CMD_STEP_DELETE, Key::None, "" },
        { "Move u&p", CMD_STEP_UP, Key::None, "" },
        { "Move do&wn", CMD_STEP_DOWN, Key::None, "" },
        { "", 0, Key::None, "" },
        { "P&review the tutorial", CMD_PREVIEW, Key::F9, "Preview" },
    };
    constexpr Command DRAW_COMMANDS[] = {
        { "&Recolor", CMD_RECOLOR, Key::F5, "Recolor" },
        { "&Fill with a character", CMD_FILL, Key::F6, "Fill" },
        { "&Box", CMD_BOX, Key::F7, "Box" },
        { "&Double line box", CMD_DOUBLE_BOX, Key::F8, "DoubleBox" },
        { "&Clear", CMD_CLEAR, Key::None, "" },
        { "", 0, Key::None, "" },
        { "Select &all", CMD_SELECT_ALL, Key::None, "" },
    };

    std::string ToUtf8(const std::filesystem::path& path)
    {
        const auto text = path.u8string();
        return { reinterpret_cast<const char*>(text.data()), text.size() };
    }
    ConstString FromUtf8(const std::string& text)
    {
        return std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size());
    }
    std::u16string ToText(const CharacterBuffer& buffer)
    {
        std::u16string text;
        const auto* characters = buffer.GetBuffer();
        for (uint32 i = 0; i < buffer.Len(); i++)
            text += characters[i].Code;
        return text;
    }
    std::u16string DescribeStep(uint32 index, const std::u16string& title)
    {
        const auto number = std::to_string(index + 1) + ". ";
        return std::u16string(number.begin(), number.end()) + title;
    }

    // checked when the editor is opened and again before every file is written or renamed
    bool CheckAllowed(std::string_view what)
    {
        if (IsEditorAllowed())
            return true;
        using GView::Security::RestrictedMode::Feature;
        if (!GView::App::IsBlockedByPolicy(Feature::Export, what) && !GView::App::IsBlockedByPolicy(Feature::SaveAs, what))
            MessageBox::ShowWarning(WINDOW_TITLE, "The tutorial editor is not available while Learning and Evaluation Mode is in use.");
        return false;
    }

    class CharacterDialog : public Window
    {
        static constexpr int BUTTON_OK     = 1;
        static constexpr int BUTTON_CANCEL = 2;

        Reference<CharacterTable> table;
        char16 selected{ u' ' };

        void Accept()
        {
            const auto character = table->GetCharacter();
            if (!IsAllowedCharacter(character)) {
                MessageBox::ShowError(WINDOW_TITLE, "This character can not be used in a tutorial.");
                return;
            }
            selected = character;
            Exit(Result::Ok);
        }

      public:
        explicit CharacterDialog(char16 current) : Window("Fill with a character", "d:c,w:60,h:16", WindowFlags::ProcessReturn)
        {
            Factory::Label::Create(this, "Type the hexadecimal code of a character, or move to it:", "l:1,t:0,r:1,h:1");
            table = Factory::CharacterTable::Create(this, "l:1,t:1,r:1,b:2");
            table->SetCharacter(current);
            Factory::Button::Create(this, "&Fill", "l:16,b:0,w:12", BUTTON_OK);
            Factory::Button::Create(this, "&Cancel", "l:30,b:0,w:12", BUTTON_CANCEL);
            table->SetFocus();
        }
        char16 GetSelected() const
        {
            return selected;
        }
        bool OnEvent(Reference<Control> sender, Event eventType, int controlID) override
        {
            if (eventType == Event::WindowAccept || (eventType == Event::ButtonClicked && controlID == BUTTON_OK)) {
                Accept();
                return true;
            }
            if (eventType == Event::ButtonClicked) {
                Exit(Result::Cancel);
                return true;
            }
            return Window::OnEvent(sender, eventType, controlID);
        }
    };
} // namespace

//===============================[CANVAS]======================================
CanvasEditor::CanvasEditor(std::string_view layout, Document* editedDocument) : UserControl(layout), document(*editedDocument)
{
}
void CanvasEditor::SetStep(uint32 index)
{
    step = index;
}
void CanvasEditor::SetInk(Ink newInk)
{
    ink = newInk;
}
Area CanvasEditor::GetSelection() const
{
    return Area::FromCorners(cursorX, cursorY, anchorX, anchorY);
}
Point CanvasEditor::GetCursor() const
{
    return { static_cast<int32>(cursorX), static_cast<int32>(cursorY) };
}
void CanvasEditor::SelectAll()
{
    const auto area = Area::Everything();
    MoveTo(area.left, area.top, false);
    MoveTo(area.right, area.bottom, true);
}
void CanvasEditor::MoveTo(uint32 x, uint32 y, bool extendSelection)
{
    cursorX = std::min(x, CANVAS_WIDTH - 1);
    cursorY = std::min(y, CANVAS_HEIGHT - 1);
    typingX = cursorX;
    if (!extendSelection) {
        anchorX = cursorX;
        anchorY = cursorY;
    }
    RaiseEvent(Event::Custom);
}
bool CanvasEditor::TypeCharacter(char16 code)
{
    auto* edited = document.GetStep(step);
    if (edited == nullptr || !edited->Write(cursorX, cursorY, code, ink))
        return false;
    const auto column = typingX;
    MoveTo(cursorX + 1, cursorY, false);
    typingX = column;
    return true;
}
void CanvasEditor::Paint(Renderer& renderer)
{
    const auto* shown = document.GetStep(step);
    if (shown == nullptr)
        return;
    const auto selection      = GetSelection();
    const auto selectionColor = GetConfig()->Selection.Editor;
    const bool isSingleCell   = selection.left == selection.right && selection.top == selection.bottom;
    // one cell is shown by the cursor, which is visible only with the focus
    const bool highlight = !isSingleCell || !HasFocus();
    for (uint32 y = 0; y < CANVAS_HEIGHT; y++) {
        for (uint32 x = 0; x < CANVAS_WIDTH; x++) {
            const auto cell     = shown->GetCell(x, y);
            const bool selected = highlight && x >= selection.left && x <= selection.right && y >= selection.top && y <= selection.bottom;
            renderer.WriteCharacter(
                  static_cast<int>(x), static_cast<int>(y), cell.code, selected ? selectionColor : ColorPair{ cell.foreground, cell.background });
        }
    }
    if (HasFocus())
        renderer.SetCursor(static_cast<int>(cursorX), static_cast<int>(cursorY));
}
bool CanvasEditor::OnKeyEvent(Key keyCode, char16 unicodeChar)
{
    const bool shift = (keyCode & Key::Shift) != Key::None;
    switch (keyCode) {
    case Key::Left:
    case Key::Left | Key::Shift:
        MoveTo(cursorX > 0 ? cursorX - 1 : 0, cursorY, shift);
        return true;
    case Key::Right:
    case Key::Right | Key::Shift:
        MoveTo(cursorX + 1, cursorY, shift);
        return true;
    case Key::Up:
    case Key::Up | Key::Shift:
        MoveTo(cursorX, cursorY > 0 ? cursorY - 1 : 0, shift);
        return true;
    case Key::Down:
    case Key::Down | Key::Shift:
        MoveTo(cursorX, cursorY + 1, shift);
        return true;
    case Key::Home:
    case Key::Home | Key::Shift:
        MoveTo(0, cursorY, shift);
        return true;
    case Key::End:
    case Key::End | Key::Shift:
        MoveTo(CANVAS_WIDTH - 1, cursorY, shift);
        return true;
    case Key::Enter:
        MoveTo(typingX, cursorY + 1, false);
        return true;
    case Key::Ctrl | Key::A:
        SelectAll();
        return true;
    case Key::Delete:
        if (auto* edited = document.GetStep(step); edited != nullptr)
            edited->Fill(GetSelection(), u' ', ink);
        RaiseEvent(Event::Custom);
        return true;
    case Key::Backspace:
        if (cursorX > 0) {
            const auto column = std::min(typingX, cursorX - 1);
            MoveTo(cursorX - 1, cursorY, false);
            typingX = column;
            if (auto* edited = document.GetStep(step); edited != nullptr)
                edited->Write(cursorX, cursorY, u' ', ink);
            RaiseEvent(Event::Custom);
        }
        return true;
    default:
        break;
    }
    // Ctrl or Alt alone: a command; both: AltGr, which types characters on many keyboards
    const bool ctrl = (keyCode & Key::Ctrl) != Key::None;
    const bool alt  = (keyCode & Key::Alt) != Key::None;
    return ctrl == alt && unicodeChar != 0 && TypeCharacter(unicodeChar);
}
void CanvasEditor::OnMousePressed(int x, int y, MouseButton button, Key keyCode)
{
    if (button == MouseButton::Left && x >= 0 && y >= 0)
        MoveTo(static_cast<uint32>(x), static_cast<uint32>(y), (keyCode & Key::Shift) != Key::None);
}
bool CanvasEditor::OnMouseDrag(int x, int y, MouseButton button, Key)
{
    if (button != MouseButton::Left)
        return false;
    MoveTo(static_cast<uint32>(std::max(x, 0)), static_cast<uint32>(std::max(y, 0)), true);
    return true;
}

//===============================[WINDOW]======================================
EditorWindow::EditorWindow(const std::filesystem::path& userTutorialFile) : Window(WINDOW_TITLE, "d:c,w:76,h:23", WindowFlags::Menu), userFile(userTutorialFile)
{
    CreateMenus();

    stepList = Factory::ListView::Create(this, "l:1,t:0,w:28,h:5", { "n:Step,w:26" }, ListViewFlags::HideColumns | ListViewFlags::HideSearchBar);
    Factory::Label::Create(this, "Title", "l:31,t:0,w:10");
    titleField = Factory::TextField::Create(this, "", "l:42,t:0,w:31");
    Factory::Label::Create(this, "Hint", "l:31,t:1,w:10");
    hintField = Factory::TextField::Create(this, "", "l:42,t:1,w:31");
    Factory::Label::Create(this, "Text color", "l:31,t:2,w:10");
    foregroundPicker = Factory::ColorPicker::Create(this, "l:42,t:2,w:31", Color::White);
    Factory::Label::Create(this, "Background", "l:31,t:3,w:10");
    backgroundPicker = Factory::ColorPicker::Create(this, "l:42,t:3,w:31", Color::DarkBlue);
    Factory::Label::Create(this, "(Transparent keeps the color)", "l:42,t:4,w:31");

    LocalString<32> canvasLayout;
    canvasLayout.SetFormat("l:2,t:5,w:%u,h:%u", CANVAS_WIDTH, CANVAS_HEIGHT);
    canvas = CreateChildControl<CanvasEditor>(canvasLayout.ToStringView(), &document);
    status = Factory::Label::Create(this, "", "l:1,b:0,r:1,h:1");

    canvas->SetInk({ foregroundPicker->GetColor(), backgroundPicker->GetColor() });
    SetDocument(Document{}, {});
    canvas->SetFocus();
}
void EditorWindow::CreateMenus()
{
    const auto fill = [](Reference<Menu> menu, const auto& commands) {
        for (const auto& command : commands) {
            if (command.caption.empty())
                menu->AddSeparator();
            else
                menu->AddCommandItem(command.caption, command.id, command.key);
        }
    };
    fill(AddMenu("&File"), FILE_COMMANDS);
    fill(AddMenu("&Step"), STEP_COMMANDS);
    fill(AddMenu("&Draw"), DRAW_COMMANDS);
}
bool EditorWindow::OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar)
{
    const auto fill = [&commandBar](const auto& commands) {
        for (const auto& command : commands)
            if (!command.barCaption.empty())
                commandBar.SetCommand(command.key, command.barCaption, command.id);
    };
    fill(FILE_COMMANDS);
    fill(DRAW_COMMANDS);
    fill(STEP_COMMANDS);
    return true;
}

void EditorWindow::SetDocument(const Document& newDocument, const std::filesystem::path& newFile)
{
    document      = newDocument;
    savedDocument = newDocument;
    file          = newFile;
    currentStep   = 0;
    RefreshSteps();
}
void EditorWindow::RefreshSteps()
{
    updating = true;
    stepList->DeleteAllItems();
    for (uint32 i = 0; i < document.GetStepsCount(); i++) {
        auto item = stepList->AddItem(DescribeStep(i, document.GetStep(i)->GetTitle()));
        item.SetData(static_cast<uint64>(i));
    }
    updating = false;
    SelectStep(std::min(currentStep, document.GetStepsCount() - 1));
}
void EditorWindow::SelectStep(uint32 index)
{
    const auto* step = document.GetStep(index);
    if (step == nullptr)
        return;
    currentStep = index;
    canvas->SetStep(index);
    updating = true;
    if (auto item = stepList->GetItem(index); item.IsValid())
        stepList->SetCurrentItem(item);
    titleField->SetText(step->GetTitle());
    hintField->SetText(step->GetHint());
    updating = false;
    UpdateStatus();
}
void EditorWindow::UpdateStatus(std::string_view message)
{
    const auto cursor    = canvas->GetCursor();
    const auto selection = canvas->GetSelection();
    LocalString<256> text;
    text.SetFormat(
          "Step %u of %u  Column %d  Row %d  Selection %u x %u%s",
          currentStep + 1,
          document.GetStepsCount(),
          cursor.X + 1,
          cursor.Y + 1,
          selection.right - selection.left + 1,
          selection.bottom - selection.top + 1,
          IsModified() ? "  Not saved" : "");
    status->SetText(message.empty() ? text.ToStringView() : message);
}
void EditorWindow::OnTextChanged()
{
    auto* step = document.GetStep(currentStep);
    if (updating || step == nullptr)
        return;
    const auto title = ToText(titleField->GetText());
    const auto hint  = ToText(hintField->GetText());
    step->SetTitle(SanitizeText(title));
    step->SetHint(SanitizeText(hint));
    if (auto item = stepList->GetItem(currentStep); item.IsValid())
        item.SetText(0, DescribeStep(currentStep, step->GetTitle()));
    const auto isNotKept = [](std::u16string_view text) { return text.size() > MAX_TEXT_LENGTH || !std::all_of(text.begin(), text.end(), IsAllowedCharacter); };
    if (isNotKept(title) || isNotKept(hint))
        UpdateStatus("Only 60 characters are kept; the ones not allowed become '?'");
    else
        UpdateStatus();
}

bool EditorWindow::CanLoseChanges()
{
    if (!IsModified())
        return true;
    switch (MessageBox::ShowYesNoCancel(WINDOW_TITLE, "The tutorial has changes that are not saved. Save them?")) {
    case Result::Yes:
        return Save(false);
    case Result::No:
        return true;
    default:
        return false;
    }
}
bool EditorWindow::Save(bool askForName)
{
    if (!CheckAllowed("saving a tutorial"))
        return false;
    auto path = file;
    if (askForName || path.empty()) {
        const auto name     = file.empty() ? std::string("my.tutorial") : ToUtf8(file.filename());
        const auto selected = FileDialog::ShowSaveFileWindow(FromUtf8(name), FILE_FILTER, file.empty() ? "." : file.parent_path());
        if (!selected.has_value())
            return false;
        path = *selected;
    }
    std::string error;
    if (!SaveToFile(path, document, error)) {
        MessageBox::ShowError(WINDOW_TITLE, error);
        return false;
    }
    file          = path;
    savedDocument = document;
    UpdateStatus("The tutorial was saved");
    return true;
}
void EditorWindow::OpenDocument()
{
    if (!CanLoseChanges())
        return;
    const auto selected = FileDialog::ShowOpenFileWindow("", FILE_FILTER, file.empty() ? "." : file.parent_path());
    if (!selected.has_value())
        return;
    Document opened;
    std::string error;
    if (LoadFromFile(*selected, opened, error))
        SetDocument(opened, *selected);
    else
        MessageBox::ShowError(WINDOW_TITLE, error);
}
void EditorWindow::UseAsTutorial()
{
    if (!CheckAllowed("saving a tutorial"))
        return;
    if (MessageBox::ShowOkCancel(WINDOW_TITLE, "Show this tutorial in Help > Tutorial, in place of the current one?") != Result::Ok)
        return;
    std::string error;
    if (SaveToFile(userFile, document, error))
        UpdateStatus("Help > Tutorial shows this tutorial now");
    else
        MessageBox::ShowError(WINDOW_TITLE, error);
}
void EditorWindow::RestoreBuiltinTutorial()
{
    if (!CheckAllowed("changing the tutorial of GView"))
        return;
    std::error_code ec;
    if (!std::filesystem::exists(userFile, ec)) {
        MessageBox::ShowNotification(WINDOW_TITLE, "Help > Tutorial already shows the built-in tutorial.");
        return;
    }
    if (MessageBox::ShowOkCancel(WINDOW_TITLE, "Show the built-in tutorial again? Yours is kept as GView.tutorial.bak.") != Result::Ok)
        return;
    std::string error;
    if (RestoreBuiltin(userFile, error))
        UpdateStatus("Help > Tutorial shows the built-in tutorial now");
    else
        MessageBox::ShowError(WINDOW_TITLE, error);
}
void EditorWindow::FillWithCharacter()
{
    auto* step = document.GetStep(currentStep);
    if (step == nullptr)
        return;
    const auto selection = canvas->GetSelection();
    const auto current   = step->GetCell(selection.left, selection.top).code;
    CharacterDialog dialog(current == u' ' ? u'\u2500' : current);
    if (dialog.Show() == Result::Ok)
        step->Fill(selection, dialog.GetSelected(), canvas->GetInk());
}
void EditorWindow::DrawBox(BoxLine line)
{
    auto* step = document.GetStep(currentStep);
    if (step != nullptr && !step->DrawBox(canvas->GetSelection(), line, canvas->GetInk()))
        MessageBox::ShowNotification(WINDOW_TITLE, "Select at least 2 x 2 cells for a box (Shift and the arrows, or the mouse).");
}

void EditorWindow::RunCommand(int command)
{
    auto* step = document.GetStep(currentStep);
    if (step == nullptr)
        return;
    // the ones that change the list of steps
    const auto showStep = [this](bool changed, uint32 index) {
        if (changed) {
            currentStep = index;
            RefreshSteps();
        }
        return changed;
    };
    switch (command) {
    case CMD_NEW:
        if (CanLoseChanges())
            SetDocument(Document{}, {});
        return;
    case CMD_OPEN:
        OpenDocument();
        return;
    case CMD_SAVE:
        Save(false);
        return;
    case CMD_SAVE_AS:
        Save(true);
        return;
    case CMD_OPEN_ACTIVE:
        if (CanLoseChanges()) {
            std::string error;
            SetDocument(LoadActive(userFile, error), {});
            if (!error.empty())
                MessageBox::ShowError(WINDOW_TITLE, "GView.tutorial can not be used, the built-in one is opened.\n" + error);
        }
        return;
    case CMD_USE:
        UseAsTutorial();
        return;
    case CMD_RESTORE_BUILTIN:
        RestoreBuiltinTutorial();
        return;
    case CMD_CLOSE:
        RaiseEvent(Event::WindowClose);
        return;
    case CMD_STEP_ADD:
    case CMD_STEP_DUPLICATE:
        if (!showStep(command == CMD_STEP_ADD ? document.AddStep(currentStep) : document.DuplicateStep(currentStep), currentStep + 1))
            MessageBox::ShowError(WINDOW_TITLE, "A tutorial has at most " + std::to_string(MAX_STEPS) + " steps.");
        return;
    case CMD_STEP_DELETE:
        if (document.GetStepsCount() == 1)
            MessageBox::ShowError(WINDOW_TITLE, "A tutorial has at least one step.");
        else if (MessageBox::ShowOkCancel(WINDOW_TITLE, "Delete step " + std::to_string(currentStep + 1) + "?") == Result::Ok)
            showStep(document.DeleteStep(currentStep), currentStep);
        return;
    case CMD_STEP_UP:
        showStep(document.MoveStepUp(currentStep), currentStep - 1);
        return;
    case CMD_STEP_DOWN:
        showStep(document.MoveStepDown(currentStep), currentStep + 1);
        return;
    case CMD_PREVIEW: {
        PlayerWindow preview(document);
        preview.Show();
        return;
    }
    case CMD_RECOLOR:
        step->Recolor(canvas->GetSelection(), canvas->GetInk());
        break;
    case CMD_FILL:
        FillWithCharacter();
        break;
    case CMD_BOX:
        DrawBox(BoxLine::Single);
        break;
    case CMD_DOUBLE_BOX:
        DrawBox(BoxLine::Double);
        break;
    case CMD_CLEAR:
        step->Fill(canvas->GetSelection(), u' ', canvas->GetInk());
        break;
    case CMD_SELECT_ALL:
        canvas->SelectAll();
        break;
    default:
        return;
    }
    UpdateStatus();
}
bool EditorWindow::OnEvent(Reference<Control> sender, Event eventType, int controlID)
{
    switch (eventType) {
    case Event::Command:
        RunCommand(controlID);
        return true;
    case Event::ListViewCurrentItemChanged:
        if (!updating) {
            const auto index = stepList->GetCurrentItem().GetData(currentStep);
            SelectStep(static_cast<uint32>(index));
        }
        return true;
    case Event::TextChanged:
        OnTextChanged();
        return true;
    case Event::ColorPickerSelectedColorChanged:
        canvas->SetInk({ foregroundPicker->GetColor(), backgroundPicker->GetColor() });
        return true;
    case Event::Custom:
        UpdateStatus();
        return true;
    case Event::WindowClose:
        if (CanLoseChanges())
            Exit(Result::Cancel);
        return true;
    default:
        return Window::OnEvent(sender, eventType, controlID);
    }
}
bool EditorWindow::OnKeyEvent(Key keyCode, char16 unicodeChar)
{
    if (keyCode == Key::PageUp && currentStep > 0) {
        SelectStep(currentStep - 1);
        return true;
    }
    if (keyCode == Key::PageDown) {
        SelectStep(currentStep + 1);
        return true;
    }
    return Window::OnKeyEvent(keyCode, unicodeChar);
}
} // namespace GView::App::Tutorial

void Instance::ShowTutorialEditor()
{
    if (!Tutorial::CheckAllowed("the tutorial editor"))
        return;
    Tutorial::EditorWindow editor(Tutorial::GetUserTutorialPath());
    editor.Show();
}
