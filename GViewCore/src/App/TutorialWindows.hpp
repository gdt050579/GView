#pragma once

#include "Internal.hpp"
#include "Tutorial.hpp"

#include <optional>

namespace GView::App::Tutorial
{
// plays a tutorial (TutorialWindow.cpp)
class PlayerWindow : public AppCUI::Controls::Window
{
    const Document document;
    Reference<AppCUI::Controls::CanvasViewer> canvasViewer;
    Reference<AppCUI::Controls::Label> title, hint;
    Reference<AppCUI::Controls::Button> backButton, nextButton;
    uint32 currentStep{ 0 };

    void ShowCurrentStep();

  public:
    explicit PlayerWindow(const Document& tutorial);
    bool OnEvent(Reference<AppCUI::Controls::Control> sender, AppCUI::Controls::Event eventType, int controlID) override;

    uint32 GetCurrentStep() const
    {
        return currentStep;
    }
};

// the canvas of a step, with a cursor and a rectangular selection (TutorialEditorWindow.cpp); raises Event::Custom after a change
class CanvasEditor : public AppCUI::Controls::UserControl
{
    Document& document;
    uint32 step{ 0 };
    uint32 cursorX{ 0 }, cursorY{ 0 };
    uint32 anchorX{ 0 }, anchorY{ 0 }; // the other corner of the selection
    uint32 typingX{ 0 };               // the column Enter goes back to
    Ink ink;

    void MoveTo(uint32 x, uint32 y, bool extendSelection);
    bool TypeCharacter(char16 code);

  public:
    CanvasEditor(std::string_view layout, Document* editedDocument);

    void SetStep(uint32 index);
    void SetInk(Ink newInk);
    const Ink& GetInk() const
    {
        return ink;
    }
    Area GetSelection() const;
    AppCUI::Graphics::Point GetCursor() const;
    void SelectAll();

    void Paint(AppCUI::Graphics::Renderer& renderer) override;
    bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 unicodeChar) override;
    void OnMousePressed(int x, int y, AppCUI::Input::MouseButton button, AppCUI::Input::Key keyCode) override;
    bool OnMouseDrag(int x, int y, AppCUI::Input::MouseButton button, AppCUI::Input::Key keyCode) override;
};

class EditorWindow : public AppCUI::Controls::Window
{
    Document document;
    Document savedDocument; // what the file has: the changes that would be lost
    std::filesystem::path file;
    const std::filesystem::path userFile;
    uint32 currentStep{ 0 };
    bool updating{ false }; // the controls are filled from the document: not edits

    Reference<AppCUI::Controls::ListView> stepList;
    Reference<AppCUI::Controls::TextField> titleField, hintField;
    Reference<AppCUI::Controls::ColorPicker> foregroundPicker, backgroundPicker;
    Reference<CanvasEditor> canvas;
    Reference<AppCUI::Controls::Label> status;

    void CreateMenus();
    void SetDocument(const Document& newDocument, const std::filesystem::path& newFile);
    void RefreshSteps(); // after the list of steps changed
    void SelectStep(uint32 index);
    void UpdateStatus(std::string_view message = {});
    void OnTextChanged();
    void RunCommand(int command);

    bool CanLoseChanges(); // asks when there are changes
    bool Save(bool askForName);
    void OpenDocument();
    void UseAsTutorial();
    void RestoreBuiltinTutorial();
    void FillWithCharacter();
    void DrawBox(BoxLine line);

  public:
    explicit EditorWindow(const std::filesystem::path& userTutorialFile);

    bool OnEvent(Reference<AppCUI::Controls::Control> sender, AppCUI::Controls::Event eventType, int controlID) override;
    bool OnKeyEvent(AppCUI::Input::Key keyCode, char16 unicodeChar) override;
    bool OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar) override;

    const Document& GetDocument() const
    {
        return document;
    }
    uint32 GetCurrentStep() const
    {
        return currentStep;
    }
    bool IsModified() const
    {
        return document != savedDocument;
    }
};
} // namespace GView::App::Tutorial
