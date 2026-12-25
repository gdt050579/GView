#include "TutorialWindows.hpp"

#undef MessageBox // Windows header conflict with AppCUI

using namespace GView::App;
using namespace AppCUI::Controls;
using namespace AppCUI::Graphics;
using namespace AppCUI::Utils;

namespace GView::App::Tutorial
{
constexpr int BUTTON_BACK = 100;
constexpr int BUTTON_NEXT = 200;

PlayerWindow::PlayerWindow(const Document& tutorial) : Window("GView tutorial", "t:1,l:0,w:74,h:23", WindowFlags::None), document(tutorial)
{
    title = Factory::Label::Create(this, "", "t:1,l:5,w:60");
    hint  = Factory::Label::Create(this, "", "t:2,l:5,w:60");

    backButton = Factory::Button::Create(this, "PreviousStep", "t:4,l:14,w:13", BUTTON_BACK, ButtonFlags::Flat);
    nextButton = Factory::Button::Create(this, "NextStep", "t:4,l:34,w:10", BUTTON_NEXT, ButtonFlags::Flat);

    Factory::Label::Create(this, "------------------------------------------------------------", "t:5,l:5,w:54");

    LocalString<32> canvasLayout;
    canvasLayout.SetFormat("t:6,l:1,w:%u,h:%u", CANVAS_WIDTH, CANVAS_HEIGHT);
    canvasViewer = Factory::CanvasViewer::Create(this, canvasLayout.GetText(), CANVAS_WIDTH, CANVAS_HEIGHT, ViewerFlags::HideScrollBar);
    ShowCurrentStep();
}
void PlayerWindow::ShowCurrentStep()
{
    backButton->SetEnabled(currentStep > 0);
    nextButton->SetEnabled(currentStep + 1 < document.GetStepsCount());

    const auto* step = document.GetStep(currentStep);
    if (step == nullptr)
        return;
    title->SetText(step->GetTitle());
    hint->SetText(step->GetHint());
    auto canvas = canvasViewer->GetCanvas();
    for (uint32 y = 0; y < CANVAS_HEIGHT; y++) {
        for (uint32 x = 0; x < CANVAS_WIDTH; x++) {
            const auto cell = step->GetCell(x, y);
            canvas->WriteCharacter(static_cast<int>(x), static_cast<int>(y), cell.code, ColorPair{ cell.foreground, cell.background });
        }
    }
}
bool PlayerWindow::OnEvent(Reference<Control> sender, Event eventType, int controlID)
{
    if (eventType == Event::ButtonClicked) {
        if (controlID == BUTTON_BACK && currentStep > 0)
            currentStep--;
        else if (controlID == BUTTON_NEXT && currentStep + 1 < document.GetStepsCount())
            currentStep++;
        ShowCurrentStep();
        return true;
    }
    return Window::OnEvent(sender, eventType, controlID);
}
} // namespace GView::App::Tutorial

void Instance::ShowTutorial()
{
    std::string error;
    const auto document = Tutorial::LoadActive(Tutorial::GetUserTutorialPath(), error);
    if (!error.empty())
        AppCUI::Dialogs::MessageBox::ShowError("GView tutorial", "Your tutorial (GView.tutorial) can not be used, the built-in one is shown.\n" + error);
    Tutorial::PlayerWindow tutorial(document);
    tutorial.Show();
}
