// Flag submission dialog for Learning and Evaluation Mode (spec §4).
// Retries of an unchanged answer reuse the same clientSubmissionId (idempotency); editing the answer creates a new one.
// When the policy asks for it (submission.attachWork) the work of the task goes with the flag: one line says what is sent
// (computed when the dialog opens), the document itself is built again at every Submit / Retry.

#include "Internal.hpp"
#include "LearningCourse.hpp"
#include "LearningResume.hpp"
#include "Learning/LearningSession.hpp"

#undef MessageBox

using namespace GView::App;
using namespace AppCUI::Application;
using namespace AppCUI::Controls;
using namespace AppCUI::Utils;
namespace Learning = GView::Security::Learning;

namespace
{
constexpr int BTN_SEND  = 1;
constexpr int BTN_CLOSE = 2;

class LearningSubmitDialog : public Window
{
    std::string problem;
    const GView::Object* origin; // the window the dialog was opened from (F10, the Course menu); nullptr: the catalogue
    Reference<TextField> flagField;
    Reference<TextArea> explanationArea;
    Reference<Label> counterLabel, resultLabel, workLabel;
    Reference<Button> sendButton;
    uint32 maxChars;
    bool required;
    bool attachWork;
    bool waiting{ false };
    size_t lastLength{ static_cast<size_t>(-1) };
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);

  public:
    LearningSubmitDialog(
          std::string_view problemName, std::string_view title, bool requireExplanation, uint32 explanationMaxChars, const GView::Object* originObject)
        : Window("Submit flag", "d:c,w:90,h:22", WindowFlags::Sizeable), problem(problemName), origin(originObject), maxChars(explanationMaxChars),
          required(requireExplanation), attachWork(Learning::GetSession().AttachesWorkToSubmissions())
    {
        LocalString<256> tmp;
        tmp.SetFormat("Problem: %.*s (%.*s)", (int) title.size(), title.data(), (int) problemName.size(), problemName.data());
        Factory::Label::Create(this, tmp, "l:1,t:0,r:1,h:1");
        Factory::Label::Create(this, "Flag:", "l:1,t:2,w:12");
        flagField = Factory::TextField::Create(this, "", "l:14,t:2,r:1");
        Factory::Label::Create(this, required ? "Explanation (required):" : "Explanation (optional):", "l:1,t:4,r:1,h:1");
        // bottom up: buttons (b:0), the verdict (3 lines), the counter, the work line (only when the work is attached)
        explanationArea =
              Factory::TextArea::Create(this, "", attachWork ? "l:1,t:5,r:1,b:6" : "l:1,t:5,r:1,b:5", TextAreaFlags::Border | TextAreaFlags::ScrollBars);
        if (attachWork)
            workLabel = Factory::Label::Create(this, "", "l:1,b:5,r:1,h:1");
        counterLabel = Factory::Label::Create(this, "", "l:1,b:4,r:1,h:1");
        resultLabel  = Factory::Label::Create(this, "", "l:1,b:1,r:1,h:3");
        sendButton   = Factory::Button::Create(this, "&Submit", "l:1,b:0,w:14", BTN_SEND, ButtonFlags::Flat);
        Factory::Button::Create(this, "&Close", "r:1,b:0,w:12", BTN_CLOSE, ButtonFlags::Flat);
        if (attachWork) {
            // what would be sent now (the document is wiped at once; Send builds it again)
            const size_t cap = Learning::GetSession().SubmissionWorkCap();
            auto work        = Course::BuildSubmissionWork(problem, origin, cap);
            workLabel->SetText(Course::DescribeSubmissionWork(work, cap));
            Learning::WipeSubmissionWork(work);
        }
        flagField->SetFocus();
        UpdateCounter();
    }
    ~LearningSubmitDialog() override
    {
        *alive = false;
    }

    bool OnFrameUpdate() override
    {
        auto& s = Learning::GetSession();
        s.NotifyFrameUpdatesAvailable();
        bool repaint = s.DrainCompletions() > 0;
        s.Tick();
        repaint |= UpdateCounter();
        return repaint;
    }

    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked && id == BTN_SEND)
        {
            Send();
            return true;
        }
        if ((eventType == Event::ButtonClicked && id == BTN_CLOSE) || eventType == Event::WindowClose)
        {
            Exit(Dialogs::Result::Cancel);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }

  private:
    bool UpdateCounter()
    {
        const size_t len = explanationArea->GetText().Len();
        if (len == lastLength)
            return false;
        lastLength = len;
        LocalString<96> tmp;
        tmp.SetFormat("%zu / %u characters", len, maxChars);
        if (len > maxChars)
            tmp.Add("  - too long!");
        counterLabel->SetText(tmp);
        return true;
    }

    void Send()
    {
        if (waiting)
            return;
        std::string flagUtf8, explanationUtf8;
        flagField->GetText().ToString(flagUtf8);
        explanationArea->GetText().ToString(explanationUtf8);
        Learning::SecureString flag(flagUtf8.data(), flagUtf8.size());
        Learning::SecureString explanation(explanationUtf8.data(), explanationUtf8.size());
        Learning::WipeString(flagUtf8);
        Learning::WipeString(explanationUtf8);

        // the work as it is now (a Retry carries the then-current document; the server keeps the first one it stored)
        std::optional<Learning::SubmissionWork> work;
        if (attachWork) {
            const size_t cap = Learning::GetSession().SubmissionWorkCap();
            work             = Course::BuildSubmissionWork(problem, origin, cap);
            workLabel->SetText(Course::DescribeSubmissionWork(*work, cap));
        }

        std::weak_ptr<bool> weak = alive;
        auto st =
              Learning::GetSession().Submit(problem, std::move(flag), std::move(explanation), std::move(work), [this, weak](const Learning::SubmitOutcome& o) {
                  auto a = weak.lock();
                  if (!a || !*a)
                      return;
                  waiting = false;
                  sendButton->SetEnabled(true);
                  ShowOutcome(o);
              });
        if (!st.ok)
        {
            resultLabel->SetText(st.message);
            return;
        }
        if (Learning::GetSession().GetStatus().busy)
        {
            waiting = true;
            sendButton->SetEnabled(false);
            resultLabel->SetText("Submitting...");
        }
    }

    void ShowOutcome(const Learning::SubmitOutcome& o)
    {
        LocalString<512> tmp;
        if (!o.status.ok)
        {
            if (!o.definitive)
            {
                tmp.SetFormat("Not delivered: %s\nPress Retry: the same submission id is reused, no extra attempt is counted.", o.status.message.c_str());
                sendButton->SetText("&Retry");
            }
            else
                tmp.SetFormat("Rejected: %s", o.status.message.c_str());
            resultLabel->SetText(tmp);
            return;
        }
        sendButton->SetText("&Submit");
        const auto& r = o.result;
        if (r.alreadySolved)
            tmp.SetFormat("Already solved. %s", r.details.c_str());
        else if (r.correct)
            tmp.SetFormat("CORRECT! +%lld points (attempt %u)%s %s", (long long) r.points, r.attempts, r.duplicate ? " [duplicate]" : "", r.details.c_str());
        else
            tmp.SetFormat("Incorrect (attempt %u). %s", r.attempts, r.details.c_str());
        if (r.correct || r.alreadySolved)
            GView::App::Resume::OnFlagCorrect(problem); // solved: nothing to resume after a reload
        if (r.hasTotalScore)
            tmp.AddFormat("\nTotal score: %lld", (long long) r.totalScore);
        if (o.workDropped)
            tmp.Add("\nYour work was too large for the course server: the flag was sent without it.");
        else if (r.workStored.value_or(false))
            tmp.Add("\nYour work was recorded with the submission.");
        resultLabel->SetText(tmp);
    }
};

void ShowSubmitDialog(std::string_view problemName, const GView::Object* origin)
{
    auto& session = Learning::GetSession();
    if (!session.CanSubmit())
    {
        Dialogs::MessageBox::ShowError(
              "Submit flag",
              session.GetState() == Learning::SessionState::Expired ? "The course policy has expired."
                                                                     : "Submissions from GView are not enabled for this course.");
        return;
    }
    const auto status        = session.GetStatus();
    bool required            = status.requireExplanation;
    std::string title(problemName);
    if (const auto* item = session.GetCatalogue().Find(problemName, true); item != nullptr)
    {
        title    = item->title;
        required = required || item->requireExplanation;
    }
    LearningSubmitDialog dlg(problemName, title, required, status.explanationMaxChars, origin);
    dlg.Show();
}
} // namespace

void GView::App::ShowLearningSubmitDialog(std::string_view problemName)
{
    ShowSubmitDialog(problemName, nullptr);
}

void GView::Security::Learning::Hooks::ShowSubmitDialogForObject(const GView::Object* obj)
{
    const auto* b = Learning::GetSession().FindBinding(obj);
    if (b == nullptr || !b->problem)
        return;
    const std::string name = b->item;
    ShowSubmitDialog(name, obj);
}
