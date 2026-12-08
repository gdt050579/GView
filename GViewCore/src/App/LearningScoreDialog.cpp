// Score details of Learning and Evaluation Mode: the points of the student per problem, grouped by week (the Points button
// of the course page, Course -> Score details, the Course menu of a task window). The rows come from
// Learning/ScoreBreakdown.hpp: the catalogue at once, then the full history of the server (GetScore) when it answers.

#include "Internal.hpp"
#include "Learning/LearningSession.hpp"
#include "Learning/LearningFormat.hpp"
#include "Learning/ScoreBreakdown.hpp"

#include <algorithm>
#include <array>
#include <memory>
#include <optional>

#undef MessageBox // Windows header conflict with AppCUI

using namespace AppCUI::Application;
using namespace AppCUI::Controls;
using namespace AppCUI::Utils;
using namespace AppCUI::Graphics;
namespace Learning = GView::Security::Learning;

namespace
{
constexpr int BTN_CLOSE            = 1;
constexpr size_t SUMMARY_LINES     = 4;
constexpr std::string_view VISIBLE = "problems of the visible weeks only.";

std::u8string_view AsU8(std::string_view utf8)
{
    return std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size());
}

ColorPair NormalTextColor()
{
    auto cfg = AppCUI::Application::GetAppConfig();
    return cfg ? cfg->Text.Normal : ColorPair{ Color::Silver, Color::Transparent };
}

ColorPair ValueTextColor()
{
    auto cfg = AppCUI::Application::GetAppConfig();
    return cfg ? cfg->Text.Highlighted : ColorPair{ Color::Yellow, Color::Transparent };
}

ColorPair WarningTextColor()
{
    auto cfg = AppCUI::Application::GetAppConfig();
    return cfg ? cfg->Text.Warning : ColorPair{ Color::Olive, Color::Transparent };
}

// one line of text in one color, ending with "..." when it does not fit; not a Label: an '&' of server text stays
class TextLine : public UserControl
{
    std::string text; // UTF-8
    ColorPair color{ Color::Silver, Color::Transparent };

  public:
    explicit TextLine(std::string_view layout) : UserControl(layout)
    {
        SetEnabled(false); // display only: keeps it out of the Tab order
    }
    void Set(std::string_view value, ColorPair c)
    {
        text  = value;
        color = c;
    }
    void Paint(Renderer& renderer) override
    {
        const size_t width = GetWidth() > 0 ? static_cast<size_t>(GetWidth()) : 0;
        if (Learning::Utf8Cells(text) <= width)
        {
            renderer.WriteSingleLineText(0, 0, AsU8(text), color);
            return;
        }
        const auto head = Learning::Utf8Head(text, width > 3 ? width - 3 : 0);
        renderer.WriteSingleLineText(0, 0, AsU8(head), color);
        if (width >= 3)
            renderer.WriteSingleLineText(static_cast<int>(Learning::Utf8Cells(head)), 0, "...", color);
    }
};

class ScoreDialog : public Window
{
    enum class Source : uint8 { Loading, Report, NotSupported, Failed, Unavailable };

    Reference<TextLine> whoLine, sourceLine;
    Reference<ListView> list;
    std::array<Reference<TextLine>, SUMMARY_LINES> summary;
    Source source{ Source::Unavailable };
    std::string failure;
    std::optional<Learning::ScoreReport> report;
    std::vector<std::string> summaryText;
    int summaryWidth{ -1 };
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);

    static Learning::LearningSession& Session()
    {
        return Learning::GetSession();
    }

    // an answer that comes after the window was closed is dropped. Defined before its first use: GCC and Clang do not take a
    // deduced return type from a function defined later in the class
    template <typename F>
    auto Guarded(F&& f)
    {
        std::weak_ptr<bool> weak = alive;
        return [weak, f = std::forward<F>(f)](auto&&... args) {
            if (auto a = weak.lock(); a && *a)
                f(std::forward<decltype(args)>(args)...);
        };
    }

  public:
    explicit ScoreDialog(std::string_view layout) : Window("Score details", layout, WindowFlags::Sizeable)
    {
        whoLine    = this->CreateChildControl<TextLine>("l:1,t:0,r:1,h:1");
        sourceLine = this->CreateChildControl<TextLine>("l:1,t:1,r:1,h:1");
        list       = Factory::ListView::Create(
              this,
              "l:1,t:2,r:1,b:6",
              { "n:Problem,w:41%", "n:Status,w:14%", "n:Attempts,a:r,w:11%", "n:Points,a:r,w:10%", "n:Max,a:r,w:8%", "n:Worth now,a:r,w:12%" },
              ListViewFlags::PopupSearchBar);
        for (size_t i = 0; i < SUMMARY_LINES; i++)
            summary[i] = this->CreateChildControl<TextLine>("l:1,b:" + std::to_string(5 - i) + ",r:1,h:1");
        Factory::Button::Create(this, "&Close", "r:1,b:0,w:12", BTN_CLOSE, ButtonFlags::Flat);

        // the catalogue at once; the full history replaces it when the server answers
        switch (Session().GetScoreAvailability())
        {
        case Learning::ScoreAvailability::Available:
            source = Source::Loading;
            if (auto st = Session().RequestScore(Guarded([this](const Learning::ScoreResult& r) { Apply(r); })); !st.ok && source == Source::Loading)
            {
                source  = Source::Failed;
                failure = st.message;
            }
            break;
        case Learning::ScoreAvailability::NotSupported:
            source = Source::NotSupported;
            break;
        default:
            source = Source::Unavailable;
            break;
        }
        Refresh();
        list->SetFocus();
    }
    ~ScoreDialog() override
    {
        *alive = false;
    }

    bool OnFrameUpdate() override
    {
        // a modal window: the session's completions are applied here
        auto& s = Session();
        s.NotifyFrameUpdatesAvailable();
        const bool repaint = s.DrainCompletions() > 0;
        s.Tick();
        return repaint;
    }

    void OnAfterResize(int newWidth, int newHeight) override
    {
        Window::OnAfterResize(newWidth, newHeight);
        ShowSummary(); // the children have their new size already
    }

    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked || eventType == Event::WindowClose)
        {
            Exit(Dialogs::Result::Ok);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }

  private:
    void Apply(const Learning::ScoreResult& r)
    {
        if (r.status.ok)
        {
            report = r.report;
            source = Source::Report;
        }
        else if (r.notSupported)
            source = Source::NotSupported;
        else
        {
            source  = Source::Failed;
            failure = r.status.message.empty() ? Learning::DescribeError(r.error) : r.status.message;
        }
        Refresh();
    }

    std::string SourceText() const
    {
        switch (source)
        {
        case Source::Report:
            return "Full history from the course server.";
        case Source::Loading:
            return "Loading the full history from the course server... (now: " + std::string(VISIBLE) + ")";
        case Source::NotSupported:
            return "This server does not provide score details: " + std::string(VISIBLE);
        case Source::Failed:
            return "Score details could not be loaded (" + failure + "): " + std::string(VISIBLE);
        default:
            return Session().GetState() == Learning::SessionState::Expired ? "The course policy has expired: " + std::string(VISIBLE)
                                                                            : "Not connected to the course: " + std::string(VISIBLE);
        }
    }

    void Refresh()
    {
        const auto st   = Session().GetStatus();
        const auto data = Learning::BuildScoreBreakdown(Session().GetCatalogue(), st.score, report.has_value() ? &report.value() : nullptr);
        const std::string who = "Student: " + (st.displayName.empty() ? std::string("-") : st.displayName) + "    Total score: " + std::to_string(data.total);
        whoLine->Set(who, ValueTextColor());
        sourceLine->Set(SourceText(), source == Source::Report || source == Source::Loading ? NormalTextColor() : WarningTextColor());

        list->DeleteAllItems();
        for (const auto& group : data.groups)
        {
            auto header = list->AddItem(AsU8(Learning::ScoreGroupCaption(group)));
            header.SetType(ListViewItem::Type::Category);
            for (const auto& row : group.problems)
            {
                const bool untouched       = row.progress == Learning::ProblemProgress::NotStarted && row.attempts == 0;
                const std::string attempts = untouched ? std::string() : std::to_string(row.attempts);
                const std::string points   = row.awarded.has_value() ? std::to_string(*row.awarded) : std::string("unknown");
                const std::string worth    = row.worthNow.has_value() ? std::to_string(*row.worthNow) : std::string("-");
                auto item                  = list->AddItem(
                      { AsU8(row.title), Learning::ProblemProgressName(row.progress), attempts, points, std::to_string(row.pointsMax), worth });
                if (row.progress == Learning::ProblemProgress::Solved)
                    item.SetType(ListViewItem::Type::Emphasized_1); // as the solved problems of the course page
                else if (untouched)
                    item.SetType(ListViewItem::Type::GrayedOut);
            }
            for (const auto& adj : group.adjustments)
            {
                const std::string when = adj.at != 0 ? Learning::FormatLocalDate(adj.at) : std::string();
                list->AddItem({ AsU8(adj.reason), when, "", Learning::FormatSignedPoints(adj.points), "", "" });
            }
        }
        if (data.groups.empty())
            list->AddItem("No problems in the catalogue yet.").SetType(ListViewItem::Type::GrayedOut);

        summaryText = Learning::ScoreSummaryLines(data);
        summaryWidth = -1;
        ShowSummary();
    }

    // the summary lines word wrapped to the window; what does not fit in SUMMARY_LINES ends with "..."
    void ShowSummary()
    {
        // AppCUI calls OnAfterResize for every child added: the constructor may still be creating the lines
        if (!summary[SUMMARY_LINES - 1].IsValid() || summary[0]->GetWidth() == summaryWidth)
            return;
        summaryWidth = summary[0]->GetWidth();
        std::vector<std::string> lines;
        for (const auto& text : summaryText)
            for (auto& line : Learning::WrapUtf8(text, static_cast<uint32>(std::max(summaryWidth, 10))))
                lines.push_back(std::move(line));
        const auto normal = NormalTextColor();
        for (size_t i = 0; i < SUMMARY_LINES; i++)
        {
            std::string text = i < lines.size() ? lines[i] : std::string();
            if (i + 1 == SUMMARY_LINES && lines.size() > SUMMARY_LINES)
                text += std::string(static_cast<size_t>(std::max(summaryWidth, 0)), ' '); // cut with "..."
            summary[i]->Set(text, normal);
        }
    }
};
} // namespace

void GView::App::ShowLearningScoreDialog()
{
    auto& session = Learning::GetSession();
    if (!session.HasSession() || !session.IsCatalogueLoaded())
    {
        Dialogs::MessageBox::ShowNotification("Score details", "Connect to the course first:\nCourse -> Problem list, then Connect.");
        return;
    }
    // about 100 x 80%, and never larger than the desktop (an 80 x 25 terminal still shows the list and the summary)
    Size desktop{ 80, 25 };
    AppCUI::Application::GetDesktopSize(desktop);
    const uint32 width  = std::clamp<uint32>(desktop.Width > 2 ? desktop.Width - 2 : 0, 40, 100);
    const uint32 maxH   = std::max<uint32>(desktop.Height > 2 ? desktop.Height - 2 : 0, 16);
    const uint32 height = std::min<uint32>(std::max<uint32>(desktop.Height * 8 / 10, 20), maxH);
    LocalString<64> layout;
    layout.SetFormat("d:c,w:%u,h:%u", width, height);
    ScoreDialog dlg(layout.GetText());
    dlg.Show();
}
