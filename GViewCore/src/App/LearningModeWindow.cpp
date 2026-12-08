// Learning and Evaluation Mode window (formerly "Restricted Mode").
// All network work runs on the learning session's worker; results are applied in OnFrameUpdate.

#include "Internal.hpp"
#include "Learning/LearningSession.hpp"
#include "Learning/LearningFormat.hpp"
#include "Learning/TaskFiles.hpp"
#include "Learning/CatalogueView.hpp"
#include "LearningCourse.hpp"
#include "LearningResume.hpp"
#include "DissasmViewer.hpp"

#include <chrono>
#include <cstdio>
#include <functional>
#include <optional>
#include <set>

#undef MessageBox // Windows header conflict with AppCUI

using namespace GView::App;
using namespace AppCUI::Application;
using namespace AppCUI::Controls;
using namespace AppCUI::Input;
using namespace AppCUI::Utils;
using namespace AppCUI::Graphics;
namespace Learning = GView::Security::Learning;
namespace DV       = GView::View::DissasmViewer;
using GView::Security::RestrictedMode::Feature;
using GView::Security::RestrictedMode::StorageMode;

namespace
{
constexpr int BTN_CONNECT = 1;
constexpr int BTN_END     = 2;
constexpr int BTN_OPEN    = 3;
constexpr int BTN_DETAILS = 4;
constexpr int BTN_SUBMIT  = 5;
constexpr int BTN_REFRESH = 6;
constexpr int BTN_CLOSE   = 7;
constexpr int BTN_NOTES   = 8;
constexpr int BTN_OPEN_WITH_WORK = 9;
constexpr int BTN_OPEN_SOLUTION  = 10;
constexpr int BTN_WEEK_ORDER     = 11;
constexpr int BTN_POINTS         = 12;

constexpr std::string_view DEFAULT_HINT      = "Click an item to preview its description below the list; press Details for the full explanation.";
constexpr std::string_view UPDATED_WEEK_MARK = "  [updated]";

// the caption of the button says the order in use; the button switches to the other one
std::string_view WeekOrderCaption(Learning::WeekOrder order)
{
    return order == Learning::WeekOrder::NewestFirst ? "Wee&ks: newest first" : "Wee&ks: oldest first";
}

// what the course server keeps for a problem (spec §10.12): "work 2026-11-08", "solution", "solution+replay"
std::string CourseColumnText(const Learning::CatalogueItem& item)
{
    std::string text;
    if (item.hasMe && item.me.workSavedAt != 0)
        text = "work " + Learning::FormatLocalDate(item.me.workSavedAt);
    if (item.solutionAvailable)
    {
        if (!text.empty())
            text += ", ";
        text += item.solutionHasReplay ? "solution+replay" : "solution";
    }
    return text;
}

constexpr uint64 ROW_NONE = 0xFFFFFFFFFFFFFFFFull;

// shown instead of the connection string once connected: it contains the access token
constexpr std::string_view MASKED_CONNECTION_STRING = "************";

std::u8string_view AsU8(std::string_view utf8)
{
    return std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size());
}

using Learning::Utf8Cells;
using Learning::Utf8Head;

// first non-empty line of a (multi-line) description, whitespace collapsed at both ends
std::string FirstLine(std::string_view text)
{
    while (!text.empty())
    {
        const size_t eol = text.find('\n');
        std::string_view line = text.substr(0, eol);
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\r'))
            line.remove_prefix(1);
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t' || line.back() == '\r'))
            line.remove_suffix(1);
        if (!line.empty())
        {
            std::string r(line);
            for (auto& c : r)
                if (c == '\t')
                    c = ' ';
            return r;
        }
        if (eol == std::string_view::npos)
            break;
        text.remove_prefix(eol + 1);
    }
    return {};
}

bool IsLightTheme()
{
    auto cfg = AppCUI::Application::GetAppConfig();
    return cfg != nullptr && cfg->Text.Normal.Foreground == Color::Black;
}

ColorPair NormalTextColor()
{
    auto cfg = AppCUI::Application::GetAppConfig();
    return cfg ? cfg->Text.Normal : ColorPair{ Color::Silver, Color::Transparent };
}

// values of a connected session (yellow on the dark themes, olive on the light one)
ColorPair ValueTextColor()
{
    auto cfg = AppCUI::Application::GetAppConfig();
    return cfg ? cfg->Text.Highlighted : ColorPair{ Color::Yellow, Color::Transparent };
}

ColorPair GoodStateColor()
{
    return ColorPair{ IsLightTheme() ? Color::DarkGreen : Color::Green, Color::Transparent };
}

ColorPair BadStateColor()
{
    auto cfg = AppCUI::Application::GetAppConfig();
    return cfg ? cfg->Text.Error : ColorPair{ Color::Red, Color::Transparent };
}

// ---------------------------------------------------------------- one line of text in several colors
// AppCUI labels have a single color; this paints segments one after another and ends with "..." when they do not fit.
class ColoredLine : public UserControl
{
    struct Segment {
        std::string text; // UTF-8
        ColorPair color;
    };
    std::vector<Segment> segments;

  public:
    explicit ColoredLine(std::string_view layout) : UserControl(layout)
    {
        SetEnabled(false); // display only: keeps it out of the Tab order
    }
    void Clear()
    {
        segments.clear();
    }
    ColoredLine& Add(std::string_view text, ColorPair color)
    {
        if (!text.empty())
            segments.push_back(Segment{ std::string(text), color });
        return *this;
    }
    void Paint(Renderer& renderer) override
    {
        const size_t width = GetWidth() > 0 ? static_cast<size_t>(GetWidth()) : 0;
        size_t total       = 0;
        for (const auto& s : segments)
            total += Utf8Cells(s.text);
        const bool overflow = total > width;
        const size_t room   = overflow ? (width > 3 ? width - 3 : 0) : width;
        size_t x            = 0;
        for (const auto& s : segments)
        {
            if (x >= room)
                break;
            const auto part = Utf8Head(s.text, room - x);
            renderer.WriteSingleLineText(static_cast<int>(x), 0, AsU8(part), s.color);
            x += Utf8Cells(part);
        }
        if (overflow && width >= 3)
            renderer.WriteSingleLineText(static_cast<int>(x), 0, "...", NormalTextColor());
    }
};

Learning::LearningSettings LoadLearningSettings()
{
    Learning::LearningSettings s;
    auto ini = AppCUI::Application::GetAppSettings();
    if (!ini)
        return s;
    auto sect = ini->GetSection("GView");
    if (!sect.Exists())
        return s;
    s.allowPlainHttpLocalhost = sect.GetValue("LearningAllowPlainHttpLocalhost").ToBool(false);
    if (auto key = sect.GetValue("PolicyPublicKey").AsStringView(); key.has_value() && key->size() == 64)
    {
        std::vector<uint8> bytes;
        if (Learning::FromHex(*key, bytes) && bytes.size() == 32)
            s.fallbackPublicKey = std::move(bytes);
    }
    if (auto folder = sect.GetValue("LearningDownloadFolder").AsStringView(); folder.has_value())
        s.downloadFolder = std::string(*folder);
    return s;
}

// Web build: the connection string (it contains the access token) is kept encrypted by the page
// (Browser::Secrets), never in GView.ini - the page mirrors GView.ini in clear into its localStorage.
std::string LoadSavedConnectionString()
{
#ifdef BUILD_FOR_WASM
    if (auto ini = AppCUI::Application::GetAppSettings(); ini)
    {
        // migrate a value saved in GView.ini by an older web build
        auto sect = ini->GetSection("GView");
        if (sect.Exists())
        {
            if (auto v = sect.GetValue("ServerConnectionString").AsStringView(); v.has_value() && !v->empty())
            {
                GView::App::Browser::Secrets::Set(GView::App::Browser::Secrets::LEARNING_CONNECTION, *v);
                (*ini)["GView"]["ServerConnectionString"] = "";
                AppCUI::Application::SaveAppSettings();
            }
        }
    }
    return GView::App::Browser::Secrets::Get(GView::App::Browser::Secrets::LEARNING_CONNECTION).value_or(std::string());
#else
    auto ini = AppCUI::Application::GetAppSettings();
    if (!ini)
        return {};
    auto sect = ini->GetSection("GView");
    if (!sect.Exists())
        return {};
    auto v = sect.GetValue("ServerConnectionString").AsStringView();
    return v.has_value() ? std::string(*v) : std::string();
#endif
}

void SaveConnectionString(const std::string& cs)
{
#ifdef BUILD_FOR_WASM
    if (!cs.empty() && LoadSavedConnectionString() != cs)
        GView::App::Browser::Secrets::Set(GView::App::Browser::Secrets::LEARNING_CONNECTION, cs);
#else
    auto ini = AppCUI::Application::GetAppSettings();
    if (!ini || cs.empty())
        return;
    if (LoadSavedConnectionString() == cs)
        return;
    (*ini)["GView"]["ServerConnectionString"] = cs;
    AppCUI::Application::SaveAppSettings();
#endif
}

std::string FormatRemaining(uint64 endsAt, uint64 now)
{
    if (endsAt == 0)
        return "no limit";
    if (now >= endsAt)
        return "expired, reconnect";
    uint64 left        = endsAt - now;
    const uint64 days  = left / 86400;
    left %= 86400;
    char buf[64];
    if (days > 0)
        snprintf(buf, sizeof(buf), "%llud %02llu:%02llu", (unsigned long long) days, (unsigned long long) (left / 3600), (unsigned long long) ((left % 3600) / 60));
    else
        snprintf(buf, sizeof(buf), "%02llu:%02llu:%02llu", (unsigned long long) (left / 3600), (unsigned long long) ((left % 3600) / 60), (unsigned long long) (left % 60));
    return buf;
}

using Learning::FormatSize;

std::string FeatureList(const std::vector<Feature>& features)
{
    if (features.empty())
        return "none";
    std::string r;
    for (auto f : features)
    {
        if (!r.empty())
            r += ", ";
        r += GView::Security::RestrictedMode::FeatureToString(f);
    }
    return r;
}

std::string KindLabel(const Learning::CatalogueItem& item)
{
    switch (item.kind)
    {
    case Learning::ItemKind::Problem:
        return "problem";
    case Learning::ItemKind::ResourceFile:
        return "file";
    case Learning::ItemKind::ResourceText:
        return "text";
    case Learning::ItemKind::ResourceLink:
        return "link";
    }
    return "";
}

// ---------------------------------------------------------------- read-only text dialog
class TextDialog : public Window
{
    std::string prose; // a description: a sentence broken by hand goes on in the next line when it has to be wrapped
    std::string lines; // under it, the lines that stay lines (fields, a hand-made layout)
    Reference<TextArea> area;
    int wrappedFor{ -1 }; // the text area width the text was wrapped for

    // AppCUI has no word wrap: the text is wrapped to the columns of the text area (its width without the border and the
    // column kept for the cursor at the end of a line)
    void Wrap()
    {
        if (!area.IsValid() || area->GetWidth() == wrappedFor)
            return;
        wrappedFor        = area->GetWidth();
        const auto width  = static_cast<uint32>(std::max(wrappedFor - 3, 1));
        auto wrapped      = Learning::WrapUtf8(prose, width, Learning::WrapStyle::Prose);
        const auto fields = Learning::WrapUtf8(lines, width);
        wrapped.insert(wrapped.end(), fields.begin(), fields.end());
        area->SetText(AsU8(Learning::JoinLines(wrapped)));
    }

    // 90 x 24, smaller on a terminal that does not have the room (the text is wrapped to what is left)
    static std::string Layout()
    {
        AppCUI::Graphics::Size desktop{ 92, 26 };
        AppCUI::Application::GetDesktopSize(desktop);
        const uint32 width  = std::clamp<uint32>(desktop.Width, 40, 90);
        const uint32 height = std::clamp<uint32>(desktop.Height, 12, 24);
        return "d:c,w:" + std::to_string(width) + ",h:" + std::to_string(height);
    }

  public:
    TextDialog(std::string_view title, std::string_view description, std::string_view fields)
        : Window(title, Layout(), WindowFlags::Sizeable), prose(description), lines(fields)
    {
        // DisableAutoSelectOnFocus: AppCUI selects the whole text when a text area gets the focus
        area = Factory::TextArea::Create(
              this,
              "",
              "l:1,t:1,r:1,b:3",
              TextAreaFlags::Readonly | TextAreaFlags::ScrollBars | TextAreaFlags::Border | TextAreaFlags::DisableAutoSelectOnFocus);
        Factory::Button::Create(this, "&Close", "r:1,b:0,w:12", 1, ButtonFlags::Flat);
        Wrap();
    }
    void OnAfterResize(int newWidth, int newHeight) override
    {
        Window::OnAfterResize(newWidth, newHeight);
        Wrap(); // the children have their new size already
    }
    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked || eventType == Event::WindowClose || eventType == Event::WindowAccept)
        {
            Exit(Dialogs::Result::Ok);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }
};

// ---------------------------------------------------------------- link resource dialog
class LinkDialog : public Window
{
    std::string url;

  public:
    LinkDialog(std::string_view title, std::string_view link) : Window(title, "d:c,w:90,h:8", WindowFlags::None), url(link)
    {
        Factory::Label::Create(this, "Link:", "l:1,t:1,w:6");
        Factory::TextField::Create(this, link, "l:8,t:1,r:1", TextFieldFlags::Readonly);
        auto copy = Factory::Button::Create(this, "&Copy", "l:1,b:0,w:12", 1, ButtonFlags::Flat);
        // a disabled Clipboard feature leaves the link read-only (spec §3.1)
        copy->SetEnabled(!GView::Security::RestrictedMode::IsFeatureDisabled(Feature::Clipboard));
        Factory::Button::Create(this, "C&lose", "r:1,b:0,w:12", 2, ButtonFlags::Flat);
    }
    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked && id == 1)
        {
            if (GView::App::SetClipboardText(url, false))
                Dialogs::MessageBox::ShowNotification("Link", "The link was copied to the clipboard.");
            return true;
        }
        if (eventType == Event::ButtonClicked || eventType == Event::WindowClose || eventType == Event::WindowAccept)
        {
            Exit(Dialogs::Result::Ok);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }
};

#ifdef BUILD_FOR_WASM
// ---------------------------------------------------------------- launch link of the web build
// [GView] LearningTrustedLaunchOrigins: the course servers this browser connected to through a launch link (not secret)
constexpr std::string_view TRUSTED_LAUNCH_ORIGINS_KEY = "LearningTrustedLaunchOrigins";

std::string TrustedLaunchOrigins()
{
    auto ini = AppCUI::Application::GetAppSettings();
    if (!ini)
        return {};
    auto sect = ini->GetSection("GView");
    if (!sect.Exists())
        return {};
    auto v = sect.GetValue(TRUSTED_LAUNCH_ORIGINS_KEY).AsStringView();
    return v.has_value() ? std::string(*v) : std::string();
}

void TrustLaunchOrigin(std::string_view origin)
{
    auto ini = AppCUI::Application::GetAppSettings();
    if (!ini)
        return;
    (*ini)["GView"][TRUSTED_LAUNCH_ORIGINS_KEY] = Learning::OriginListAdd(TrustedLaunchOrigins(), origin);
    AppCUI::Application::SaveAppSettings(); // mirrored into the localStorage of the page by BrowserHost.cpp
}

void ForgetSavedConnectionString()
{
    GView::App::Browser::Secrets::Remove(GView::App::Browser::Secrets::LEARNING_CONNECTION);
}

// "Connect to the course server <host>?" - asked once per server origin and browser: a crafted link
// (#launch=x&server=https://attacker) must not silently point GView at another server
class LaunchTrustDialog : public Window
{
  public:
    explicit LaunchTrustDialog(std::string_view host) : Window("Course server", "d:c,w:76,h:9", WindowFlags::None)
    {
        const std::string question = "Connect to the course server " + std::string(host) + "?";
        Factory::Label::Create(this, question, "l:2,t:1,r:2,h:1");
        Factory::Label::Create(this, "Only continue if you opened GView from your course page.", "l:2,t:3,r:2,h:1");
        auto connect = Factory::Button::Create(this, "&Connect", "l:22,b:0,w:14", 1);
        Factory::Button::Create(this, "C&ancel", "l:39,b:0,w:14", 2);
        connect->SetFocus();
    }
    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked)
        {
            Exit(id == 1 ? Dialogs::Result::Ok : Dialogs::Result::Cancel);
            return true;
        }
        if (eventType == Event::WindowClose)
        {
            Exit(Dialogs::Result::Cancel);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }
};
#endif

// ---------------------------------------------------------------- resume where I left off
// Ask mode: "Continue <problem> where you left off?" - Continue, Continue always (switches to Automatic), Not now
class ResumeAskDialog : public Window
{
  public:
    enum class Answer : uint8 { Continue, Always, NotNow };
    Answer answer{ Answer::NotNow };

    explicit ResumeAskDialog(std::string_view title) : Window("Resume", "d:c,w:76,h:9", WindowFlags::None)
    {
        const std::string question = "Continue \"" + std::string(title) + "\" where you left off?";
        Factory::Label::Create(this, AsU8(question), "l:2,t:1,r:2,h:1");
        Factory::Label::Create(this, "The same view and place, with your unsaved changes when they were kept.", "l:2,t:3,r:2,h:1");
        auto yes = Factory::Button::Create(this, "&Continue", "l:5,b:0,w:16", 1);
        Factory::Button::Create(this, "Continue &always", "l:24,b:0,w:22", 2);
        Factory::Button::Create(this, "&Not now", "l:49,b:0,w:16", 3);
        yes->SetFocus();
    }
    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked) {
            answer = id == 1 ? Answer::Continue : (id == 2 ? Answer::Always : Answer::NotNow);
            Exit(Dialogs::Result::Ok);
            return true;
        }
        if (eventType == Event::WindowClose) {
            answer = Answer::NotNow;
            Exit(Dialogs::Result::Cancel);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }
};

// Automatic mode: "Reopening <problem> where you left off" for a few seconds; Escape / Cancel stops it, "Ask next time" goes
// back to the Ask mode (and reopens it now)
class ResumeAutoDialog : public Window
{
    static constexpr uint64 COUNTDOWN_MS = 3000;
    Reference<Label> lbCountdown;
    std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    uint64 shownSeconds{ 0 };

  public:
    bool reopen{ false };
    bool askNextTime{ false };

    explicit ResumeAutoDialog(std::string_view title) : Window("Resume", "d:c,w:76,h:9", WindowFlags::None)
    {
        const std::string text = "Reopening \"" + std::string(title) + "\" where you left off...";
        Factory::Label::Create(this, AsU8(text), "l:2,t:1,r:2,h:1");
        lbCountdown = Factory::Label::Create(this, "", "l:2,t:3,r:2,h:1");
        auto cancel = Factory::Button::Create(this, "&Cancel (Esc)", "l:14,b:0,w:20", 1);
        Factory::Button::Create(this, "&Ask next time", "l:38,b:0,w:20", 2);
        cancel->SetFocus();
        UpdateCountdown(0);
    }
    void UpdateCountdown(uint64 elapsedMs)
    {
        const uint64 left = elapsedMs >= COUNTDOWN_MS ? 0 : (COUNTDOWN_MS - elapsedMs + 999) / 1000;
        if (left == shownSeconds && elapsedMs != 0)
            return;
        shownSeconds = left;
        lbCountdown->SetText(AsU8("In " + std::to_string(left) + " s. Escape cancels."));
    }
    bool OnFrameUpdate() override
    {
        const auto elapsed = static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
        if (elapsed >= COUNTDOWN_MS) {
            reopen = true;
            Exit(Dialogs::Result::Ok);
            return true;
        }
        UpdateCountdown(elapsed);
        return true;
    }
    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked) {
            askNextTime = id == 2;
            reopen      = id == 2; // "Ask next time": this time it reopens
            Exit(Dialogs::Result::Ok);
            return true;
        }
        if (eventType == Event::WindowClose) {
            reopen = false;
            Exit(Dialogs::Result::Cancel);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }
};

// ---------------------------------------------------------------- main window
class LearningModeWindow : public Window,
                           public Handlers::OnTreeViewItemPressedInterface,
                           public Handlers::OnTreeViewCurrentItemChangedInterface
{
    enum class RowKind : uint8 { Week, Problem, Resource };
    struct RowRef {
        size_t week;
        RowKind kind;
        size_t index;    // problem / resource index (unused for a week row)
        std::string key; // "w:<week id>" or "i:<item name>": finds the row again after a rebuild (the catalogue may have changed)
    };
    // a week row of the tree: what it showed, to remember its folding (Learning/CatalogueView.hpp)
    struct ShownWeekRow {
        TreeViewItem item;
        int64 id;
        std::string hash;  // WeekContentHash of the week shown
        std::string title; // without the "updated" mark
        bool changed;      // shown with the "updated" mark
        bool folded;       // its folding when last seen (a fold is captured when it differs)
        bool tracked;      // false for a second week with the same id: shown, its folding not remembered
    };

    Reference<TextField> connectionField;
    Reference<Label> lbMaskedConnection;
    Reference<Button> connectButton, reconnectButton, endButton, openButton, detailsButton, submitButton, refreshButton, notesButton;
    Reference<Button> openWithWorkButton, openSolutionButton, weekOrderButton, pointsButton;
    std::vector<Reference<Button>> bottomRow; // left to right; Close is anchored to the right on its own
    Reference<ColoredLine> statusLine, previewLine;
    Reference<Label> lbPolicy, lbBlocked, lbMessage, lbHint;
    Reference<TreeView> tree;
    std::vector<RowRef> rows;

    // order of the weeks and the weeks folded by the student, per course server and student ([LearningCourse.*] in GView.ini)
    Learning::WeekViewState viewState;
    std::string viewSection; // empty: no student known yet (nothing is saved)
    std::vector<ShownWeekRow> shownWeeks;

    std::string launchNotice; // web launch link: why nothing was connected (shown until the student connects)
    bool autoConnect;
    std::string pendingSelect;    // row key to select when the catalogue is shown ("i:<item name>"), then cleared
    bool pendingReset{ false };   // reset the task file of pendingSelect once it is selected (Course -> Reset the task file)
    bool resetRequested{ false }; // ... it is selected: ResetSelected on the next frame
    std::string pendingNotice;    // shown in a message box on the next frame (the status label is rewritten every second)
    // resume where I left off: the checkpoint being reopened (AfterTaskOpened applies its view, draft and place)
    std::optional<Learning::ResumeCheckpoint> resumeRequest;
    Learning::ResumeDecision resumeDecision;
    // the session the resume was offered in (once per session, not each time this window opens)
    static std::string& ResumeOfferedSession()
    {
        static std::string id;
        return id;
    }
    bool opened{ false };
    uint64 lastStatusSecond{ 0 };
    bool needsRefresh{ true };
    bool treeFocused{ false };
    bool startDeferred{ false };
    bool populating{ false };
    std::shared_ptr<bool> alive = std::make_shared<bool>(true);

    Learning::LearningSession& Session()
    {
        return Learning::GetSession();
    }

  public:
    // useSaved: an empty `prefilled` shows (and connects with) the saved connection string. notice: a failed web launch
    // opens the window with an empty connection field (useSaved = false) and the reason, so the string can be pasted.
    // selectItem: the item selected once the catalogue is shown (Course -> Problem list from a task window)
    LearningModeWindow(
          std::string_view prefilled,
          bool connectNow,
          bool useSaved               = true,
          std::string_view notice     = {},
          std::string_view selectItem = {},
          bool resetItem              = false)
        : Window("Learning and Evaluation Mode", "d:c,w:98%,h:96%", WindowFlags::Sizeable), launchNotice(notice), autoConnect(connectNow),
          pendingSelect(selectItem.empty() ? std::string() : "i:" + std::string(selectItem)), pendingReset(resetItem && !selectItem.empty())
    {
        std::string initial = (prefilled.empty() && useSaved) ? LoadSavedConnectionString() : std::string(prefilled);
        if (prefilled.empty() && !initial.empty() && !Session().HasSession())
            autoConnect = true; // previously verified connection string

        // disconnected: an editable field + Connect; connected: the string is masked (it holds the access token) and
        // Reconnect / End session follow it. Reconnect uses the (hidden) field; End session shows the field again.
        Factory::Label::Create(this, "Connection string:", "l:1,t:0,w:19");
        connectionField    = Factory::TextField::Create(this, initial, "l:21,t:0,r:16");
        connectButton      = Factory::Button::Create(this, "&Connect", "r:1,t:0,w:13", BTN_CONNECT, ButtonFlags::Flat);
        lbMaskedConnection = Factory::Label::Create(this, MASKED_CONNECTION_STRING, "l:21,t:0,w:12");
        reconnectButton    = Factory::Button::Create(this, "Re&connect", "l:35,t:0,w:13", BTN_CONNECT, ButtonFlags::Flat);
        endButton          = Factory::Button::Create(this, "&End session", "l:50,t:0,w:15", BTN_END, ButtonFlags::Flat);

        statusLine = this->CreateChildControl<ColoredLine>("l:1,t:2,r:1,h:1");
        lbPolicy   = Factory::Label::Create(this, "", "l:1,t:3,r:1,h:1");
        lbBlocked  = Factory::Label::Create(this, "", "l:1,t:4,r:1,h:1");
        lbMessage  = Factory::Label::Create(this, "", "l:1,t:5,r:1,h:2");
        lbHint          = Factory::Label::Create(this, DEFAULT_HINT, "l:1,t:7,r:26,h:1");
        weekOrderButton = Factory::Button::Create(this, WeekOrderCaption(viewState.order), "r:1,t:7,w:24", BTN_WEEK_ORDER, ButtonFlags::Flat);

        tree = Factory::TreeView::Create(
              this,
              "l:1,t:8,r:1,b:3",
              { "n:Week / item,w:44", "n:Kind,w:9", "n:Points,w:10", "n:Status,w:34", "n:Course,w:28" },
              TreeViewFlags::Searchable);
        tree->Handlers()->OnItemPressed        = this;
        tree->Handlers()->OnCurrentItemChanged = this;
        previewLine                            = this->CreateChildControl<ColoredLine>("l:1,b:2,r:1,h:1");

        // the bottom row: each button is its caption plus one column on each side; LayoutBottomRow packs the visible ones
        // from the left (all nine fit the 115 columns of a 120-column terminal)
        const auto addBottom = [this](std::string_view caption, int id) {
            const size_t width = caption.size() + 1; // the '&' of the hot key is not shown
            auto b             = Factory::Button::Create(this, caption, "l:1,b:0,w:" + std::to_string(width), id, ButtonFlags::Flat);
            bottomRow.push_back(b);
            return b;
        };
        openButton    = addBottom("&Open", BTN_OPEN);
        detailsButton = addBottom("&Details", BTN_DETAILS);
        submitButton  = addBottom("&Submit flag", BTN_SUBMIT);
        refreshButton = addBottom("&Refresh", BTN_REFRESH);
        pointsButton  = addBottom("&Points", BTN_POINTS);
        notesButton   = addBottom("&Notes", BTN_NOTES);
        // course work (spec §10.12): the task with the saved work loaded, the teacher's solution on its own
        openWithWorkButton = addBottom("Open with &work", BTN_OPEN_WITH_WORK);
        openSolutionButton = addBottom("Open sol&ution", BTN_OPEN_SOLUTION);
        Factory::Button::Create(this, "C&lose", "r:1,b:0,w:7", BTN_CLOSE, ButtonFlags::Flat);
        LayoutBottomRow();

        UpdateStatus();
        PopulateTree();
    }
    ~LearningModeWindow() override
    {
        *alive = false;
        try {
            if (CaptureFolds()) // the folds made since the last frame (the controls are still alive here)
                SaveViewState();
        } catch (...) {
        }
    }

    void OnStart() override
    {
        // OnStart runs before the first frame: a job started here would not yet know that frame updates (and thus the
        // background worker) are available and would block the UI inline. Deferred to the first frame: every frontend
        // delivers frames in FPS mode (Instance::Init) - Windows console, SDL, the browser and, since AppCUI 1.248.0,
        // ncurses; only the test terminal does not (the start actions do not run there; Connect still works).
        startDeferred = true;
    }

    bool OnFrameUpdate() override
    {
        auto& s = Session();
        s.NotifyFrameUpdatesAvailable();
        if (startDeferred)
        {
            startDeferred = false;
            RunStartActions();
        }
        bool repaint = s.DrainCompletions() > 0;
        s.Tick();
        const uint64 now = Learning::NowUnix();
        if (now != lastStatusSecond || repaint || needsRefresh)
        {
            lastStatusSecond = now;
            UpdateStatus();
            repaint = true;
        }
        if (needsRefresh)
        {
            PopulateTree();
            needsRefresh = false;
        }
        if (resetRequested) {
            resetRequested = false;
            ResetSelected(); // may open dialogs: not from inside PopulateTree
            repaint = true;
        }
        if (!pendingNotice.empty()) {
            const std::string notice = std::move(pendingNotice);
            pendingNotice.clear();
            Dialogs::MessageBox::ShowNotification("Learning and Evaluation Mode", AsU8(notice));
            repaint = true;
        }
        // resume where the student left off: once per session, as soon as the catalogue is there
        if (!resumeRequest.has_value() && s.IsCatalogueLoaded() && s.CanOpenItems() && !s.GetSessionId().empty() &&
            ResumeOfferedSession() != s.GetSessionId()) {
            ResumeOfferedSession() = s.GetSessionId();
            OfferResume();
            repaint = true;
        }
        // AppCUI does not report a fold of the tree: compare with what was shown on every frame
        if (CaptureFolds()) {
            SaveViewState();
            UpdateChangedWeeks();
            repaint = true;
        }
        return repaint;
    }

    void OnAfterResize(int newWidth, int newHeight) override
    {
        Window::OnAfterResize(newWidth, newHeight);
        LayoutBottomRow(); // the layout put the bottom buttons back where they were created
    }

    void OnTreeViewItemPressed(Reference<TreeView>, TreeViewItem&) override
    {
        OpenSelected(ResumeMode::Offer);
    }

    void OnTreeViewCurrentItemChanged(Reference<TreeView>, TreeViewItem&) override
    {
        if (!populating) // the tree reports changes while it is rebuilt, before the rows are complete
        {
            UpdatePreview();
            UpdateItemButtons();
        }
    }

    bool OnEvent(Reference<Control> c, Event eventType, int id) override
    {
        if (eventType == Event::ButtonClicked)
        {
            switch (id)
            {
            case BTN_CONNECT:
                pendingReset = false; // a Reset asked for in another session must not run in this one
                StartConnect();
                return true;
            case BTN_END:
                EndSession();
                return true;
            case BTN_OPEN:
                OpenSelected(ResumeMode::Offer);
                return true;
            case BTN_OPEN_WITH_WORK:
                OpenSelected(ResumeMode::Load);
                return true;
            case BTN_OPEN_SOLUTION:
                OpenSolutionSelected();
                return true;
            case BTN_DETAILS:
                ShowDetails();
                return true;
            case BTN_SUBMIT:
                SubmitSelected();
                return true;
            case BTN_REFRESH:
                StartRefresh();
                return true;
            case BTN_NOTES:
                ShowNotes();
                return true;
            case BTN_POINTS:
                GView::App::ShowLearningScoreDialog();
                RefreshNow(); // GetScore refreshes the total score
                return true;
            case BTN_WEEK_ORDER:
                SwitchWeekOrder();
                return true;
            case BTN_CLOSE:
                Exit(opened ? Dialogs::Result::Ok : Dialogs::Result::Cancel);
                return true;
            }
        }
        if (eventType == Event::WindowClose)
        {
            Exit(opened ? Dialogs::Result::Ok : Dialogs::Result::Cancel);
            return true;
        }
        return Window::OnEvent(c, eventType, id);
    }

  private:
    template <typename F>
    auto Guarded(F&& f)
    {
        std::weak_ptr<bool> weak = alive;
        return [weak, f = std::forward<F>(f)](auto&&... args) {
            if (auto a = weak.lock(); a && *a)
                f(std::forward<decltype(args)>(args)...);
        };
    }

    // completions run on the UI thread (from OnFrameUpdate, or inline on frontends without frame updates)
    void RefreshNow()
    {
        UpdateStatus();
        PopulateTree();
        needsRefresh = false;
    }

    void UpdateStatus()
    {
        const auto st  = Session().GetStatus();
        const auto now = Learning::NowUnix();
        LocalString<512> tmp;

        // State (green when Active, red otherwise), then who is connected where
        const bool active    = st.state == Learning::SessionState::Active;
        const bool connected = active || st.state == Learning::SessionState::Legacy || st.state == Learning::SessionState::Expired;
        const auto normal    = NormalTextColor();
        const auto value     = connected ? ValueTextColor() : normal;
        statusLine->Clear();
        statusLine->Add("State: ", normal).Add(Learning::SessionStateName(st.state), active ? GoodStateColor() : BadStateColor());
        if (st.busy)
            statusLine->Add("  (working...)", normal);
        if (st.state != Learning::SessionState::Disconnected)
        {
            const std::string score = std::to_string(st.score);
            statusLine->Add("   User: ", normal).Add(st.displayName.empty() ? std::string_view("-") : std::string_view(st.displayName), value);
            statusLine->Add("   Score: ", normal).Add(score, value);
            statusLine->Add("   Server: ", normal).Add(st.serverUrl.empty() ? std::string_view("-") : std::string_view(st.serverUrl), value);
        }
        if (!st.label.empty())
            statusLine->Add("   Course: ", normal).Add(st.label, value);

        // the policy id means nothing to a student; the end of the policy is when they have to reconnect
        if (st.hasPolicy)
            tmp.SetFormat(
                  "Policy: %s   Policy valid for: %s   Storage: %s   Telemetry: %s",
                  st.purpose.empty() ? "-" : st.purpose.c_str(),
                  FormatRemaining(st.endsAt, now).c_str(),
                  st.storageMode == StorageMode::Memory ? "memory only" : "files",
                  st.telemetryEnabled ? "on" : "off");
        else if (st.state == Learning::SessionState::Legacy)
            tmp.Set("Policy: none (legacy server) - restrictions are NOT active");
        else
            tmp.Set("Policy: -");
        lbPolicy->SetText(AsU8(std::string_view(tmp.GetText(), tmp.Len())));

        if (st.hasPolicy)
            tmp.SetFormat("Blocked features: %s", FeatureList(st.disabledFeatures).c_str());
        else
            tmp.Set("Blocked features: none");
        if (st.notes == Learning::NotesAvailability::DisabledByPolicy || st.notes == Learning::NotesAvailability::DisabledByServer)
            tmp.Add("   Course notes are disabled by your teacher");
        lbBlocked->SetText(tmp);
        if (st.state != Learning::SessionState::Disconnected)
            launchNotice.clear(); // a launch error only explains why nothing is connected
        if (!launchNotice.empty())
            lbMessage->SetText(AsU8(launchNotice));
        else // a normal Active session needs no extra message: the State already says it (errors and warnings still show)
            lbMessage->SetText(AsU8(active && st.message == Learning::ACTIVE_STATUS_MESSAGE ? std::string_view() : std::string_view(st.message)));

        const bool connecting = st.state == Learning::SessionState::Connecting;
        // stays masked while (re)connecting: the field holds the token and must not flash on screen
        const bool masked = Session().HasSession() || connecting;
        // AppCUI keeps the focus on a control that becomes hidden (keys then go nowhere): move it first
        // (a Reconnect button disabled while connecting counts too)
        const bool focusOnHidden =
              masked ? (connectionField->HasFocus() || connectButton->HasFocus() || (connecting && reconnectButton->HasFocus()))
                     : (reconnectButton->HasFocus() || endButton->HasFocus());
        connectionField->SetVisible(!masked);
        connectButton->SetVisible(!masked);
        lbMaskedConnection->SetVisible(masked);
        reconnectButton->SetVisible(masked);
        endButton->SetVisible(masked);
        if (focusOnHidden)
        {
            if (masked)
                tree->SetFocus();
            else
                connectionField->SetFocus();
        }
        connectButton->SetEnabled(!connecting);
        reconnectButton->SetEnabled(!connecting);
        endButton->SetEnabled(Session().HasSession() && !connecting);
        refreshButton->SetEnabled(Session().HasSession() && !connecting && st.state != Learning::SessionState::Expired);
        openButton->SetEnabled(Session().CanOpenItems() && !st.busy);
        submitButton->SetEnabled(Session().CanSubmit() && !st.busy);
        detailsButton->SetEnabled(Session().IsCatalogueLoaded());
        pointsButton->SetEnabled(Session().IsCatalogueLoaded() && (active || st.state == Learning::SessionState::Legacy));
        // the Notes UI exists only while notes are on (absent object or 403 => hidden, spec §10.11)
        const bool notesShown = st.notes == Learning::NotesAvailability::Available;
        if (notesButton->HasFocus() && !notesShown)
            tree->SetFocus(); // AppCUI keeps the focus on a hidden control
        notesButton->SetVisible(notesShown);
        UpdateItemButtons();
    }

    // the visible buttons of the bottom row from the left, one column apart: a hidden one leaves no gap
    void LayoutBottomRow()
    {
        int x = 1;
        for (auto& b : bottomRow) {
            if (!b->IsVisible())
                continue;
            b->MoveTo(x, b->GetY());
            x += b->GetWidth() + 1;
        }
    }

    // Open with work / Open solution: for the selected problem, when the server keeps course work (spec §10.12)
    void UpdateItemButtons()
    {
        const auto& s     = Session();
        const bool shown  = s.GetWorkAvailability() != Learning::WorkAvailability::Absent;
        const bool usable = shown && s.CanUseWork() && s.CanOpenItems() && !s.GetStatus().busy;
        const auto* item  = SelectedItem();
        const bool problem = item != nullptr && item->IsProblem();
        if ((openWithWorkButton->HasFocus() || openSolutionButton->HasFocus()) && !shown)
            tree->SetFocus(); // AppCUI keeps the focus on a hidden control
        openWithWorkButton->SetVisible(shown);
        openSolutionButton->SetVisible(shown);
        openWithWorkButton->SetEnabled(usable && problem && item->hasMe && item->me.workSavedAt != 0);
        openSolutionButton->SetEnabled(usable && problem && item->solutionAvailable);
        LayoutBottomRow();
    }

    void ShowNotes()
    {
        const auto* item = SelectedItem(); // nullptr on a week row or an empty tree (guarded by CurrentRowIndex)
        GView::App::ShowLearningNotesWindow(item != nullptr ? std::string_view(item->name) : std::string_view(), item != nullptr && item->IsProblem(), nullptr, false);
        RefreshNow();
    }

    // index in rows of the current tree row, or ROW_NONE. AppCUI reports a "valid" current item even when the tree is
    // empty, and TreeViewItem::GetData throws (std::map::at) for a handle it does not know: check first, then guard.
    uint64 CurrentRowIndex()
    {
        if (rows.empty() || tree->GetItemsCount() == 0)
            return ROW_NONE;
        auto cur = tree->GetCurrentItem();
        if (!cur.IsValid())
            return ROW_NONE;
        try
        {
            const uint64 idx = cur.GetData(ROW_NONE);
            return idx < rows.size() ? idx : ROW_NONE;
        }
        catch (...)
        {
            return ROW_NONE;
        }
    }

    // identifies the current row across a rebuild of the tree ("w:<week id>" or "i:<item name>"), from what the row showed
    std::string CurrentRowKey()
    {
        const uint64 idx = CurrentRowIndex();
        return idx == ROW_NONE ? std::string() : rows[idx].key;
    }

    static bool WeekHasItem(const Learning::Week& week, std::string_view name)
    {
        for (const auto* list : { &week.problems, &week.resources })
            for (const auto& it : *list)
                if (it.name == name)
                    return true;
        return false;
    }

    // ---------------- order and folding of the weeks (per course server and student)
    void LoadViewState(const std::string& section)
    {
        viewState   = {};
        viewSection = section;
        if (auto ini = AppCUI::Application::GetAppSettings(); ini && !section.empty()) {
            auto sect = ini->GetSection(section);
            if (sect.Exists()) {
                viewState.order  = Learning::ParseWeekOrder(sect.GetValue("WeekOrder").AsStringView().value_or(std::string_view()));
                viewState.folded = Learning::ParseFoldedWeeks(sect.GetValue("FoldedWeeks").AsStringView().value_or(std::string_view()));
            }
        }
        weekOrderButton->SetText(WeekOrderCaption(viewState.order), true);
    }

    void SaveViewState()
    {
        if (viewSection.empty())
            return;
        auto ini = AppCUI::Application::GetAppSettings();
        if (!ini)
            return;
        // not secret: the web build mirrors GView.ini in clear into the localStorage of the page
        (*ini)[viewSection]["WeekOrder"]   = std::string(Learning::WeekOrderName(viewState.order));
        (*ini)[viewSection]["FoldedWeeks"] = Learning::SerializeFoldedWeeks(viewState.folded);
        AppCUI::Application::SaveAppSettings();
    }

    // the state of the student of the current session (another student or server: another section)
    void EnsureViewState()
    {
        const auto section = Learning::WeekViewSection(Session().GetStatus().serverUrl, Session().GetViewStateKey());
        if (section != viewSection)
            LoadViewState(section);
    }

    // the folds the student made in the tree since the last call (a search of the tree unfolds the weeks it finds
    // something in: that counts as an unfold); true when viewState changed. Runs on every frame: no allocation.
    bool CaptureFolds()
    {
        bool changed = false;
        for (auto& w : shownWeeks) {
            if (!w.tracked || !w.item.IsValid())
                continue;
            const bool folded = w.item.IsFolded();
            if (folded == w.folded)
                continue;
            w.folded = folded;
            changed |= Learning::ApplyFoldChange(viewState, w.id, w.hash, folded);
        }
        return changed;
    }

    // the "updated" mark of the folded weeks the teacher changed since they were folded, and the line that lists them
    void UpdateChangedWeeks()
    {
        std::string names;
        for (auto& w : shownWeeks) {
            const bool changed = w.tracked && Learning::FoldedWeekChanged(viewState, w.id, w.hash);
            if (changed != w.changed && w.item.IsValid()) {
                w.item.SetText(changed ? w.title + std::string(UPDATED_WEEK_MARK) : w.title);
                w.item.SetType(changed ? TreeViewItem::Type::Emphasized_2 : TreeViewItem::Type::Category);
                w.changed = changed;
            }
            if (changed) {
                if (!names.empty())
                    names += ", ";
                names += w.title;
            }
        }
        if (names.empty())
            lbHint->SetText(DEFAULT_HINT);
        else
            lbHint->SetText(AsU8("Changed since you folded them: " + names + " (unfold to see what is new)"));
    }

    void SwitchWeekOrder()
    {
        if (CaptureFolds()) // into the section of the weeks shown
            SaveViewState();
        if (Session().HasSession())
            EnsureViewState(); // the student connected now, even before the catalogue arrives
        viewState.order = viewState.order == Learning::WeekOrder::NewestFirst ? Learning::WeekOrder::OldestFirst : Learning::WeekOrder::NewestFirst;
        weekOrderButton->SetText(WeekOrderCaption(viewState.order), true);
        SaveViewState();
        PopulateTree();
    }

    void PopulateTree()
    {
        // the item asked for (opened from a task window) wins over the current row, once: the first tree with the catalogue
        const bool select          = !pendingSelect.empty() && Session().IsCatalogueLoaded();
        const std::string previous = select ? pendingSelect : CurrentRowKey();
        if (select)
            pendingSelect.clear();
        if (CaptureFolds()) // before the rows go away (saved in the section of the catalogue that was shown)
            SaveViewState();
        populating = true;
        tree->ClearItems();
        rows.clear();
        shownWeeks.clear();
        const auto& cat = Session().GetCatalogue();
        if (!Session().IsCatalogueLoaded())
        {
            populating = false;
            UpdateChangedWeeks();
            UpdatePreview();
            return;
        }
        EnsureViewState();
        const bool memoryPolicy = Session().GetPolicy().has_value() && Session().GetPolicy()->storageMode == StorageMode::Memory;
        std::optional<TreeViewItem> restore;
        std::set<int64> seenWeekIds;
        for (const size_t w : Learning::WeekDisplayOrder(cat, viewState.order)) {
            const auto& week = cat.weeks[w];
            std::string title = week.name;
            if (!week.title.empty())
                title += " - " + week.title;
            const std::string weekKey = "w:" + std::to_string(week.id);
            // a week id should be unique; a server that repeats one (or omits it: id 0) gets only its first week remembered
            const bool tracked = seenWeekIds.insert(week.id).second;
            bool folded        = tracked && viewState.folded.count(week.id) != 0;
            const auto hash    = Learning::WeekContentHash(week);
            // the task the window was opened from (Course -> Problem list) is shown: its folded week is unfolded
            if (folded && select && WeekHasItem(week, std::string_view(previous).substr(2))) {
                folded = false;
                if (Learning::ApplyFoldChange(viewState, week.id, hash, false))
                    SaveViewState();
            }
            auto weekItem = tree->AddItem(title, true);
            weekItem.SetType(TreeViewItem::Type::Category);
            rows.push_back(RowRef{ w, RowKind::Week, 0, weekKey });
            weekItem.SetData(static_cast<uint64>(rows.size() - 1));
            shownWeeks.push_back(ShownWeekRow{ weekItem, week.id, hash, title, false, folded, tracked });
            if (previous == weekKey)
                restore = weekItem;
            auto addItem = [&](const Learning::CatalogueItem& it, bool problem, size_t idx) {
                auto node = weekItem.AddChild(it.title);
                node.SetText(1, KindLabel(it));
                LocalString<64> pts;
                if (problem)
                {
                    pts.SetFormat("%lld/%lld", (long long) it.pointsCurrent, (long long) it.pointsMax);
                    node.SetText(2, pts);
                }
                std::string status;
                if (problem && it.hasMe)
                {
                    status = it.me.solved ? "SOLVED" : "open";
                    status += " - " + std::to_string(it.me.attempts) + " attempt(s)";
                }
                if (it.kind != Learning::ItemKind::ResourceLink)
                {
                    const bool mem = memoryPolicy || it.deliveryMode == Learning::DeliveryMode::Memory;
                    if (!status.empty())
                        status += ", ";
                    status += mem ? "memory" : "file";
                    if (it.size > 0)
                        status += ", " + FormatSize(it.size);
                }
                node.SetText(3, status);
                if (problem)
                    node.SetText(4, CourseColumnText(it));
                if (problem && it.hasMe && it.me.solved)
                    node.SetType(TreeViewItem::Type::Emphasized_1);
                rows.push_back(RowRef{ w, problem ? RowKind::Problem : RowKind::Resource, idx, "i:" + it.name });
                node.SetData(static_cast<uint64>(rows.size() - 1));
                if (previous == "i:" + it.name)
                    restore = folded ? weekItem : node; // an item of a folded week: its week row
            };
            for (size_t i = 0; i < week.problems.size(); i++)
                addItem(week.problems[i], true, i);
            for (size_t i = 0; i < week.resources.size(); i++)
                addItem(week.resources[i], false, i);
            if (folded)
                weekItem.Fold();
            else
                weekItem.Unfold();
        }
        UpdateChangedWeeks();
        if (!rows.empty() && !treeFocused)
        {
            tree->SetFocus(); // keyboard users land on the catalogue once it is available
            treeFocused = true;
        }
        if (cat.rejectedItems > 0)
        {
            LocalString<128> msg;
            msg.SetFormat("%u malformed or disabled catalogue entr%s hidden", cat.rejectedItems, cat.rejectedItems == 1 ? "y was" : "ies were");
            auto info = tree->AddItem(msg);
            info.SetType(TreeViewItem::Type::GrayedOut);
            info.SetData(ROW_NONE);
        }
        if (restore.has_value())
            restore->SetCurrent(); // a refresh (or a submission) keeps the student on the same row
        populating = false;
        UpdatePreview();
        if (select && pendingReset) {
            // Course -> Reset the task file: once the item is the current row (it may have left the catalogue)
            pendingReset = false;
            if (CurrentRowKey() == previous)
                resetRequested = true;
            else
                pendingNotice = "The task is no longer in the catalogue: its file was not reset.";
        }
    }

    // Course -> Reset the task file: the selected item downloaded again, its local copy replaced (also when the student changed
    // it) and opened. Asks first (and the close prompts of unsaved course work), saves the names and comments of its windows,
    // and closes them only once the new copy has arrived: a failed or cancelled download leaves everything as it was.
    void ResetSelected()
    {
        std::string weekName;
        const auto* selected = SelectedItem(&weekName);
        if (selected == nullptr || selected->kind == Learning::ItemKind::ResourceLink)
            return;
        const Learning::CatalogueItem item = *selected;
        if (!Session().CanOpenItems()) {
            Dialogs::MessageBox::ShowError("Reset", "The task file can not be downloaded now: connect to the course first.");
            return;
        }
        const bool memoryPolicy = Session().GetPolicy().has_value() && Session().GetPolicy()->storageMode == StorageMode::Memory;
        if (memoryPolicy || item.deliveryMode == Learning::DeliveryMode::Memory) {
            Dialogs::MessageBox::ShowNotification("Reset", "This task is kept in memory only: it can not have changed.");
            return;
        }
        // a message box shows about four lines: the question, then what is lost and what is kept
        const std::string question = "Download \"" + item.title + "\" again and replace your copy?\nChanges to the file are lost; course work stays.";
        if (Dialogs::MessageBox::ShowOkCancel("Reset the task file", AsU8(question)) != Dialogs::Result::Ok)
            return;
        const auto windows = TaskWindowsOf(item.name);
        for (auto* window : windows)
            if (!GView::App::ConfirmCloseCourseWorkWindow(window))
                return;
        for (auto* window : windows)
            GView::App::Course::SaveTaskWindowCache(window); // a window GView closes does not save it on its own
        const std::string itemName = item.name;
        auto st                    = Session().Download(item, Guarded([this, weekName, itemName](Learning::DownloadResult& result) {
                                         if (!result.status.ok) {
                                             Dialogs::MessageBox::ShowError("Reset failed", result.status.message + "\nThe task file was not changed.");
                                             return;
                                         }
                                         // Windows can not replace an open file, and the windows show the old content: closed now (deleted at once)
                                         for (auto* window : TaskWindowsOf(itemName))
                                             window->RemoveMe();
                                         const Learning::CatalogueItem delivered = result.item;
                                         if (OpenDelivered(result, weekName, Learning::WorkspaceRole::Student, true)) {
                                             AfterTaskOpened(delivered, ResumeMode::Offer);
                                             opened = true;
                                             Exit(Dialogs::Result::Ok); // show the task
                                         }
                                     }));
        if (!st.ok)
            Dialogs::MessageBox::ShowError("Reset", st.message);
        UpdateStatus();
    }

    // the student's window of the item (not a window of the teacher's solution) that shows the current version of its task file, the
    // newest one; nullptr if none is open (a window of an older version: the usual open path updates the file or says why it can not)
    FileWindow* StudentWindowOf(const Learning::CatalogueItem& item)
    {
        const auto windows = TaskWindowsOf(item.name);
        for (auto it = windows.rbegin(); it != windows.rend(); ++it)
            if (const auto* binding = Session().FindBinding((*it)->GetObjectPtr());
                binding != nullptr && binding->role == Learning::WorkspaceRole::Student &&
                (binding->sha256.empty() || item.sha256.empty() || binding->sha256 == item.sha256))
                return *it;
        return nullptr;
    }

    // every window of the item: the student's and the teacher's solution windows (they open the same task file)
    std::vector<FileWindow*> TaskWindowsOf(std::string_view itemName)
    {
        std::vector<FileWindow*> windows;
        auto dsk = AppCUI::Application::GetDesktop();
        if (!dsk.IsValid())
            return windows;
        const auto count = dsk->GetChildrenCount();
        for (uint32 i = 0; i < count; i++) {
            auto child = dsk->GetChild(i);
            if (!child.IsValid())
                continue;
            auto* window = dynamic_cast<FileWindow*>(&static_cast<Control&>(child));
            if (window == nullptr || window->GetObjectPtr() == nullptr)
                continue;
            if (const auto* binding = Session().FindBinding(window->GetObjectPtr()); binding != nullptr && binding->item == itemName)
                windows.push_back(window);
        }
        return windows;
    }

    const Learning::CatalogueItem* ItemOf(const RowRef& r)
    {
        const auto& cat = Session().GetCatalogue();
        if (r.kind == RowKind::Week || r.week >= cat.weeks.size())
            return nullptr;
        const auto& week = cat.weeks[r.week];
        const auto& list = r.kind == RowKind::Problem ? week.problems : week.resources;
        return r.index < list.size() ? &list[r.index] : nullptr;
    }

    const RowRef* CurrentRow()
    {
        const uint64 idx = CurrentRowIndex();
        return idx == ROW_NONE ? nullptr : &rows[idx];
    }

    // the week of the current row (a week row or one of its items)
    const Learning::Week* SelectedWeek()
    {
        const auto* r   = CurrentRow();
        const auto& cat = Session().GetCatalogue();
        if (r == nullptr || r->week >= cat.weeks.size())
            return nullptr;
        return &cat.weeks[r->week];
    }

    // the item of the current row (nullptr on a week row)
    const Learning::CatalogueItem* SelectedItem(std::string* weekName = nullptr)
    {
        const auto* r = CurrentRow();
        if (r == nullptr)
            return nullptr;
        const auto* item = ItemOf(*r);
        if (item != nullptr && weekName != nullptr)
            *weekName = Session().GetCatalogue().weeks[r->week].name;
        return item;
    }

    // one line under the list: the title and the beginning of the description of the current week or item
    void UpdatePreview()
    {
        previewLine->Clear();
        const auto* r = CurrentRow();
        if (r == nullptr)
            return;
        const auto normal = NormalTextColor();
        std::string title, description;
        if (const auto* item = ItemOf(*r); item != nullptr)
        {
            title       = item->title == item->name ? item->name : item->name + " - " + item->title;
            description = FirstLine(item->description);
        }
        else if (const auto* week = SelectedWeek(); week != nullptr)
        {
            title       = week->title.empty() ? week->name : week->name + " - " + week->title;
            description = FirstLine(week->description);
        }
        else
            return;
        previewLine->Add(title, ValueTextColor()).Add(": ", normal);
        previewLine->Add(description.empty() ? std::string_view("(no description)") : std::string_view(description), normal);
    }

    void RunStartActions()
    {
        if (!launchNotice.empty())
            Dialogs::MessageBox::ShowError("Learning and Evaluation Mode", launchNotice);
        if (autoConnect && !Session().HasSession())
            StartConnect();
        else if (Session().HasSession() && !Session().IsCatalogueLoaded())
            StartRefresh();
    }

    void StartConnect()
    {
        std::string cs;
        if (!connectionField->GetText().ToString(cs) || cs.empty())
        {
            Dialogs::MessageBox::ShowError("Learning and Evaluation Mode", "Please paste the connection string provided by your teacher.");
            return;
        }
        launchNotice.clear();
        auto st = Session().Connect(cs, LoadLearningSettings(), Guarded([this, cs](const GView::Utils::GStatus& result) {
            if (result.ok)
            {
                // persisted only after a successful, verified connect
                SaveConnectionString(cs);
                GView::App::RefreshAllFileWindowTitles();
                StartRefresh();
            }
            else
            {
                Dialogs::MessageBox::ShowError("Connection failed", result.message);
            }
            RefreshNow();
        }));
        Learning::WipeString(cs);
        if (!st.ok)
            Dialogs::MessageBox::ShowError("Learning and Evaluation Mode", st.message);
        RefreshNow();
    }

    void StartRefresh()
    {
        auto st = Session().RefreshCatalogue(Guarded([this](const GView::Utils::GStatus& result) {
            if (!result.ok)
                Dialogs::MessageBox::ShowError("Catalogue", result.message);
            RefreshNow();
        }));
        if (!st.ok)
            Dialogs::MessageBox::ShowError("Catalogue", st.message);
        UpdateStatus();
    }

    void EndSession()
    {
        pendingSelect.clear(); // what was asked for belongs to this session
        pendingReset         = false;
        resetRequested       = false;
        std::string question = "End the learning session? Restrictions will be removed and secrets erased.";
        if (Session().Notes().HasUnsavedChanges())
            question += "\n\nSome note changes are not on the course server yet. GView tries to send them once more; what cannot be "
                        "sent now is erased with the session.";
        if (Dialogs::MessageBox::ShowOkCancel("End session", question) != Dialogs::Result::Ok)
            return;
        // ended on purpose: nothing to resume (cleared while the student is still known; EndSession refuses while a window of the
        // course is open - then the checkpoint stays)
        bool courseWindowOpen = false;
        if (auto dsk = AppCUI::Application::GetDesktop(); dsk.IsValid())
            for (uint32 i = 0; i < dsk->GetChildrenCount() && !courseWindowOpen; i++)
                if (auto child = dsk->GetChild(i); child.IsValid())
                    if (auto* fw = dynamic_cast<FileWindow*>(&static_cast<Control&>(child)); fw != nullptr && fw->GetObjectPtr() != nullptr)
                        courseWindowOpen = Session().FindBinding(fw->GetObjectPtr()) != nullptr;
        if (!courseWindowOpen)
            GView::App::Resume::OnLeftOnPurpose();
        auto st = Session().EndSession("user");
        if (!st.ok)
            Dialogs::MessageBox::ShowError("End session", st.message);
        GView::App::RefreshAllFileWindowTitles();
        RefreshNow();
    }

    // ---------------- resume where I left off (LearningResume.cpp keeps the records)
    // After a reload / a crash and the reconnect: the task the student was in, reopened (asked first in the Ask mode)
    void OfferResume()
    {
        const auto checkpoint = GView::App::Resume::LoadCheckpoint();
        if (!checkpoint.has_value() || !TaskWindowsOf(checkpoint->item).empty())
            return; // nothing kept, or the task is open already
        const auto& cat  = Session().GetCatalogue();
        const auto* item = cat.Find(checkpoint->item, true);
        if (item == nullptr)
            item = cat.Find(checkpoint->item, false);
        const auto decision = Learning::DecideResume(*checkpoint, item, Session().CanOpenItems());
        if (decision.action == Learning::ResumeAction::Drop) {
            GView::App::Resume::ClearCheckpoint();
            pendingNotice = decision.reason;
            return;
        }
        if (!AskToResume(item->title)) {
            GView::App::Resume::ClearCheckpoint(); // not now: not offered again
            return;
        }
        resumeRequest  = *checkpoint;
        resumeDecision = decision;
        pendingSelect  = "i:" + checkpoint->item;
        PopulateTree(); // selects it (and unfolds its week)
        const auto* selected = SelectedItem();
        if (selected == nullptr || selected->name != checkpoint->item) {
            resumeRequest.reset();
            return;
        }
        OpenSelected(ResumeMode::Offer); // AfterTaskOpened applies the view, the draft and the place
    }

    bool AskToResume(std::string_view title)
    {
        if (GView::App::Resume::GetMode() == Learning::ResumeMode::Automatic) {
            ResumeAutoDialog dlg(title);
            dlg.Show();
            if (dlg.askNextTime)
                GView::App::Resume::SetMode(Learning::ResumeMode::Ask);
            return dlg.reopen;
        }
        ResumeAskDialog dlg(title);
        dlg.Show();
        if (dlg.answer == ResumeAskDialog::Answer::Always)
            GView::App::Resume::SetMode(Learning::ResumeMode::Automatic);
        return dlg.answer != ResumeAskDialog::Answer::NotNow;
    }

    // the viewer of the checkpoint ("Dissasm", "Buffer", ...): the window's view of that kind, when it has one
    static void SelectViewKind(FileWindow* window, std::string_view kind)
    {
        if (window->GetCurrentViewerKind() == kind)
            return;
        const auto original = window->GetCurrentView();
        const uint32 count  = window->GetViewsCount();
        for (uint32 i = 0; i < count; i++) {
            window->SetViewByIndex(i);
            if (window->GetCurrentViewerKind() == kind)
                return;
        }
        for (uint32 i = 0; i < count; i++) // not there: back to the view it had
            if (window->GetViewByIndex(i) == original) {
                window->SetViewByIndex(i);
                break;
            }
    }

    // The annotations a task window starts with: the local draft kept on this computer (task files on disk: unsaved changes
    // after a reload, a crash, or a window the student closed without saving), the work saved on the course server, or -
    // when both changed - the student's choice. askForDraft: a task opened from the list asks before using the draft (a
    // resume already asked "Continue where you left off?").
    void ApplyKeptWork(const Learning::CatalogueItem& item, FileWindow* window, DV::Instance* view, bool askForDraft)
    {
        const bool memoryOnly = GView::Security::Learning::Hooks::IsMemoryOnlyObject(window->GetObjectPtr());
        // a memory-only task has no draft (nothing derived from its content was written)
        std::optional<Learning::ResumeDraft> draft;
        if (Learning::MayKeepLocalDraft(memoryOnly) && view != nullptr)
            draft = GView::App::Resume::LoadDraft(item.name);
        // the draft was made on the content the window showed then; this window shows (binding) another version of the file
        const auto* binding    = Session().FindBinding(window->GetObjectPtr());
        const std::string& now = binding != nullptr ? binding->sha256 : item.sha256;
        if (draft.has_value() && !draft->sha256.empty() && !now.empty() && draft->sha256 != now) {
            GView::App::Resume::ClearDraft(item.name);
            draft.reset();
            Dialogs::MessageBox::ShowNotification(
                  "Unsaved changes",
                  "Your unsaved changes to this task were made on\nan earlier version of its file (the teacher\nchanged it since): they were deleted.");
        }
        if (draft.has_value() && askForDraft) {
            const std::string question = "You have unsaved changes to this task\nfrom " + Learning::FormatLocalTime(draft->savedAt) +
                                         ".\nYes: restore them.  No: delete them.\nCancel: decide when you open the task again.";
            const auto answer = Dialogs::MessageBox::ShowYesNoCancel("Unsaved changes", AsU8(question));
            if (answer == Dialogs::Result::No) {
                GView::App::Resume::ClearDraft(item.name);
                draft.reset();
            } else if (answer != Dialogs::Result::Yes) {
                GView::App::Resume::HoldDraft(item.name); // kept as it is: this window does not overwrite it
                return;
            }
        }
        const uint64 serverAt      = item.hasMe ? item.me.workSavedAt : 0;
        const int64 serverRevision = item.hasMe ? item.me.workRevision : 0;
        const auto keepDraft       = [&]() {
            view->QueueLocalDraft(draft->document);
            // the next Save work updates the server's work the draft continues (instead of reporting a conflict)
            Session().NoteWorkRevision(item.name, serverRevision);
        };
        switch (Learning::ChooseWorkSource(draft.has_value() ? &*draft : nullptr, serverAt)) {
        case Learning::WorkSource::None:
            break;
        case Learning::WorkSource::Server:
            GView::App::Course::OfferResumeCourseWork(item.name, true); // as when the task is opened from the list
            break;
        case Learning::WorkSource::LocalDraft:
            keepDraft();
            break;
        case Learning::WorkSource::Ask: {
            const std::string question = "Your unsaved changes (" + Learning::FormatLocalTime(draft->savedAt) + ")\nand the work saved on the course (" +
                                         Learning::FormatLocalTime(serverAt) +
                                         ")\nboth changed.\nYes: keep your unsaved changes.\nNo: load the work from the course.\n"
                                         "Cancel: decide when you open the task again.";
            const auto answer = Dialogs::MessageBox::ShowYesNoCancel("Unsaved changes", AsU8(question));
            if (answer == Dialogs::Result::Yes) {
                keepDraft();
                GView::App::Resume::RebaseDraft(item.name, serverAt); // decided: not asked again
            } else if (answer == Dialogs::Result::No) {
                GView::App::Resume::ClearDraft(item.name);
                GView::App::Course::OfferResumeCourseWork(item.name, false);
            } else
                GView::App::Resume::HoldDraft(item.name); // decided later: kept as it is, this window does not overwrite it
            break;
        }
        }
    }

    // the task window of the checkpoint is open: its view, then the draft (or the work of the server), then the place
    void ApplyResume(const Learning::CatalogueItem& item)
    {
        const auto checkpoint = *resumeRequest;
        resumeRequest.reset();
        const auto windows = TaskWindowsOf(item.name);
        if (windows.empty())
            return;
        FileWindow* window = windows.back();
        SelectViewKind(window, checkpoint.view);
        if (resumeDecision.action != Learning::ResumeAction::Restore) {
            Dialogs::MessageBox::ShowNotification("Resume", AsU8(resumeDecision.reason));
            GView::App::Resume::ClearDraft(item.name); // made on the old version of the file
            if (item.IsProblem())
                GView::App::Course::OfferResumeCourseWork(item.name, true);
            return;
        }
        if (!item.IsProblem())
            return;
        auto* view = window->FindDissasmView();
        // the place first (the checkpoint keeps it while the dialogs below are open), applied once the annotations are chosen
        const bool place = view != nullptr && checkpoint.view == "Dissasm";
        if (place) {
            view->QueueResumePlace({ checkpoint.zone, static_cast<uint32>(checkpoint.cursorLine), static_cast<uint32>(checkpoint.rowInView) });
            view->HoldResumePlace(true);
        }
        ApplyKeptWork(item, window, view, false);
        if (place)
            view->HoldResumePlace(false);
    }

    void ShowDetails()
    {
        std::string weekName;
        const auto* item = SelectedItem(&weekName);
        if (item == nullptr)
        {
            // week row: show the week description
            if (const auto* w = SelectedWeek(); w != nullptr)
            {
                std::string text = w->title.empty() ? w->name : w->name + " - " + w->title;
                text += "\n\n";
                text += w->description.empty() ? "(no description)" : w->description;
                TextDialog dlg(w->name, text, {});
                dlg.Show();
            }
            return;
        }
        std::string description = item->title + "\n\n";
        description += item->description.empty() ? "(no description)" : item->description;
        // the fields under the description: every one stays on its own line(s)
        std::string text = "\n----\nWeek: " + weekName + "\nKind: " + KindLabel(*item);
        if (item->IsProblem())
        {
            text += "\nPoints: " + std::to_string(item->pointsCurrent) + " (max " + std::to_string(item->pointsMax) + ", min " +
                    std::to_string(item->pointsMin) + ")";
            if (item->hasMe)
                text += std::string("\nSolved: ") + (item->me.solved ? "yes" : "no") + ", attempts: " + std::to_string(item->me.attempts);
            if (item->requireExplanation)
                text += "\nAn explanation is required with the flag.";
            if (Session().GetWorkAvailability() != Learning::WorkAvailability::Absent)
            {
                if (item->hasMe && item->me.workSavedAt != 0)
                    text += "\nYour course work: saved " + Learning::FormatLocalTime(item->me.workSavedAt) + " (revision " +
                            std::to_string(item->me.workRevision) + "); Open with work loads it";
                else {
                    LocalString<64> courseKey;
                    if (InstanceCommands::INSTANCE_LEARNING_COURSE.Key == Key::None ||
                        !AppCUI::Utils::KeyUtils::ToDisplayString(InstanceCommands::INSTANCE_LEARNING_COURSE.Key, courseKey))
                        courseKey.Set("no key assigned");
                    text += "\nYour course work: not saved on the course server (Course menu of the task window: ";
                    text += courseKey.ToStringView();
                    text += ")";
                }
                if (item->solutionAvailable)
                    text += std::string("\nTeacher solution: published") + (item->solutionHasReplay ? ", with a replay of the teacher's steps" : "");
            }
        }
        if (!item->fileName.empty())
            text += "\nFile: " + item->fileName;
        if (!item->sha256.empty())
            text += "\nSHA-256: " + item->sha256;
        if (DeliveredAsFile(*item))
        {
            const Learning::TaskFileStore store(TaskFolderOf(weekName));
            if (const auto local = store.KnownFile(item->name); local.has_value())
                text += "\nSaved on disk: " + Learning::PathToUtf8(*local);
            else
                text += "\nWill be saved in: " + Learning::PathToUtf8(store.Folder());
        }
        TextDialog dlg(item->name, description, text);
        dlg.Show();
    }

    void SubmitSelected()
    {
        const auto* item = SelectedItem();
        if (item == nullptr || !item->IsProblem())
        {
            Dialogs::MessageBox::ShowError("Submit flag", "Select a problem first.");
            return;
        }
        GView::App::ShowLearningSubmitDialog(item->name);
        RefreshNow();
    }

    // <download folder>/<server>/<week>: file-mode content is kept there, no Save dialog (TaskFiles.hpp)
    std::filesystem::path TaskFolderOf(std::string_view weekName)
    {
        return Learning::TaskFolder(Session().GetSettings().downloadFolder, Session().GetStatus().serverUrl, weekName);
    }

    // whether the course delivers this item as a file (the server can still force memory mode when it sends it)
    bool DeliveredAsFile(const Learning::CatalogueItem& item)
    {
        const auto& policy = Session().GetPolicy();
        return policy.has_value() && policy->storageMode == StorageMode::File && item.deliveryMode == Learning::DeliveryMode::File &&
               item.kind != Learning::ItemKind::ResourceLink;
    }

    // sha256: of the bytes in the file (empty: not known - the student's own changed copy)
    void OpenTaskFile(
          const std::filesystem::path& path,
          const Learning::CatalogueItem& item,
          uint32 version,
          std::string_view sha256,
          Learning::WorkspaceRole role = Learning::WorkspaceRole::Student)
    {
        Learning::ItemBinding binding;
        binding.item    = item.name;
        binding.problem = item.IsProblem();
        binding.mode    = Learning::DeliveryMode::File;
        binding.version = version;
        binding.sha256  = std::string(sha256);
        binding.role    = role;
        Session().SetPendingBinding(binding);
        GView::App::OpenFile(path, GView::App::OpenMethod::BestMatch, "", nullptr, "Learning mode task");
        Session().ClearPendingBinding();
        Session().RecordItemOpened(item, Learning::DeliveryMode::File, version, role);
    }

    // The copy saved by an earlier open is used as it is (no download) while it still matches the catalogue checksum.
    bool OpenLocalCopy(const Learning::CatalogueItem& item, const std::string& weekName)
    {
        if (!DeliveredAsFile(item) || item.sha256.empty() || !Session().CanOpenItems())
            return false;
        Learning::TaskFileStore store(TaskFolderOf(weekName));
        const auto path = store.FindUpToDate(item.name, item.sha256);
        if (!path.has_value())
            return false;
        RecordDelivered(item.sha256); // the local copy holds exactly these bytes (FindUpToDate checked them)
        OpenTaskFile(*path, item, store.RecordedVersion(item.name), item.sha256);
        return true;
    }

    // what happens with the course work saved on the server once the task window is open (spec §10.12)
    enum class ResumeMode : uint8 {
        Offer, // Open: asked when the server has saved work and the window is empty
        Load,  // Open with work: loaded without asking
    };

    // after the task window of a problem was opened
    void AfterTaskOpened(const Learning::CatalogueItem& item, ResumeMode resume)
    {
        GView::App::Resume::OnTaskOpened(item.name); // worked on again: its checkpoint is kept, a put-off draft is offered
        if (resumeRequest.has_value() && resumeRequest->item == item.name) {
            ApplyResume(item); // reopened from the checkpoint: its view, draft and place instead of the usual offer
            return;
        }
        resumeRequest.reset(); // another item was opened meanwhile
        if (!item.IsProblem())
            return;
        // Open (not Open with work): unsaved changes kept on this computer are offered first (a window closed without saving)
        if (resume == ResumeMode::Offer && GView::App::Resume::LoadDraft(item.name).has_value()) {
            const auto windows = TaskWindowsOf(item.name);
            if (!windows.empty()) {
                ApplyKeptWork(item, windows.back(), windows.back()->FindDissasmView(), true);
                return;
            }
        }
        GView::App::Course::OfferResumeCourseWork(item.name, resume == ResumeMode::Offer);
    }

    void OpenSelected(ResumeMode resume)
    {
        std::string weekName;
        const auto* selected = SelectedItem(&weekName);
        if (selected == nullptr)
            return;
        const Learning::CatalogueItem item = *selected;
        if (item.kind == Learning::ItemKind::ResourceLink)
        {
            LinkDialog dlg(item.title, item.url);
            dlg.Show();
            Session().RecordItemOpened(item, Learning::DeliveryMode::File, 0);
            return;
        }
        // already open (the student's window of the item): that window comes to the front instead of a second copy of the task
        // over it. "Open with work" asks first, then adds the work of the server as Resume work from the Course menu does
        if (auto* window = StudentWindowOf(item)) {
            const bool loadWork = resume == ResumeMode::Load && Dialogs::MessageBox::ShowYesNo(
                                                                      "Open with work",
                                                                      "This item is already open.\nAdd the work saved on the course server\nto its window? "
                                                                      "Where both have a name or\na comment, the saved work wins.") == Dialogs::Result::Yes;
            window->SetFocus();
            if (loadWork)
                GView::App::Course::ResumeCourseWorkIn(window);
            opened = true;
            Exit(Dialogs::Result::Ok); // show the task
            return;
        }
        if (OpenLocalCopy(item, weekName))
        {
            AfterTaskOpened(item, resume);
            opened = true;
            Exit(Dialogs::Result::Ok); // show the task
            return;
        }
        auto st = StartDownload(item, weekName, [this, resume](Learning::DownloadResult& result, const std::string& deliveredWeek) {
            const Learning::CatalogueItem delivered = result.item;
            if (OpenDelivered(result, deliveredWeek, Learning::WorkspaceRole::Student)) {
                AfterTaskOpened(delivered, resume);
                opened = true;
                Exit(Dialogs::Result::Ok); // show the task
            }
        });
        if (!st.ok)
            Dialogs::MessageBox::ShowError("Open", st.message);
        UpdateStatus();
    }

    // what is done with a successfully delivered item (the week it belongs to in the catalogue that was used)
    using DeliveredHandler = std::function<void(Learning::DownloadResult& result, const std::string& weekName)>;

    // The single path of the item downloads of this window. A 403 POLICY_EXPIRED answer expires the session (fail
    // closed, LearningSession::Download) - a current course server sends it for a policy issued before content
    // encryption, or for one that ended. On the first attempt the window then reconnects once with the connection string
    // it holds, reloads the catalogue and downloads the same item (looked up again by name) once more. Never loops.
    GView::Utils::GStatus StartDownload(
          const Learning::CatalogueItem& item, const std::string& weekName, DeliveredHandler onDelivered, bool firstAttempt = true)
    {
        return Session().Download(
              item, Guarded([this, name = item.name, problem = item.IsProblem(), weekName, onDelivered, firstAttempt](Learning::DownloadResult& result) {
                  if (!result.status.ok) {
                      if (firstAttempt && result.error.code == Learning::ErrorCode::PolicyExpired) {
                          ReconnectAndRetry(name, problem, onDelivered);
                          return;
                      }
                      Dialogs::MessageBox::ShowError("Download failed", result.status.message);
                      return;
                  }
                  RecordDelivered(result.content.sha256);
                  onDelivered(result, weekName);
              }));
    }

    // web build: the bytes of every delivered item (any delivery mode) are never handed to the browser as a download
    // (denylist of the download gate, BrowserDownloadGate.cpp)
    static void RecordDelivered(std::string_view sha256Hex)
    {
#ifdef BUILD_FOR_WASM
        if (!sha256Hex.empty())
            GView::App::Browser::RecordDeliveredTaskHash(sha256Hex);
#else
        (void) sha256Hex;
#endif
    }

    void ShowPolicyRenewalFailed(std::string_view message)
    {
        std::string text = "The course server no longer accepts the current course policy (it expired or was renewed), and reconnecting failed: ";
        text += message;
        text += "\nPress Reconnect to continue.";
        Dialogs::MessageBox::ShowError("Course policy", AsU8(text));
    }

    // the item `name` in the current catalogue, and the name of its week
    const Learning::CatalogueItem* FindCatalogueItem(std::string_view name, bool problem, std::string& weekName)
    {
        for (const auto& week : Session().GetCatalogue().weeks) {
            const auto& list = problem ? week.problems : week.resources;
            for (const auto& it : list)
                if (it.name == name) {
                    weekName = week.name;
                    return &it;
                }
        }
        return nullptr;
    }

    // after a POLICY_EXPIRED answer to a download: Connect exactly like StartConnect (the session is Expired, which
    // Connect accepts; a successful connect activates the new policy and restarts the telemetry flusher), then the
    // catalogue, then a single retry of the same item
    void ReconnectAndRetry(const std::string& name, bool problem, DeliveredHandler onDelivered)
    {
        // the connection string holds the access token: wiped when the last copy of the pointer goes (the callback may
        // never run - window closed, superseded connect) and as soon as the callback is done with it
        std::shared_ptr<std::string> cs(new std::string(), [](std::string* s) {
            Learning::WipeString(*s);
            delete s;
        });
        if (!connectionField->GetText().ToString(*cs) || cs->empty())
            *cs = LoadSavedConnectionString();
        if (cs->empty()) {
            ShowPolicyRenewalFailed("no connection string is available");
            RefreshNow();
            return;
        }
        const auto settings = LoadLearningSettings();
        {
            // only the connection of the current session is renewed without asking (the field or the saved string may
            // belong to another account or server by now)
            Learning::ConnectionInfo ci;
            const bool same = Learning::ParseConnectionString(*cs, settings.allowPlainHttpLocalhost, ci).ok && Session().UsesConnection(ci);
            // SecureString also zeroes its storage when released; wiped now all the same (also an inline buffer)
            if (!ci.token.empty())
                GView::Security::Crypto::Internal::SecureErase(ci.token.data(), ci.token.size());
            ci.token.clear();
            if (!same) {
                ShowPolicyRenewalFailed("the connection string does not belong to the current session");
                RefreshNow();
                return;
            }
        }
        auto st = Session().Connect(*cs, settings, Guarded([this, cs, name, problem, onDelivered](const GView::Utils::GStatus& result) {
            if (!result.ok) {
                Learning::WipeString(*cs);
                ShowPolicyRenewalFailed(result.message);
                RefreshNow();
                return;
            }
            SaveConnectionString(*cs); // as StartConnect: kept only after a successful, verified connect
            Learning::WipeString(*cs);
            GView::App::RefreshAllFileWindowTitles();
            auto refresh = Session().RefreshCatalogue(Guarded([this, name, problem, onDelivered](const GView::Utils::GStatus& loaded) {
                RefreshNow();
                if (!loaded.ok) {
                    Dialogs::MessageBox::ShowError("Catalogue", loaded.message);
                    return;
                }
                std::string weekName;
                const auto* found = FindCatalogueItem(name, problem, weekName);
                if (found == nullptr) {
                    Dialogs::MessageBox::ShowError("Download failed", "The item is not available any more.");
                    return;
                }
                const Learning::CatalogueItem again = *found;
                auto retry                          = StartDownload(again, weekName, onDelivered, false);
                if (!retry.ok)
                    Dialogs::MessageBox::ShowError("Download failed", retry.message);
                UpdateStatus();
            }));
            if (!refresh.ok)
                Dialogs::MessageBox::ShowError("Catalogue", refresh.message);
            RefreshNow();
        }));
        if (!st.ok) {
            Learning::WipeString(*cs);
            ShowPolicyRenewalFailed(st.message);
        }
        RefreshNow();
    }

    // Open solution: the teacher's solution of the selected problem in a window of its own (no student window, no tiling),
    // from the local task file when it is up to date, otherwise from a copy of the delivered bytes kept in memory only
    void OpenSolutionSelected()
    {
        std::string weekName;
        const auto* selected = SelectedItem(&weekName);
        if (selected == nullptr || !selected->IsProblem())
        {
            Dialogs::MessageBox::ShowError("Open solution", "Select a problem first.");
            return;
        }
        const Learning::CatalogueItem item = *selected;
        if (!item.solutionAvailable)
        {
            Dialogs::MessageBox::ShowError("Open solution", "No solution of the teacher is published for this problem.");
            return;
        }
        bool replay = false;
        if (item.solutionHasReplay)
        {
            const auto answer = Dialogs::MessageBox::ShowYesNoCancel(
                  "Open solution", "Play the teacher's solution back step by step?\nYes - the replay, No - the finished solution");
            if (answer == Dialogs::Result::Cancel)
                return;
            replay = answer == Dialogs::Result::Yes;
        }
        if (DeliveredAsFile(item))
        {
            Learning::TaskFileStore store(TaskFolderOf(weekName));
            auto path = item.sha256.empty() ? store.KnownFile(item.name) : store.FindUpToDate(item.name, item.sha256);
            if (path.has_value())
            {
                GView::App::Course::SolutionSource source;
                source.file = *path;
                if (GView::App::Course::OpenSolutionStandalone(item, store.RecordedVersion(item.name), source, replay))
                {
                    opened = true;
                    Exit(Dialogs::Result::Ok);
                }
                return;
            }
        }
        // no local copy: the task is downloaded and the solution window reads a copy of it from memory (nothing is written)
        auto st = StartDownload(item, weekName, [this, replay](Learning::DownloadResult& result, const std::string&) {
            GView::App::Course::SolutionSource source;
            source.name  = result.content.fileName.empty() ? Learning::SanitizeFileName(result.item.name) : result.content.fileName;
            source.bytes = &result.content.data;
            if (GView::App::Course::OpenSolutionStandalone(result.item, result.content.itemVersion, source, replay))
            {
                opened = true;
                Exit(Dialogs::Result::Ok);
            }
        });
        if (!st.ok)
            Dialogs::MessageBox::ShowError("Open solution", st.message);
        UpdateStatus();
    }

    // role: the window of the student's task (Student); the solution windows are opened by OpenSolutionStandalone.
    // replaceLocalCopy (Reset the task file): a local copy the student changed is replaced without asking.
    bool OpenDelivered(Learning::DownloadResult& result, const std::string& weekName, Learning::WorkspaceRole role, bool replaceLocalCopy = false)
    {
        auto& session = Session();
        const auto& item = result.item;
        auto& content    = result.content;

        const std::string fileName = content.fileName.empty() ? Learning::SanitizeFileName(item.name) : content.fileName;

        if (content.mode == Learning::DeliveryMode::Memory)
        {
            Learning::ItemBinding binding;
            binding.item    = item.name;
            binding.problem = item.IsProblem();
            binding.mode    = content.mode;
            binding.version = content.itemVersion;
            binding.sha256  = content.sha256;
            binding.role    = role;

            // memory mode: no file is created; the viewer reads from locked memory that is wiped on close
            const auto u8name = AsU8(fileName);
            auto dataObject   = std::make_unique<Learning::LockedMemoryDataObject>(std::move(content.data));
            session.SetPendingBinding(binding);
            const bool ok = GView::App::OpenDataObject(
                  std::move(dataObject), u8name, u8name, GView::App::OpenMethod::BestMatch, "", nullptr, "Learning mode task");
            session.ClearPendingBinding();
            if (!ok)
            {
                Dialogs::MessageBox::ShowError("Open", "GView could not open the delivered content.");
                return false;
            }
            session.RecordItemOpened(item, content.mode, content.itemVersion, role);
            return true;
        }

        // file mode: <download folder>/<server>/<week>/<file>; a copy from an earlier open is reused or replaced
        Learning::TaskFileStore store(TaskFolderOf(weekName));
        const auto plan        = store.PlanFor(item.name, fileName, content.sha256);
        std::filesystem::path path = plan.path;
        uint32 version             = content.itemVersion;
        std::string openedSha      = content.sha256; // what the window shows (empty: the student's own copy)
        bool write                 = plan.state == Learning::TaskFileStore::LocalState::Missing ||
                     plan.state == Learning::TaskFileStore::LocalState::Outdated || // unchanged by the student: just update it
                     (replaceLocalCopy && plan.state == Learning::TaskFileStore::LocalState::Modified);
        if (plan.state == Learning::TaskFileStore::LocalState::Modified && !replaceLocalCopy) {
            LocalString<512> msg;
            msg.SetFormat(
                  "Your file on disk (%s) has been changed since it was downloaded.\n\nReplace it with the version from the server?\n"
                  "Yes - replace it, No - open your file as it is",
                  plan.file.c_str());
            const auto answer = Dialogs::MessageBox::ShowYesNoCancel("Task file changed", AsU8(std::string_view(msg.GetText(), msg.Len())));
            if (answer == Dialogs::Result::Yes)
                write = true;
            else if (answer == Dialogs::Result::No)
            {
                // the student keeps working on the version they had (0 = unknown: not a file GView recorded)
                version = store.RecordedVersion(item.name);
                openedSha.clear();
                store.Keep(plan, item.name, content.sha256, content.itemVersion);
            }
            else
                return false; // the LockedBuffer is wiped when result goes out of scope
        } else if (plan.state == Learning::TaskFileStore::LocalState::SameAsServer) {
            store.Keep(plan, item.name, content.sha256, content.itemVersion);
        }
        if (write)
        {
            // the file on disk is verified against the SHA-256 of the (already verified) delivered bytes
            auto st = store.Store(plan, item.name, content.data.View(), content.sha256, content.itemVersion, path);
            if (!st.ok && plan.state == Learning::TaskFileStore::LocalState::Missing)
            {
                Dialogs::MessageBox::ShowError("Save failed", st.message);
                return false;
            }
            if (!st.ok)
            {
                // typically the old copy is open in another window (Windows cannot replace an open file)
                LocalString<1024> msg;
                msg.SetFormat(
                      "The file on disk could not be replaced: %s\n\nIf it is open in another window, close it and try again.\n"
                      "Open the copy on disk as it is?",
                      st.message.c_str());
                if (Dialogs::MessageBox::ShowOkCancel("Save failed", AsU8(std::string_view(msg.GetText(), msg.Len()))) != Dialogs::Result::Ok)
                    return false;
                path    = plan.path;
                version = store.RecordedVersion(item.name);
                openedSha.clear();
            }
        }
        content.data.Wipe();
        OpenTaskFile(path, item, version, openedSha, role);
        return true;
    }
};
} // namespace

void GView::App::ShowNoCourseTaskWindowNotice()
{
    Dialogs::MessageBox::ShowNotification("Course", "Open the window of a problem first:\nCourse -> Problem list, select it, then Open.");
}

// the default keys (the Keyboard shortcuts window, F1, shows the keys in use)
void GView::App::ShowCourseQuickGuide()
{
    // at most 80 characters per line: the text area of the window is 84 columns wide
    constexpr std::string_view GUIDE = "COURSE QUICK GUIDE (Learning and Evaluation Mode)\n"
                                       "\n"
                                       "1. CONNECT\n"
                                       "   - Browser: the 'Open GView in the browser' button of the course page.\n"
                                       "   - Desktop: Course > Problem list, paste the connection string from the\n"
                                       "     course page, then Connect. GView remembers it: next time Course >\n"
                                       "     Problem list (or F12 with no window open) connects again.\n"
                                       "\n"
                                       "2. THE PROBLEM LIST\n"
                                       "   - The newest week is first; 'Weeks: newest first' (Alt+K) switches it.\n"
                                       "   - Fold the weeks you are done with (Space on the week): they stay folded.\n"
                                       "     A folded week the teacher changed is marked [updated].\n"
                                       "   - Select a problem, then Open (Enter). Details shows its description.\n"
                                       "   - Points shows your points per problem and week, solved or not (also\n"
                                       "     Course > Score details).\n"
                                       "\n"
                                       "3. WORKING ON A PROBLEM\n"
                                       "   - F4 switches to the next view: press it until the disassembly is shown.\n"
                                       "   - The REQ: line at the top of the disassembly is what the task asks:\n"
                                       "     hover it to read all of it, click it (or press F9) for its window.\n"
                                       "   - Disassembly: Space follows a call or a jump, Ctrl+Q jumps back to\n"
                                       "     where you were (Ctrl+E forward again), N renames, C adds a comment,\n"
                                       "     F2 goes to the entry point, Ctrl+B shows the graph.\n"
                                       "   - Scripts (text viewer): F2 lists the plugins for the selection,\n"
                                       "     F9 / Ctrl+F9 fold / expand all blocks, F7 shows or hides the metadata.\n"
                                       "   - F1 shows every key of the window you are in (and lets you change them).\n"
                                       "\n"
                                       "4. THE COURSE MENU OF A PROBLEM (F12)\n"
                                       "   - Problem list: back to the list, the problem selected.\n"
                                       "   - Task requirement: the description of the problem (also F9; the buffer\n"
                                       "     and lexical views keep F9 for their own command).\n"
                                       "   - Score details: your points per problem and week.\n"
                                       "   - Save work to course / Resume work from course (disassembly windows):\n"
                                       "     your names, comments and steps, kept on the course server.\n"
                                       "   - Compare with / Replay the teacher's solution, when it is published.\n"
                                       "     In a replay: ] and [ one step forward / back, } and { end / start.\n"
                                       "   - Course note, Submit flag (also F10), Reset the task file.\n"
                                       "\n"
                                       "5. GOOD TO KNOW\n"
                                       "   - Once connected, Esc on an empty screen asks before closing GView.\n"
                                       "   - F12 with no window open always brings back the problem list.\n"
                                       "   - Windows > Windows manager (Alt+0) lists the open windows.\n"
                                       "   - Help > Tutorial shows the basics of GView again.\n";
    TextDialog dlg("Course quick guide", {}, GUIDE);
    dlg.Show();
}

void GView::App::ShowLearningModeWindow(std::string_view prefilledConnectionString, bool autoConnect, std::string_view selectItem, bool resetItem)
{
    LearningModeWindow dlg(prefilledConnectionString, autoConnect, true, {}, selectItem, resetItem);
    dlg.Show();
}

#ifdef BUILD_FOR_WASM
void GView::App::RunLearningLaunch(const Browser::LearningLaunch& launch)
{
    // any failure: the window opens with the reason and an empty connection field (the string can still be pasted);
    // a connection string already stored is left as it is
    const auto failed = [](std::string_view message) {
        LearningModeWindow dlg("", false, false, message);
        dlg.Show();
    };
#ifndef GVIEW_HAS_LEARNING_NETWORK
    failed("Learning and Evaluation Mode is not available in this build of GView.");
#else
    if (!launch.error.empty() || launch.connectionString.empty())
    {
        failed(launch.error.empty() ? std::string_view("The launch link could not be opened. Open GView again from the course page.")
                                    : std::string_view(launch.error));
        return;
    }
    // the same parser and checks as a pasted string, plus: version 2 with the policy key, and the server the code was
    // redeemed at
    const auto settings = LoadLearningSettings();
    Learning::ConnectionInfo info;
    if (auto st = Learning::ValidateLaunchConnectionString(launch.connectionString, launch.serverOrigin, settings.allowPlainHttpLocalhost, info);
        !st.ok)
    {
        failed("Nothing was connected: " + st.message + ".");
        return;
    }
    const std::string origin = Learning::ServerOrigin(launch.serverOrigin);
    const std::string host   = origin.substr(origin.find("://") + 3);

    if (!Learning::OriginListContains(TrustedLaunchOrigins(), origin))
    {
        LaunchTrustDialog ask(host);
        if (ask.Show() != Dialogs::Result::Ok)
        {
            failed("Not connected to " + host + ". You can still paste the connection string here.");
            return;
        }
        TrustLaunchOrigin(origin);
    }

    // another connection (another student on a lab computer, another course): ended first, as End session does - its
    // pending telemetry is sent with its own token - and its connection string is forgotten
    auto& session = Learning::GetSession();
    if (session.HasSession() && !session.UsesConnection(info))
    {
        if (auto st = session.EndSession("user"); !st.ok)
        {
            failed("The current course session could not be ended: " + st.message);
            return;
        }
        GView::App::RefreshAllFileWindowTitles();
    }
    std::string saved = LoadSavedConnectionString();
    if (!saved.empty() && saved != launch.connectionString)
        ForgetSavedConnectionString();
    Learning::WipeString(saved);

    // exactly as if the string had been pasted: connect, then store it once the connection is verified
    LearningModeWindow dlg(launch.connectionString, true);
    dlg.Show();
#endif
}
#endif

void Instance::ShowRestrictedModeWindow()
{
    GView::App::ShowLearningModeWindow("", false);
}

void GView::App::RefreshAllFileWindowTitles()
{
    auto dsk = AppCUI::Application::GetDesktop();
    if (!dsk.IsValid())
        return;
    for (uint32 i = 0; i < dsk->GetChildrenCount(); i++)
    {
        Control* child = dsk->GetChild(i).operator->();
        if (auto* fw = dynamic_cast<FileWindow*>(child); fw != nullptr)
            fw->RefreshTitle();
    }
}
