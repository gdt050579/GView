// Unit tests of the tutorials: the model and the .tutorial format (Tutorial.cpp), and the player and editor windows driven by the
// keys of a script on the in-memory terminal

#include "TutorialWindows.hpp"

#include <catch.hpp>

#include <fstream>
#include <functional>
#include <random>

// ASan + UBSan, as in the sanitizers workflow
#if defined(__SANITIZE_ADDRESS__)
#    define TUTORIAL_TESTS_WITH_SANITIZERS
#elif defined(__has_feature)
#    if __has_feature(address_sanitizer)
#        define TUTORIAL_TESTS_WITH_SANITIZERS
#    endif
#endif

using namespace GView::App::Tutorial;
namespace fs = std::filesystem;

namespace
{
struct ScratchFolder {
    fs::path path;
    ScratchFolder()
    {
        std::random_device rd;
        path = fs::temp_directory_path() / ("gview-tutorial-test-" + std::to_string(rd()) + std::to_string(rd()));
        fs::create_directories(path);
    }
    ~ScratchFolder()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void WriteFile(const fs::path& path, std::string_view text)
{
    std::ofstream out(path, std::ios::binary);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}
std::string ReadFile(const fs::path& path)
{
    std::ifstream in(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>() };
}

std::vector<std::string> SplitLines(const std::string& text)
{
    std::vector<std::string> lines;
    size_t start = 0;
    for (size_t end = text.find('\n'); end != std::string::npos; end = text.find('\n', start)) {
        lines.push_back(text.substr(start, end - start));
        start = end + 1;
    }
    return lines;
}
std::string JoinLines(const std::vector<std::string>& lines)
{
    std::string text;
    for (const auto& line : lines)
        text += line + "\n";
    return text;
}
// one step, with one line (counted from 1, as in the messages) replaced
std::string WithLine(uint32 number, const std::string& line)
{
    auto lines = SplitLines(Document{}.ToText());
    REQUIRE(number <= lines.size());
    lines[number - 1] = line;
    return JoinLines(lines);
}
std::string ParseError(std::string_view text)
{
    Document document;
    REQUIRE(document.GetStep(0)->SetTitle(u"unchanged"));
    const auto before = document;
    std::string error;
    REQUIRE_FALSE(Document::Parse(text, document, error));
    REQUIRE(document == before);
    return error;
}
bool FailsAt(std::string_view text, uint32 line)
{
    const auto error = ParseError(text);
    INFO(error);
    CHECK(error.starts_with("Line " + std::to_string(line) + ": "));
    return error.starts_with("Line " + std::to_string(line) + ": ");
}

// the lines of a text with one empty step
constexpr uint32 LINE_VERSION = 1, LINE_SIZE = 2, LINE_STEP = 4, LINE_TITLE = 5, LINE_HINT = 6, LINE_TEXT = 7, LINE_FOREGROUND = 22, LINE_BACKGROUND = 37,
                 LINE_END = 53;

const std::string SPACES(CANVAS_WIDTH, ' ');

// a document that uses every part of the format
Document MakeDocument()
{
    Document document;
    auto* step = document.GetStep(0);
    REQUIRE(step->SetTitle(u"Salut \u021B | \u2550"));
    REQUIRE(step->SetHint(u"a hint"));
    for (uint32 i = 0; i < 16; i++)
        REQUIRE(step->Write(i, 0, u'A', { static_cast<Color>(i), static_cast<Color>(15 - i) }));
    REQUIRE(step->DrawBox({ 0, 1, CANVAS_WIDTH - 1, CANVAS_HEIGHT - 1 }, BoxLine::Double, {}));
    REQUIRE(step->Fill({ 3, 3, 5, 5 }, u'|', {}));
    REQUIRE(document.AddStep(0));
    REQUIRE(document.GetStep(1)->SetTitle(u"second"));
    return document;
}
} // namespace

TEST_CASE("Tutorial: round trip of the text format", "[Tutorial]")
{
    const auto document = MakeDocument();
    const auto text     = document.ToText();
    CHECK(text == document.ToText());

    Document parsed;
    std::string error;
    REQUIRE(Document::Parse(text, parsed, error));
    CHECK(error.empty());
    CHECK(parsed == document);
    CHECK(parsed.ToText() == text);

    SECTION("CRLF, no new line at the end and more empty lines between the steps")
    {
        std::string windows;
        for (const auto& line : SplitLines(text))
            windows += line + (line == "step" ? "\r\n" : (line.empty() ? "\r\n\r\n" : "\r\n"));
        windows.resize(windows.size() - 2);
        Document other;
        REQUIRE(Document::Parse(windows, other, error));
        CHECK(other == document);
    }
    SECTION("the largest document fits in a file")
    {
        Document large;
        REQUIRE(large.GetStep(0)->SetTitle(std::u16string(MAX_TEXT_LENGTH, u'\u2550')));
        REQUIRE(large.GetStep(0)->SetHint(std::u16string(MAX_TEXT_LENGTH, u'\u2550')));
        REQUIRE(large.GetStep(0)->Fill(Area::Everything(), u'\u2550', {}));
        while (large.GetStepsCount() < MAX_STEPS)
            REQUIRE(large.DuplicateStep(0));
        const auto largeText = large.ToText();
        CHECK(largeText.size() <= MAX_FILE_SIZE);
        Document other;
        REQUIRE(Document::Parse(largeText, other, error));
        CHECK(other == large);
    }
}

TEST_CASE("Tutorial: the text of an empty step", "[Tutorial]")
{
    const auto lines = SplitLines(Document{}.ToText());
    REQUIRE(lines.size() == LINE_END);
    CHECK(lines[LINE_VERSION - 1] == "GView-tutorial 1");
    CHECK(lines[LINE_SIZE - 1] == "size 70 14");
    CHECK(lines[LINE_STEP - 1] == "step");
    CHECK(lines[LINE_TITLE - 1] == "title");
    CHECK(lines[LINE_HINT - 1] == "hint");
    CHECK(lines[LINE_TEXT - 1] == "text");
    CHECK(lines[LINE_TEXT] == "|" + SPACES + "|");
    CHECK(lines[LINE_FOREGROUND - 1] == "foreground");
    CHECK(lines[LINE_FOREGROUND] == "|" + std::string(CANVAS_WIDTH, 'f') + "|");
    CHECK(lines[LINE_BACKGROUND - 1] == "background");
    CHECK(lines[LINE_BACKGROUND] == "|" + std::string(CANVAS_WIDTH, '1') + "|");
    CHECK(lines[LINE_END - 1] == "end");
}

TEST_CASE("Tutorial: invalid text is refused with its line", "[Tutorial]")
{
    const std::string row = "|" + SPACES + "|";

    SECTION("header")
    {
        CHECK(FailsAt("", 1));
        CHECK(FailsAt("\n", 1));
        CHECK(FailsAt("something else\n", 1));
        CHECK(FailsAt(WithLine(LINE_VERSION, "GView-tutorial"), LINE_VERSION));
        CHECK(FailsAt(WithLine(LINE_VERSION, "GView-tutorial 2"), LINE_VERSION));
        CHECK(FailsAt(WithLine(LINE_VERSION, "GView-tutorial 1 "), LINE_VERSION));
        CHECK(FailsAt("GView-tutorial 1\n", 2));
        CHECK(FailsAt(WithLine(LINE_SIZE, "size 80 25"), LINE_SIZE));
        CHECK(FailsAt(WithLine(LINE_SIZE, "size 4294967295 4294967295"), LINE_SIZE));
    }
    SECTION("structure")
    {
        CHECK(FailsAt("GView-tutorial 1\nsize 70 14\nend\n", 3)); // no step
        CHECK(FailsAt("GView-tutorial 1\nsize 70 14\n", 3));
        CHECK(FailsAt(WithLine(LINE_STEP, "Step"), LINE_STEP));
        CHECK(FailsAt(WithLine(LINE_TITLE, "titles"), LINE_TITLE));
        CHECK(FailsAt(WithLine(LINE_HINT, "title x"), LINE_HINT));
        CHECK(FailsAt(WithLine(LINE_TEXT, ""), LINE_TEXT));
        CHECK(FailsAt(WithLine(LINE_FOREGROUND, row), LINE_FOREGROUND)); // a row too many
        CHECK(FailsAt(WithLine(LINE_FOREGROUND - 1, "foreground"), LINE_FOREGROUND - 1));
        CHECK(FailsAt(WithLine(LINE_BACKGROUND, "colors"), LINE_BACKGROUND));
        CHECK(FailsAt(WithLine(LINE_END, "stop"), LINE_END));
        CHECK(FailsAt(Document{}.ToText() + "\nstep\n", LINE_END + 2));
    }
    SECTION("the text can end anywhere")
    {
        const auto lines = SplitLines(Document{}.ToText());
        for (uint32 count = 0; count < LINE_END; count++) {
            CAPTURE(count);
            CHECK(FailsAt(JoinLines({ lines.begin(), lines.begin() + count }), count + 1));
        }
    }
    SECTION("number of steps")
    {
        const auto lines       = SplitLines(Document{}.ToText());
        std::string text       = "GView-tutorial 1\nsize 70 14\n";
        const std::string step = JoinLines({ lines.begin() + (LINE_STEP - 1), lines.begin() + (LINE_END - 2) });
        for (uint32 i = 0; i < MAX_STEPS + 1; i++)
            text += step;
        const auto linesOfStep = LINE_END - 2 - (LINE_STEP - 1);
        CHECK(FailsAt(text + "end\n", 2 + MAX_STEPS * linesOfStep + 1));
    }
    SECTION("rows")
    {
        CHECK(FailsAt(WithLine(LINE_TEXT + 1, "|" + SPACES.substr(1) + "|"), LINE_TEXT + 1));
        CHECK(FailsAt(WithLine(LINE_TEXT + 3, "|" + SPACES + " |"), LINE_TEXT + 3));
        CHECK(FailsAt(WithLine(LINE_TEXT + 1, " " + SPACES + "|"), LINE_TEXT + 1));
        CHECK(FailsAt(WithLine(LINE_TEXT + 1, "|" + SPACES + " "), LINE_TEXT + 1));
        CHECK(FailsAt(WithLine(LINE_TEXT + 1, std::string(100000, 'x')), LINE_TEXT + 1));
        CHECK(FailsAt(WithLine(LINE_TEXT + 14, ""), LINE_TEXT + 14));
    }
    SECTION("colors")
    {
        for (const char code : { 'g', 'F', ' ', '|', '-' }) {
            CAPTURE(code);
            CHECK(FailsAt(WithLine(LINE_FOREGROUND + 2, "|" + std::string(CANVAS_WIDTH - 1, 'f') + code + "|"), LINE_FOREGROUND + 2));
            CHECK(FailsAt(WithLine(LINE_BACKGROUND + 14, "|" + std::string(CANVAS_WIDTH - 1, '0') + code + "|"), LINE_BACKGROUND + 14));
        }
        // U+2550: not ASCII
        CHECK(FailsAt(WithLine(LINE_FOREGROUND + 1, "|" + std::string(CANVAS_WIDTH - 1, 'f') + "\xE2\x95\x90|"), LINE_FOREGROUND + 1));
    }
    SECTION("texts")
    {
        CHECK(FailsAt(WithLine(LINE_TITLE, "title "), LINE_TITLE));
        CHECK(FailsAt(WithLine(LINE_TITLE, "title  x"), LINE_TITLE));
        CHECK(FailsAt(WithLine(LINE_TITLE, "title x "), LINE_TITLE));
        CHECK(FailsAt(WithLine(LINE_HINT, "hint " + std::string(MAX_TEXT_LENGTH + 1, 'x')), LINE_HINT));
        Document document;
        std::string error;
        CHECK(Document::Parse(WithLine(LINE_HINT, "hint " + std::string(MAX_TEXT_LENGTH, 'x')), document, error));
    }
    SECTION("characters")
    {
        const std::pair<const char*, const char*> cases[] = {
            { "\x09", "U+0009" },     { "\x1B", "U+001B" },         { "\x7F", "U+007F" },         { "\xC2\x9B", "U+009B" },         { "\xC2\xAD", "U+00AD" },
            { "\xCC\x81", "U+0301" }, { "\xE2\x80\xAE", "U+202E" }, { "\xE4\xB8\x80", "U+4E00" }, { "\xEF\xBB\xBF", "U+FEFF" },     { "\x80", "UTF-8" },
            { "\xC0\x80", "UTF-8" },  { "\xC1\xBF", "UTF-8" },      { "\xE0\x80\x80", "UTF-8" },  { "\xED\xA0\x80", "UTF-8" },      { "\xE2\x95", "UTF-8" },
            { "\xE2", "UTF-8" },      { "\xC3", "UTF-8" },          { "\xFF", "UTF-8" },          { "\xF0\x9F\x98\x80", "U+FFFF" },
        };
        for (const auto& [bytes, message] : cases) {
            CAPTURE(message);
            const auto text = WithLine(LINE_TITLE, std::string("title a") + bytes);
            CHECK(FailsAt(text, LINE_TITLE));
            CHECK(ParseError(text).find(message) != std::string::npos);
            CHECK(FailsAt(WithLine(LINE_TEXT + 1, "|" + std::string(bytes) + SPACES.substr(1) + "|"), LINE_TEXT + 1));
        }
        CHECK(FailsAt(WithLine(LINE_TITLE, std::string("title a\0b", 9)), LINE_TITLE));
        CHECK(FailsAt("\xEF\xBB\xBF" + Document{}.ToText(), 1));
    }
    SECTION("size of the file")
    {
        CHECK(ParseError(std::string(MAX_FILE_SIZE + 1, '\n')).find("too large") != std::string::npos);
        CHECK(FailsAt(std::string(MAX_FILE_SIZE, '\n'), 1));
    }
}

TEST_CASE("Tutorial: damaged text never breaks the parser", "[Tutorial]")
{
    const auto text = MakeDocument().ToText();
    std::mt19937 random(266);
    for (uint32 i = 0; i < 2000; i++) {
        auto damaged = text;
        for (uint32 k = 0; k <= i % 3; k++) {
            const auto position = random() % damaged.size();
            switch (random() % 3) {
            case 0:
                damaged[position] = static_cast<char>(random() & 0xFF);
                break;
            case 1:
                damaged.erase(position, random() % 100 + 1);
                break;
            default:
                damaged.insert(position, 1, static_cast<char>(random() & 0xFF));
                break;
            }
        }
        Document document;
        std::string error;
        if (Document::Parse(damaged, document, error)) {
            Document again;
            REQUIRE(Document::Parse(document.ToText(), again, error));
            REQUIRE(again == document);
        } else {
            REQUIRE(error.starts_with("Line "));
            REQUIRE(document == Document{});
        }
    }
}

TEST_CASE("Tutorial: the built-in tutorial", "[Tutorial]")
{
    Document document;
    std::string error;
    REQUIRE(Document::Parse(GetBuiltinText(), document, error));
    CHECK(document == GetBuiltin());

    std::string text(GetBuiltinText());
    std::erase(text, '\r'); // the line ends depend on how the source was checked out
    CHECK(document.ToText() == text);

    const std::u16string_view hints[] = {
        u"You can follow the tutorial using the buttons bellow",
        u"You can follow the tutorial using the buttons bellow",
        u"You can follow the tutorial using the buttons bellow",
        u"You can follow the tutorial using the buttons bellow",
        u"Here you can view each character along with its hex value",
        u"We can further see more data in the Sections menu",
        u"A red bar signifies a search field",
        u"Well done, the tutorial has ended!",
    };
    REQUIRE(document.GetStepsCount() == std::size(hints));
    for (uint32 i = 0; i < document.GetStepsCount(); i++) {
        CHECK(document.GetStep(i)->GetTitle() == u"Welcome to the GView tutorial");
        CHECK(document.GetStep(i)->GetHint() == hints[i]);
    }
    const auto* first = document.GetStep(0);
    CHECK(first->GetCell(0, 1) == Cell{ u'\u2554', Color::Silver, Color::DarkBlue });
    CHECK(first->GetCell(1, 0) == Cell{ u'F', Color::Silver, Color::White });
    const auto* last = document.GetStep(7);
    for (uint32 y = 0; y < CANVAS_HEIGHT; y++)
        for (uint32 x = 0; x < CANVAS_WIDTH; x++)
            REQUIRE(last->GetCell(x, y) == Cell{});
}

TEST_CASE("Tutorial: texts of a step", "[Tutorial]")
{
    CHECK(SanitizeText(u"  a b  ") == u"a b");
    CHECK(SanitizeText(u"   ").empty());
    CHECK(SanitizeText(u"a\tb\u4E00") == u"a?b?");
    CHECK(SanitizeText(std::u16string(MAX_TEXT_LENGTH + 5, u'x')) == std::u16string(MAX_TEXT_LENGTH, u'x'));
    CHECK(SanitizeText(std::u16string(MAX_TEXT_LENGTH - 1, u'x') + u" y") == std::u16string(MAX_TEXT_LENGTH - 1, u'x'));

    Step step;
    CHECK(step.SetTitle(u"title"));
    CHECK_FALSE(step.SetTitle(u" title"));
    CHECK_FALSE(step.SetTitle(u"a\nb"));
    CHECK(step.GetTitle() == u"title");
    CHECK(step.SetHint(u""));
    CHECK_FALSE(step.SetHint(std::u16string(MAX_TEXT_LENGTH + 1, u'x')));
}

TEST_CASE("Tutorial: drawing on a step", "[Tutorial]")
{
    Step step;
    const Ink ink{ Color::Yellow, Color::DarkRed };
    const auto untouched = step;

    SECTION("write")
    {
        CHECK(step.Write(69, 13, u'x', ink));
        CHECK(step.GetCell(69, 13) == Cell{ u'x', Color::Yellow, Color::DarkRed });
        CHECK(step.Write(69, 13, u'y', { Color::Transparent, Color::Green }));
        CHECK(step.GetCell(69, 13) == Cell{ u'y', Color::Yellow, Color::Green });
    }
    SECTION("refused operations change nothing")
    {
        CHECK_FALSE(step.Write(70, 0, u'x', ink));
        CHECK_FALSE(step.Write(0, 14, u'x', ink));
        CHECK_FALSE(step.Write(0, 0, u'\0', ink));
        CHECK_FALSE(step.Write(0, 0, u'\u4E00', ink));
        CHECK_FALSE(step.Write(0, 0, u'x', { static_cast<Color>(17), Color::Black }));
        CHECK_FALSE(step.Fill({ 5, 0, 4, 0 }, u'x', ink));
        CHECK_FALSE(step.Fill({ 0, 0, 0xFFFFFFFF, 0 }, u'x', ink));
        CHECK_FALSE(step.Recolor({ 0, 0, 0, 14 }, ink));
        CHECK_FALSE(step.DrawBox({ 0, 0, 0, 5 }, BoxLine::Single, ink));
        CHECK_FALSE(step.DrawBox({ 0, 0, 5, 0 }, BoxLine::Single, ink));
        CHECK_FALSE(step.DrawBox({ 60, 0, 70, 5 }, BoxLine::Single, ink));
        CHECK(step == untouched);
        CHECK(step.GetCell(70, 0) == Cell{});
    }
    SECTION("fill and recolor")
    {
        const auto area = Area::FromCorners(4, 3, 2, 1);
        CHECK(step.Fill(area, u'#', ink));
        CHECK(step.Recolor({ 3, 2, 3, 2 }, { Color::Black, Color::Transparent }));
        for (uint32 y = 0; y < CANVAS_HEIGHT; y++)
            for (uint32 x = 0; x < CANVAS_WIDTH; x++) {
                const bool inside = x >= 2 && x <= 4 && y >= 1 && y <= 3;
                auto expected     = inside ? Cell{ u'#', Color::Yellow, Color::DarkRed } : Cell{};
                if (x == 3 && y == 2)
                    expected.foreground = Color::Black;
                REQUIRE(step.GetCell(x, y) == expected);
            }
    }
    SECTION("boxes")
    {
        REQUIRE(step.Write(1, 1, u'x', ink));
        CHECK(step.DrawBox({ 0, 0, 2, 2 }, BoxLine::Single, ink));
        CHECK(step.DrawBox({ 5, 5, 6, 6 }, BoxLine::Double, ink));
        const auto row = [&step](uint32 x, uint32 y, uint32 count) {
            std::u16string text;
            for (uint32 i = 0; i < count; i++)
                text += step.GetCell(x + i, y).code;
            return text;
        };
        CHECK(row(0, 0, 3) == u"\u250C\u2500\u2510");
        CHECK(row(0, 1, 3) == u"\u2502x\u2502");
        CHECK(row(0, 2, 3) == u"\u2514\u2500\u2518");
        CHECK(row(5, 5, 2) == u"\u2554\u2557");
        CHECK(row(5, 6, 2) == u"\u255A\u255D");
        CHECK(step.GetCell(0, 0).foreground == Color::Yellow);
    }
}

TEST_CASE("Tutorial: the list of steps", "[Tutorial]")
{
    Document document;
    REQUIRE(document.GetStepsCount() == 1);
    CHECK_FALSE(document.DeleteStep(0)); // the last one stays
    REQUIRE(document.GetStep(0)->SetTitle(u"a"));
    CHECK(document.AddStep(0));
    REQUIRE(document.GetStep(1)->SetTitle(u"b"));
    CHECK(document.DuplicateStep(0));
    const auto titles = [&document]() {
        std::u16string text;
        for (uint32 i = 0; i < document.GetStepsCount(); i++)
            text += document.GetStep(i)->GetTitle();
        return text;
    };
    CHECK(titles() == u"aab");
    CHECK(document.MoveStepUp(2));
    CHECK(titles() == u"aba");
    CHECK(document.MoveStepDown(0));
    CHECK(titles() == u"baa");
    CHECK_FALSE(document.MoveStepUp(0));
    CHECK_FALSE(document.MoveStepDown(2));
    CHECK_FALSE(document.MoveStepDown(0xFFFFFFFF));
    CHECK(document.DeleteStep(1));
    CHECK(titles() == u"ba");

    CHECK_FALSE(document.AddStep(2));
    CHECK_FALSE(document.DuplicateStep(2));
    CHECK_FALSE(document.DeleteStep(2));
    CHECK_FALSE(document.MoveStepUp(2));
    CHECK(document.GetStep(2) == nullptr);

    while (document.GetStepsCount() < MAX_STEPS)
        REQUIRE(document.AddStep(0));
    CHECK_FALSE(document.AddStep(0));
    CHECK_FALSE(document.DuplicateStep(0));
    CHECK(document.GetStepsCount() == MAX_STEPS);
}

TEST_CASE("Tutorial: the user tutorial replaces the built-in one only when it is valid", "[Tutorial]")
{
    ScratchFolder folder;
    const auto userFile = folder.path / "GView.tutorial";
    std::string error   = "previous";

    CHECK(LoadActive(userFile, error) == GetBuiltin());
    CHECK(error.empty()); // no file: nothing to report
    CHECK(LoadActive({}, error) == GetBuiltin());
    CHECK(error.empty());

    const auto document = MakeDocument();
    REQUIRE(SaveToFile(userFile, document, error));
    CHECK(ReadFile(userFile) == document.ToText());
    CHECK(LoadActive(userFile, error) == document);
    CHECK(error.empty());

    REQUIRE(SaveToFile(userFile, Document{}, error)); // a shorter file replaces all of the previous one
    CHECK(LoadActive(userFile, error) == Document{});

    WriteFile(userFile, WithLine(LINE_SIZE, "size 1 1"));
    CHECK(LoadActive(userFile, error) == GetBuiltin());
    CHECK(error.starts_with("Line 2: "));
    WriteFile(userFile, "");
    CHECK(LoadActive(userFile, error) == GetBuiltin());
    CHECK(error.starts_with("Line 1: "));
    WriteFile(userFile, std::string(MAX_FILE_SIZE + 1, 'x'));
    CHECK(LoadActive(userFile, error) == GetBuiltin());
    CHECK(error.find("too large") != std::string::npos);

    fs::remove(userFile);
    fs::create_directory(userFile);
    CHECK(LoadActive(userFile, error) == GetBuiltin());
    CHECK_FALSE(error.empty());
    CHECK_FALSE(SaveToFile(userFile, document, error));
    fs::remove(userFile);

    REQUIRE(SaveToFile(userFile, document, error));
    WriteFile(folder.path / "GView.tutorial.bak", "older");
    CHECK(RestoreBuiltin(userFile, error));
    CHECK(LoadActive(userFile, error) == GetBuiltin());
    CHECK(ReadFile(folder.path / "GView.tutorial.bak") == document.ToText());
    CHECK_FALSE(RestoreBuiltin(userFile, error));
}

TEST_CASE("Tutorial: no editor under a course policy", "[Tutorial]")
{
    using namespace GView::Security;
    REQUIRE_FALSE(RestrictedMode::IsActive());
    CHECK(IsEditorAllowed());

    RestrictedMode::Policy policy;
    policy.id                      = "pol_tutorial";
    policy.bestEffortScreenProtect = false;
    RestrictedMode::Internal::ActivationReport report;
    REQUIRE(RestrictedMode::Internal::Activate(policy, report).ok); // nothing disabled: the editor is refused all the same
    CHECK_FALSE(IsEditorAllowed());
    RestrictedMode::Internal::Deactivate();
    CHECK(IsEditorAllowed());
}

namespace
{
// runs a script on the in-memory terminal; `show` opens the modal window the script drives
class ScriptRunner : public AppCUI::Controls::Handlers::OnStartInterface
{
    std::function<void()> show;

  public:
    ScriptRunner(std::string_view script, std::function<void()> showWindow) : show(std::move(showWindow))
    {
        REQUIRE(AppCUI::Application::InitForTests(
              80, 25, AppCUI::Application::InitializationFlags::CommandBar | AppCUI::Application::InitializationFlags::DisableAutoCloseDesktop));
        AppCUI::Application::GetDesktop()->Handlers()->OnStart = this;
        REQUIRE(AppCUI::Application::RunTestScript(script));
    }
    void OnStart(Reference<AppCUI::Controls::Control>) override
    {
        show();
    }
};
struct EditorResult {
    Document document;
    uint32 step{ 0 };
    bool modified{ false };
    bool closed{ false }; // by the script, not by its end
};
EditorResult RunEditor(const std::string& script, const fs::path& userFile = {})
{
    EditorResult result;
    ScriptRunner runner(script, [&]() {
        EditorWindow window(userFile);
        const auto answer = window.Show();
        result            = { window.GetDocument(), window.GetCurrentStep(), window.IsModified(), answer == AppCUI::Dialogs::Result::Cancel };
    });
    return result;
}
std::u16string RowText(const Step& step, uint32 y, uint32 count)
{
    std::u16string text;
    for (uint32 x = 0; x < count; x++)
        text += step.GetCell(x, y).code;
    return text;
}
} // namespace

TEST_CASE("Tutorial: the player goes through the steps", "[Tutorial]")
{
    uint32 step     = 0;
    const auto play = [&step](std::string_view script) {
        ScriptRunner runner(script, [&step]() {
            PlayerWindow window(GetBuiltin());
            window.Show();
            step = window.GetCurrentStep();
        });
        return step;
    };
    CHECK(play("") == 0);
    CHECK(play("Mouse.Click(38,6,left)") == 1);
    CHECK(play("Mouse.Click(38,6,left) Mouse.Click(38,6,left) Mouse.Click(18,6,left)") == 1);
    std::string all;
    for (uint32 i = 0; i < 10; i++)
        all += "Mouse.Click(38,6,left)\n";
    CHECK(play(all) == 7); // stays on the last one
}

TEST_CASE("Tutorial: typing and drawing in the editor", "[Tutorial]")
{
    SECTION("typing")
    {
        const auto result = RunEditor("Key.Type(abc) Key.Press(Enter) Key.Type(de) Key.Press(Backspace) Key.Press(Right) Key.Type(f)");
        const auto& step  = *result.document.GetStep(0);
        CHECK(RowText(step, 0, 4) == u"abc ");
        CHECK(RowText(step, 1, 4) == u"d f ");
        CHECK(result.modified);
    }
    SECTION("the selection: box, clear")
    {
        const auto result = RunEditor("Key.PressMultipleTimes(Shift+Right,3) Key.PressMultipleTimes(Shift+Down,2) Key.Press(F7)");
        const auto& step  = *result.document.GetStep(0);
        CHECK(RowText(step, 0, 5) == u"\u250C\u2500\u2500\u2510 ");
        CHECK(RowText(step, 2, 5) == u"\u2514\u2500\u2500\u2518 ");

        const auto cleared = RunEditor("Key.Type(abcd) Key.Press(Home) Key.Press(Shift+Right) Key.Press(Delete)");
        CHECK(RowText(*cleared.document.GetStep(0), 0, 5) == u"  cd ");
    }
    SECTION("a selection with the mouse")
    {
        const auto result = RunEditor("Mouse.Drag(5,8,7,9) Key.Press(F8)");
        const auto& step  = *result.document.GetStep(0);
        CHECK(RowText(step, 0, 4) == u"\u2554\u2550\u2557 ");
        CHECK(RowText(step, 1, 4) == u"\u255A\u2550\u255D ");
    }
    SECTION("fill with a character of the table")
    {
        const auto result = RunEditor("Key.Press(Shift+Right) Key.Press(F6) Key.Press(Right) Key.Press(Enter)");
        CHECK(RowText(*result.document.GetStep(0), 0, 3) == u"\u2501\u2501 ");
        CHECK_FALSE(RunEditor("Key.Press(F6) Key.Press(Escape)").modified);
    }
    SECTION("the cursor stays on the canvas")
    {
        const auto result = RunEditor("Key.Press(Left) Key.Press(Up) Key.Type(a) Key.Press(End) Key.PressMultipleTimes(Down,20) Key.Type(bc)");
        const auto& step  = *result.document.GetStep(0);
        CHECK(step.GetCell(0, 0).code == u'a');
        CHECK(step.GetCell(CANVAS_WIDTH - 1, CANVAS_HEIGHT - 1).code == u'c');
    }
}

TEST_CASE("Tutorial: the steps in the editor", "[Tutorial]")
{
    // Step > Add, type on the new step, back to the first one
    const auto result = RunEditor("Key.Press(Alt+S) Key.Press(A) Key.Type(x) Key.Press(PageUp) Key.Type(y)");
    REQUIRE(result.document.GetStepsCount() == 2);
    CHECK(RowText(*result.document.GetStep(1), 0, 3) == u"x  ");
    CHECK(RowText(*result.document.GetStep(0), 0, 3) == u" y "); // the cursor stays where it was
    CHECK(result.step == 0);

    // Step > Duplicate, Move up, then Delete with Ok
    const auto deleted =
          RunEditor("Key.Type(x) Key.Press(Alt+S) Key.Press(U) Key.Type(y) Key.Press(Alt+S) Key.Press(P) Key.Press(Alt+S) Key.Press(D) Key.Press(Enter)");
    REQUIRE(deleted.document.GetStepsCount() == 1);
    CHECK(RowText(*deleted.document.GetStep(0), 0, 3) == u"x  ");
}

TEST_CASE("Tutorial: the texts and the colors in the editor", "[Tutorial]")
{
    // the title field, then the hint field
    const auto texts = RunEditor("Mouse.Click(50,3,left) Key.Type(Hi) Key.Press(Tab) Key.Type(there)");
    CHECK(texts.document.GetStep(0)->GetTitle() == u"Hi");
    CHECK(texts.document.GetStep(0)->GetHint() == u"there");

    // dark red from the list of the text color, a click on the canvas, a character
    const auto colors = RunEditor("Mouse.Click(50,5,left) Mouse.Click(47,8,left) Mouse.Click(15,13,left) Key.Type(z)");
    CHECK(colors.document.GetStep(0)->GetCell(10, 5) == Cell{ u'z', Color::DarkRed, Color::DarkBlue });

    // the same color for a character that is already there, F5
    const auto recolored = RunEditor("Key.Type(z) Mouse.Click(50,5,left) Mouse.Click(47,8,left) Mouse.Click(5,8,left) Key.Press(F5)");
    CHECK(recolored.document.GetStep(0)->GetCell(0, 0) == Cell{ u'z', Color::DarkRed, Color::DarkBlue });
}

TEST_CASE("Tutorial: saving a file from the editor", "[Tutorial]")
{
#ifdef TUTORIAL_TESTS_WITH_SANITIZERS
    // the list of file types of the dialog: the move constructor of AppCUI::ComboBoxItem reads a flag that is not initialised
    SKIP("the file dialog of AppCUI is reported by UBSan");
#else
    ScratchFolder folder;
    const auto previousFolder = fs::current_path();
    fs::current_path(folder.path);
    // F2 asks for a name the first time only
    const auto result = RunEditor("Key.Type(a) Key.Press(F2) Key.Press(Enter) Key.Type(b) Key.Press(F2)");
    fs::current_path(previousFolder);

    CHECK_FALSE(result.modified);
    CHECK(RowText(*result.document.GetStep(0), 0, 3) == u"ab ");
    CHECK(ReadFile(folder.path / "my.tutorial") == result.document.ToText());
#endif
}

TEST_CASE("Tutorial: closing and saving in the editor", "[Tutorial]")
{
    CHECK(RunEditor("Key.Press(Escape)").closed);
    // a change: the question comes first, and Escape there keeps the editor open
    CHECK_FALSE(RunEditor("Key.Type(a) Key.Press(Escape) Key.Press(Escape)").closed);
    CHECK(RunEditor("Key.Type(a) Key.Press(Escape) Key.Press(Alt+N)").closed);

    ScratchFolder folder;
    const auto userFile = folder.path / "GView.tutorial";
    // File > Use as the GView tutorial, Ok
    const auto used = RunEditor("Key.Type(a) Key.Press(Alt+F) Key.Press(U) Key.Press(Enter)", userFile);
    std::string error;
    REQUIRE(fs::exists(userFile));
    CHECK(LoadActive(userFile, error) == used.document);
    CHECK(used.modified); // its own file is another one
    // File > Restore the built-in tutorial, Ok
    RunEditor("Key.Press(Alt+F) Key.Press(R) Key.Press(Enter)", userFile);
    CHECK_FALSE(fs::exists(userFile));
    CHECK(fs::exists(folder.path / "GView.tutorial.bak"));
}
