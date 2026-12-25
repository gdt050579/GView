#include "Internal.hpp"
#include "Tutorial.hpp"
#include "BuiltinTutorial.hpp" // generated from default.tutorial

#include <algorithm>
#include <cstdio>
#include <system_error>

namespace GView::App::Tutorial
{
namespace
{
    struct CharacterRange {
        char16 first, last;
    };
    // sorted; no control, combining, bidirectional or double width character
    constexpr CharacterRange ALLOWED_CHARACTERS[] = {
        { 0x0020, 0x007E }, { 0x00A1, 0x00AC }, { 0x00AE, 0x024F }, { 0x2010, 0x2027 }, { 0x205E, 0x205E }, { 0x20AC, 0x20AC }, { 0x2190, 0x21FF },
        { 0x2200, 0x22FF }, { 0x2302, 0x2302 }, { 0x2310, 0x2310 }, { 0x2320, 0x2321 }, { 0x2500, 0x25FC }, { 0x25FF, 0x25FF }, { 0x263A, 0x263C },
        { 0x2640, 0x2640 }, { 0x2642, 0x2642 }, { 0x2660, 0x2660 }, { 0x2663, 0x2663 }, { 0x2665, 0x2666 }, { 0x266A, 0x266B },
    };

    // the color of a cell: the position in this list, which is the order of the AppCUI colors
    constexpr std::string_view COLOR_CODES = "0123456789abcdef";

    constexpr std::string_view SIGNATURE = "GView-tutorial ";

    bool IsCellColor(Color color)
    {
        return static_cast<size_t>(color) < COLOR_CODES.size();
    }
    bool IsInkColor(Color color)
    {
        return IsCellColor(color) || color == Color::Transparent;
    }
    void ApplyInk(Cell& cell, Ink ink)
    {
        if (ink.foreground != Color::Transparent)
            cell.foreground = ink.foreground;
        if (ink.background != Color::Transparent)
            cell.background = ink.background;
    }

    void AppendUtf8(std::string& output, char16 code)
    {
        const auto value = static_cast<uint32>(code);
        if (value < 0x80) {
            output += static_cast<char>(value);
        } else if (value < 0x800) {
            output += static_cast<char>(0xC0 | (value >> 6));
            output += static_cast<char>(0x80 | (value & 0x3F));
        } else {
            output += static_cast<char>(0xE0 | (value >> 12));
            output += static_cast<char>(0x80 | ((value >> 6) & 0x3F));
            output += static_cast<char>(0x80 | (value & 0x3F));
        }
    }
    void AppendUtf8(std::string& output, std::u16string_view text)
    {
        for (const auto code : text)
            AppendUtf8(output, code);
    }

    // the lines of the text (LF or CRLF), without a copy
    class LineReader
    {
        std::string_view text;
        size_t position{ 0 };
        uint32 number{ 0 };

      public:
        explicit LineReader(std::string_view content) : text(content)
        {
        }
        // the number of the last line; at the end of the text, of the one that is missing
        uint32 GetNumber() const
        {
            return number;
        }
        bool Next(std::string_view& line)
        {
            number++;
            if (position >= text.size())
                return false;
            const auto end = std::min(text.find('\n', position), text.size());
            line           = text.substr(position, end - position);
            position       = end < text.size() ? end + 1 : end;
            if (line.ends_with('\r'))
                line.remove_suffix(1);
            return true;
        }
    };

    class Parser
    {
        LineReader reader;
        std::string& error;

        bool Fail(std::string_view message)
        {
            error = "Line " + std::to_string(reader.GetNumber()) + ": ";
            error += message;
            return false;
        }
        bool NextLine(std::string_view& line, std::string_view expected)
        {
            if (reader.Next(line))
                return true;
            return Fail("the file ends where " + std::string(expected) + " is expected");
        }
        bool ExpectLine(std::string_view expected)
        {
            std::string_view line;
            if (!NextLine(line, "'" + std::string(expected) + "'"))
                return false;
            return line == expected || Fail("'" + std::string(expected) + "' is expected");
        }
        // UTF-8 -> at most `limit` characters
        bool Decode(std::string_view line, size_t limit, std::u16string& output)
        {
            output.clear();
            for (size_t i = 0; i < line.size();) {
                const auto first = static_cast<uint8>(line[i]);
                uint32 size      = 1;
                uint32 value     = first;
                if (first >= 0x80) {
                    if (first >= 0xC2 && first <= 0xDF) {
                        size  = 2;
                        value = first & 0x1Fu;
                    } else if ((first & 0xF0) == 0xE0) {
                        size  = 3;
                        value = first & 0x0Fu;
                    } else if (first >= 0xF0 && first <= 0xF4) {
                        return Fail("a character is not allowed (it is after U+FFFF)");
                    } else {
                        return Fail("the text is not valid UTF-8");
                    }
                    if (size > line.size() - i)
                        return Fail("the text is not valid UTF-8");
                    for (uint32 k = 1; k < size; k++) {
                        const auto next = static_cast<uint8>(line[i + k]);
                        if ((next & 0xC0) != 0x80)
                            return Fail("the text is not valid UTF-8");
                        value = (value << 6) | (next & 0x3Fu);
                    }
                    if ((size == 3 && value < 0x800) || (value >= 0xD800 && value <= 0xDFFF))
                        return Fail("the text is not valid UTF-8");
                }
                if (!IsAllowedCharacter(static_cast<char16>(value))) {
                    char message[64];
                    snprintf(message, sizeof(message), "the character U+%04X is not allowed", value);
                    return Fail(message);
                }
                if (output.size() >= limit)
                    return Fail("the line has too many characters");
                output += static_cast<char16>(value);
                i += size;
            }
            return true;
        }
        bool ParseText(std::string_view keyword, std::u16string& output)
        {
            std::string_view line;
            if (!NextLine(line, "'" + std::string(keyword) + "'"))
                return false;
            output.clear();
            if (line == keyword)
                return true;
            if (!line.starts_with(keyword) || line[keyword.size()] != ' ')
                return Fail("'" + std::string(keyword) + "' is expected");
            if (!Decode(line.substr(keyword.size() + 1), MAX_TEXT_LENGTH, output))
                return false;
            if (output != SanitizeText(output) || output.empty())
                return Fail("the text can not start or end with a space");
            return true;
        }
        // |<CANVAS_WIDTH characters>| : the bars keep the spaces of the margins visible (and safe from the editors that trim lines)
        bool ParseRow(std::u16string& output)
        {
            std::string_view line;
            if (!NextLine(line, "a row"))
                return false;
            if (!Decode(line, CANVAS_WIDTH + 2, output))
                return false;
            if (output.size() != CANVAS_WIDTH + 2 || output.front() != u'|' || output.back() != u'|')
                return Fail("a row must have " + std::to_string(CANVAS_WIDTH) + " characters between two '|'");
            output.pop_back();
            output.erase(0, 1);
            return true;
        }
        bool ParseColors(std::string_view keyword, std::vector<Color>& colors)
        {
            if (!ExpectLine(keyword))
                return false;
            colors.clear();
            std::u16string row;
            for (uint32 y = 0; y < CANVAS_HEIGHT; y++) {
                if (!ParseRow(row))
                    return false;
                for (const auto code : row) {
                    const auto index = code < 0x80 ? COLOR_CODES.find(static_cast<char>(code)) : std::string_view::npos;
                    if (index == std::string_view::npos)
                        return Fail("a color must be one of 0-9 and a-f");
                    colors.push_back(static_cast<Color>(index));
                }
            }
            return true;
        }
        bool ParseStep(Step& step)
        {
            std::u16string text;
            if (!ParseText("title", text))
                return false;
            if (!step.SetTitle(text))
                return Fail("the title is not valid");
            if (!ParseText("hint", text))
                return false;
            if (!step.SetHint(text))
                return Fail("the hint is not valid");

            if (!ExpectLine("text"))
                return false;
            std::u16string characters;
            for (uint32 y = 0; y < CANVAS_HEIGHT; y++) {
                if (!ParseRow(text))
                    return false;
                characters += text;
            }
            std::vector<Color> foreground, background;
            if (!ParseColors("foreground", foreground) || !ParseColors("background", background))
                return false;
            for (uint32 i = 0; i < CANVAS_WIDTH * CANVAS_HEIGHT; i++)
                if (!step.Write(i % CANVAS_WIDTH, i / CANVAS_WIDTH, characters[i], { foreground[i], background[i] }))
                    return Fail("the step is not valid");
            return true;
        }

      public:
        Parser(std::string_view text, std::string& errorMessage) : reader(text), error(errorMessage)
        {
        }
        bool Run(std::vector<Step>& steps)
        {
            std::string_view line;
            if (!NextLine(line, "the version of the format"))
                return false;
            if (!line.starts_with(SIGNATURE))
                return Fail("this is not a GView tutorial");
            if (line.substr(SIGNATURE.size()) != std::to_string(FORMAT_VERSION))
                return Fail("this version of the format is not supported (only " + std::to_string(FORMAT_VERSION) + " is)");
            if (!ExpectLine("size " + std::to_string(CANVAS_WIDTH) + " " + std::to_string(CANVAS_HEIGHT)))
                return false;
            while (true) {
                if (!NextLine(line, "'step' or 'end'"))
                    return false;
                if (line.empty())
                    continue;
                if (line == "end")
                    break;
                if (line != "step")
                    return Fail("'step' or 'end' is expected");
                if (steps.size() >= MAX_STEPS)
                    return Fail("a tutorial has at most " + std::to_string(MAX_STEPS) + " steps");
                if (!ParseStep(steps.emplace_back()))
                    return false;
            }
            if (steps.empty())
                return Fail("a tutorial has at least one step");
            while (reader.Next(line))
                if (!line.empty())
                    return Fail("nothing is expected after 'end'");
            return true;
        }
    };
} // namespace

bool IsAllowedCharacter(char16 code)
{
    return std::any_of(std::begin(ALLOWED_CHARACTERS), std::end(ALLOWED_CHARACTERS), [code](const CharacterRange& range) {
        return code >= range.first && code <= range.last;
    });
}
std::u16string SanitizeText(std::u16string_view text)
{
    const auto trim = [&text]() {
        while (text.starts_with(u' '))
            text.remove_prefix(1);
        while (text.ends_with(u' '))
            text.remove_suffix(1);
    };
    trim();
    text = text.substr(0, MAX_TEXT_LENGTH);
    trim();
    std::u16string result(text);
    std::replace_if(result.begin(), result.end(), [](char16 code) { return !IsAllowedCharacter(code); }, u'?');
    return result;
}

//===============================[AREA]========================================
Area Area::FromCorners(uint32 x1, uint32 y1, uint32 x2, uint32 y2)
{
    return { std::min(x1, x2), std::min(y1, y2), std::max(x1, x2), std::max(y1, y2) };
}
Area Area::Everything()
{
    return { 0, 0, CANVAS_WIDTH - 1, CANVAS_HEIGHT - 1 };
}
bool Area::IsValid() const
{
    return left <= right && top <= bottom && right < CANVAS_WIDTH && bottom < CANVAS_HEIGHT;
}

//===============================[STEP]========================================
bool Step::SetTitle(std::u16string_view text)
{
    if (SanitizeText(text) != text)
        return false;
    title = text;
    return true;
}
bool Step::SetHint(std::u16string_view text)
{
    if (SanitizeText(text) != text)
        return false;
    hint = text;
    return true;
}
Cell Step::GetCell(uint32 x, uint32 y) const
{
    return x < CANVAS_WIDTH && y < CANVAS_HEIGHT ? cells[y * CANVAS_WIDTH + x] : Cell{};
}
bool Step::Write(uint32 x, uint32 y, char16 code, Ink ink)
{
    return Fill({ x, y, x, y }, code, ink);
}
bool Step::Fill(Area area, char16 code, Ink ink)
{
    if (!IsAllowedCharacter(code) || !Recolor(area, ink))
        return false;
    for (uint32 y = area.top; y <= area.bottom; y++)
        for (uint32 x = area.left; x <= area.right; x++)
            cells[y * CANVAS_WIDTH + x].code = code;
    return true;
}
bool Step::Recolor(Area area, Ink ink)
{
    if (!area.IsValid() || !IsInkColor(ink.foreground) || !IsInkColor(ink.background))
        return false;
    for (uint32 y = area.top; y <= area.bottom; y++)
        for (uint32 x = area.left; x <= area.right; x++)
            ApplyInk(cells[y * CANVAS_WIDTH + x], ink);
    return true;
}
bool Step::DrawBox(Area area, BoxLine line, Ink ink)
{
    if (!area.IsValid() || area.left == area.right || area.top == area.bottom)
        return false;
    const bool isDouble   = line == BoxLine::Double;
    const char16 horizont = isDouble ? u'\u2550' : u'\u2500';
    const char16 vertical = isDouble ? u'\u2551' : u'\u2502';
    return Fill({ area.left, area.top, area.right, area.top }, horizont, ink) && Fill({ area.left, area.bottom, area.right, area.bottom }, horizont, ink) &&
           Fill({ area.left, area.top, area.left, area.bottom }, vertical, ink) && Fill({ area.right, area.top, area.right, area.bottom }, vertical, ink) &&
           Write(area.left, area.top, isDouble ? u'\u2554' : u'\u250C', ink) && Write(area.right, area.top, isDouble ? u'\u2557' : u'\u2510', ink) &&
           Write(area.left, area.bottom, isDouble ? u'\u255A' : u'\u2514', ink) && Write(area.right, area.bottom, isDouble ? u'\u255D' : u'\u2518', ink);
}

//===============================[DOCUMENT]====================================
Document::Document() : steps(1)
{
}
const Step* Document::GetStep(uint32 index) const
{
    return index < steps.size() ? &steps[index] : nullptr;
}
Step* Document::GetStep(uint32 index)
{
    return index < steps.size() ? &steps[index] : nullptr;
}
bool Document::AddStep(uint32 after)
{
    if (after >= steps.size() || steps.size() >= MAX_STEPS)
        return false;
    steps.insert(steps.begin() + after + 1, Step{});
    return true;
}
bool Document::DuplicateStep(uint32 index)
{
    if (index >= steps.size() || steps.size() >= MAX_STEPS)
        return false;
    const Step copy = steps[index];
    steps.insert(steps.begin() + index + 1, copy);
    return true;
}
bool Document::DeleteStep(uint32 index)
{
    if (index >= steps.size() || steps.size() == 1)
        return false;
    steps.erase(steps.begin() + index);
    return true;
}
bool Document::MoveStepUp(uint32 index)
{
    if (index == 0 || index >= steps.size())
        return false;
    std::swap(steps[index - 1], steps[index]);
    return true;
}
bool Document::MoveStepDown(uint32 index)
{
    return index < steps.size() && MoveStepUp(index + 1);
}
bool Document::Parse(std::string_view text, Document& output, std::string& error)
{
    error.clear();
    if (text.size() > MAX_FILE_SIZE) {
        error = "The file is too large for a tutorial";
        return false;
    }
    std::vector<Step> steps;
    if (!Parser(text, error).Run(steps))
        return false;
    output.steps = std::move(steps);
    return true;
}
std::string Document::ToText() const
{
    std::string text(SIGNATURE);
    text += std::to_string(FORMAT_VERSION) + "\nsize " + std::to_string(CANVAS_WIDTH) + " " + std::to_string(CANVAS_HEIGHT) + "\n";
    for (const auto& step : steps) {
        const auto addText = [&text](std::string_view keyword, const std::u16string& value) {
            text += keyword;
            if (!value.empty()) {
                text += ' ';
                AppendUtf8(text, value);
            }
            text += '\n';
        };
        const auto addRows = [&text, &step](std::string_view keyword, auto toCharacter) {
            text += keyword;
            text += '\n';
            for (uint32 y = 0; y < CANVAS_HEIGHT; y++) {
                text += '|';
                for (uint32 x = 0; x < CANVAS_WIDTH; x++)
                    AppendUtf8(text, toCharacter(step.GetCell(x, y)));
                text += "|\n";
            }
        };
        const auto colorCode = [](Color color) { return static_cast<char16>(COLOR_CODES[static_cast<size_t>(color) % COLOR_CODES.size()]); };
        text += "\nstep\n";
        addText("title", step.GetTitle());
        addText("hint", step.GetHint());
        addRows("text", [](const Cell& cell) { return cell.code; });
        addRows("foreground", [&](const Cell& cell) { return colorCode(cell.foreground); });
        addRows("background", [&](const Cell& cell) { return colorCode(cell.background); });
    }
    text += "\nend\n";
    return text;
}

//===============================[FILES]=======================================
bool LoadFromFile(const std::filesystem::path& path, Document& output, std::string& error)
{
    std::error_code ec;
    AppCUI::OS::File file;
    if (!std::filesystem::is_regular_file(path, ec) || !file.OpenRead(path)) {
        error = "The file can not be opened";
        return false;
    }
    const auto size = file.GetSize();
    if (size > MAX_FILE_SIZE) {
        error = "The file is too large for a tutorial";
        return false;
    }
    std::string text(static_cast<size_t>(size), '\0');
    if (size > 0 && !file.Read(text.data(), static_cast<uint32>(size))) {
        error = "The file can not be read";
        return false;
    }
    return Document::Parse(text, output, error);
}
bool SaveToFile(const std::filesystem::path& path, const Document& document, std::string& error)
{
    const auto text = document.ToText();
    AppCUI::OS::File file;
    if (!file.Create(path, true)) {
        error = "The file can not be created";
        return false;
    }
    const bool written = file.Write(text.data(), static_cast<uint32>(text.size()));
    file.Close();
    if (!written)
        error = "The file can not be written";
    return written;
}

std::string_view GetBuiltinText()
{
    return { reinterpret_cast<const char*>(BUILTIN_TEXT), sizeof(BUILTIN_TEXT) };
}
const Document& GetBuiltin()
{
    static const Document builtin = []() {
        Document document;
        std::string error; // checked by the tests: always valid
        (void) Document::Parse(GetBuiltinText(), document, error);
        return document;
    }();
    return builtin;
}

std::filesystem::path GetUserTutorialPath()
{
#ifdef BUILD_FOR_WASM
    return GView::App::Browser::HomeFolder() / "GView.tutorial";
#else
    auto path = AppCUI::Application::GetAppSettingsFile();
    if (!path.empty())
        path.replace_extension(FILE_EXTENSION);
    return path;
#endif
}
Document LoadActive(const std::filesystem::path& userFile, std::string& error)
{
    error.clear();
    std::error_code ec;
    if (!userFile.empty() && std::filesystem::exists(userFile, ec)) {
        Document document;
        if (LoadFromFile(userFile, document, error))
            return document;
    }
    return GetBuiltin();
}
bool RestoreBuiltin(const std::filesystem::path& userFile, std::string& error)
{
    auto backup = userFile;
    backup += ".bak";
    std::error_code ec;
    std::filesystem::rename(userFile, backup, ec);
    if (ec)
        error = "The file can not be renamed";
    return !ec;
}

bool IsEditorAllowed()
{
    using GView::Security::RestrictedMode::Feature;
    return !GView::Security::Learning::Hooks::IsSessionActive() && !GView::Security::RestrictedMode::IsActive() &&
           !GView::App::IsFeatureRestricted(Feature::Export) && !GView::App::IsFeatureRestricted(Feature::SaveAs);
}
} // namespace GView::App::Tutorial
