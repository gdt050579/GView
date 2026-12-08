#pragma once

// Small text formatting helpers shared by the Learning and Evaluation Mode windows (LearningModeWindow.cpp,
// LearningCourseDialogs.cpp, the REQ: banner of the disassembly view). Pure, header only.

#include "Internal.hpp"

#include <cstdio>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

namespace GView::Security::Learning
{
// number of terminal cells of a UTF-8 string (one per code point; good enough for names and descriptions)
inline size_t Utf8Cells(std::string_view s)
{
    size_t n = 0;
    for (unsigned char c : s)
        if ((c & 0xC0) != 0x80)
            n++;
    return n;
}

// at most maxCells code points of s, never cutting a UTF-8 sequence
inline std::string_view Utf8Head(std::string_view s, size_t maxCells)
{
    size_t cells = 0;
    for (size_t i = 0; i < s.size(); i++)
    {
        if ((static_cast<unsigned char>(s[i]) & 0xC0) != 0x80)
        {
            if (cells == maxCells)
                return s.substr(0, i);
            cells++;
        }
    }
    return s;
}

// A line that had to be wrapped goes on in the next line of the text when the break between them was made by hand in the
// middle of a sentence (a description split for a window of another width): `line` does not end a sentence, `next` is not
// empty, indented or a list item. Otherwise the end of `line` would stay alone on a row
inline bool WrapContinues(std::string_view line, std::string_view next)
{
    const size_t last = line.find_last_not_of(' ');
    if (last == std::string_view::npos || next.empty())
        return false;
    const char end = line[last];
    if (end == '.' || end == '?' || end == '!' || end == ':' || end == ';')
        return false;
    const char first = next.front();
    if (first == ' ' || first == '-' || first == '*' || first == '+' || first == '>' || first == '#' || next.starts_with("\xE2\x80\xA2"))
        return false;
    size_t digits = 0;
    while (digits < next.size() && next[digits] >= '0' && next[digits] <= '9')
        digits++;
    return !(digits > 0 && digits < next.size() && (next[digits] == '.' || next[digits] == ')')); // "1." / "2)"
}

// Word wrap of a (multi-line) UTF-8 text to `width` cells (code points, as Utf8Cells). The '\n' breaks and the empty lines
// stay ("\r\n" is a break too, a tab is a space), a line that fits is kept as it is (its spaces too), a longer one is broken
// between words (the spaces at a break are dropped) and a word longer than the width is split, never inside a UTF-8 sequence.
// WrapStyle::Prose (a description, not a list of fields): the end of a wrapped line is joined with the next line of the text
// when WrapContinues says the sentence goes on there.
// width 0: only the '\n' breaks. An empty text gives no line.
enum class WrapStyle
{
    Lines, // every line of the text is wrapped on its own
    Prose
};
inline std::vector<std::string> WrapUtf8(std::string_view text, AppCUI::uint32 width, WrapStyle style = WrapStyle::Lines)
{
    std::vector<std::string> lines;
    if (text.empty())
        return lines;
    std::string clean;
    clean.reserve(text.size());
    for (size_t i = 0; i < text.size(); i++)
    {
        const char c = text[i];
        if (c == '\r')
        {
            if (i + 1 < text.size() && text[i + 1] == '\n')
                continue;
            clean.push_back('\n'); // a lone '\r' (old Mac text) is a break too
        }
        else
            clean.push_back(c == '\t' ? ' ' : c);
    }

    std::string_view rest = clean;
    std::string carry; // the end of a wrapped line that goes on in the next line of the text
    while (true)
    {
        const size_t eol      = rest.find('\n');
        std::string_view para = rest.substr(0, eol);
        std::string joined;
        if (!carry.empty())
        {
            joined = std::move(carry);
            carry.clear();
            joined.push_back(' ');
            joined.append(para);
            para = joined;
        }
        if (width == 0 || Utf8Cells(para) <= width)
            lines.emplace_back(para);
        else
        {
            const size_t linesBefore = lines.size();
            std::string line;
            size_t lineCells = 0;
            size_t pos       = 0;
            while (pos < para.size())
            {
                // the spaces before the word, then the word
                const size_t wordStart = para.find_first_not_of(' ', pos);
                if (wordStart == std::string_view::npos)
                    break; // the spaces at the end of the paragraph
                size_t wordEnd = para.find(' ', wordStart);
                if (wordEnd == std::string_view::npos)
                    wordEnd = para.size();
                const std::string_view spaces = para.substr(pos, wordStart - pos);
                std::string_view word         = para.substr(wordStart, wordEnd - wordStart);
                // the indentation of the paragraph is kept, and the spaces between two words of the same line
                const bool keepSpaces = !line.empty() || pos == 0;
                pos                   = wordEnd;

                const size_t spaceCells = keepSpaces ? spaces.size() : 0;
                const size_t wordCells  = Utf8Cells(word);
                if (lineCells + spaceCells + wordCells <= width)
                {
                    if (keepSpaces)
                        line.append(spaces);
                    line.append(word);
                    lineCells += spaceCells + wordCells;
                    continue;
                }
                if (!line.empty())
                {
                    lines.push_back(std::move(line));
                    line.clear();
                    lineCells = 0;
                }
                // a word longer than the width: whole lines of it, the end goes on with the next words
                while (Utf8Cells(word) > width)
                {
                    const auto head = Utf8Head(word, width);
                    lines.emplace_back(head);
                    word.remove_prefix(head.size());
                }
                line      = std::string(word);
                lineCells = Utf8Cells(word);
            }
            if (!line.empty())
            {
                std::string_view next;
                if (style == WrapStyle::Prose && eol != std::string_view::npos)
                {
                    next = rest.substr(eol + 1);
                    next = next.substr(0, next.find('\n'));
                }
                if (WrapContinues(para, next))
                    carry = std::move(line);
                else
                    lines.push_back(std::move(line));
            }
            else if (lines.size() == linesBefore)
                lines.emplace_back(); // a line of spaces only: an empty line
        }
        if (eol == std::string_view::npos)
            break;
        rest.remove_prefix(eol + 1);
    }
    return lines;
}

// the lines of a text joined with '\n' (what a TextArea shows)
inline std::string JoinLines(const std::vector<std::string>& lines)
{
    std::string text;
    for (size_t i = 0; i < lines.size(); i++)
    {
        if (i > 0)
            text.push_back('\n');
        text.append(lines[i]);
    }
    return text;
}

// a text on one line: the line breaks, tabs and runs of spaces become one space, none at the ends
inline std::string FlattenToLine(std::string_view text)
{
    std::string line;
    line.reserve(text.size());
    bool pendingSpace = false;
    for (const char c : text)
    {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f')
        {
            pendingSpace = !line.empty();
            continue;
        }
        if (pendingSpace)
            line.push_back(' ');
        pendingSpace = false;
        line.push_back(c);
    }
    return line;
}

// the REQ: banner of a task window (row 0 of the disassembly view): the prefix, then the requirement on one line
constexpr std::string_view REQUIREMENT_BANNER_PREFIX = " REQ: ";

// what follows the prefix in a banner `width` cells wide: `line` (FlattenToLine), cut with "..." when it does not fit
inline std::string RequirementBannerText(std::string_view line, AppCUI::uint32 width)
{
    constexpr std::string_view MORE = "...";
    const size_t prefixCells        = REQUIREMENT_BANNER_PREFIX.size();
    if (width <= prefixCells)
        return {};
    const size_t room = width - prefixCells;
    if (Utf8Cells(line) <= room)
        return std::string(line);
    if (room <= MORE.size())
        return std::string(MORE.substr(0, room));
    std::string text(Utf8Head(line, room - MORE.size()));
    while (!text.empty() && text.back() == ' ')
        text.pop_back(); // "word..." rather than "word ..."
    text.append(MORE);
    return text;
}

// "512 B", "12.3 KiB", "1.5 MiB"
inline std::string FormatSize(AppCUI::uint64 size)
{
    char buf[32];
    if (size >= 1024 * 1024)
        snprintf(buf, sizeof(buf), "%.1f MiB", static_cast<double>(size) / (1024.0 * 1024.0));
    else if (size >= 1024)
        snprintf(buf, sizeof(buf), "%.1f KiB", static_cast<double>(size) / 1024.0);
    else
        snprintf(buf, sizeof(buf), "%llu B", (unsigned long long) size);
    return buf;
}

// a UNIX time in the local time zone: "2026-11-08 14:05" (empty for 0)
inline std::string FormatLocalTime(AppCUI::uint64 unixSeconds)
{
    if (unixSeconds == 0)
        return {};
    const std::time_t t = static_cast<std::time_t>(unixSeconds);
    std::tm local{};
#if defined(_WIN32)
    if (localtime_s(&local, &t) != 0)
        return {};
#else
    if (localtime_r(&t, &local) == nullptr)
        return {};
#endif
    char buf[32];
    if (std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M", &local) == 0)
        return {};
    return buf;
}

// a UNIX time in the local time zone, the date only: "2026-11-08" (empty for 0)
inline std::string FormatLocalDate(AppCUI::uint64 unixSeconds)
{
    const std::string full = FormatLocalTime(unixSeconds);
    return full.size() >= 10 ? full.substr(0, 10) : full;
}
} // namespace GView::Security::Learning
