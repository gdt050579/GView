#pragma once

#include "class_parser.hpp"

namespace GView::View::DissasmViewer::JClass
{
enum class TextRole : uint8 { Normal, Title, Address, Mnemonic, Compare, Branch, Call, Number, Name, Comment, Error };

// The lines of a class: one text and one list of colored spans shared by all of them, drawing a line allocates nothing. The lines are
// printable ASCII (the other characters of the names and strings are escaped)
class Listing
{
  public:
    // a class file of 16 MB can hold millions of instructions
    static constexpr uint32 MAX_LINES       = 500000;
    static constexpr uint32 MAX_TEXT_SIZE   = 64u * 1024u * 1024u;
    static constexpr uint32 MAX_LINE_LENGTH = 512; // a longer line is cut and ends with "..."

    struct Span {
        std::string_view text;
        TextRole role;
    };

    uint32 GetLinesCount() const
    {
        return static_cast<uint32>(lines.size());
    }
    std::string_view GetLine(uint32 line) const;
    uint32 GetSpansCount(uint32 line) const;
    Span GetSpan(uint32 line, uint32 index) const;
    // the last line of the listing that starts at an offset of the class or before it
    uint32 FindLine(uint32 offset) const;
    bool IsFull() const
    {
        return full;
    }

    // `offset`: the bytes the line shows, none: the ones of the line above. False: the limits are reached, the lines and texts added after
    // it are ignored
    bool AddLine(std::optional<uint32> offset = std::nullopt);
    void Add(TextRole role, std::string_view text);

  private:
    struct Line {
        uint32 textStart;
        uint32 spansStart;
        uint32 offset;
    };
    struct SpanEnd { // the spans of a line follow each other
        uint32 textEnd;
        TextRole role;
    };
    std::string text;
    std::vector<Line> lines;
    std::vector<SpanEnd> spans;
    bool full    = false;
    bool lineCut = false;
};

// the part of the class that was read, then the reason why the reading stopped (it is told at the start of the listing too).
// `availableSize`: the size of the zone (the bytes after the class are told)
void BuildListing(const ClassFile& classFile, uint64 availableSize, Listing& listing);

// the printable form of a modified UTF-8 text: the other characters as \n, \u00e9 (the UTF-16 units) or \xff (an invalid byte), at most
// MAX_NAME_LENGTH characters
constexpr size_t MAX_NAME_LENGTH = 256;
void AppendEscaped(std::string& output, std::string_view utf8, bool isString = false);
// the name of a Class / Module / Package constant; "<...>" when the index is not one of them
std::string GetClassName(const ClassFile& classFile, uint16 index);
} // namespace GView::View::DissasmViewer::JClass
