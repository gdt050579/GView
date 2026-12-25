#include "Internal.hpp"

namespace GView::Decoding::QuotedPrintable
{
// RFC 2045 section 6.7: an encoded line has at most 76 characters, the '=' of the soft line break included
constexpr size_t MAX_LINE_LENGTH = 76;

static inline bool IsBlank(uint8 character)
{
    return character == ' ' || character == '\t';
}

static size_t SkipBlanks(BufferView view, size_t offset)
{
    while (offset < view.GetLength() && IsBlank(view[offset])) {
        offset++;
    }
    return offset;
}

// size of the line break (CRLF or LF) found at offset, 0 if there is none
static size_t GetLineBreakSize(BufferView view, size_t offset)
{
    if (offset >= view.GetLength()) {
        return 0;
    }
    if (view[offset] == '\n') {
        return 1;
    }
    return view[offset] == '\r' && view.GetLength() - offset >= 2 && view[offset + 1] == '\n' ? 2 : 0;
}

static bool HexDigitToValue(uint8 digit, uint8& value)
{
    if (digit >= '0' && digit <= '9') {
        value = static_cast<uint8>(digit - '0');
    } else if (digit >= 'A' && digit <= 'F') {
        value = static_cast<uint8>(digit - 'A' + 10);
    } else if (digit >= 'a' && digit <= 'f') {
        value = static_cast<uint8>(digit - 'a' + 10);
    } else {
        return false;
    }
    return true;
}

// the input is treated as binary data: CR and LF are escaped too, so every line break of the output is a soft one and
// decoding gives back the same bytes. A blank is escaped only at the end of the data (before a soft line break it is
// followed by '=', so it does not end the line).
void Encode(BufferView view, Buffer& output)
{
    constexpr char HEX_DIGITS[]      = "0123456789ABCDEF";
    constexpr string_view SOFT_BREAK = "=\r\n";
    char line[MAX_LINE_LENGTH + 2]   = {}; // the last 2 characters are the CRLF
    size_t lineLength                = 0;

    const auto flushLine = [&]() {
        // the buffer only grows by what is requested: double it so that a large input is not copied for each line
        if (output.GetAllocatedSpace() - output.GetLength() < lineLength) {
            output.Reserve(output.GetLength() + std::max<size_t>(output.GetLength(), lineLength));
        }
        output.Add(string_view(line, lineLength));
        lineLength = 0;
    };

    output.Reserve(output.GetLength() + view.GetLength());
    for (size_t i = 0; i < view.GetLength(); i++) {
        const uint8 character = view[i];
        const bool isLast     = i + 1 == view.GetLength();
        const bool isLiteral  = (character >= 33 && character <= 126 && character != '=') || (IsBlank(character) && !isLast);
        const size_t size     = isLiteral ? 1 : 3;

        // keep one character for the '=' of the soft line break
        if (lineLength + size > MAX_LINE_LENGTH - 1) {
            memcpy(line + lineLength, SOFT_BREAK.data(), SOFT_BREAK.size());
            lineLength += SOFT_BREAK.size();
            flushLine();
        }

        if (isLiteral) {
            line[lineLength++] = static_cast<char>(character);
        } else {
            line[lineLength++] = '=';
            line[lineLength++] = HEX_DIGITS[character >> 4];
            line[lineLength++] = HEX_DIGITS[character & 0x0F];
        }
    }
    flushLine();
}

// malformed input is never rejected, what can not be decoded is copied as it is:
//  - a '=' that starts neither an escape (lower case digits are accepted) nor a soft line break is a literal '='
//  - a line ends with CRLF or LF (a CR alone is data); hard line breaks are copied unchanged
//  - blanks at the end of a line or of the data were added in transport and are removed, also between '=' and the break
bool Decode(BufferView view, Buffer& output)
{
    if (view.Empty()) {
        return true;
    }
    CHECK(view.GetData() != nullptr, false, "Expecting a valid buffer !");

    // every step writes at most as many bytes as it reads
    const size_t initialLength = output.GetLength();
    output.Resize(initialLength + view.GetLength());
    uint8* const start = output.GetData() + initialLength;
    uint8* destination = start;

    size_t i = 0;
    while (i < view.GetLength()) {
        const uint8 character = view[i];

        if (character == '=') {
            uint8 high = 0;
            uint8 low  = 0;
            if (view.GetLength() - i >= 3 && HexDigitToValue(view[i + 1], high) && HexDigitToValue(view[i + 2], low)) {
                *destination++ = static_cast<uint8>((high << 4) | low);
                i += 3;
                continue;
            }

            const size_t lineEnd   = SkipBlanks(view, i + 1);
            const size_t breakSize = GetLineBreakSize(view, lineEnd);
            if (breakSize > 0) {
                i = lineEnd + breakSize;
                continue;
            }
        } else if (IsBlank(character)) {
            const size_t blanksEnd = SkipBlanks(view, i);
            if (blanksEnd < view.GetLength() && GetLineBreakSize(view, blanksEnd) == 0) {
                memcpy(destination, view.GetData() + i, blanksEnd - i);
                destination += blanksEnd - i;
            }
            i = blanksEnd;
            continue;
        }

        *destination++ = character;
        i++;
    }

    output.Resize(initialLength + static_cast<size_t>(destination - start));
    return true;
}
} // namespace GView::Decoding::QuotedPrintable
