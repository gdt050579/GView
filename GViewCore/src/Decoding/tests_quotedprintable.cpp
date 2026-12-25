// Unit tests for GView::Decoding::QuotedPrintable (RFC 2045 section 6.7). The decoder consumes attacker-controlled bytes:
// malformed input must be copied as it is, without reading past the end of the buffer.

#include "Internal.hpp"

#include <catch.hpp>

#include <algorithm>
#include <string>
#include <vector>

using namespace GView::Decoding;

namespace
{
std::string EncodeToString(std::string_view input)
{
    Buffer output;
    QuotedPrintable::Encode(BufferView(input), output);
    return std::string(reinterpret_cast<const char*>(output.GetData()), output.GetLength());
}

std::string DecodeToString(std::string_view input)
{
    // exact size heap copy, so that a read past the end is caught by the address sanitizer
    const std::vector<char> copy(input.begin(), input.end());
    Buffer output;
    REQUIRE(QuotedPrintable::Decode(BufferView(copy.data(), copy.size()), output));
    return std::string(reinterpret_cast<const char*>(output.GetData()), output.GetLength());
}

// at most 76 characters per line, only printable characters, no blank at the end of a line, only soft line breaks
void CheckEncodedLines(std::string_view encoded)
{
    size_t start = 0;
    while (start < encoded.size()) {
        const auto lineBreak = encoded.find("\r\n", start);
        const bool isLast    = lineBreak == std::string_view::npos;
        const auto line      = encoded.substr(start, isLast ? std::string_view::npos : lineBreak - start);

        REQUIRE_FALSE(line.empty());
        REQUIRE(line.size() <= 76);
        REQUIRE(line.back() != ' ');
        REQUIRE(line.back() != '\t');
        REQUIRE((line.back() == '=') == !isLast);
        REQUIRE(std::all_of(line.begin(), line.end(), [](char character) { return (character >= 32 && character <= 126) || character == '\t'; }));

        if (isLast) {
            return;
        }
        start = lineBreak + 2;
    }
    // a soft line break is always followed by data
    REQUIRE(encoded.empty());
}

void CheckRoundTrip(std::string_view plain)
{
    const std::string encoded = EncodeToString(plain);
    CheckEncodedLines(encoded);
    REQUIRE(DecodeToString(encoded) == plain);
}
} // namespace

TEST_CASE("QuotedPrintable: RFC 2045 examples", "[Decoding][QuotedPrintable]")
{
    // rule 1
    REQUIRE(DecodeToString("=0C") == "\x0C");
    REQUIRE(DecodeToString("=3D") == "=");
    REQUIRE(EncodeToString("\x0C") == "=0C");
    REQUIRE(EncodeToString("=") == "=3D");

    // rule 5
    REQUIRE(
          DecodeToString("Now's the time =\r\nfor all folk to come=\r\n to the aid of their country.") ==
          "Now's the time for all folk to come to the aid of their country.");
}

TEST_CASE("QuotedPrintable: decode escapes", "[Decoding][QuotedPrintable]")
{
    REQUIRE(DecodeToString("a=2Eb") == "a.b");
    REQUIRE(DecodeToString("caf=C3=A9") == "caf\xC3\xA9");
    REQUIRE(DecodeToString("=c3=a9=aB=Ab") == "\xC3\xA9\xAB\xAB");
    REQUIRE(DecodeToString("a=00b") == std::string("a\0b", 3));
    REQUIRE(DecodeToString("=3D41") == "=41"); // the result of an escape is not decoded again

    // blanks and line breaks that were escaped are data
    REQUIRE(DecodeToString("a=20\r\nb=09\nc=20") == "a \r\nb\t\nc ");
    REQUIRE(DecodeToString("a=0D=0A") == "a\r\n");
}

TEST_CASE("QuotedPrintable: decode short input", "[Decoding][QuotedPrintable]")
{
    REQUIRE(DecodeToString("").empty());
    REQUIRE(DecodeToString("a") == "a");
    REQUIRE(DecodeToString("ab") == "ab");
    REQUIRE(DecodeToString("=") == "=");
    REQUIRE(DecodeToString("=4") == "=4");
    REQUIRE(DecodeToString("==") == "==");
    REQUIRE(DecodeToString("=\n").empty());
    REQUIRE(DecodeToString("=\r") == "=\r");
    REQUIRE(DecodeToString(" ").empty());
    REQUIRE(DecodeToString("\n") == "\n");
}

TEST_CASE("QuotedPrintable: decode line breaks", "[Decoding][QuotedPrintable]")
{
    // hard line breaks are not changed
    REQUIRE(DecodeToString("a\r\nb\nc\rd\r\n") == "a\r\nb\nc\rd\r\n");

    // soft line breaks, with and without blanks added in transport
    REQUIRE(DecodeToString("a=\r\nb=\nc") == "abc");
    REQUIRE(DecodeToString("a= \t\r\nb=\t \nc") == "abc");
    REQUIRE(DecodeToString("a=\r\n") == "a");
    REQUIRE(DecodeToString("a=\r\n=\n=\r\nb") == "ab");
    REQUIRE(DecodeToString("a =\r\n b") == "a  b");
    REQUIRE(DecodeToString("a =\r\n\r\nb") == "a \r\nb");

    // a CR alone does not end a line
    REQUIRE(DecodeToString("a=\rb") == "a=\rb");
    REQUIRE(DecodeToString("a \rb") == "a \rb");
    REQUIRE(DecodeToString("a=\r\r\nb") == "a=\r\r\nb");
}

TEST_CASE("QuotedPrintable: decode removes the blanks at the end of a line", "[Decoding][QuotedPrintable]")
{
    REQUIRE(DecodeToString("a \t \r\nb\t\nc  ") == "a\r\nb\nc");
    REQUIRE(DecodeToString(" \t\r\n \n") == "\r\n\n");
    REQUIRE(DecodeToString(" a \t b") == " a \t b");
}

TEST_CASE("QuotedPrintable: decode copies malformed escapes", "[Decoding][QuotedPrintable]")
{
    REQUIRE(DecodeToString("=ZZ") == "=ZZ");
    REQUIRE(DecodeToString("a=4Gb") == "a=4Gb");
    REQUIRE(DecodeToString("a=G4b") == "a=G4b");
    REQUIRE(DecodeToString("a= 41") == "a= 41");
    REQUIRE(DecodeToString("abc=") == "abc=");
    REQUIRE(DecodeToString("abc=4") == "abc=4");
    REQUIRE(DecodeToString("abc=  ") == "abc=");

    // only the '=' is copied, a valid sequence that follows it is still decoded
    REQUIRE(DecodeToString("==41") == "=A");
    REQUIRE(DecodeToString("=4=41") == "=4A");
    REQUIRE(DecodeToString("==\r\na") == "=a");

    // bytes that should have been escaped
    const std::string raw("\x01\x7F\x80\xFF\0z", 6);
    REQUIRE(DecodeToString(raw) == raw);
}

TEST_CASE("QuotedPrintable: decode accepts only hexadecimal digits in an escape", "[Decoding][QuotedPrintable]")
{
    for (uint32 value = 0; value < 256; ++value) {
        const bool isDigit = (value >= '0' && value <= '9') || (value >= 'A' && value <= 'F') || (value >= 'a' && value <= 'f');
        if (isDigit || value == '\n') {
            continue;
        }

        const char character     = static_cast<char>(value);
        const std::string first  = { '=', character, '1', '.' };
        const std::string second = { '=', '1', character, '.' };
        INFO("byte=" << value);
        REQUIRE(DecodeToString(first) == first);
        REQUIRE(DecodeToString(second) == second);
    }
}

TEST_CASE("QuotedPrintable: encode", "[Decoding][QuotedPrintable]")
{
    REQUIRE(EncodeToString("").empty());
    REQUIRE(EncodeToString("Hello, world!") == "Hello, world!");
    REQUIRE(EncodeToString("1+1=2") == "1+1=3D2");
    REQUIRE(EncodeToString("caf\xC3\xA9") == "caf=C3=A9");
    REQUIRE(EncodeToString(std::string_view("\0\x7F\xFF", 3)) == "=00=7F=FF");

    // CR and LF are data
    REQUIRE(EncodeToString("a\r\nb\nc\r") == "a=0D=0Ab=0Ac=0D");

    // only the last blank ends a line
    REQUIRE(EncodeToString(" a\tb  ") == " a\tb =20");
    REQUIRE(EncodeToString("a\t") == "a=09");
    REQUIRE(EncodeToString("a \r\n") == "a =0D=0A");
}

TEST_CASE("QuotedPrintable: encode splits the lines at 76 characters", "[Decoding][QuotedPrintable]")
{
    REQUIRE(EncodeToString(std::string(75, 'a')) == std::string(75, 'a'));
    REQUIRE(EncodeToString(std::string(76, 'a')) == std::string(75, 'a') + "=\r\na");
    REQUIRE(EncodeToString(std::string(151, 'a')) == std::string(75, 'a') + "=\r\n" + std::string(75, 'a') + "=\r\na");

    // an escape is never split
    REQUIRE(EncodeToString(std::string(72, 'a') + "=b") == std::string(72, 'a') + "=3D=\r\nb");
    REQUIRE(EncodeToString(std::string(73, 'a') + "=b") == std::string(73, 'a') + "=\r\n=3Db");
    REQUIRE(EncodeToString(std::string(74, 'a') + "=b") == std::string(74, 'a') + "=\r\n=3Db");

    // a blank before a soft line break does not end the line
    REQUIRE(EncodeToString(std::string(74, 'a') + " b") == std::string(74, 'a') + " =\r\nb");
}

TEST_CASE("QuotedPrintable: every byte value round-trips", "[Decoding][QuotedPrintable]")
{
    std::string all;
    for (uint32 i = 0; i < 256; ++i) {
        all.push_back(static_cast<char>(i));
    }

    for (size_t length = 0; length <= all.size(); ++length) {
        INFO("length=" << length);
        CheckRoundTrip(std::string_view(all).substr(0, length));
        CheckRoundTrip(std::string_view(all).substr(length));
    }

    // each value alone, repeated over several lines and at each position around the line limit
    for (const char character : all) {
        INFO("byte=" << static_cast<uint32>(static_cast<uint8>(character)));
        CheckRoundTrip(std::string(1, character));
        CheckRoundTrip(std::string(200, character));
        for (size_t prefix = 70; prefix <= 77; ++prefix) {
            CheckRoundTrip(std::string(prefix, 'a') + character);
            CheckRoundTrip(std::string(prefix, 'a') + character + "b");
        }
    }
}

TEST_CASE("QuotedPrintable: sequences of special characters", "[Decoding][QuotedPrintable]")
{
    constexpr std::string_view alphabet = "= \t\r\n4Fz";
    constexpr size_t maxLength          = 5;

    // all the strings of at most 5 characters
    size_t count = 1;
    for (size_t length = 0; length <= maxLength; ++length, count *= alphabet.size()) {
        for (size_t index = 0; index < count; ++index) {
            std::string text;
            for (size_t i = 0, rest = index; i < length; ++i, rest /= alphabet.size()) {
                text.push_back(alphabet[rest % alphabet.size()]);
            }
            CheckRoundTrip(text);
            REQUIRE(DecodeToString(text).size() <= text.size()); // as malformed input
        }
    }
}

TEST_CASE("QuotedPrintable: large input", "[Decoding][QuotedPrintable]")
{
    std::string plain;
    uint32 state = 12345;
    for (uint32 i = 0; i < 300000; ++i) {
        state = state * 1103515245U + 12345U;
        plain.push_back(static_cast<char>((state >> 16) & 0xFF));
    }

    const std::string encoded = EncodeToString(plain);
    REQUIRE(DecodeToString(encoded) == plain);

    size_t start   = 0;
    size_t longest = 0;
    for (size_t end = encoded.find("\r\n"); end != std::string::npos; end = encoded.find("\r\n", start)) {
        longest = std::max<size_t>(longest, end - start);
        start   = end + 2;
    }
    REQUIRE(longest == 76);
    REQUIRE(encoded.size() - start <= 76);
}

TEST_CASE("QuotedPrintable: the result is added to the output buffer", "[Decoding][QuotedPrintable]")
{
    Buffer output;
    output.Add(std::string_view("prefix:"));
    QuotedPrintable::Encode(BufferView(std::string_view("a=b")), output);
    REQUIRE(static_cast<std::string_view>(output) == "prefix:a=3Db");
    REQUIRE(QuotedPrintable::Decode(BufferView(std::string_view("=\r\n=41 ")), output));
    REQUIRE(static_cast<std::string_view>(output) == "prefix:a=3DbA");
    REQUIRE(QuotedPrintable::Decode(BufferView(), output));
    REQUIRE(static_cast<std::string_view>(output) == "prefix:a=3DbA");
}
