#pragma once

#include "DissasmViewer.hpp"

#include <algorithm>
#include <string>
#include <string_view>

// The file ranges the edits of the zones and of the structures are checked with (DissasmZoneEdit.cpp, DissasmStructureEdit.cpp)
namespace GView::View::DissasmViewer
{
// bytes [start, end) of the file, the end saturated
struct ByteRange {
    uint64 start = 0;
    uint64 end   = 0;
};

inline ByteRange MakeRange(uint64 start, uint64 size)
{
    return { start, size > UINT64_MAX - start ? UINT64_MAX : start + size };
}

inline ByteRange Intersect(const ByteRange& first, const ByteRange& second)
{
    return { std::max(first.start, second.start), std::min(first.end, second.end) };
}

// the common bytes of two ranges are not all common bytes of the ranges the plugin gave
inline bool AddsOverlap(const ByteRange& first, const ByteRange& firstOriginal, const ByteRange& second, const ByteRange& secondOriginal)
{
    const auto common = Intersect(first, second);
    if (common.start >= common.end)
        return false;
    const auto original = Intersect(firstOriginal, secondOriginal);
    return common.start < original.start || common.end > original.end;
}

inline std::string RangeText(const ByteRange& range)
{
    LocalString<64> text;
    text.SetFormat("0x%llX - 0x%llX", static_cast<unsigned long long>(range.start), static_cast<unsigned long long>(range.end));
    return text.GetText();
}

// hexadecimal, the whole text: 400, 0x400, 400h
inline bool ParseHexadecimal(std::string_view text, uint64& value)
{
    while (!text.empty() && text.front() == ' ')
        text.remove_prefix(1);
    while (!text.empty() && text.back() == ' ')
        text.remove_suffix(1);
    if (text.starts_with("0x") || text.starts_with("0X"))
        text.remove_prefix(2);
    else if (text.ends_with('h') || text.ends_with('H'))
        text.remove_suffix(1);
    if (text.empty())
        return false;
    value = 0;
    for (const char c : text) {
        uint64 digit = 0;
        if (c >= '0' && c <= '9')
            digit = static_cast<uint64>(c - '0');
        else if (c >= 'a' && c <= 'f')
            digit = static_cast<uint64>(c - 'a') + 10u;
        else if (c >= 'A' && c <= 'F')
            digit = static_cast<uint64>(c - 'A') + 10u;
        else
            return false;
        if (value > (UINT64_MAX >> 4))
            return false;
        value = (value << 4) | digit;
    }
    return true;
}
} // namespace GView::View::DissasmViewer
