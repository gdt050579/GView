#include "Internal.hpp"

#include <algorithm>
#include <limits>
#include <numeric>

using namespace GView::Type;

namespace
{
// FileWindow::GetViewerKind, as Canonical writes them
constexpr std::string_view VIEWER_KINDS[] = { "dissasm", "buffer", "lexical", "text", "image", "grid", "container" };

constexpr uint32 NOT_LISTED = std::numeric_limits<uint32>::max();

bool IsKind(std::string_view canonicalName)
{
    return std::find(std::begin(VIEWER_KINDS), std::end(VIEWER_KINDS), canonicalName) != std::end(VIEWER_KINDS);
}
// "DissasmViewer", "Dissasm View", "dissasm" -> "dissasm"
std::string Canonical(std::string_view name)
{
    std::string result;
    result.reserve(name.size());
    for (const char c : name) {
        if (c == ' ' || c == '\t' || c == '-' || c == '_')
            continue;
        result.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c);
    }
    for (const std::string_view suffix : { std::string_view("viewer"), std::string_view("view") }) {
        if (result.size() > suffix.size() && result.ends_with(suffix)) {
            result.resize(result.size() - suffix.size());
            break;
        }
    }
    return result;
}
void AddEntry(std::vector<std::string>& order, std::string_view text)
{
    if (text.size() > ViewerOrder::MAX_NAME_LENGTH)
        return;
    auto name = Canonical(text);
    if (!name.empty() && std::find(order.begin(), order.end(), name) == order.end())
        order.push_back(std::move(name));
}
} // namespace

std::vector<std::string> ViewerOrder::Read(const AppCUI::Utils::IniValue& value)
{
    std::vector<std::string> order;
    if (!value.HasValue())
        return order;
    if (value.IsArray()) {
        const auto count = std::min(value.GetArrayCount(), MAX_ENTRIES);
        for (uint32 index = 0; index < count; index++)
            AddEntry(order, value[index].ToStringView());
    } else {
        AddEntry(order, value.ToStringView());
    }
    return order;
}

std::vector<uint32> ViewerOrder::Sort(const std::vector<std::string>& order, std::span<const Viewer> viewers)
{
    std::vector<uint32> result(viewers.size());
    std::iota(result.begin(), result.end(), 0U);
    if (order.empty() || viewers.size() < 2)
        return result;

    const auto positionOf = [&order](const std::string& name) {
        const auto it = std::find(order.begin(), order.end(), name);
        return it == order.end() ? NOT_LISTED : static_cast<uint32>(it - order.begin());
    };
    std::vector<uint32> positions;
    positions.reserve(viewers.size());
    for (const auto& viewer : viewers) {
        // the name given by the plugin comes first: it tells apart two viewers of the same kind. A kind is never read as the
        // name of a viewer of another kind
        const auto name = Canonical(viewer.name);
        auto position   = IsKind(name) ? NOT_LISTED : positionOf(name);
        if (position == NOT_LISTED)
            position = positionOf(Canonical(viewer.kind));
        positions.push_back(position);
    }
    std::stable_sort(result.begin(), result.end(), [&positions](uint32 a, uint32 b) { return positions[a] < positions[b]; });
    return result;
}
