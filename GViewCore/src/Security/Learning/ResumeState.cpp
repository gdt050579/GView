#include "ResumeState.hpp"

#include <charconv>
#include <map>

namespace GView::Security::Learning
{
namespace
{
    bool IsSha256Hex(std::string_view s) noexcept
    {
        if (s.size() != 64)
            return false;
        for (char c : s)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return false;
        return true;
    }

    bool IsViewName(std::string_view s) noexcept
    {
        if (s.empty() || s.size() > MAX_VIEW_NAME_LENGTH)
            return false;
        for (char c : s)
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '.' || c == '_' || c == '-'))
                return false;
        return true;
    }

    template <typename T>
    bool ParseNumber(std::string_view s, T& out) noexcept
    {
        if (s.empty())
            return false;
        const auto r = std::from_chars(s.data(), s.data() + s.size(), out);
        return r.ec == std::errc() && r.ptr == s.data() + s.size();
    }

    // "k=v;k=v": the fields of a record (a key given twice, a field without '=': not a record)
    bool SplitFields(std::string_view text, std::map<std::string_view, std::string_view>& fields)
    {
        while (!text.empty()) {
            const size_t end         = text.find(';');
            const std::string_view f = text.substr(0, end);
            text                     = end == std::string_view::npos ? std::string_view() : text.substr(end + 1);
            if (f.empty())
                continue;
            const size_t eq = f.find('=');
            if (eq == std::string_view::npos || eq == 0)
                return false;
            if (!fields.emplace(f.substr(0, eq), f.substr(eq + 1)).second)
                return false;
        }
        return true;
    }

    std::string_view Field(const std::map<std::string_view, std::string_view>& fields, std::string_view key)
    {
        const auto it = fields.find(key);
        return it == fields.end() ? std::string_view() : it->second;
    }
} // namespace

std::string SerializeCheckpoint(const ResumeCheckpoint& c)
{
    std::string r = "v=1;item=" + c.item;
    r += ";sha=" + c.sha256;
    r += ";ver=" + std::to_string(c.itemVersion);
    r += ";view=" + c.view;
    r += ";zone=" + std::to_string(c.zone);
    r += ";line=" + std::to_string(c.cursorLine);
    r += ";row=" + std::to_string(c.rowInView);
    r += ";at=" + std::to_string(c.savedAt);
    r += c.memoryOnly ? ";mem=1" : ";mem=0";
    return r;
}

std::optional<ResumeCheckpoint> ParseCheckpoint(std::string_view text)
{
    if (text.empty() || text.size() > MAX_CHECKPOINT_TEXT)
        return std::nullopt;
    std::map<std::string_view, std::string_view> f;
    if (!SplitFields(text, f) || Field(f, "v") != "1")
        return std::nullopt;
    ResumeCheckpoint c;
    c.item   = std::string(Field(f, "item"));
    c.sha256 = std::string(Field(f, "sha"));
    c.view   = std::string(Field(f, "view"));
    if (!IsValidItemName(c.item) || (!c.sha256.empty() && !IsSha256Hex(c.sha256)) || !IsViewName(c.view))
        return std::nullopt;
    const auto mem = Field(f, "mem");
    if (!ParseNumber(Field(f, "ver"), c.itemVersion) || !ParseNumber(Field(f, "zone"), c.zone) || !ParseNumber(Field(f, "line"), c.cursorLine) ||
        !ParseNumber(Field(f, "row"), c.rowInView) || !ParseNumber(Field(f, "at"), c.savedAt) || (mem != "0" && mem != "1"))
        return std::nullopt;
    c.memoryOnly = mem == "1";
    return c;
}

ResumeDecision DecideResume(const ResumeCheckpoint& checkpoint, const CatalogueItem* item, bool canOpenItems)
{
    if (item == nullptr || item->kind == ItemKind::ResourceLink)
        return { ResumeAction::Drop, "\"" + checkpoint.item + "\" is no longer in the catalogue." };
    if (!canOpenItems)
        return { ResumeAction::Drop, "The course policy does not allow opening \"" + item->title + "\" now." };
    if (!checkpoint.sha256.empty() && !item->sha256.empty() && checkpoint.sha256 != item->sha256)
        return { ResumeAction::OpenOnly, "\"" + item->title + "\" was changed by the teacher:\nit is opened from the start,\nwithout your unsaved changes." };
    return { ResumeAction::Restore, {} };
}

std::string SerializeDraft(const ResumeDraft& d)
{
    std::string r = "v=1;item=" + d.item;
    r += ";sha=" + d.sha256;
    r += ";at=" + std::to_string(d.savedAt);
    r += ";base=" + std::to_string(d.baseWorkSavedAt);
    r.push_back('\n');
    r += d.document;
    return r;
}

std::optional<ResumeDraft> ParseDraft(std::string_view text)
{
    const size_t eol = text.find('\n');
    if (eol == std::string_view::npos || eol > MAX_CHECKPOINT_TEXT)
        return std::nullopt;
    const std::string_view document = text.substr(eol + 1);
    if (document.empty() || document.size() > MAX_DRAFT_BYTES)
        return std::nullopt;
    std::map<std::string_view, std::string_view> f;
    if (!SplitFields(text.substr(0, eol), f) || Field(f, "v") != "1")
        return std::nullopt;
    ResumeDraft d;
    d.item   = std::string(Field(f, "item"));
    d.sha256 = std::string(Field(f, "sha"));
    if (!IsValidItemName(d.item) || (!d.sha256.empty() && !IsSha256Hex(d.sha256)))
        return std::nullopt;
    if (!ParseNumber(Field(f, "at"), d.savedAt) || !ParseNumber(Field(f, "base"), d.baseWorkSavedAt))
        return std::nullopt;
    d.document = std::string(document);
    return d;
}

size_t DraftContentHash(std::string_view document)
{
    constexpr std::string_view KEY = "\"savedAt\":";
    const size_t at                = document.find(KEY);
    if (at == std::string_view::npos)
        return std::hash<std::string_view>{}(document);
    size_t end = at + KEY.size();
    while (end < document.size() && document[end] >= '0' && document[end] <= '9')
        end++;
    const size_t head = std::hash<std::string_view>{}(document.substr(0, at));
    const size_t tail = std::hash<std::string_view>{}(document.substr(end));
    return head ^ (tail + 0x9e3779b97f4a7c15ull + (head << 6) + (head >> 2));
}

WorkSource ChooseWorkSource(const ResumeDraft* draft, uint64 serverWorkSavedAt)
{
    if (draft == nullptr)
        return serverWorkSavedAt != 0 ? WorkSource::Server : WorkSource::None;
    // the draft was started on top of what the server had then; the server is newer only if it was saved again since
    if (serverWorkSavedAt > draft->baseWorkSavedAt)
        return WorkSource::Ask; // both changed: the student decides
    return WorkSource::LocalDraft;
}

std::string_view ResumeModeName(ResumeMode mode) noexcept
{
    return mode == ResumeMode::Automatic ? "automatic" : "ask";
}

ResumeMode ParseResumeMode(std::string_view text) noexcept
{
    return text == "automatic" ? ResumeMode::Automatic : ResumeMode::Ask;
}
} // namespace GView::Security::Learning
