#include "ContentActions.hpp"
#include "Engine.hpp"

namespace GView::HDF
{
namespace
{
    constexpr uint8 UTF8_BOM[] = { 0xEF, 0xBB, 0xBF };

    inline bool IsBase64Character(uint8 c)
    {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
    }
    inline bool IsHexDigit(uint8 c)
    {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }
    inline bool IsLineBreak(uint8 c)
    {
        return c == '\r' || c == '\n';
    }
    inline bool IsSpace(uint8 c)
    {
        return c == ' ' || c == '\t';
    }
} // namespace

bool Base64Scanner::Feed(BufferView chunk)
{
    size_t i = 0;
    if (position == 0 && chunk.GetLength() >= sizeof(UTF8_BOM) && memcmp(chunk.GetData(), UTF8_BOM, sizeof(UTF8_BOM)) == 0) {
        i        = sizeof(UTF8_BOM); // the byte order mark of UTF-8 text
        position = sizeof(UTF8_BOM);
    }
    for (; i < chunk.GetLength() && !invalid; i++, position++) {
        const uint8 c = chunk[i];
        if (IsLineBreak(c)) {
            blankInLine = false;
            continue;
        }
        if (IsSpace(c)) {
            blankInLine = started; // blanks before the text, or at the end of a line, are allowed
            continue;
        }
        if (blankInLine) {
            invalid = true; // a blank inside a line: words, not base64
            break;
        }
        if (c == '=') {
            if (!started || ++padding > 2)
                invalid = true;
            continue;
        }
        if (padding > 0 || !IsBase64Character(c)) {
            invalid = true; // data after the padding, or a character outside the alphabet
            break;
        }
        started = true;
        characters++;
        if ((c >= '0' && c <= '9') || c == '+' || c == '/')
            hasDigitOrSign = true;
        if (!IsHexDigit(c))
            onlyHexDigits = false;
    }
    return !invalid;
}

bool Base64Scanner::Result() const
{
    return !invalid && characters >= MIN_BASE64_CHARACTERS && (characters + padding) % 4 == 0 && hasDigitOrSign && !onlyHexDigits;
}

bool LooksLikeBase64(BufferView content)
{
    Base64Scanner scanner;
    scanner.Feed(content);
    return scanner.Result();
}

std::string CompactBase64(BufferView content)
{
    size_t begin = 0;
    if (content.GetLength() >= sizeof(UTF8_BOM) && memcmp(content.GetData(), UTF8_BOM, sizeof(UTF8_BOM)) == 0)
        begin = sizeof(UTF8_BOM);
    std::string text;
    text.reserve(content.GetLength() - begin);
    for (size_t i = begin; i < content.GetLength(); i++)
        if (!IsLineBreak(content[i]) && !IsSpace(content[i]))
            text.push_back(static_cast<char>(content[i]));
    return text;
}

void DeclareContentActions(VocabularyBuilderInterface& builder)
{
    builder.Predicate("IsBase64", { { "x", "Subject" } }, "{x} is base64 encoded");
    builder.Action("CheckBase64", { { "x", "Subject" } }, "Check whether {x} is base64 encoded");
    builder.Action("DecodeBase64", { { "x", "Subject" } }, "Decode the base64 content of {x}");
}

void ContentActions::Register()
{
    isBase64     = engine.Predicate("IsBase64");
    checkBase64  = engine.Action("CheckBase64");
    decodeBase64 = engine.Action("DecodeBase64");
    for (const auto action : { checkBase64, decodeBase64 })
        if (action != INVALID_ACTION_ID)
            engine.RegisterActionExecutor(action, Subject{}, Reference<ActionExecutorInterface>(this));
}

GView::Utils::DataCache* ContentActions::DataOf(Subject s) const
{
    auto win = engine.WindowOf(s.id);
    if (!win.IsValid())
        return nullptr;
    auto wi = win.ToObjectRef<GView::View::WindowInterface>();
    if (!wi.IsValid() || !wi->GetObject().IsValid())
        return nullptr;
    return &wi->GetObject()->GetData();
}

bool ContentActions::CanExecute(Subject s, ActionId action) const
{
    const auto* data = DataOf(s);
    if (!data)
        return false;
    return action != decodeBase64 || data->GetSize() <= MAX_BASE64_DECODE_SIZE;
}

ActionStatus ContentActions::Execute(const GroundActionView& action, const ActionInput*, DisclosureSink& out)
{
    const auto self = out.Self();
    if (action.action != checkBase64 && action.action != decodeBase64)
        return ActionStatus::Failed;
    auto* data = DataOf(self);
    if (!data) {
        LOG_ERROR("HDF: %.*s: the subject has no open window", static_cast<int>(action.name.size()), action.name.data());
        return ActionStatus::Failed;
    }
    const uint64 size  = data->GetSize();
    const uint32 chunk = std::max<uint32>(data->GetCacheSize(), 4096);
    if (action.action == checkBase64) {
        // streamed: most content stops being base64 at its first bytes ("MZ", "PK", "<?xml")
        Base64Scanner scanner;
        for (uint64 offset = 0; offset < size;) {
            const auto view = data->Get(offset, static_cast<uint32>(std::min<uint64>(chunk, size - offset)), true);
            if (!view.IsValid() || view.GetLength() == 0) {
                LOG_ERROR("HDF: CheckBase64: the content could not be read");
                return ActionStatus::Failed;
            }
            if (!scanner.Feed(view))
                break;
            offset += view.GetLength();
        }
        if (scanner.Result())
            out.Assert(isBase64, { self }, "the content is base64 text");
        return ActionStatus::Success; // not base64 is a result too: no negative assertion
    }

    // <DecodeBase64>(x): the decoded bytes become a subject extracted from x, opened in its own window (its type plugin
    // discloses into the same step: the implicit CheckType)
    if (size > MAX_BASE64_DECODE_SIZE) {
        LOG_ERROR("HDF: DecodeBase64: the content is larger than %llu bytes", static_cast<unsigned long long>(MAX_BASE64_DECODE_SIZE));
        return ActionStatus::Failed;
    }
    std::vector<uint8> content;
    content.reserve(static_cast<size_t>(size));
    for (uint64 offset = 0; offset < size;) {
        const auto view = data->Get(offset, static_cast<uint32>(std::min<uint64>(chunk, size - offset)), true);
        if (!view.IsValid() || view.GetLength() == 0) {
            LOG_ERROR("HDF: DecodeBase64: the content could not be read");
            return ActionStatus::Failed;
        }
        content.insert(content.end(), view.GetData(), view.GetData() + view.GetLength());
        offset += view.GetLength();
    }
    const BufferView view(content.data(), content.size());
    if (!LooksLikeBase64(view)) {
        LOG_ERROR("HDF: DecodeBase64: the content is not base64 text");
        return ActionStatus::Failed;
    }
    const auto text = CompactBase64(view);
    Buffer decoded;
    if (!GView::Decoding::Base64::Decode(BufferView(text.data(), text.size()), decoded) || decoded.GetLength() == 0) {
        LOG_ERROR("HDF: DecodeBase64: the content could not be decoded");
        return ActionStatus::Failed;
    }
    // copies: CreateSubject grows the registry (a reference into it would dangle)
    const std::string name    = engine.Registry().Get(self.id).name + " (base64 decoded)";
    const auto parentWindow   = engine.Registry().Get(self.id).window;
    const auto decodedSubject = out.CreateSubject(name, self);
    if (!decodedSubject.IsValid())
        return ActionStatus::Failed;
    GView::App::OpenBuffer(decoded, name, name, GView::App::OpenMethod::BestMatch, "", parentWindow, "HDF: DecodeBase64");
    if (!engine.WindowOf(decodedSubject.id).IsValid()) {
        LOG_ERROR("HDF: DecodeBase64: the decoded content could not be opened");
        return ActionStatus::Failed; // the subject stays (without a window its content actions are not offered)
    }
    return ActionStatus::Success;
}

} // namespace GView::HDF
