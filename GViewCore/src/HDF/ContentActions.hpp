#pragma once

// The actions the engine executes on the byte content of any subject (generator Core:Content): they are the tool T for a
// subject whose type no plugin identifies, such as a selection that the implicit CheckType does not recognize.
//   <CheckBase64>(x)  - discloses IsBase64(x) when the content of x is base64 text
//   <DecodeBase64>(x) - decodes it and opens the result as a new subject extracted from x
// They are registered as global executors when HDF.json declares them; a plugin may still register its own for its
// subjects (the executor of the subject itself wins). Both read the content through the subject's window, so they can
// not run once that window is closed (CanExecute).

#include "VocabularyRegistry.hpp"

namespace GView::HDF
{
class Engine;

// DecodeBase64 decodes at most this much base64 text (CheckBase64 streams the content and has no limit)
constexpr uint64 MAX_BASE64_DECODE_SIZE = 64ULL * 1024 * 1024;
// shorter text is not considered base64 (too many ordinary words would be)
constexpr uint32 MIN_BASE64_CHARACTERS = 16;

// Base64 text, recognized incrementally: an optional UTF-8 byte order mark, the standard alphabet in lines separated by
// CR/LF (blanks only around the text and at the end of a line), at most two '=' of padding at the end, at least
// MIN_BASE64_CHARACTERS characters of the alphabet in a whole number of 4-character quanta. Text made only of hex digits
// (a hash, a GUID) or only of letters (a long word) is not taken for base64.
class Base64Scanner
{
    uint64 characters{ 0 };
    uint32 padding{ 0 };
    uint64 position{ 0 };
    bool started{ false };     // the first character of the alphabet was seen
    bool blankInLine{ false }; // a space or a tab after text on the current line
    bool hasDigitOrSign{ false };
    bool onlyHexDigits{ true };
    bool invalid{ false };

  public:
    // false as soon as the content can no longer be base64 (the rest need not be read)
    bool Feed(BufferView chunk);
    bool Result() const;
};
bool LooksLikeBase64(BufferView content);
// the base64 characters of content (the padding included), without the byte order mark and the blanks
std::string CompactBase64(BufferView content);

// Core:Content - the vocabulary of the content actions (checked against HDF.json by "GView hdf validate")
void DeclareContentActions(VocabularyBuilderInterface& builder);

class ContentActions final : public ActionExecutorInterface
{
    Engine& engine;
    PredicateId isBase64{ INVALID_PREDICATE_ID };
    ActionId checkBase64{ INVALID_ACTION_ID };
    ActionId decodeBase64{ INVALID_ACTION_ID };

    // the data of the subject's window (nullptr when it has no open window)
    GView::Utils::DataCache* DataOf(Subject s) const;

  public:
    explicit ContentActions(Engine& owner) : engine(owner)
    {
    }
    // resolves the symbols of HDF.json and registers the executors of the declared actions
    void Register();
    // the subject's content is available now (its window is open; for DecodeBase64 also not larger than the limit)
    bool CanExecute(Subject s, ActionId action) const;
    ActionStatus Execute(const GroundActionView& action, const ActionInput* input, DisclosureSink& out) override;
};

} // namespace GView::HDF
