#include "Learning/ResumeState.hpp"

#include <catch.hpp>

using namespace GView::Security::Learning;

namespace
{
const std::string SHA_A(64, 'a');
const std::string SHA_B(64, 'b');

ResumeCheckpoint MakeCheckpoint()
{
    ResumeCheckpoint c;
    c.item        = "w1_xor_key";
    c.sha256      = SHA_A;
    c.itemVersion = 3;
    c.view        = "Dissasm";
    c.zone        = 2;
    c.cursorLine  = 1234;
    c.rowInView   = 12;
    c.savedAt     = 1764000000;
    return c;
}

CatalogueItem MakeItem(std::string sha)
{
    CatalogueItem it;
    it.kind   = ItemKind::Problem;
    it.name   = "w1_xor_key";
    it.title  = "Find the XOR key";
    it.sha256 = std::move(sha);
    return it;
}
} // namespace

TEST_CASE("Learning: resume checkpoint round trip", "[learning][resume]")
{
    auto c = MakeCheckpoint();
    REQUIRE(ParseCheckpoint(SerializeCheckpoint(c)) == c);
    c.memoryOnly = true;
    c.sha256.clear(); // a server without checksums
    c.view = "Buffer View";
    REQUIRE(ParseCheckpoint(SerializeCheckpoint(c)) == c);
    REQUIRE(SerializeCheckpoint(c).size() < 200); // the file identity, the viewer and the place: a few bytes
}

TEST_CASE("Learning: malformed resume checkpoints are ignored", "[learning][resume]")
{
    const auto good = SerializeCheckpoint(MakeCheckpoint());
    REQUIRE(ParseCheckpoint(good).has_value());
    const std::string bad[] = {
        "",
        "v=2;item=w1_xor_key;sha=;ver=0;view=Dissasm;zone=0;line=0;row=0;at=0;mem=0", // unknown version
        "v=1;item=../etc;sha=;ver=0;view=Dissasm;zone=0;line=0;row=0;at=0;mem=0",     // not an item name
        "v=1;item=a;sha=XYZ;ver=0;view=Dissasm;zone=0;line=0;row=0;at=0;mem=0",       // not a checksum
        "v=1;item=a;sha=;ver=0;view=<script>;zone=0;line=0;row=0;at=0;mem=0",         // not a view name
        "v=1;item=a;sha=;ver=-1;view=Dissasm;zone=0;line=0;row=0;at=0;mem=0",         // negative number
        "v=1;item=a;sha=;ver=0;view=Dissasm;zone=0;line=12x;row=0;at=0;mem=0",        // not a number
        "v=1;item=a;sha=;ver=0;view=Dissasm;zone=0;line=0;row=0;at=0;mem=2",          // not a flag
        "v=1;item=a;item=b;sha=;ver=0;view=Dissasm;zone=0;line=0;row=0;at=0;mem=0",   // a key twice
        "v=1;item=a;sha;ver=0;view=Dissasm;zone=0;line=0;row=0;at=0;mem=0",           // no '='
        "v=1;item=a;sha=;ver=0;view=Dissasm;zone=0;line=0;row=0;at=0",                // a field missing
        good + std::string(2000, 'x'),                                                // too long
    };
    for (const auto& text : bad)
        REQUIRE_FALSE(ParseCheckpoint(text).has_value());
}

TEST_CASE("Learning: what to do with a resume checkpoint", "[learning][resume]")
{
    const auto c    = MakeCheckpoint();
    const auto same = MakeItem(SHA_A);
    REQUIRE(DecideResume(c, &same, true).action == ResumeAction::Restore);

    // the item left the catalogue, or the policy does not allow opening it: forget the checkpoint
    REQUIRE(DecideResume(c, nullptr, true).action == ResumeAction::Drop);
    REQUIRE_FALSE(DecideResume(c, nullptr, true).reason.empty());
    REQUIRE(DecideResume(c, &same, false).action == ResumeAction::Drop);
    auto link = same;
    link.kind = ItemKind::ResourceLink;
    REQUIRE(DecideResume(c, &link, true).action == ResumeAction::Drop);

    // the content changed: open it, without the place nor the draft
    const auto changed = MakeItem(SHA_B);
    const auto d       = DecideResume(c, &changed, true);
    REQUIRE(d.action == ResumeAction::OpenOnly);
    REQUIRE(d.reason.find("changed") != std::string::npos);

    // no checksum on either side: nothing to compare, the place is restored
    auto noSha = c;
    noSha.sha256.clear();
    REQUIRE(DecideResume(noSha, &changed, true).action == ResumeAction::Restore);
    const auto serverWithout = MakeItem("");
    REQUIRE(DecideResume(c, &serverWithout, true).action == ResumeAction::Restore);
}

TEST_CASE("Learning: memory-only tasks keep no draft", "[learning][resume]")
{
    REQUIRE(MayKeepLocalDraft(false));
    REQUIRE_FALSE(MayKeepLocalDraft(true));
}

TEST_CASE("Learning: resume draft round trip and limits", "[learning][resume]")
{
    ResumeDraft d;
    d.item            = "w1_xor_key";
    d.sha256          = SHA_A;
    d.savedAt         = 1764000100;
    d.baseWorkSavedAt = 1763990000;
    d.document        = "{\"format\":\"gview-disassembly-annotations\",\n\"version\":1}";
    REQUIRE(ParseDraft(SerializeDraft(d)) == d);

    auto empty     = d;
    empty.document = "";
    REQUIRE_FALSE(ParseDraft(SerializeDraft(empty)).has_value());
    REQUIRE_FALSE(ParseDraft("no header line").has_value());
    REQUIRE_FALSE(ParseDraft("v=1;item=../x;sha=;at=0;base=0\n{}").has_value());
    REQUIRE_FALSE(ParseDraft("v=1;item=a;sha=;at=x;base=0\n{}").has_value());
    std::string huge = "v=1;item=a;sha=;at=0;base=0\n";
    huge.append(MAX_DRAFT_BYTES + 1, ' ');
    REQUIRE_FALSE(ParseDraft(huge).has_value());
}

TEST_CASE("Learning: which annotations a resume restores", "[learning][resume]")
{
    REQUIRE(ChooseWorkSource(nullptr, 0) == WorkSource::None);
    REQUIRE(ChooseWorkSource(nullptr, 1763990000) == WorkSource::Server); // the existing Resume work offer handles it

    ResumeDraft d;
    d.item            = "w1_xor_key";
    d.document        = "{}";
    d.baseWorkSavedAt = 1763990000;
    REQUIRE(ChooseWorkSource(&d, 0) == WorkSource::LocalDraft);          // nothing on the server
    REQUIRE(ChooseWorkSource(&d, 1763990000) == WorkSource::LocalDraft); // the server has what the draft started from
    REQUIRE(ChooseWorkSource(&d, 1763999999) == WorkSource::Ask);        // saved again elsewhere: both changed
}

TEST_CASE("Learning: an unchanged draft hashes the same", "[learning][resume]")
{
    // the document carries the time it was built at: two builds of the same annotations must not count as a change
    const std::string a = R"({"meta":{"kind":"work","savedAt":1764000100,"problem":"p"},"comments":[["0x401000","x"]]})";
    const std::string b = R"({"meta":{"kind":"work","savedAt":1764000999,"problem":"p"},"comments":[["0x401000","x"]]})";
    const std::string c = R"({"meta":{"kind":"work","savedAt":1764000999,"problem":"p"},"comments":[["0x401000","y"]]})";
    REQUIRE(DraftContentHash(a) == DraftContentHash(b));
    REQUIRE(DraftContentHash(b) != DraftContentHash(c));
    REQUIRE(DraftContentHash("{}") == DraftContentHash("{}")); // no savedAt: the whole text
}

TEST_CASE("Learning: resume mode setting", "[learning][resume]")
{
    REQUIRE(ResumeModeName(ResumeMode::Ask) == "ask");
    REQUIRE(ResumeModeName(ResumeMode::Automatic) == "automatic");
    REQUIRE(ParseResumeMode("automatic") == ResumeMode::Automatic);
    REQUIRE(ParseResumeMode("ask") == ResumeMode::Ask);
    REQUIRE(ParseResumeMode("") == ResumeMode::Ask); // the default
    REQUIRE(ParseResumeMode("AUTOMATIC?") == ResumeMode::Ask);
}
