// "Resume where I left off" (Learning and Evaluation Mode): the checkpoint and the local draft of the task window the student
// works in, written while they work, read back after the page reloaded / GView crashed and the student reconnected
// (LearningModeWindow.cpp: the restore). The records and the decisions are pure (Security/Learning/ResumeState.hpp).
//
// Where:
//  - web build: the encrypted storage of the page (Browser::Secrets, like the connection string) - never GView.ini, which the
//    page mirrors in clear into its localStorage;
//  - desktop: files in the folder of the course server under the task folder (<download folder>/<server>/), written
//    atomically, so they survive a crash.
// What: the checkpoint (the item, its checksum / version, the viewer, the place; never content) for every task, the draft
// (the course work document) only for task files on disk. A memory-only task keeps the checkpoint only: the exception to
// "nothing derived from task content on disk" (LearningHooks.cpp, IsMemoryOnlyObject) that the course accepted - the name of
// the item and a place in it, no byte of the task and no annotation.

#include "Internal.hpp"
#include "LearningResume.hpp"
#include "LearningCourse.hpp"
#include "Learning/LearningSession.hpp"
#include "Learning/ContentDelivery.hpp"
#include "Learning/CatalogueView.hpp"
#include "Learning/ResumeState.hpp"
#include "DissasmViewer.hpp"

#include <chrono>
#include <fstream>
#include <map>
#include <set>

namespace Learning = GView::Security::Learning;
namespace DV       = GView::View::DissasmViewer;
using namespace AppCUI;

namespace
{
constexpr uint64 CHECKPOINT_DEBOUNCE_MS = 2000; // as the autosave of the notes: once the place stopped changing
constexpr uint64 DRAFT_INTERVAL_MS      = 7000; // the draft of the annotations: at most this often
#ifdef BUILD_FOR_WASM
constexpr size_t MAX_STORED_DRAFT_BYTES = 60 * 1024; // Browser::Secrets values above 64 KiB are not read back
#else
constexpr size_t MAX_STORED_DRAFT_BYTES = Learning::MAX_DRAFT_BYTES; // a larger draft would not be read back (ParseDraft)
#endif

constexpr uint64 TRACK_INTERVAL_MS = 250; // the place is looked at about 4 times a second, not on every frame

uint64 NowMs()
{
    return static_cast<uint64>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

// "<server folder>.<view state key>": the course server and the student (a hash of the token, not the token); empty
// without a session
std::string StudentKey()
{
    auto& session  = Learning::GetSession();
    const auto key = session.GetViewStateKey();
    if (key.empty())
        return {};
    return Learning::ServerFolderName(session.GetStatus().serverUrl) + "." + key;
}

#ifndef BUILD_FOR_WASM
std::filesystem::path StudentFolder()
{
    std::string configured;
    if (auto ini = Application::GetAppSettings(); ini) {
        auto sect = ini->GetSection("GView");
        if (sect.Exists())
            if (auto v = sect.GetValue("LearningDownloadFolder").AsStringView(); v.has_value())
                configured = std::string(*v);
    }
    return Learning::DownloadBaseFolder(configured) / Learning::ServerFolderName(Learning::GetSession().GetStatus().serverUrl);
}

// no leading dot: WriteFileAtomic sanitizes the name (a leading dot is removed), and Load / Remove must use the same name
std::string FileNameFor(std::string_view kind, std::string_view item)
{
    const auto key   = Learning::GetSession().GetViewStateKey();
    std::string name = "gview-" + std::string(kind) + "-" + key;
    if (!item.empty())
        name += "-" + std::string(item); // IsValidItemName: [A-Za-z0-9_-]
    return name + ".txt";
}

std::optional<std::string> ReadSmallFile(const std::filesystem::path& path, size_t maxBytes)
{
    std::error_code ec;
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size == 0 || size > maxBytes)
        return std::nullopt;
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return std::nullopt;
    std::string text(static_cast<size_t>(size), '\0');
    if (!in.read(text.data(), static_cast<std::streamsize>(size)))
        return std::nullopt;
    return text;
}
#endif

// ---------------------------------------------------------------- the storage of the two records
bool Store(std::string_view kind, std::string_view item, std::string_view text)
{
    if (StudentKey().empty())
        return false;
#ifdef BUILD_FOR_WASM
    std::string name = "learning." + std::string(kind) + "." + StudentKey();
    if (!item.empty())
        name += "." + std::string(item);
    GView::App::Browser::Secrets::Set(name, text);
    return true;
#else
    std::filesystem::path written;
    const auto st = Learning::WriteFileAtomic(
          StudentFolder(), FileNameFor(kind, item), BufferView(reinterpret_cast<const uint8*>(text.data()), text.size()), "", written);
    return st.ok;
#endif
}

std::optional<std::string> Load(std::string_view kind, std::string_view item, size_t maxBytes)
{
    if (StudentKey().empty())
        return std::nullopt;
#ifdef BUILD_FOR_WASM
    std::string name = "learning." + std::string(kind) + "." + StudentKey();
    if (!item.empty())
        name += "." + std::string(item);
    auto v = GView::App::Browser::Secrets::Get(name);
    if (v.has_value() && v->size() > maxBytes)
        return std::nullopt;
    return v;
#else
    return ReadSmallFile(StudentFolder() / FileNameFor(kind, item), maxBytes);
#endif
}

void Remove(std::string_view kind, std::string_view item)
{
    if (StudentKey().empty())
        return;
#ifdef BUILD_FOR_WASM
    std::string name = "learning." + std::string(kind) + "." + StudentKey();
    if (!item.empty())
        name += "." + std::string(item);
    GView::App::Browser::Secrets::Remove(name);
#else
    std::error_code ec;
    std::filesystem::remove(StudentFolder() / FileNameFor(kind, item), ec);
#endif
}

// ---------------------------------------------------------------- what the frames track
struct Tracker {
    std::string student;        // the StudentKey the state below belongs to
    std::string lastCheckpoint; // the checkpoint text last seen (without its time)
    Learning::ResumeCheckpoint pendingCheckpoint;
    bool checkpointPending{ false };
    uint64 changedMs{ 0 };
    std::map<std::string, uint64, std::less<>> lastDraftMs;   // per item
    std::map<std::string, uint64, std::less<>> draftBase;     // per item: the server work the draft started from
    std::map<std::string, size_t, std::less<>> lastDraftHash; // per item: the document last written
    std::set<std::string, std::less<>> dismissed;             // items left on purpose: no checkpoint until opened again
    std::set<std::string, std::less<>> heldDrafts;            // items whose draft waits for the student's choice: not overwritten
};
Tracker& State()
{
    static Tracker tracker;
    return tracker;
}

// the student's task window that has the focus (nullptr: none)
GView::App::FileWindow* FocusedTaskWindow()
{
    auto dsk = Application::GetDesktop();
    if (!dsk.IsValid())
        return nullptr;
    auto focused = dsk->GetFocusedChild();
    if (!focused.IsValid())
        return nullptr;
    auto* window = dynamic_cast<GView::App::FileWindow*>(&static_cast<Controls::Control&>(focused));
    if (window == nullptr || window->GetObjectPtr() == nullptr)
        return nullptr;
    const auto* binding = Learning::GetSession().FindBinding(window->GetObjectPtr());
    if (binding == nullptr || !binding->problem || binding->role != Learning::WorkspaceRole::Student)
        return nullptr;
    return window;
}

void WriteCheckpoint(Tracker& t)
{
    t.pendingCheckpoint.savedAt = Learning::NowUnix();
    Store("resume", "", Learning::SerializeCheckpoint(t.pendingCheckpoint));
    t.checkpointPending = false;
}

// the draft of a window with unsaved annotations (task files on disk only)
void WriteDraft(Tracker& t, GView::App::FileWindow* window, const Learning::ItemBinding& binding, bool force)
{
    const std::string& item = binding.item;
    if (t.heldDrafts.contains(item))
        return; // the student did not decide about the kept draft yet: it stays as it is
    auto* view = window->FindDissasmView();
    if (view == nullptr || !view->HasUnsavedCourseChanges() || view->HasPendingDeepScans() || !view->HasAnalysedCodeZones())
        return;
    const uint64 now = NowMs();
    if (!force) {
        const auto it = t.lastDraftMs.find(item);
        if (it != t.lastDraftMs.end() && now - it->second < DRAFT_INTERVAL_MS)
            return;
    }
    t.lastDraftMs[item]  = now;
    std::string document = GView::App::Course::BuildDraftDocument(window, true);
    if (document.empty())
        return;
    if (document.size() > MAX_STORED_DRAFT_BYTES)
        document = GView::App::Course::BuildDraftDocument(window, false); // the names and comments, without the replay journal
    if (document.empty() || document.size() > MAX_STORED_DRAFT_BYTES) {
        // still too large to be kept: an older, smaller draft must not come back as "your unsaved changes" (the checkpoint
        // still reopens the task)
        if (t.lastDraftHash.erase(item) > 0 || GView::App::Resume::LoadDraft(item).has_value())
            Remove("draft", item);
        return;
    }
    const size_t hash = Learning::DraftContentHash(document);
    if (const auto it = t.lastDraftHash.find(item); it != t.lastDraftHash.end() && it->second == hash)
        return;
    Learning::ResumeDraft draft;
    draft.item     = item;
    draft.savedAt  = Learning::NowUnix();
    draft.document = document;
    draft.sha256   = binding.sha256; // the content the annotations were made on (not what the catalogue says now)
    // the server work the draft started from: kept from an earlier draft of the item, else the work the window loaded or saved
    // (0 when it did neither: any work on the server is then newer, and the student is asked before one replaces the other)
    if (const auto it = t.draftBase.find(item); it != t.draftBase.end())
        draft.baseWorkSavedAt = it->second;
    else {
        uint64 base = 0;
        if (const auto earlier = GView::App::Resume::LoadDraft(item); earlier.has_value())
            base = earlier->baseWorkSavedAt;
        else if (const uint64 revision = view->GetCourseWorkRevision(); revision != 0) {
            const auto* catalogueItem = Learning::GetSession().GetCatalogue().Find(item, true);
            if (catalogueItem != nullptr && catalogueItem->hasMe && catalogueItem->me.workRevision > 0 &&
                static_cast<uint64>(catalogueItem->me.workRevision) == revision)
                base = catalogueItem->me.workSavedAt;
        }
        draft.baseWorkSavedAt = base;
        t.draftBase[item]     = base;
    }
    if (Store("draft", item, Learning::SerializeDraft(draft)))
        t.lastDraftHash[item] = hash;
}

// one pass of the tracker; force: write what is pending now (the page is being hidden)
bool Track(bool force)
{
    if (!GView::Security::Learning::Hooks::IsSessionActive())
        return false;
    static uint64 lastTrackMs = 0;
    const uint64 nowMs        = NowMs();
    if (!force && nowMs - lastTrackMs < TRACK_INTERVAL_MS)
        return false;
    lastTrackMs        = nowMs;
    auto& t            = State();
    const auto student = StudentKey();
    if (student.empty())
        return false;
    if (t.student != student) {
        t         = Tracker{}; // another student / server: nothing carried over
        t.student = student;
    }
    auto* window = FocusedTaskWindow();
    if (window != nullptr) {
        const auto* binding = Learning::GetSession().FindBinding(window->GetObjectPtr());
        Learning::ResumeCheckpoint cp;
        cp.item        = binding->item;
        cp.itemVersion = binding->version;
        cp.view        = std::string(window->GetCurrentViewerKind());
        cp.sha256      = binding->sha256; // the content the window shows (DecideResume compares it with the catalogue)
        cp.memoryOnly  = GView::Security::Learning::Hooks::IsMemoryOnlyObject(window->GetObjectPtr());
        if (cp.view == "Dissasm")
            if (auto* view = window->FindDissasmView(); view != nullptr) {
                const auto place = view->GetResumePlace();
                cp.zone          = place.zone;
                cp.cursorLine    = place.lineInZone;
                cp.rowInView     = place.rowInView;
            }
        const auto text = Learning::SerializeCheckpoint(cp);
        if (text != t.lastCheckpoint && !t.dismissed.contains(cp.item)) {
            t.lastCheckpoint    = text;
            t.pendingCheckpoint = cp;
            t.checkpointPending = true;
            t.changedMs         = NowMs();
        }
        if (Learning::MayKeepLocalDraft(cp.memoryOnly))
            WriteDraft(t, window, *binding, force);
    }
    if (t.checkpointPending && (force || NowMs() - t.changedMs >= CHECKPOINT_DEBOUNCE_MS))
        WriteCheckpoint(t);
    return false; // nothing on the screen changes
}

// the student is done with the item on purpose: its checkpoint (stored or pending) goes, and none is kept for it until it is
// opened again (a window of it may stay open: a correct flag)
void Dismiss(std::string_view item)
{
    auto& t = State();
    t.dismissed.emplace(item);
    if (t.checkpointPending && t.pendingCheckpoint.item == item)
        t.checkpointPending = false;
    if (const auto cp = GView::App::Resume::LoadCheckpoint(); cp.has_value() && cp->item == item)
        Remove("resume", "");
}
} // namespace

// ================================================================================== public ===
bool GView::App::Resume::OnFrame()
{
    return Track(false);
}

void GView::App::Resume::OnPageHidden()
{
    // a reload may follow: what is pending is written now (the debounced write is the guarantee; this is the extra chance)
    Track(true);
}

std::optional<Learning::ResumeCheckpoint> GView::App::Resume::LoadCheckpoint()
{
    const auto text = Load("resume", "", Learning::MAX_CHECKPOINT_TEXT);
    if (!text.has_value())
        return std::nullopt;
    auto cp = Learning::ParseCheckpoint(*text);
    if (!cp.has_value())
        Remove("resume", ""); // damaged: forgotten
    return cp;
}

void GView::App::Resume::ClearCheckpoint()
{
    auto& t             = State();
    t.checkpointPending = false;
    t.lastCheckpoint.clear();
    Remove("resume", "");
}

std::optional<Learning::ResumeDraft> GView::App::Resume::LoadDraft(std::string_view item)
{
    if (!Learning::IsValidItemName(item))
        return std::nullopt;
    const auto text = Load("draft", item, Learning::MAX_DRAFT_BYTES + Learning::MAX_CHECKPOINT_TEXT);
    if (!text.has_value())
        return std::nullopt;
    auto draft = Learning::ParseDraft(*text);
    if (!draft.has_value() || draft->item != item) {
        Remove("draft", item);
        return std::nullopt;
    }
    return draft;
}

void GView::App::Resume::ClearDraft(std::string_view item)
{
    if (!Learning::IsValidItemName(item))
        return;
    auto& t = State();
    t.draftBase.erase(std::string(item));
    t.lastDraftHash.erase(std::string(item));
    t.lastDraftMs.erase(std::string(item));
    t.heldDrafts.erase(std::string(item));
    Remove("draft", item);
}

void GView::App::Resume::HoldDraft(std::string_view item)
{
    if (Learning::IsValidItemName(item))
        State().heldDrafts.emplace(item);
}

void GView::App::Resume::OnTaskOpened(std::string_view item)
{
    auto& t = State();
    t.dismissed.erase(std::string(item));
    t.heldDrafts.erase(std::string(item)); // asked about again now (AfterTaskOpened)
}

void GView::App::Resume::RebaseDraft(std::string_view item, uint64 serverWorkSavedAt)
{
    auto draft = LoadDraft(item);
    if (!draft.has_value())
        return;
    draft->baseWorkSavedAt               = serverWorkSavedAt; // the student chose the draft over that server work: not asked again
    State().draftBase[std::string(item)] = serverWorkSavedAt;
    Store("draft", item, Learning::SerializeDraft(*draft));
}

void GView::App::Resume::OnTaskWindowClosedByUser(const GView::Object* obj)
{
    // the student closed the task on purpose: no reopening it after a reload (the draft stays until Save work)
    const auto* binding = Learning::GetSession().FindBinding(obj);
    if (binding == nullptr || !binding->problem || binding->role != Learning::WorkspaceRole::Student)
        return; // a solution / replay window: the student's own task is still where they left it
    Dismiss(binding->item);
}

void GView::App::Resume::OnLeftOnPurpose()
{
    if (Learning::GetSession().HasSession())
        ClearCheckpoint();
}

void GView::App::Resume::OnFlagCorrect(std::string_view item)
{
    Dismiss(item); // solved: not reopened after a reload, even while its window stays open
}

void GView::App::Resume::OnWorkSaved(std::string_view item)
{
    ClearDraft(item); // the course server has it now
}

Learning::ResumeMode GView::App::Resume::GetMode()
{
    const auto section = Learning::WeekViewSection(Learning::GetSession().GetStatus().serverUrl, Learning::GetSession().GetViewStateKey());
    if (auto ini = Application::GetAppSettings(); ini && !section.empty()) {
        auto sect = ini->GetSection(section);
        if (sect.Exists())
            return Learning::ParseResumeMode(sect.GetValue("ResumeMode").AsStringView().value_or(std::string_view()));
    }
    return Learning::ResumeMode::Ask;
}

void GView::App::Resume::SetMode(Learning::ResumeMode mode)
{
    const auto section = Learning::WeekViewSection(Learning::GetSession().GetStatus().serverUrl, Learning::GetSession().GetViewStateKey());
    auto ini           = Application::GetAppSettings();
    if (!ini || section.empty())
        return;
    // not secret: a choice of the student, next to the order of the weeks (the page mirrors GView.ini in clear)
    (*ini)[section]["ResumeMode"] = std::string(Learning::ResumeModeName(mode));
    Application::SaveAppSettings();
}
