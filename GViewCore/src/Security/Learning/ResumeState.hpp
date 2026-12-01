#pragma once

// "Resume where I left off" (Learning and Evaluation Mode): what GView keeps locally so that, after the page reloaded or
// GView crashed and the student reconnected, the problem they were working on opens again in the same viewer at the same
// place, with their unsaved names and comments (task files on disk only). Pure: no I/O, no globals; the storage is the
// caller's (the encrypted storage of the page in the web build, a file next to the task manifest on the desktop).
//
// Two records:
//  - the checkpoint (one per course server and student, a few hundred bytes): the item, the checksum / version of its
//    content, the viewer, the place in it, when it was saved and whether the task is memory-only. Never task content.
//  - the draft (per item, task files on disk only): the course work document (the same one Save work to course sends)
//    with the time it was written and the server work it started from.

#include "LearningProtocol.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace GView::Security::Learning
{
constexpr size_t MAX_CHECKPOINT_TEXT  = 1024; // a checkpoint is a few hundred bytes; anything longer is not one
constexpr size_t MAX_VIEW_NAME_LENGTH = 32;
constexpr size_t MAX_DRAFT_BYTES      = 8u << 20; // a draft is a work document (the server caps those at a few MiB)

struct ResumeCheckpoint {
    std::string item;         // IsValidItemName
    std::string sha256;       // lowercase hex of the content when saved; empty when the server sent none
    uint32 itemVersion{ 0 };  // X-GView-Item-Version (0: unknown)
    std::string view;         // the viewer ("Dissasm", "Buffer", ...): letters, digits, ' ', '.', '_', '-'
    uint32 zone{ 0 };         // the disassembly zone (0xFFFFFFFF: the line is absolute; 0 for the other viewers)
    uint64 cursorLine{ 0 };   // the line of the cursor in the zone (the place survives other zones being collapsed)
    uint64 rowInView{ 0 };    // the row of the cursor on the screen (its distance from the first visible line)
    uint64 savedAt{ 0 };      // unix seconds
    bool memoryOnly{ false }; // the task was kept in memory: nothing but this record is kept for it

    bool operator==(const ResumeCheckpoint&) const = default;
};

// "v=1;item=...;sha=...;ver=...;view=...;zone=...;line=...;row=...;at=...;mem=0|1"
std::string SerializeCheckpoint(const ResumeCheckpoint& checkpoint);
// nullopt for anything that is not a well-formed checkpoint (never throws): unknown version, bad item name, a checksum
// that is not 64 lowercase hex characters, a view name with other characters, numbers that do not parse, too long
std::optional<ResumeCheckpoint> ParseCheckpoint(std::string_view text);

// what to do with a checkpoint once the catalogue is known
enum class ResumeAction : uint8 {
    Drop,     // the item is gone or can not be opened: forget the checkpoint (and say why)
    OpenOnly, // the content changed since: open the item, without the place and the draft (and say so)
    Restore,  // open it in the saved viewer, apply the draft (disk), go to the saved place
};
struct ResumeDecision {
    ResumeAction action{ ResumeAction::Drop };
    std::string reason; // for the student when the action is not Restore
};
// item: the catalogue item of the checkpoint (nullptr: not in the catalogue); canOpenItems: the session can download now
ResumeDecision DecideResume(const ResumeCheckpoint& checkpoint, const CatalogueItem* item, bool canOpenItems);

// The local draft of the annotations: only for task files on disk. A memory-only task leaves nothing derived from its
// content on the computer (LearningHooks: IsMemoryOnlyObject); its checkpoint keeps the place only.
constexpr bool MayKeepLocalDraft(bool memoryOnly) noexcept
{
    return !memoryOnly;
}

struct ResumeDraft {
    std::string item;
    std::string sha256;          // of the content the annotations were made on
    uint64 savedAt{ 0 };         // unix seconds
    uint64 baseWorkSavedAt{ 0 }; // the catalogue's me.workSavedAt when the draft started (0: nothing on the server then)
    std::string document;        // the course work document (DissasmViewer BuildWorkDocumentText)

    bool operator==(const ResumeDraft&) const = default;
};
// the header line ("v=1;item=...;sha=...;at=...;base=...") then the document
std::string SerializeDraft(const ResumeDraft& draft);
// nullopt for anything malformed, a document larger than MAX_DRAFT_BYTES or an empty document (never throws)
std::optional<ResumeDraft> ParseDraft(std::string_view text);

// A hash of a work document without the time it was built at (its meta.savedAt): two drafts of the same annotations hash
// the same, so an unchanged draft is not written again
size_t DraftContentHash(std::string_view document);

// Which annotations to restore: the local draft, the work saved on the course server, or ask the student when both changed
// since the draft started (the server work was saved again from somewhere else).
enum class WorkSource : uint8 { None, LocalDraft, Server, Ask };
WorkSource ChooseWorkSource(const ResumeDraft* draft, uint64 serverWorkSavedAt);

// Per course server and student (the [LearningCourse.*] section of the catalogue view, not secret): ask before reopening, or
// reopen with a short notice the student can cancel
enum class ResumeMode : uint8 { Ask, Automatic };
std::string_view ResumeModeName(ResumeMode mode) noexcept;  // "ask" / "automatic"
ResumeMode ParseResumeMode(std::string_view text) noexcept; // anything else -> Ask
} // namespace GView::Security::Learning
