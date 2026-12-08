#pragma once

// Course work and teacher solutions of Learning and Evaluation Mode, the UI side (LearningCourseDialogs.cpp, spec §10.12).
// The "Course" menu of a task window (F12) is built from a pure model (BuildCourseMenuRows) so that it can be unit
// tested; the dialogs and the window handling live in LearningCourseDialogs.cpp.

#include "Internal.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace GView::Security::Learning
{
class LockedBuffer;
struct CatalogueItem;
struct SubmissionWork;
} // namespace GView::Security::Learning

namespace GView::App::Course
{
using GView::Security::Learning::WorkspaceRole;

enum class CourseAction : uint8 {
    ProblemList,         // Problem list (server window): the Learning window, this task selected
    TaskRequirement,     // Task requirement: the description of the problem (ShowTaskRequirement, also F9)
    ScoreDetails,        // Score details: the student's points per problem and week (ShowLearningScoreDialog)
    SaveWork,            // Save work to course
    ResumeWork,          // Resume work from course
    CompareSolution,     // Compare with the teacher's solution
    ReplaySolution,      // Replay the teacher's solution
    CourseNote,          // Course note (Hooks::OpenNoteForObject)
    SubmitFlag,          // Submit flag
    PublishSolution,     // course staff: Publish solution...
    EditReplayJournal,   // course staff: Edit replay journal... (the viewer command)
    CloseSolutionWindow, // a solution / replay window: Close solution window
    ResetTaskFile,       // Reset the task file to the original (download it again, replace the local copy, reopen)
};

// the course work feature as seen by the menu
enum class WorkState : uint8 {
    Hidden,       // the server / the policy has no course work (WorkAvailability::Absent): no row at all
    Disabled,     // turned off by the teacher (policy or 403)
    NotConnected, // the session is not Active
    Available,
};

struct CourseMenuContext {
    WorkspaceRole role{ WorkspaceRole::Student };
    WorkState work{ WorkState::Hidden };
    bool hasDissasmView{ false };  // the window has a disassembly view (the work document is built from it)
    uint64 workSavedAt{ 0 };       // the catalogue's me.workSavedAt (0: nothing saved on the server)
    bool solutionAvailable{ false }; // the catalogue's solutionAvailable
    bool solutionHasReplay{ false };
    bool canPublishSolutions{ false }; // LearningSession::CanPublishSolutions
    bool courseStaff{ false };         // LearningSession::IsCourseStaff (the replay journal editor)
    bool notesAvailable{ false };
    bool canSubmit{ false };
    bool canOpenItems{ false }; // LearningSession::CanOpenItems (a download is possible: Reset the task file)
    bool memoryTask{ false };   // the task is kept in memory (delivery or policy): there is no file that could have changed
    uint64 documentSize{ 0 }; // the size of the work document of the window (0: not known / nothing analysed yet)
    uint32 replaySteps{ 0 };  // the events of the replay journal of the window
};

struct CourseMenuRow {
    CourseAction action{ CourseAction::SaveWork };
    std::string caption;
    std::string detail;  // the second column: a size, a date, why the row is disabled
    bool enabled{ true }; // a disabled row is shown grayed out; choosing it shows the detail
};

// The rows of the Course menu, in order. Every window starts with Problem list (back to the catalogue), Task requirement
// (the only way to it in the viewers that keep F9 for themselves) and Score details. Student windows:
// Save / Resume (when the server has course work), Compare / Replay (when a solution is published for the student / it has a
// replay), Course note (notes on), Submit flag (submissions on), Reset the task file (last; disabled while nothing can be
// downloaded); course staff add Publish solution... and Edit replay journal... before it. Solution / Replay windows: Close
// solution window.
std::vector<CourseMenuRow> BuildCourseMenuRows(const CourseMenuContext& ctx);

// The teacher's solution opened from the Learning window, without a student window: from the local task file (file mode,
// `file` not empty) or from a copy of the delivered bytes (`bytes`, shown under `name`; memory only). Same roles and
// document handling as OpenSolutionCompare, no tiling. False when nothing was opened (the error was shown).
struct SolutionSource {
    std::filesystem::path file;
    std::string name;
    GView::Security::Learning::LockedBuffer* bytes{ nullptr };
};
bool OpenSolutionStandalone(const GView::Security::Learning::CatalogueItem& item, uint32 itemVersion, const SolutionSource& source, bool replay);

// After a task window was opened from the catalogue (LearningModeWindow::OpenDelivered / OpenLocalCopy):
//   ask = true  (Open): when the server has saved work for it and the window is still empty, asks whether to load it;
//   ask = false (Open with work): loads the saved work without asking (import semantics: the document wins, nothing deleted).
// The document is applied once the disassembly is analysed (the window is clean then).
void OfferResumeCourseWork(std::string_view itemName, bool ask);

// "Open with work" on a task that is already open: the saved work of the server added to that student's window, as Resume
// work from the Course menu does (import semantics: the document wins, nothing deleted)
void ResumeCourseWorkIn(FileWindow* window);

// Saves the disassembly cache (names, comments, the replay journal) of a student's task window now: a window closed by GView
// itself (Reset the task file) does not save it on its own
void SaveTaskWindowCache(FileWindow* window);

// The course work document of a student's task window (the one Save work to course sends), for the local draft of "resume
// where I left off"; empty when it is not such a window or nothing is analysed yet
std::string BuildDraftDocument(FileWindow* window, bool includeReplay);

// The work of `problem` that goes with a flag submission when the policy asks for it (submission.attachWork): the work
// document of a student's window of the problem (meta.kind "submission"; the window of `preferred` when it is one, else
// the student window of the problem with a disassembly view and the longest journal), through the fallback chain of
// PrepareSubmissionWork within maxBytes, or why nothing is attached. Shows nothing; the course work state of the window
// (saved revision, unsaved changes, the local draft) is not touched.
GView::Security::Learning::SubmissionWork BuildSubmissionWork(std::string_view problem, const GView::Object* preferred, size_t maxBytes);

// The line of the Submit flag dialog that says what goes with the flag (pure): "Sent with the flag: your work in this
// task (57 replay steps, 12.3 KiB)." / "No work is attached: ..."
std::string DescribeSubmissionWork(const GView::Security::Learning::SubmissionWork& work, size_t maxBytes);
} // namespace GView::App::Course
