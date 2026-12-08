#include "LearningCourse.hpp"
#include "Learning/LearningProtocol.hpp"
#include "DissasmReplayEditor.hpp"

#include <catch.hpp>

using namespace GView::App::Course;
using GView::Security::Learning::WorkspaceRole;
namespace DV = GView::View::DissasmViewer;

namespace
{
std::vector<CourseAction> Actions(const std::vector<CourseMenuRow>& rows)
{
    std::vector<CourseAction> actions;
    for (const auto& row : rows)
        actions.push_back(row.action);
    return actions;
}

const CourseMenuRow& RowOf(const std::vector<CourseMenuRow>& rows, CourseAction action)
{
    for (const auto& row : rows)
        if (row.action == action)
            return row;
    FAIL("no row for the action");
    return rows.front();
}

CourseMenuContext StudentContext()
{
    CourseMenuContext ctx;
    ctx.role           = WorkspaceRole::Student;
    ctx.work           = WorkState::Available;
    ctx.hasDissasmView = true;
    ctx.canOpenItems   = true;
    return ctx;
}
} // namespace

//================================================================================== the Course menu ===
TEST_CASE("CourseMenuStudentWithoutSavedWork", "[learningcourse]")
{
    auto ctx         = StudentContext();
    ctx.documentSize = 12 * 1024 + 300;
    ctx.replaySteps  = 57;
    const auto rows  = BuildCourseMenuRows(ctx);
    REQUIRE(
          Actions(rows) == std::vector<CourseAction>{ CourseAction::ProblemList,
                                                      CourseAction::TaskRequirement,
                                                      CourseAction::ScoreDetails,
                                                      CourseAction::SaveWork,
                                                      CourseAction::ResumeWork,
                                                      CourseAction::ResetTaskFile });
    REQUIRE(rows[3].enabled);
    REQUIRE(rows[3].caption == "Save work to course");
    REQUIRE(rows[3].detail == "12.3 KiB, 57 replay steps");
    // nothing saved on the server: Resume is shown, disabled, and says why
    REQUIRE_FALSE(rows[4].enabled);
    REQUIRE(rows[4].detail == "(no saved work)");
}

TEST_CASE("CourseMenuStudentWithSolution", "[learningcourse]")
{
    auto ctx              = StudentContext();
    ctx.workSavedAt       = 1760000000;
    ctx.solutionAvailable = true;
    ctx.solutionHasReplay = true;
    ctx.notesAvailable    = true;
    ctx.canSubmit         = true;
    const auto rows       = BuildCourseMenuRows(ctx);
    REQUIRE(
          Actions(rows) == std::vector<CourseAction>{ CourseAction::ProblemList,
                                                      CourseAction::TaskRequirement,
                                                      CourseAction::ScoreDetails,
                                                      CourseAction::SaveWork,
                                                      CourseAction::ResumeWork,
                                                      CourseAction::CompareSolution,
                                                      CourseAction::ReplaySolution,
                                                      CourseAction::CourseNote,
                                                      CourseAction::SubmitFlag,
                                                      CourseAction::ResetTaskFile });
    for (const auto& row : rows)
        REQUIRE(row.enabled);
    REQUIRE(RowOf(rows, CourseAction::ResumeWork).detail.rfind("saved ", 0) == 0);
    REQUIRE(RowOf(rows, CourseAction::CompareSolution).caption == "Compare with the teacher's solution");
    REQUIRE(RowOf(rows, CourseAction::ReplaySolution).caption == "Replay the teacher's solution");
    // no staff rows for a student
    REQUIRE(Actions(rows).size() == 10);

    // a solution without a replay: no Replay row
    ctx.solutionHasReplay = false;
    const auto noReplay   = BuildCourseMenuRows(ctx);
    REQUIRE(RowOf(noReplay, CourseAction::CompareSolution).enabled);
    for (const auto& row : noReplay)
        REQUIRE(row.action != CourseAction::ReplaySolution);
}

TEST_CASE("CourseMenuStaff", "[learningcourse]")
{
    auto ctx                = StudentContext();
    ctx.canPublishSolutions = true;
    ctx.courseStaff         = true;
    const auto rows         = BuildCourseMenuRows(ctx);
    REQUIRE(
          Actions(rows) == std::vector<CourseAction>{ CourseAction::ProblemList,
                                                      CourseAction::TaskRequirement,
                                                      CourseAction::ScoreDetails,
                                                      CourseAction::SaveWork,
                                                      CourseAction::ResumeWork,
                                                      CourseAction::PublishSolution,
                                                      CourseAction::EditReplayJournal,
                                                      CourseAction::ResetTaskFile });
    REQUIRE(RowOf(rows, CourseAction::PublishSolution).enabled);
    REQUIRE(RowOf(rows, CourseAction::EditReplayJournal).enabled);

    // a teacher-notes-only token (no solutions): the editor, no Publish
    ctx.canPublishSolutions = false;
    const auto notesStaff   = BuildCourseMenuRows(ctx);
    REQUIRE(
          Actions(notesStaff) == std::vector<CourseAction>{ CourseAction::ProblemList,
                                                            CourseAction::TaskRequirement,
                                                            CourseAction::ScoreDetails,
                                                            CourseAction::SaveWork,
                                                            CourseAction::ResumeWork,
                                                            CourseAction::EditReplayJournal,
                                                            CourseAction::ResetTaskFile });

    // a window without a disassembly view: the rows that need it are disabled with the reason
    ctx.canPublishSolutions = true;
    ctx.hasDissasmView      = false;
    const auto noView       = BuildCourseMenuRows(ctx);
    REQUIRE_FALSE(RowOf(noView, CourseAction::SaveWork).enabled);
    REQUIRE(RowOf(noView, CourseAction::SaveWork).detail == "this window has no disassembly view");
    REQUIRE_FALSE(RowOf(noView, CourseAction::PublishSolution).enabled);
    REQUIRE_FALSE(RowOf(noView, CourseAction::EditReplayJournal).enabled);
}

TEST_CASE("CourseMenuWorkStates", "[learningcourse]")
{
    // a server without course work: no Save / Resume / Compare at all (the solution flag of the catalogue does not matter)
    auto ctx              = StudentContext();
    ctx.work              = WorkState::Hidden;
    ctx.solutionAvailable = true;
    ctx.canSubmit         = true;
    REQUIRE(
          Actions(BuildCourseMenuRows(ctx)) ==
          std::vector<CourseAction>{
                CourseAction::ProblemList, CourseAction::TaskRequirement, CourseAction::ScoreDetails, CourseAction::SubmitFlag, CourseAction::ResetTaskFile });

    // turned off by the teacher: shown, disabled, with the reason
    ctx.work        = WorkState::Disabled;
    ctx.workSavedAt = 1760000000;
    auto rows       = BuildCourseMenuRows(ctx);
    REQUIRE(
          Actions(rows) == std::vector<CourseAction>{ CourseAction::ProblemList,
                                                      CourseAction::TaskRequirement,
                                                      CourseAction::ScoreDetails,
                                                      CourseAction::SaveWork,
                                                      CourseAction::ResumeWork,
                                                      CourseAction::CompareSolution,
                                                      CourseAction::SubmitFlag,
                                                      CourseAction::ResetTaskFile });
    for (const auto action : { CourseAction::SaveWork, CourseAction::ResumeWork, CourseAction::CompareSolution }) {
        REQUIRE_FALSE(RowOf(rows, action).enabled);
        REQUIRE(RowOf(rows, action).detail == "disabled by your teacher");
    }
    REQUIRE(RowOf(rows, CourseAction::SubmitFlag).enabled);

    // not connected (expired policy, reconnecting)
    ctx.work = WorkState::NotConnected;
    rows     = BuildCourseMenuRows(ctx);
    REQUIRE_FALSE(RowOf(rows, CourseAction::SaveWork).enabled);
    REQUIRE(RowOf(rows, CourseAction::SaveWork).detail == "not connected to the course");
    REQUIRE_FALSE(RowOf(rows, CourseAction::CompareSolution).enabled);
}

TEST_CASE("CourseMenuSolutionWindows", "[learningcourse]")
{
    // the windows of a teacher's solution are read only: besides the problem list, the only command closes them (also for course staff)
    for (const auto role : { WorkspaceRole::Solution, WorkspaceRole::Replay }) {
        auto ctx                = StudentContext();
        ctx.role                = role;
        ctx.workSavedAt         = 1760000000;
        ctx.solutionAvailable   = true;
        ctx.solutionHasReplay   = true;
        ctx.canPublishSolutions = true;
        ctx.courseStaff         = true;
        ctx.notesAvailable      = true;
        ctx.canSubmit           = true;
        const auto rows         = BuildCourseMenuRows(ctx);
        REQUIRE(
              Actions(rows) == std::vector<CourseAction>{
                                     CourseAction::ProblemList, CourseAction::TaskRequirement, CourseAction::ScoreDetails, CourseAction::CloseSolutionWindow });
        REQUIRE(rows[3].enabled);
        REQUIRE(rows[3].caption == "Close solution window");
    }
}

TEST_CASE("CourseMenuProblemListFirst", "[learningcourse]")
{
    // the way back to the catalogue: the first row of every window, enabled in every state
    for (const auto role : { WorkspaceRole::Student, WorkspaceRole::Solution, WorkspaceRole::Replay })
        for (const auto work : { WorkState::Hidden, WorkState::Disabled, WorkState::NotConnected, WorkState::Available }) {
            auto ctx        = StudentContext();
            ctx.role        = role;
            ctx.work        = work;
            const auto rows = BuildCourseMenuRows(ctx);
            REQUIRE_FALSE(rows.empty());
            REQUIRE(rows[0].action == CourseAction::ProblemList);
            REQUIRE(rows[0].enabled);
            REQUIRE(rows[0].caption == "Problem list (server window)");
        }
}

TEST_CASE("CourseMenuTaskRequirementSecond", "[learningcourse]")
{
    // the way to the requirement where F9 belongs to the viewer: second in every window, enabled in every state
    for (const auto role : { WorkspaceRole::Student, WorkspaceRole::Solution, WorkspaceRole::Replay })
        for (const auto work : { WorkState::Hidden, WorkState::Disabled, WorkState::NotConnected, WorkState::Available }) {
            auto ctx           = StudentContext();
            ctx.role           = role;
            ctx.work           = work;
            ctx.hasDissasmView = false;
            ctx.canOpenItems   = false;
            const auto rows    = BuildCourseMenuRows(ctx);
            REQUIRE(rows.size() >= 2);
            REQUIRE(rows[1].action == CourseAction::TaskRequirement);
            REQUIRE(rows[1].enabled);
            REQUIRE(rows[1].caption == "Task requirement");
        }
}

TEST_CASE("CourseMenuScoreDetailsThird", "[learningcourse]")
{
    // the points of the whole course: third in every window, enabled in every state (the dialog says what it can show)
    for (const auto role : { WorkspaceRole::Student, WorkspaceRole::Solution, WorkspaceRole::Replay })
        for (const auto work : { WorkState::Hidden, WorkState::Disabled, WorkState::NotConnected, WorkState::Available }) {
            auto ctx           = StudentContext();
            ctx.role           = role;
            ctx.work           = work;
            ctx.hasDissasmView = false;
            ctx.canOpenItems   = false;
            const auto rows    = BuildCourseMenuRows(ctx);
            REQUIRE(rows.size() >= 3);
            REQUIRE(rows[2].action == CourseAction::ScoreDetails);
            REQUIRE(rows[2].enabled);
            REQUIRE(rows[2].caption == "Score details");
        }
}

TEST_CASE("CourseMenuResetTaskFile", "[learningcourse]")
{
    // the last row of a student window; enabled when a download is possible
    auto ctx  = StudentContext();
    auto rows = BuildCourseMenuRows(ctx);
    REQUIRE(rows.back().action == CourseAction::ResetTaskFile);
    REQUIRE(rows.back().enabled);
    REQUIRE(rows.back().caption == "Reset the task file to the original");
    ctx.canOpenItems = false;
    rows             = BuildCourseMenuRows(ctx);
    REQUIRE_FALSE(RowOf(rows, CourseAction::ResetTaskFile).enabled);
    REQUIRE(RowOf(rows, CourseAction::ResetTaskFile).detail == "not available now: reconnect to the course");
    // a task kept in memory has no file that could have changed
    ctx.canOpenItems = true;
    ctx.memoryTask   = true;
    rows             = BuildCourseMenuRows(ctx);
    REQUIRE_FALSE(RowOf(rows, CourseAction::ResetTaskFile).enabled);
    REQUIRE(RowOf(rows, CourseAction::ResetTaskFile).detail == "kept in memory only: it can not change");
    // the windows of a teacher's solution are not the student's file: no reset there
    for (const auto role : { WorkspaceRole::Solution, WorkspaceRole::Replay }) {
        ctx.role = role;
        for (const auto& row : BuildCourseMenuRows(ctx))
            REQUIRE(row.action != CourseAction::ResetTaskFile);
    }
}

//================================================================================== the Submit flag dialog ===
TEST_CASE("SubmitDialogWorkLine", "[learningcourse]")
{
    namespace L = GView::Security::Learning;
    L::SubmissionWork work;
    work.document    = std::string(12595, 'x'); // the size is what counts here
    work.hasReplay   = true;
    work.replaySteps = 57;
    REQUIRE(DescribeSubmissionWork(work, 1024 * 1024) == "Sent with the flag: your work in this task (57 replay steps, 12.3 KiB).");
    work.hasReplay   = false;
    work.replaySteps = 0;
    REQUIRE(DescribeSubmissionWork(work, 1024 * 1024) == "Sent with the flag: your work in this task (annotations only, 12.3 KiB).");
    work.replayOmitted = "too_large";
    REQUIRE(DescribeSubmissionWork(work, 1024 * 1024) == "Sent with the flag: your work in this task (12.3 KiB, without the replay: too large).");
    REQUIRE(DescribeSubmissionWork(L::SubmissionWork::Omitted(L::SUBMISSION_WORK_NO_WINDOW), 0) == "No work is attached: the task is not open in a window.");
    REQUIRE(
          DescribeSubmissionWork(L::SubmissionWork::Omitted(L::SUBMISSION_WORK_NO_DISASSEMBLY), 0) ==
          "No work is attached: the task is not open in a disassembly view.");
    REQUIRE(
          DescribeSubmissionWork(L::SubmissionWork::Omitted(L::SUBMISSION_WORK_NOT_ANALYSED), 0) ==
          "No work is attached: nothing is analysed in the disassembly yet.");
    REQUIRE(
          DescribeSubmissionWork(L::SubmissionWork::Omitted(L::SUBMISSION_WORK_TOO_LARGE), 2 * 1024 * 1024) ==
          "No work is attached: your work exceeds the 2.0 MiB limit.");
    REQUIRE(DescribeSubmissionWork(L::SubmissionWork::Omitted(L::SUBMISSION_WORK_INVALID), 0) == "No work is attached: the work document could not be built.");
    // every line fits the dialog (88 columns)
    work.replaySteps = 4000000000u;
    work.hasReplay   = true;
    work.replayOmitted.clear();
    work.document = std::string(2 * 1024 * 1024 - 1, 'x');
    REQUIRE(DescribeSubmissionWork(work, 2 * 1024 * 1024).size() <= 88);
}

//================================================================================== the replay editor rows ===
TEST_CASE("ReplayEditorRows", "[learningcourse]")
{
    using Kind   = DV::DissasmReplayEvent::Kind;
    using Anchor = DV::DissasmCommentAnchor::Kind;
    DV::DissasmReplayJournal journal;
    journal.startedAt = 1760000000;
    journal.zones.push_back({ 0x400, 0x401000 });

    DV::DissasmReplayEvent visit;
    visit.kind                = Kind::Visit;
    visit.time                = 5;
    visit.place.anchor.kind   = Anchor::Instruction;
    visit.place.anchor.address = 0x10;
    journal.events.push_back(visit);

    DV::DissasmReplayEvent jump;
    jump.kind                 = Kind::Jump;
    jump.time                 = 47;
    jump.from                 = visit.place;
    jump.place.anchor.kind    = Anchor::Label;
    jump.place.anchor.address = 0x80;
    jump.jumpKind             = DV::DissasmReplayJumpKind::Follow;
    jump.mnemonic             = "call";
    journal.events.push_back(jump);

    DV::DissasmReplayEvent rename;
    rename.kind  = Kind::Edit;
    rename.time  = 47 + 185;
    rename.place = jump.place;
    DV::DissasmReplayEdit edit;
    edit.kind    = DV::DissasmEdit::Kind::LabelName;
    edit.before  = "sub_401080";
    edit.after   = "decrypt";
    rename.edit  = edit;
    journal.events.push_back(rename);

    DV::DissasmReplayEvent import;
    import.kind         = Kind::Import;
    import.time         = 232 + 3700;
    import.importSource = DV::DissasmReplayImportSource::ServerWork;
    journal.events.push_back(import);

    DV::DissasmReplayEvent analysis;
    analysis.kind = Kind::Reanalysis;
    analysis.time = import.time;
    journal.events.push_back(analysis);

    auto row = DV::FormatReplayRow(journal, 0);
    REQUIRE(row[0] == "1");
    REQUIRE(row[1] == "+5s");
    REQUIRE(row[2] == "visit");
    REQUIRE(row[3] == "0x401010");
    REQUIRE(row[4] == "visit 0x401010");

    row = DV::FormatReplayRow(journal, 1);
    REQUIRE(row[0] == "2");
    REQUIRE(row[1] == "+42s");
    REQUIRE(row[2] == "jump");
    REQUIRE(row[3] == "0x401080");
    REQUIRE(row[4].find("call") != std::string::npos);
    REQUIRE(row[4].find("0x401010") != std::string::npos);

    row = DV::FormatReplayRow(journal, 2);
    REQUIRE(row[1] == "+3m05s");
    REQUIRE(row[2] == "edit");
    REQUIRE(row[3] == "0x401080 decrypt"); // a rename: the new name with the address
    REQUIRE(row[4] == "rename 0x401080 sub_401080 -> decrypt");

    row = DV::FormatReplayRow(journal, 3);
    REQUIRE(row[1] == "+1h01m");
    REQUIRE(row[2] == "import");
    REQUIRE(row[3].empty());
    REQUIRE(row[4] == "saved work loaded from the course");

    row = DV::FormatReplayRow(journal, 4);
    REQUIRE(row[1] == "+0s");
    REQUIRE(row[2] == "analysis");
    REQUIRE(row[3] == "zone @ 0x400");

    // outside the journal: empty
    for (const auto& cell : DV::FormatReplayRow(journal, 5))
        REQUIRE(cell.empty());

    REQUIRE(DV::FormatReplayDelta(0) == "+0s");
    REQUIRE(DV::FormatReplayDelta(59) == "+59s");
    REQUIRE(DV::FormatReplayDelta(60) == "+1m00s");
    REQUIRE(DV::FormatReplayDelta(3599) == "+59m59s");
    REQUIRE(DV::FormatReplayDelta(7260) == "+2h01m");

    // the markers: no address, the text says how long; deleted like any other row
    DV::DissasmReplayEvent idle;
    idle.kind    = Kind::Idle;
    idle.time    = analysis.time + 125;
    idle.seconds = 120;
    journal.events.push_back(idle);
    DV::DissasmReplayEvent session;
    session.kind = Kind::Session;
    session.time = idle.time + 7260;
    journal.events.push_back(session);

    row = DV::FormatReplayRow(journal, 5);
    REQUIRE(row[0] == "6");
    REQUIRE(row[1] == "+2m05s");
    REQUIRE(row[2] == "idle");
    REQUIRE(row[3].empty());
    REQUIRE(row[4] == "no activity for 2m00s");

    row = DV::FormatReplayRow(journal, 6);
    REQUIRE(row[1] == "+2h01m");
    REQUIRE(row[2] == "session");
    REQUIRE(row[3].empty());
    REQUIRE(row[4] == "work continued in a new window after 2h01m");

    REQUIRE(journal.Erase(5));
    REQUIRE(journal.events.size() == 6);
    REQUIRE(DV::FormatReplayRow(journal, 5)[2] == "session");
    REQUIRE(journal.EraseVisits(0, journal.events.size()) == 1); // the visit only
    REQUIRE(journal.events.back().kind == Kind::Session);
}
