#pragma once

// Score details of Learning and Evaluation Mode (pure, unit tested; shown by App/LearningScoreDialog.cpp): the points of
// the student per problem, grouped by week, from the catalogue (the visible weeks) and, when the server has it, the
// GetScore report (also the weeks no longer visible, and the manual adjustments).

#include "LearningProtocol.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace GView::Security::Learning
{
enum class ProblemProgress : uint8 { NotStarted, Attempted, Solved };
std::string_view ProblemProgressName(ProblemProgress p) noexcept; // "Solved", "Attempted", "Not started"

struct ScoreProblemRow {
    std::string name;
    std::string title;
    ProblemProgress progress{ ProblemProgress::NotStarted };
    uint32 attempts{ 0 };
    std::optional<int64> awarded; // nullopt: solved, but the server did not say how many points it gave
    int64 pointsMax{ 0 };
    std::optional<int64> worthNow; // what a correct answer gives now: the unsolved problems of the catalogue only
};

enum class ScoreGroupKind : uint8 { Week, NoLongerListed, Adjustments };

struct ScoreGroup {
    ScoreGroupKind kind{ ScoreGroupKind::Week };
    std::string title;
    std::vector<ScoreProblemRow> problems;
    std::vector<ScoreAdjustment> adjustments; // the Adjustments group only
    uint32 solved{ 0 };
    int64 awarded{ 0 }; // the known points of its problems (Adjustments: their sum)
    int64 pointsMax{ 0 };
    uint32 unknownSolved{ 0 }; // solved problems whose points are unknown
};

struct ScoreBreakdown {
    bool fromReport{ false };
    std::vector<ScoreGroup> groups; // the weeks of the catalogue (its order, weeks without problems left out), then
                                    // "No longer listed", then "Adjustments" (each only when not empty)
    int64 total{ 0 };
    // every problem row of every group
    uint32 problems{ 0 };
    uint32 solved{ 0 };
    int64 awarded{ 0 }; // known points only
    int64 pointsMax{ 0 };
    uint32 unknownSolved{ 0 };
    int64 adjustments{ 0 };
    uint32 adjustmentCount{ 0 };
    int64 other{ 0 };            // total - (awarded + adjustments): what the rows do not explain
    uint32 rejectedEntries{ 0 }; // entries of the report that were dropped
};

// report: nullptr when the server has no GetScore (or it failed); its items override the catalogue's "me" data of the
// same problem, the ones of problems not in the catalogue go to "No longer listed"
ScoreBreakdown BuildScoreBreakdown(const Catalogue& catalogue, int64 totalScore, const ScoreReport* report);

// "+5", "-3", "0"
std::string FormatSignedPoints(int64 points);
// the text of a group row: "Week 1 - Getting started: 2 of 3 solved, 150 of 250 points" / "Adjustments: +5"
std::string ScoreGroupCaption(const ScoreGroup& group);
// the lines under the list: the totals, then the remainder with its explanation (only when it is not zero)
std::vector<std::string> ScoreSummaryLines(const ScoreBreakdown& breakdown);
} // namespace GView::Security::Learning
