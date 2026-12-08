#include "ScoreBreakdown.hpp"

#include <map>

namespace GView::Security::Learning
{
namespace
{
    ScoreProblemRow RowFromCatalogue(const CatalogueItem& item)
    {
        ScoreProblemRow row;
        row.name      = item.name;
        row.title     = item.title.empty() ? item.name : item.title;
        row.pointsMax = item.pointsMax;
        if (item.hasMe)
        {
            row.attempts = item.me.attempts;
            row.progress = item.me.solved ? ProblemProgress::Solved : (item.me.attempts > 0 ? ProblemProgress::Attempted : ProblemProgress::NotStarted);
        }
        if (row.progress == ProblemProgress::Solved)
        {
            if (item.me.hasPointsAwarded)
                row.awarded = item.me.pointsAwarded;
        }
        else
        {
            row.awarded  = item.hasMe && item.me.hasPointsAwarded ? item.me.pointsAwarded : 0;
            row.worthNow = item.pointsCurrent;
        }
        return row;
    }

    // the server's word for a problem it reports (the catalogue keeps the title and what the problem is worth now)
    void ApplyReport(ScoreProblemRow& row, const ScoreItem& item)
    {
        row.attempts = item.attempts;
        row.progress = item.solved ? ProblemProgress::Solved : (item.attempts > 0 ? ProblemProgress::Attempted : ProblemProgress::NotStarted);
        row.awarded  = item.pointsAwarded;
        if (item.pointsMax > 0)
            row.pointsMax = item.pointsMax;
        if (item.solved)
            row.worthNow.reset();
    }

    void AddRow(ScoreGroup& group, ScoreProblemRow row)
    {
        if (row.progress == ProblemProgress::Solved)
        {
            group.solved++;
            if (!row.awarded.has_value())
                group.unknownSolved++;
        }
        group.awarded += row.awarded.value_or(0);
        group.pointsMax += row.pointsMax;
        group.problems.push_back(std::move(row));
    }

    std::string Plural(uint32 n, std::string_view one, std::string_view many)
    {
        return std::to_string(n) + " " + std::string(n == 1 ? one : many);
    }
} // namespace

std::string_view ProblemProgressName(ProblemProgress p) noexcept
{
    switch (p)
    {
    case ProblemProgress::Solved:
        return "Solved";
    case ProblemProgress::Attempted:
        return "Attempted";
    default:
        return "Not started";
    }
}

std::string FormatSignedPoints(int64 points)
{
    if (points > 0)
        return "+" + std::to_string(points);
    return std::to_string(points);
}

ScoreBreakdown BuildScoreBreakdown(const Catalogue& catalogue, int64 totalScore, const ScoreReport* report)
{
    ScoreBreakdown b;
    b.fromReport = report != nullptr;
    b.total      = report != nullptr ? report->total : totalScore;

    std::map<std::string_view, const ScoreItem*> reported;
    if (report != nullptr)
    {
        b.rejectedEntries = report->rejectedEntries;
        for (const auto& item : report->items)
            reported.emplace(item.problem, &item);
    }

    for (const auto& week : catalogue.weeks)
    {
        if (week.problems.empty())
            continue;
        ScoreGroup group;
        group.kind  = ScoreGroupKind::Week;
        group.title = week.name;
        if (!week.title.empty())
            group.title += " - " + week.title;
        for (const auto& item : week.problems)
        {
            auto row = RowFromCatalogue(item);
            if (auto it = reported.find(item.name); it != reported.end())
            {
                ApplyReport(row, *it->second);
                reported.erase(it);
            }
            AddRow(group, std::move(row));
        }
        b.groups.push_back(std::move(group));
    }

    if (report != nullptr)
    {
        // in the report's order (the map above only says what is left)
        ScoreGroup hidden;
        hidden.kind  = ScoreGroupKind::NoLongerListed;
        hidden.title = "No longer listed";
        for (const auto& item : report->items)
        {
            if (reported.find(item.problem) == reported.end())
                continue;
            ScoreProblemRow row;
            row.name  = item.problem;
            row.title = item.title.empty() ? item.problem : item.title;
            if (const auto& week = item.weekTitle.empty() ? item.week : item.weekTitle; !week.empty())
                row.title = week + ": " + row.title;
            ApplyReport(row, item);
            AddRow(hidden, std::move(row));
        }
        if (!hidden.problems.empty())
            b.groups.push_back(std::move(hidden));

        if (!report->adjustments.empty())
        {
            ScoreGroup adj;
            adj.kind        = ScoreGroupKind::Adjustments;
            adj.title       = "Adjustments";
            adj.adjustments = report->adjustments;
            for (const auto& a : adj.adjustments)
                adj.awarded += a.points;
            b.groups.push_back(std::move(adj));
        }
    }

    for (const auto& g : b.groups)
    {
        if (g.kind == ScoreGroupKind::Adjustments)
        {
            b.adjustments += g.awarded;
            b.adjustmentCount += static_cast<uint32>(g.adjustments.size());
            continue;
        }
        b.problems += static_cast<uint32>(g.problems.size());
        b.solved += g.solved;
        b.awarded += g.awarded;
        b.pointsMax += g.pointsMax;
        b.unknownSolved += g.unknownSolved;
    }
    b.other = b.total - (b.awarded + b.adjustments);
    return b;
}

std::string ScoreGroupCaption(const ScoreGroup& group)
{
    if (group.kind == ScoreGroupKind::Adjustments)
        return group.title + ": " + FormatSignedPoints(group.awarded);
    std::string text = group.title + ": " + std::to_string(group.solved) + " of " + std::to_string(group.problems.size()) + " solved, " +
                       std::to_string(group.awarded) + " of " + std::to_string(group.pointsMax) + " points";
    if (group.unknownSolved > 0)
        text += " (+ unknown)";
    return text;
}

std::vector<std::string> ScoreSummaryLines(const ScoreBreakdown& b)
{
    std::vector<std::string> lines;
    lines.push_back("Total score: " + std::to_string(b.total) + "    Solved: " + std::to_string(b.solved) + " of " + Plural(b.problems, "problem", "problems"));
    std::string points = "Points from the problems above: " + std::to_string(b.awarded) + " of " + std::to_string(b.pointsMax);
    if (b.unknownSolved > 0)
        points += " (" + Plural(b.unknownSolved, "solved problem", "solved problems") + " without the points reported)";
    if (b.adjustmentCount > 0)
        points += "    Adjustments: " + FormatSignedPoints(b.adjustments);
    lines.push_back(std::move(points));
    if (b.other != 0)
    {
        std::string other = "Other points: " + FormatSignedPoints(b.other) + " - ";
        if (b.fromReport)
            other += "counted by the course server but not in its details; ask your teacher if this looks wrong.";
        else if (b.unknownSolved > 0)
            other += "the points of the solved problems above, of weeks no longer listed and changes made by your teacher.";
        else
            other += "points of weeks no longer listed or changes made by your teacher.";
        lines.push_back(std::move(other));
    }
    if (b.rejectedEntries > 0)
        lines.push_back(Plural(b.rejectedEntries, "malformed entry", "malformed entries") + " of the server's details " +
                        (b.rejectedEntries == 1 ? "was" : "were") + " ignored.");
    return lines;
}
} // namespace GView::Security::Learning
