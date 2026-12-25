#include "tests_dissasm_fixture.hpp"

// the state of the button of a collapsible zone (Instance::RegisterStructureCollapseButton draws it from the cached lines)
enum class ZoneButton : uint8 { None, Expanded, Collapsed };

static ZoneButton GetZoneButton(const DissasmAsmPreCacheLine& line)
{
    if (!line.shouldAddButton)
        return ZoneButton::None;
    return line.isZoneCollapsed ? ZoneButton::Collapsed : ZoneButton::Expanded;
}

// the buttons of the lines cached for a view that starts at `firstLine`: the lines are moved in the cache as when they are drawn, then read
// twice (a paint that did not move the view uses the cached lines again)
static std::vector<ZoneButton> GetCachedButtons(DissasmTestInstance& test, uint32 firstLine, uint32 count)
{
    auto& cache = test.zone->asmPreCacheData;
    cache.Clear();
    for (uint32 i = 0; i < count; i++) {
        auto line = test.GetCurrentAsmLine(firstLine + i);
        cache.cachedAsmLines.push_back(std::move(line));
    }
    std::vector<ZoneButton> result;
    for (uint32 paint = 0; paint < 2; paint++) {
        cache.Reset();
        std::vector<ZoneButton> buttons;
        while (const auto* line = cache.GetLine())
            buttons.push_back(GetZoneButton(*line));
        REQUIRE(buttons.size() == count);
        if (paint > 0)
            REQUIRE(buttons == result);
        result = std::move(buttons);
    }
    cache.Clear();
    return result;
}

using Buttons            = std::vector<ZoneButton>;
using CollapseType       = DissasmCodeZone::CollapseExpandType;
constexpr auto NONE      = ZoneButton::None;
constexpr auto EXPANDED  = ZoneButton::Expanded;
constexpr auto COLLAPSED = ZoneButton::Collapsed;

TEST_CASE("CollapsibleZoneButtonFollowsTheState", "[Dissasm]CollapsibleZones")
{
    DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize);
    REQUIRE(GetCachedButtons(test, 0, 6) == Buttons{ NONE, NONE, NONE, NONE, NONE, NONE });

    // only the first line of an expanded zone has the button
    REQUIRE(test.AddCollpasibleZone(1, 4));
    REQUIRE(GetCachedButtons(test, 0, 6) == Buttons{ NONE, EXPANDED, NONE, NONE, NONE, NONE });

    // the button and SPACE negate the state, the menu entries ask for one
    REQUIRE(test.CheckCollapseOrExtendZone(1, CollapseType::NegateCurrentState));
    REQUIRE(GetCachedButtons(test, 0, 6) == Buttons{ NONE, COLLAPSED, NONE, NONE, NONE, NONE });
    REQUIRE(test.CheckCollapseOrExtendZone(1, CollapseType::NegateCurrentState));
    REQUIRE(GetCachedButtons(test, 0, 6) == Buttons{ NONE, EXPANDED, NONE, NONE, NONE, NONE });
    REQUIRE(test.CheckCollapseOrExtendZone(3, CollapseType::Collapse)); // from a line inside the zone
    REQUIRE(GetCachedButtons(test, 0, 6) == Buttons{ NONE, COLLAPSED, NONE, NONE, NONE, NONE });
    REQUIRE(test.CheckCollapseOrExtendZone(1, CollapseType::Expand));
    REQUIRE(GetCachedButtons(test, 0, 6) == Buttons{ NONE, EXPANDED, NONE, NONE, NONE, NONE });

    // no button is left after the zone is removed
    REQUIRE(test.RemoveCollapsibleZone(1));
    REQUIRE(GetCachedButtons(test, 0, 6) == Buttons{ NONE, NONE, NONE, NONE, NONE, NONE });
}

TEST_CASE("CollapsibleZoneButtonOfNestedZones", "[Dissasm]CollapsibleZones")
{
    DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize);

    // both zones start on the same line: its button is the one of the inner zone, the one that a click changes
    REQUIRE(test.AddCollpasibleZone(5, 11));
    REQUIRE(test.AddCollpasibleZone(5, 7));
    REQUIRE(GetCachedButtons(test, 4, 4) == Buttons{ NONE, EXPANDED, NONE, NONE });
    REQUIRE(test.CheckCollapseOrExtendZone(5, CollapseType::NegateCurrentState));
    REQUIRE(test.CheckZones({ { 5, 11 }, { 5, 7, "", true } }));
    REQUIRE(GetCachedButtons(test, 4, 4) == Buttons{ NONE, COLLAPSED, NONE, NONE });

    // the outer zone collapsed (from a line that is not in the inner zone), then expanded: the inner zone keeps its state
    REQUIRE(test.CheckCollapseOrExtendZone(6, CollapseType::Collapse));
    REQUIRE(test.CheckZones({ { 5, 11, "", true }, { 5, 7, "", true } }));
    REQUIRE(GetCachedButtons(test, 4, 4) == Buttons{ NONE, COLLAPSED, NONE, NONE });
    REQUIRE(test.CheckCollapseOrExtendZone(5, CollapseType::NegateCurrentState));
    REQUIRE(test.CheckZones({ { 5, 11 }, { 5, 7, "", true } }));
    REQUIRE(GetCachedButtons(test, 4, 4) == Buttons{ NONE, COLLAPSED, NONE, NONE });
    REQUIRE(test.CheckCollapseOrExtendZone(5, CollapseType::NegateCurrentState));
    REQUIRE(GetCachedButtons(test, 4, 4) == Buttons{ NONE, EXPANDED, NONE, NONE });

    // an inner zone that starts after the outer one: every zone has its button
    REQUIRE(test.RemoveCollapsibleZone(5));
    REQUIRE(test.AddCollpasibleZone(7, 9));
    REQUIRE(test.CheckCollapseOrExtendZone(7, CollapseType::Collapse));
    REQUIRE(GetCachedButtons(test, 4, 5) == Buttons{ NONE, EXPANDED, NONE, COLLAPSED, NONE });
}

TEST_CASE("CollapsibleZoneButtonOfAScrolledView", "[Dissasm]CollapsibleZones")
{
    DissasmTestInstance test(exampleTest1BinaryCode, exampleTest1BinaryCodeSize);
    REQUIRE(test.AddCollpasibleZone(0, 3));
    REQUIRE(test.AddCollpasibleZone(5, 11));

    // the view starts with the first line of the zone, then inside it
    REQUIRE(GetCachedButtons(test, 5, 3) == Buttons{ EXPANDED, NONE, NONE });
    REQUIRE(GetCachedButtons(test, 6, 3) == Buttons{ NONE, NONE, NONE });

    // a collapsed zone above moves the lines, not the state of their buttons
    REQUIRE(test.CheckCollapseOrExtendZone(0, CollapseType::Collapse));
    REQUIRE(GetCachedButtons(test, 0, 5) == Buttons{ COLLAPSED, NONE, NONE, EXPANDED, NONE });
    REQUIRE(test.CheckCollapseOrExtendZone(3, CollapseType::NegateCurrentState));
    REQUIRE(GetCachedButtons(test, 3, 3) == Buttons{ COLLAPSED, NONE, NONE });
}
