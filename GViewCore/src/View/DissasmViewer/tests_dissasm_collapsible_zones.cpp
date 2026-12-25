#include "tests_dissasm_fixture.hpp"
#include <tuple>

// The scenario of issue #343: a collapsible zone is collapsed, expanded back, then the view goes to the end of the document.

using CollapseExpandType = DissasmCodeZone::CollapseExpandType;

// what a line shows, without its bullet (the first line of a collapsible zone has one)
struct ShownLine {
    uint64 address;
    uint32 size;
    std::string text;
    bool operator==(const ShownLine&) const = default;
};

static ShownLine GetShownLine(DissasmTestInstance& dissasmInstance, uint32 line)
{
    const auto asmLine = dissasmInstance.GetCurrentAsmLine(line);
    return { asmLine.address, asmLine.size, dissasmInstance.GetLineText(line) };
}

// every shown line, from the first one to the last one
static std::vector<ShownLine> GetShownLines(DissasmTestInstance& dissasmInstance)
{
    std::vector<ShownLine> lines;
    const uint32 count = dissasmInstance.zone->GetDisplayLinesCount();
    lines.reserve(count);
    for (uint32 line = 0; line < count; line++)
        lines.push_back(GetShownLine(dissasmInstance, line));
    return lines;
}

// the lines after the last one do not exist: an empty line, never the line of another place
static bool HasNoLineAfterTheEnd(DissasmTestInstance& dissasmInstance)
{
    const uint32 count = dissasmInstance.zone->GetDisplayLinesCount();
    for (const uint32 line : { count, count + 1u, count + 1000u, UINT32_MAX - 1u, UINT32_MAX }) {
        if (dissasmInstance.zone->DisplayToExpanded(line).has_value())
            return false;
        const auto asmLine = dissasmInstance.GetCurrentAsmLine(line);
        if (asmLine.size != 0 || asmLine.op_str != nullptr || asmLine.mnemonic[0] != 0 || asmLine.isCollapsedLine || asmLine.shouldAddButton)
            return false;
    }
    return true;
}

// the shown lines when only [start, end) is collapsed: its lines are replaced by one line with the address of the first one
static bool CheckCollapsedLines(DissasmTestInstance& dissasmInstance, const std::vector<ShownLine>& expanded, uint32 start, uint32 end)
{
    const uint32 hidden = end - start - 1u;
    if (dissasmInstance.zone->GetDisplayLinesCount() != expanded.size() - hidden)
        return false;
    const auto lines = GetShownLines(dissasmInstance);
    for (uint32 line = 0; line < lines.size(); line++) {
        if (line == start) {
            if (!dissasmInstance.GetCurrentAsmLine(line).isCollapsedLine || lines[line].address != expanded[line].address)
                return false;
        } else if (lines[line] != expanded[line < start ? line : line + hidden]) {
            return false;
        }
    }
    return true;
}

static bool SetCollapsed(DissasmCodeZone& zone, uint32 line, CollapseExpandType operation)
{
    int32 newSize = 0;
    return zone.CollapseOrExtendZone(line, operation, newSize) && newSize == static_cast<int32>(zone.GetDisplayLinesCount() + 1u);
}

TEST_CASE("CollapsibleZonesExpandedBackToTheEnd", "[Dissasm]CollapsibleZones")
{
    DissasmTestInstance dissasmInstance(exampleTest1BinaryCode, exampleTest1BinaryCodeSize);
    auto& zone          = *dissasmInstance.zone;
    const auto original = GetShownLines(dissasmInstance);
    const uint32 count  = static_cast<uint32>(original.size());
    REQUIRE(count > 100);
    REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));

    const std::pair<uint32, uint32> ranges[] = {
        { 0, 5 },              // the first lines
        { 5, 12 },             // starts on a label
        { 36, 90 },            // inside a function
        { count - 20, count }, // the last lines
        { count - 1, count },  // only the last line
        { 0, count },          // every line
    };
    for (const auto& [start, end] : ranges) {
        CAPTURE(start, end);
        REQUIRE(zone.AddCollapsibleZone(start, end));
        REQUIRE(GetShownLines(dissasmInstance) == original);
        for (uint32 repeat = 0; repeat < 2; repeat++) {
            REQUIRE(SetCollapsed(zone, end - 1, CollapseExpandType::Collapse)); // from its last line
            REQUIRE(CheckCollapsedLines(dissasmInstance, original, start, end));
            REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));

            REQUIRE(SetCollapsed(zone, start, CollapseExpandType::Expand));
            REQUIRE(zone.GetDisplayLinesCount() == count);
            REQUIRE(GetShownLines(dissasmInstance) == original);
            REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
        }
        REQUIRE(zone.RemoveCollapsibleZone(start));
        REQUIRE(zone.collapsibleZones.empty());
    }
    REQUIRE(GetShownLines(dissasmInstance) == original);
}

TEST_CASE("CollapsibleZonesNestedExpandedBackToTheEnd", "[Dissasm]CollapsibleZones")
{
    DissasmTestInstance dissasmInstance(exampleTest1BinaryCode, exampleTest1BinaryCodeSize);
    auto& zone          = *dissasmInstance.zone;
    const auto original = GetShownLines(dissasmInstance);
    const uint32 count  = static_cast<uint32>(original.size());

    // three levels that end with the last line, and a zone before them
    const uint32 outer = count - 60, middle = count - 40, inner = count - 10;
    REQUIRE(zone.AddCollapsibleZone(outer, count));
    REQUIRE(zone.AddCollapsibleZone(middle, count));
    REQUIRE(zone.AddCollapsibleZone(inner, count));
    REQUIRE(zone.AddCollapsibleZone(0, 5));
    REQUIRE(GetShownLines(dissasmInstance) == original);

    for (uint32 repeat = 0; repeat < 2; repeat++) {
        // from the innermost zone to the outermost one
        REQUIRE(SetCollapsed(zone, count - 1, CollapseExpandType::Collapse));
        REQUIRE(CheckCollapsedLines(dissasmInstance, original, inner, count));
        REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
        REQUIRE(SetCollapsed(zone, middle, CollapseExpandType::Collapse));
        REQUIRE(CheckCollapsedLines(dissasmInstance, original, middle, count));
        REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
        REQUIRE(SetCollapsed(zone, outer, CollapseExpandType::Collapse));
        REQUIRE(CheckCollapsedLines(dissasmInstance, original, outer, count));
        REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));

        // the zone before them moves their lines
        REQUIRE(SetCollapsed(zone, 0, CollapseExpandType::Collapse));
        REQUIRE(zone.GetDisplayLinesCount() == outer + 1 - 4);
        REQUIRE(dissasmInstance.GetCurrentAsmLine(outer - 4).isCollapsedLine);
        REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
        REQUIRE(SetCollapsed(zone, 0, CollapseExpandType::Expand));

        // expanding a zone keeps the zones inside it collapsed
        REQUIRE(SetCollapsed(zone, outer, CollapseExpandType::Expand));
        REQUIRE(CheckCollapsedLines(dissasmInstance, original, middle, count));
        REQUIRE(SetCollapsed(zone, middle, CollapseExpandType::Expand));
        REQUIRE(CheckCollapsedLines(dissasmInstance, original, inner, count));
        REQUIRE(SetCollapsed(zone, inner, CollapseExpandType::Expand));
        REQUIRE(GetShownLines(dissasmInstance) == original);
        REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
    }
}

// functions of 5 instructions (11 bytes): push rbp; mov rbp, rsp; call <next function>; pop rbp; ret
static std::vector<unsigned char> MakeFunctions(uint32 functionsCount)
{
    static constexpr unsigned char FUNCTION[] = { 0x55, 0x48, 0x89, 0xE5, 0xE8, 0x02, 0x00, 0x00, 0x00, 0x5D, 0xC3 };
    std::vector<unsigned char> file;
    file.reserve(functionsCount * sizeof(FUNCTION) + 16);
    for (uint32 i = 0; i < functionsCount; i++)
        file.insert(file.end(), std::begin(FUNCTION), std::end(FUNCTION));
    file.resize(file.size() + 16, 0xCC); // the last call goes here
    return file;
}

TEST_CASE("CollapsibleZonesAddedDuringTheDeepScan", "[Dissasm]CollapsibleZones")
{
    const auto file = MakeFunctions(2000);
    ZoneLayout layout;
    layout.size           = file.size();
    layout.entryPoint     = 0;
    layout.language       = DisassemblyLanguage::x64;
    layout.deepScanBudget = std::chrono::milliseconds(0);
    DissasmTestInstance dissasmInstance(file.data(), file.size(), false, layout);
    auto& zone = *dissasmInstance.zone;
    REQUIRE(zone.IsDeepScanPending());
    const uint32 instructions = zone.GetDisplayLinesCount();

    // the body of a function and the last lines, while the zone has no labels
    REQUIRE(zone.AddCollapsibleZone(5001, 5005));
    REQUIRE(zone.AddCollapsibleZone(instructions - 8, instructions));
    REQUIRE(SetCollapsed(zone, 5001, CollapseExpandType::Collapse));
    const uint64 firstAddress = 1000ull * 11 + 1;
    REQUIRE(dissasmInstance.GetCurrentAsmLine(5001).address == firstAddress);

    while (!zone.ContinueDeepScan(std::chrono::steady_clock::time_point::max())) {
    }
    zone.CommitDeepScan();
    REQUIRE_FALSE(zone.IsDeepScanPending());
    REQUIRE(zone.GetExpandedLinesCount() > instructions); // the labels

    // the zones stay on their instructions
    REQUIRE(zone.collapsibleZones.size() == 2);
    REQUIRE(zone.collapsibleZones[0].isCollapsed);
    const uint32 line = zone.ExpandedToDisplay(zone.collapsibleZones[0].start);
    REQUIRE(dissasmInstance.GetCurrentAsmLine(line).isCollapsedLine);
    REQUIRE(dissasmInstance.GetCurrentAsmLine(line).address == firstAddress);
    REQUIRE(zone.collapsibleZones[0].end - zone.collapsibleZones[0].start == 4);
    REQUIRE(zone.collapsibleZones[1].end == zone.GetExpandedLinesCount());
    REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
    REQUIRE_FALSE(zone.CanUndoEdit()); // the edits of the zones were kept by the previous lines

    REQUIRE(SetCollapsed(zone, line, CollapseExpandType::Expand));
    DissasmTestInstance fresh(file.data(), file.size(), false, [&layout]() {
        auto oneShot = layout;
        oneShot.deepScanBudget.reset();
        return oneShot;
    }());
    REQUIRE(GetShownLines(dissasmInstance) == GetShownLines(fresh));
}

TEST_CASE("CollapsibleZonesOfDroppedLines", "[Dissasm]CollapsibleZones")
{
    // the zeros at the end of the code are lines only until the whole code is read
    auto file = MakeFunctions(100);
    file.resize(file.size() + 0x100000, 0x00);
    ZoneLayout layout;
    layout.size            = file.size();
    layout.entryPoint      = 0;
    layout.language        = DisassemblyLanguage::x64;
    layout.lineCountBudget = std::chrono::milliseconds(0);
    DissasmTestInstance dissasmInstance(file.data(), file.size(), false, layout);
    auto& zone = *dissasmInstance.zone;
    REQUIRE(zone.IsCountingLines());
    const uint32 countedLines = zone.GetDisplayLinesCount();
    REQUIRE(countedLines > 1000);
    REQUIRE(zone.AddCollapsibleZone(1, 5));
    REQUIRE(zone.AddCollapsibleZone(countedLines - 10, countedLines));
    REQUIRE(SetCollapsed(zone, countedLines - 1, CollapseExpandType::Collapse));

    zone.FinishLineCountNow();
    REQUIRE_FALSE(zone.IsCountingLines());
    REQUIRE(zone.GetExpandedLinesCount() < countedLines - 10);
    REQUIRE(dissasmInstance.CheckZones({ { 1, 5 } }));
    REQUIRE(zone.GetDisplayLinesCount() == zone.GetExpandedLinesCount());
    REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
}

TEST_CASE("CursorAfterCollapsedLines", "[Dissasm]CollapsibleZones")
{
    const auto limit = [](uint32 line, uint32 visibleRows, uint32 startViewLine, uint32 lineInView) {
        const bool moved = LimitCursorToLine(line, visibleRows, startViewLine, lineInView);
        return std::make_tuple(moved, startViewLine, lineInView);
    };
    // above the line or on it: nothing changes
    REQUIRE(limit(100, 50, 60, 10) == std::make_tuple(false, 60u, 10u));
    REQUIRE(limit(100, 50, 60, 40) == std::make_tuple(false, 60u, 40u));
    // below the line, the line is in the view: only the cursor moves
    REQUIRE(limit(100, 50, 60, 49) == std::make_tuple(false, 60u, 40u));
    REQUIRE(limit(0, 50, 0, 30) == std::make_tuple(false, 0u, 0u));
    // the view is after the line (the end of the document): it goes back to it
    REQUIRE(limit(100, 50, 4500, 49) == std::make_tuple(true, 95u, 5u));
    REQUIRE(limit(100, 50, 100, 1) == std::make_tuple(true, 95u, 5u)); // the first row is the columns header
    REQUIRE(limit(3, 50, 4500, 0) == std::make_tuple(true, 0u, 3u));
    REQUIRE(limit(0, 50, 4500, 7) == std::make_tuple(true, 0u, 0u));
    REQUIRE(limit(100, 3, 4500, 2) == std::make_tuple(true, 98u, 2u));
    REQUIRE(limit(100, 0, 4500, 0) == std::make_tuple(true, 100u, 0u));
    // no overflow of the line of the cursor
    REQUIRE(limit(100, 50, UINT32_MAX, 10) == std::make_tuple(true, 95u, 5u));
}

// The scenario of issue #257: a click on the button of a zone that was just added. The zone level first, then the paints and the clicks of
// a whole view.

TEST_CASE("CollapsibleZonesToggledAfterTheyAreAdded", "[Dissasm]CollapsibleZones")
{
    DissasmTestInstance dissasmInstance(exampleTest1BinaryCode, exampleTest1BinaryCodeSize);
    auto& zone          = *dissasmInstance.zone;
    const auto original = GetShownLines(dissasmInstance);
    const uint32 count  = static_cast<uint32>(original.size());

    // no lines, lines after the end
    REQUIRE_FALSE(zone.AddCollapsibleZone(5, 5));
    REQUIRE_FALSE(zone.AddCollapsibleZone(6, 5));
    REQUIRE_FALSE(zone.AddCollapsibleZone(count, count + 1));
    REQUIRE_FALSE(zone.AddCollapsibleZone(count - 1, count + 1));
    REQUIRE_FALSE(zone.AddCollapsibleZone(0, UINT32_MAX));
    REQUIRE(zone.collapsibleZones.empty());

    const std::pair<uint32, uint32> ranges[] = {
        { 0, 1 },             // one line: it hides nothing
        { 7, 8 },             // one line inside the code
        { count - 1, count }, // the last line
        { 0, count },         // the whole code zone
        { 0, count - 1 },     // everything but the last line
        { 1, count },         // everything but the first line
    };
    for (const auto& [start, end] : ranges) {
        CAPTURE(start, end);
        REQUIRE(zone.AddCollapsibleZone(start, end));
        REQUIRE_FALSE(zone.AddCollapsibleZone(start, end)); // the same zone again
        for (uint32 click = 0; click < 50; click++) {
            REQUIRE(SetCollapsed(zone, start, CollapseExpandType::NegateCurrentState));
            REQUIRE(zone.GetDisplayLinesCount() == (click % 2 == 0 ? count - (end - start - 1) : count));
            if (click >= 2)
                continue; // the lines were compared for both states
            if (click % 2 == 0)
                REQUIRE(CheckCollapsedLines(dissasmInstance, original, start, end));
            else
                REQUIRE(GetShownLines(dissasmInstance) == original);
            REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
        }
        REQUIRE(zone.RemoveCollapsibleZone(start));
    }
}

TEST_CASE("CollapsibleZonesToggledNextToOtherZones", "[Dissasm]CollapsibleZones")
{
    DissasmTestInstance dissasmInstance(exampleTest1BinaryCode, exampleTest1BinaryCodeSize);
    auto& zone          = *dissasmInstance.zone;
    const auto original = GetShownLines(dissasmInstance);
    const uint32 count  = static_cast<uint32>(original.size());
    const auto toggle   = [&](uint32 line, uint32 start, uint32 end) {
        CAPTURE(line, start, end);
        REQUIRE(SetCollapsed(zone, line, CollapseExpandType::NegateCurrentState));
        REQUIRE(CheckCollapsedLines(dissasmInstance, original, start, end));
        REQUIRE(HasNoLineAfterTheEnd(dissasmInstance));
        for (uint32 click = 0; click < 21; click++) {
            REQUIRE(SetCollapsed(zone, start, CollapseExpandType::NegateCurrentState));
            REQUIRE(zone.GetDisplayLinesCount() == (click % 2 == 0 ? count : count - (end - start - 1)));
        }
        REQUIRE(GetShownLines(dissasmInstance) == original);
    };

    // zones that touch each other: only the clicked one changes
    REQUIRE(zone.AddCollapsibleZone(10, 20));
    REQUIRE(zone.AddCollapsibleZone(20, 30));
    REQUIRE(zone.AddCollapsibleZone(30, 31));
    toggle(10, 10, 20);
    toggle(20, 20, 30);
    toggle(30, 30, 31);
    REQUIRE_FALSE(zone.AddCollapsibleZone(15, 25)); // partially over both

    // zones inside another one: with the same end, then with the same start (the first line is the one of the inner zone)
    REQUIRE(zone.AddCollapsibleZone(40, 80));
    REQUIRE(zone.AddCollapsibleZone(70, 80));
    REQUIRE(zone.AddCollapsibleZone(40, 50));
    toggle(70, 70, 80);
    toggle(40, 40, 50);
    // the outer zone from a line that is only in it: its button expands it again, then it is the one of the inner zone
    REQUIRE(SetCollapsed(zone, 60, CollapseExpandType::NegateCurrentState));
    REQUIRE(CheckCollapsedLines(dissasmInstance, original, 40, 80));
    REQUIRE(SetCollapsed(zone, 40, CollapseExpandType::NegateCurrentState));
    REQUIRE(GetShownLines(dissasmInstance) == original);
    toggle(40, 40, 50);

    // a zone over everything, the others stay inside it
    REQUIRE(zone.AddCollapsibleZone(0, count));
    toggle(5, 0, count);
}

// a view of a file with x64 code zones, painted on a canvas: no window and no event loop, a paint / a frame update runs when a test asks it
class DissasmTestView
{
    std::vector<unsigned char> file;
    DummyType contentType;
    std::unique_ptr<GView::Object> object;
    AppCUI::Graphics::Canvas canvas;

  public:
    static constexpr int WIDTH = 120, HEIGHT = 30;
    std::unique_ptr<Instance> view;

    DissasmTestView(std::vector<unsigned char> fileData, std::initializer_list<std::pair<uint64, uint64>> codeZones) : file(std::move(fileData))
    {
        REQUIRE(AppCUI::Application::InitForTests(WIDTH, HEIGHT));
        auto memoryFile = std::make_unique<AppCUI::OS::MemoryFile>();
        REQUIRE(memoryFile->Create(file.data(), file.size()));
        GView::Utils::DataCache cache;
        REQUIRE(cache.Init(std::move(memoryFile), static_cast<uint32>(file.size())));
        object = std::make_unique<GView::Object>(GView::Object::Type::MemoryBuffer, std::move(cache), &contentType, "dummy", "loc", 1);
        Settings settings;
        for (const auto& [start, size] : codeZones)
            settings.AddDisassemblyZone(start, size, start, DisassemblyLanguage::x64);
        REQUIRE(canvas.Create(WIDTH, HEIGHT));
        view = std::make_unique<Instance>(object.get(), &settings);
        REQUIRE(view->Resize(WIDTH, HEIGHT));
        DissasmTestInstance::PlaceZones(*view);
    }
    ~DissasmTestView()
    {
        view.reset();
        (void) AppCUI::Application::RunTestScript(""); // no events: it ends the application
    }

    DissasmCodeZone& Zone(size_t index)
    {
        return static_cast<DissasmCodeZone&>(*DissasmTestInstance::GetParseZones(*view)[index]);
    }
    void Paint()
    {
        view->Paint(canvas);
    }
    // the frame updates until nothing changes any more; false when they never stop asking for a paint
    bool Settle()
    {
        for (uint32 frame = 0; frame < 10000; frame++) {
            const bool repaint = view->OnFrameUpdate();
            if (repaint)
                Paint();
            else if (!view->HasPendingDeepScans())
                return true;
        }
        return false;
    }
    void ShowLine(uint32 firstLine, uint32 cursorRow = 0)
    {
        auto& cursor         = DissasmTestInstance::GetCursor(*view);
        cursor.startViewLine = firstLine;
        cursor.lineInView    = cursorRow;
        cursor.hasMovedView  = true;
    }
    // the button shown on a row (from 0); the triangle tells its state
    bool HasButton(uint32 row, bool collapsed)
    {
        const auto expected = collapsed ? AppCUI::Graphics::SpecialChars::TriangleRight : AppCUI::Graphics::SpecialChars::TriangleDown;
        for (const auto& button : DissasmTestInstance::GetButtons(*view))
            if (button.y == static_cast<int>(row) + 1)
                return button.c == expected;
        return false;
    }
    void Click(uint32 row)
    {
        view->OnMousePressed(3, static_cast<int>(row) + 1, AppCUI::Input::MouseButton::Left, AppCUI::Input::Key::None);
    }
};

TEST_CASE("ClickOnTheButtonOfANewZone", "[Dissasm]CollapsibleZones")
{
    auto file       = MakeFunctions(200);
    const auto size = static_cast<uint64>(file.size());
    DissasmTestView test(std::move(file), { { 0, size } });
    test.Paint();
    REQUIRE(test.Settle());
    auto& zone         = test.Zone(0);
    const uint32 count = zone.GetDisplayLinesCount();
    REQUIRE(count > 1000);

    const std::pair<uint32, uint32> ranges[] = {
        { 0, 1 }, { 0, 5 }, { 0, count }, { 100, 101 }, { 100, 110 }, { 100, 400 }, { 100, count }, { count - 1, count }, { count - 10, count },
    };
    for (const auto& [start, end] : ranges) {
        // the button on several rows: under the columns header, in the middle, on the last row
        for (const uint32 wantedRow : { 1u, 10u, static_cast<uint32>(DissasmTestView::HEIGHT) - 2u }) {
            CAPTURE(start, end, wantedRow);
            const uint32 line = start + 2u; // +1 for the title, +1 for the columns header
            const uint32 row  = std::min(line, wantedRow);
            REQUIRE(zone.AddCollapsibleZone(start, end));
            test.ShowLine(line - row, row);
            test.Paint();
            for (uint32 click = 0; click < 4; click++) {
                const auto& cursor   = DissasmTestInstance::GetCursor(*test.view);
                const uint32 nowRow  = line - cursor.startViewLine;
                const bool collapsed = click % 2 != 0;
                REQUIRE(test.HasButton(nowRow, collapsed));
                test.Click(nowRow);
                REQUIRE(zone.collapsibleZones[0].isCollapsed == !collapsed);
                REQUIRE(zone.endingLineIndex == zone.GetDisplayLinesCount() + 2u);
                REQUIRE(zone.GetDisplayLinesCount() == (collapsed ? count : count - (end - start - 1u)));
                REQUIRE(cursor.startViewLine + cursor.lineInView <= DissasmTestInstance::GetLastLine(*test.view));
                test.Paint();
                REQUIRE_FALSE(test.view->OnFrameUpdate()); // nothing asks for one more paint
            }
            REQUIRE(zone.RemoveCollapsibleZone(start));
        }
    }
}

TEST_CASE("ClickOnAButtonAfterTheLinesMoved", "[Dissasm]CollapsibleZones")
{
    auto file       = MakeFunctions(200);
    const auto size = static_cast<uint64>(file.size());
    DissasmTestView test(std::move(file), { { 0, size } });
    test.Paint();
    REQUIRE(test.Settle());
    auto& zone         = test.Zone(0);
    const uint32 count = zone.GetDisplayLinesCount();
    REQUIRE(zone.AddCollapsibleZone(100, 110));
    REQUIRE(zone.AddCollapsibleZone(103, 106));
    REQUIRE(zone.AddCollapsibleZone(20, 30));
    test.ShowLine(100);
    test.Paint();
    REQUIRE(test.HasButton(2, false)); // [100, 110)
    REQUIRE(test.HasButton(5, false)); // [103, 106)

    // the view scrolled before the click: the button is still the one of the inner zone, not the line that is on its row now
    test.ShowLine(97);
    test.Click(5);
    REQUIRE(zone.collapsibleZones[2].isCollapsed);
    REQUIRE_FALSE(zone.collapsibleZones[1].isCollapsed);
    REQUIRE(zone.GetDisplayLinesCount() == count - 2);

    // the lines of the zone moved before the click (the analysis ended in the same event): there is no button on the line any more
    test.ShowLine(100);
    test.Paint();
    REQUIRE(test.HasButton(2, false));
    REQUIRE(SetCollapsed(zone, 20, CollapseExpandType::Collapse));
    DissasmTestInstance::ResizeZone(*test.view, zone);
    const uint32 shownLines = zone.GetDisplayLinesCount();
    test.Click(2);
    REQUIRE_FALSE(zone.collapsibleZones[1].isCollapsed);
    REQUIRE(zone.GetDisplayLinesCount() == shownLines);
}

TEST_CASE("ClickOnATitleAfterTheZonePreparedInThePaint", "[Dissasm]CollapsibleZones")
{
    // the first zone gets its lines while it is drawn: the cursor, in the second one, moves with them
    auto file            = MakeFunctions(400);
    const uint64 half    = 200 * 11;
    const uint64 theRest = file.size() - half;
    DissasmTestView test(std::move(file), { { 0, half }, { half, theRest } });
    test.ShowLine(0, 3);
    test.Paint();
    auto& first = test.Zone(0);
    REQUIRE(DissasmTestInstance::GetCursor(*test.view).startViewLine > 0);
    REQUIRE(test.HasButton(0, false));
    test.Click(0);
    REQUIRE(first.isCollapsed);
    REQUIRE(first.endingLineIndex == first.startLineIndex + 1);
    REQUIRE(test.Settle());
    REQUIRE(first.isCollapsed);
}

TEST_CASE("ClickOnTheButtonOfAZoneDuringTheDeepScan", "[Dissasm]CollapsibleZones")
{
    auto file       = MakeFunctions(60000);
    const auto size = static_cast<uint64>(file.size());
    DissasmTestView test(std::move(file), { { 0, size } });
    test.Paint();
    auto& zone = test.Zone(0);
    if (!zone.IsDeepScanPending())
        SKIP("the scan ended in the first paint");
    REQUIRE(zone.AddCollapsibleZone(5, 10));
    test.ShowLine(0);
    test.Paint();
    REQUIRE(test.HasButton(7, false));
    test.Click(7);
    REQUIRE(zone.collapsibleZones[0].isCollapsed);
    test.Paint();
    REQUIRE(test.Settle());
    // the zone stays collapsed on its instructions, no frame update changes it again
    REQUIRE(zone.collapsibleZones.size() == 1);
    REQUIRE(zone.collapsibleZones[0].isCollapsed);
    REQUIRE(zone.endingLineIndex == zone.GetDisplayLinesCount() + 2u);
}
