#include "DissasmViewer.hpp"
#include "DissasmReplayRecorder.hpp"
#include "DissasmReplayController.hpp"
#include "Learning/LearningFormat.hpp"
#include <chrono>
#include <cmath>

using namespace GView::View::DissasmViewer;
using namespace AppCUI::Input;

void Instance::AnalyzeMousePosition(int x, int y, MousePositionInfo& mpInfo)
{
    mpInfo.location = MouseLocation::Outside;
    if (y < 0) {
        mpInfo.location = MouseLocation::Outside;
        return;
    }
    if (y == 0) {
        mpInfo.location = MouseLocation::OnHeader;
        return;
    }
    // y>=1 --> check if in buffer
    auto yPoz = y - 1;
    if (x < 0) {
        mpInfo.location = MouseLocation::Outside;
        return;
    }
    const auto xPoz = static_cast<uint32>(x);
    if ((xPoz >= Layout.startingTextLineOffset) && (xPoz < Layout.startingTextLineOffset + Layout.textSize)) {
        mpInfo.location = MouseLocation::OnView;
        mpInfo.offset   = xPoz - Layout.startingTextLineOffset;
        mpInfo.lines    = yPoz;
    }
    /*if (mpInfo.location == MouseLocation::OnView)
    {
        mpInfo.bufferOffset += Cursor.startView;
        if (mpInfo.bufferOffset >= this->obj->GetData().GetSize())
            mpInfo.location = MouseLocation::Outside;
    }*/
}

void Instance::MoveTo(int32 offset, int32 lines, AppCUI::Input::Key key, bool select)
{
    // TODO-- HERE!!
    //  if (offset == this->Cursor.currentPos)
    //{
    //      this->Cursor.startView = offset;
    //      return;
    //  }

    const bool ctrl_down = ((key & Key::Ctrl) != Key::None);
    const bool alt_down  = ((key & Key::Alt) != Key::None);

    auto zoneId = -1;

    if (select)
        zoneId = this->selection.BeginSelection(Cursor.ToLinePosition(), ctrl_down, alt_down);

    MoveScrollTo(offset, lines);

    if ((select) && (zoneId >= 0)) {
        this->selection.UpdateSelection(zoneId, Cursor.ToLinePosition(), ctrl_down, alt_down);
        // UpdateCurrentSelection();
    }
    // return;

    // if (lines > 0 && static_cast<uint32>(lines) < Layout.visibleRows)
    //{
    //     this->Cursor.offset += offset;
    //     this->Cursor.lineInView += lines;
    //     if ((select) && (zoneId >= 0))
    //     {
    //         this->selection.UpdateSelection(zoneId, Cursor.GetOffset(Layout.textSize));
    //         // UpdateCurrentSelection();
    //         return; // nothing to do ... already in visual space
    //     }
    // }

    // if (Cursor.lineInView < Cursor.startViewLine)
    //     Cursor.startViewLine = Cursor.lineInView;
    //  else
    //{
    //      auto dif = this->Cursor.currentPos - this->Cursor.startView;
    //      if (offset >= dif)
    //          this->Cursor.startView = offset - dif;
    //      else
    //          this->Cursor.startView = 0;
    //  }
    //  this->Cursor.currentPos = offset;
}

void Instance::MoveScrollTo(int32 offset, int32 lines)
{
    if (!Layout.totalLinesSize)
        return;
    Cursor.hasMovedView = false;

    Cursor.offset += offset;
    // this->Cursor.startViewLine += lines;
    if (lines < 0) {
        if (lines * -1 >= static_cast<int32>(Cursor.lineInView)) {
            lines += static_cast<int32>(Cursor.lineInView);
            Cursor.lineInView = 0;
            if (lines != 0) {
                Cursor.startViewLine += lines;
                Cursor.hasMovedView = true;
            }
        } else {
            Cursor.lineInView += lines;
        }
    } else {
        Cursor.lineInView += lines;
        if (Cursor.lineInView > Layout.visibleRows - 1) {
            const auto diff = abs(static_cast<int32>(Cursor.lineInView) - static_cast<int32>(Layout.visibleRows - 1));
            Cursor.startViewLine += diff;
            Cursor.lineInView -= diff;
            Cursor.hasMovedView = true;
        }
    }
    // the replay journal: a click is a visit, a keyboard move once the cursor rests on the line
    replay->NoteCursorMoved(mouseClickInProgress);
    /*if (this->Cursor.startViewLine > old)
        MoveTo(offset, 0, false);
    else
    {
        auto dif = old - Cursor.startView;
        if (dif <= this->Cursor.currentPos)
            MoveTo(this->Cursor.currentPos - dif, false);
        else
            MoveTo(0, false);
    }*/
}

const Instance::ColumnSeparator* Instance::FindColumnSeparator(int x, int y) const
{
    for (const auto& separator : columnSeparators)
        if (separator.x == x && separator.y == y)
            return &separator;
    return nullptr;
}

void Instance::ResizeColumn(AsmColumnKind kind, int x)
{
    // the separator follows the mouse: the width of the column is the distance from its start (left margin + the columns before it;
    // dragAddressWidth: the width of the address column when the drag started, an automatic one included)
    const int addressStart = static_cast<int>(Layout.startingTextLineOffset);
    const uint32 opCodes   = config.ShowOnlyDissasm ? 0 : std::min(config.OpCodeBytes, AsmColumns::MAX_BYTES);
    switch (kind) {
    case AsmColumnKind::Address:
        config.AddressWidth = static_cast<uint32>(
              std::clamp(x - addressStart, static_cast<int>(AsmColumns::MIN_ADDRESS_WIDTH), static_cast<int>(AsmColumns::MAX_ADDRESS_WIDTH)));
        break;
    case AsmColumnKind::OpCodes: {
        // whole bytes ("xx "); dragging stops at one byte (OpCodeBytes = 0 in the properties hides the column)
        const int start    = addressStart + static_cast<int>(dragAddressWidth) + 1;
        config.OpCodeBytes = static_cast<uint32>(std::clamp((x - start + 1) / 3, 1, static_cast<int>(AsmColumns::MAX_BYTES)));
        break;
    }
    case AsmColumnKind::Text: {
        const int start  = addressStart + static_cast<int>(dragAddressWidth) + 1 + (opCodes > 0 ? static_cast<int>(opCodes * 3) + 1 : 0);
        config.TextBytes = static_cast<uint32>(std::clamp(x - start - 1, 1, static_cast<int>(AsmColumns::MAX_BYTES)));
        break;
    }
    }
    RefreshDrawnLines();
}

void Instance::SaveColumnWidths()
{
    auto ini = AppCUI::Application::GetAppSettings();
    if (!ini)
        return;
    auto sect = (*ini)["View.Dissasm"]; // created if the settings do not have it yet
    sect.UpdateValue("Config.AddressWidth", config.AddressWidth, false);
    sect.UpdateValue("Config.OpCodeBytes", config.OpCodeBytes, false);
    sect.UpdateValue("Config.TextBytes", config.TextBytes, false);
    AppCUI::Application::SaveAppSettings(); // the web version keeps the settings file in the browser (BrowserHost.cpp)
}

bool Instance::OnMouseOver(int x, int y)
{
    // the full requirement over the REQ: banner, shown once when the mouse comes on the row (AppCUI hides it on a click and when the
    // mouse goes to another control); true: repaint
    const bool onBanner = (y == 0) && !requirementLine.empty();
    if (onBanner == mouseOnBanner)
        return false;
    mouseOnBanner = onBanner;
    if (!onBanner) {
        HideToolTip();
        return true;
    }
    // AppCUI wraps the tooltip by characters at half of the screen: the lines are wrapped by words a little narrower
    AppCUI::Graphics::Size screen;
    AppCUI::Application::GetApplicationSize(screen);
    const uint32 width = std::max<uint32>(screen.Width / 2, 12) - 2;
    using namespace GView::Security;
    const auto text = Learning::JoinLines(Learning::WrapUtf8(requirementFull, width, Learning::WrapStyle::Prose));
    ShowToolTip(std::u8string_view(reinterpret_cast<const char8_t*>(text.data()), text.size()), std::max(x, 0), 0);
    return true;
}

bool Instance::OnMouseLeave()
{
    if (!mouseOnBanner)
        return false;
    mouseOnBanner = false;
    HideToolTip();
    return true;
}

void Instance::OnMousePressed(int x, int y, Input::MouseButton button, Input::Key keyCode)
{
    // a click on the REQ: banner opens the requirement window (the tooltip may not have room for all of it)
    // (AppCUI hid the tooltip on the click; it comes back only once the mouse leaves the row and comes on it again)
    if (y == 0 && !requirementLine.empty()) {
        if (button == MouseButton::Left)
            GView::App::ShowTaskRequirement(obj.operator->());
        return;
    }
    NoteUserInput();
    NoteReplayActivity();
    if (button == MouseButton::Left && ShowNavigationBandRow(x, y, true))
        return;
    // the separators of the columns header: a drag resizes the column, a double click gives it its default width
    if ((static_cast<uint32>(button) & static_cast<uint32>(MouseButton::Left)) != 0) {
        if (const auto* separator = FindColumnSeparator(x, y)) {
            if ((static_cast<uint32>(button) & static_cast<uint32>(MouseButton::DoubleClicked)) != 0) {
                draggedColumn.reset();
                switch (separator->kind) {
                case AsmColumnKind::Address:
                    config.AddressWidth = 0; // automatic: the digits of the addresses
                    break;
                case AsmColumnKind::OpCodes:
                    config.OpCodeBytes = AsmColumns::DEFAULT_BYTES;
                    break;
                case AsmColumnKind::Text:
                    config.TextBytes = AsmColumns::DEFAULT_BYTES;
                    break;
                }
                RefreshDrawnLines();
                SaveColumnWidths();
                return;
            }
            draggedColumn = separator->kind;
            dragStartX    = x;
            dragMoved     = false;
            // the address column keeps its width while the columns after it are dragged (an automatic width included)
            dragAddressWidth = config.AddressWidth != 0 ? config.AddressWidth : AsmColumns::AutoAddressWidth(separator->addressDigits);
            return;
        }
    }
    MousePositionInfo mpInfo;
    AnalyzeMousePosition(x, y, mpInfo);
    // make sure that consecutive click on the same location will not scroll the view to that location
    if (mpInfo.location == MouseLocation::OnView) {
        if (button == MouseButton::Left && (mpInfo.lines != Cursor.lineInView || mpInfo.offset != Cursor.offset)) {
            const int32 linesDiff  = static_cast<int32>(mpInfo.lines) - Cursor.lineInView;
            const int32 offsetDiff = static_cast<int32>(mpInfo.offset) - Cursor.offset;
            mouseClickInProgress   = true;
            MoveTo(offsetDiff, linesDiff, keyCode, false);
            mouseClickInProgress = false;
        } else if (button == MouseButton::Right) {
            // the menu acts on the clicked line (it acted on the line of the cursor); a click inside the selection keeps it (the selection
            // based actions: collapsible zones, assistant)
            const uint32 clickedLine = Cursor.startViewLine + mpInfo.lines;
            const bool insideSelection =
                  selection.HasSelection(0) && selection.GetSelectionStart(0).line <= clickedLine && clickedLine <= selection.GetSelectionEnd(0).line;
            if (!insideSelection && (mpInfo.lines != Cursor.lineInView || mpInfo.offset != Cursor.offset)) {
                const int32 linesDiff  = static_cast<int32>(mpInfo.lines) - Cursor.lineInView;
                const int32 offsetDiff = static_cast<int32>(mpInfo.offset) - Cursor.offset;
                mouseClickInProgress = true; // a visit of the replay journal at once, as a left click
                MoveTo(offsetDiff, linesDiff, Key::None, false);
                mouseClickInProgress = false;
            }
            // a window of a teacher's solution: the menu without the edits
            (IsReadOnlyRole() ? readOnlyRightClickMenu : rightClickMenu).Show(this, x, y);
        }
    } else if (mpInfo.location == MouseLocation::Outside) {
        // the buttons of the zones and of the collapsible zones inside the code zones; they are placed on screen rows (1 for the initial
        // empty line). The view or the lines may have moved since they were drawn (a frame update runs before the click of the same event, a
        // zone prepared in the paint moves the cursor): a button keeps its line in its zone, not the line that is on its row now
        for (const auto& btn : MyLine.buttons)
            if (btn.x == x && btn.y == y) {
                // the lines of the zone itself moved (its analysis ended): the button is not there any more, the next paint draws it again
                if (btn.lineInZone >= 2u && !static_cast<DissasmCodeZone*>(btn.zone)->HasCollapseButton(btn.lineInZone - 2u, btn.lineAddress, btn.isCollapsed))
                    return;
                ChangeZoneCollapseState(btn.zone, btn.zone->startLineIndex + btn.lineInZone);
                return;
            }
    }
}

bool Instance::OnMouseDrag(int x, int y, Input::MouseButton button, Input::Key keyCode)
{
    NoteUserInput();
    NoteReplayActivity();
    if (draggedColumn.has_value()) {
        // a click without a move must not turn an automatic width into a fixed one
        if (dragMoved || x != dragStartX) {
            dragMoved = true;
            ResizeColumn(draggedColumn.value(), x);
        }
        return true;
    }
    if (button == MouseButton::Left && ShowNavigationBandRow(x, y, false))
        return true;
    MousePositionInfo mpInfo;
    AnalyzeMousePosition(x, y, mpInfo);
    // make sure that consecutive click on the same location will not scroll the view to that location
    if (button == MouseButton::Left && mpInfo.location == MouseLocation::OnView && (mpInfo.lines != Cursor.lineInView || mpInfo.offset != Cursor.offset)) {
        const int32 linesDiff  = static_cast<int32>(mpInfo.lines) - Cursor.lineInView;
        const int32 offsetDiff = static_cast<int32>(mpInfo.offset) - Cursor.offset;
        MoveTo(offsetDiff, linesDiff, keyCode, true);
        return true;
    }
    return false;
}

void Instance::OnMouseReleased(int x, int, Input::MouseButton, Input::Key)
{
    NoteReplayActivity();
    if (!draggedColumn.has_value())
        return;
    const auto kind = draggedColumn.value();
    draggedColumn.reset();
    if (!dragMoved && x == dragStartX)
        return; // a click on the separator (or the first click of a double click): nothing changes
    ResizeColumn(kind, x);
    SaveColumnWidths(); // kept after a restart
}

bool Instance::OnMouseWheel(int, int, Input::MouseWheel direction, Input::Key)
{
    NoteUserInput();
    NoteReplayActivity();
    switch (direction) {
    case MouseWheel::Up:
        return ExecuteNavigationCommand(COMMAND_NAV_SCROLL_UP, false);
    case MouseWheel::Down:
        return ExecuteNavigationCommand(COMMAND_NAV_SCROLL_DOWN, false);
    case MouseWheel::Left:
        return ExecuteNavigationCommand(COMMAND_NAV_PAGE_UP, false);
    case MouseWheel::Right:
        return ExecuteNavigationCommand(COMMAND_NAV_PAGE_DOWN, false);
    }

    return false;
}

bool Instance::NeedsWholeAnalysis(uint32 commandId)
{
    // the moves, the jumps (they land on the instruction of a zone still analysed; EndDeepScan moves the cursor and the jumps history to
    // the labels) and the settings of the view go on while the zones are analysed in the frame updates
    if (commandId >= COMMAND_NAV_DOWN && commandId <= COMMAND_NAV_SCROLL_RIGHT)
        return false;
    // the commands of the window (GoTo, Find, Copy, the next view, the commands of the type plugins) also pass here first: they do
    // what they need themselves (GoTo: ResolveGoToText, Find: RunSearch, Save work: BuildWorkDocumentText)
    const bool ownCommand = (commandId >= COMMAND_ADD_SHOW_FILE_CONTENT && commandId <= COMMAND_EDIT_REPLAY_JOURNAL) ||
                            commandId <= static_cast<uint32>(RIGHT_CLICK_CODE_ZONE_MERGE) ||
                            (commandId >= COMMAND_NAV_DOWN && commandId <= COMMAND_NAV_ADD_ZONE);
    if (!ownCommand)
        return false;
    switch (commandId) {
    case COMMAND_NAV_SPACE:
    case COMMAND_DISSAM_GOTO_ENTRYPOINT:
    case COMMAND_JUMP_BACK:
    case COMMAND_JUMP_FORWARD:
    case COMMAND_GOTO_ADDRESS:
    case COMMAND_SHOW_ONLY_DISSASM:
    case COMMAND_ADD_SHOW_FILE_CONTENT:
    case COMMAND_CHANGE_ADDRESS_MODE:
        return false;
    default:
        return true;
    }
}

bool Instance::IsAnnotationEditCommand(uint32 commandId)
{
    // what a window of a teacher's solution allows: the moves, following the code, the lists and the searches, the view settings,
    // the jumps history and the replay; everything else changes (or exports / imports) the annotations
    if (commandId >= COMMAND_NAV_DOWN && commandId <= COMMAND_NAV_SCROLL_RIGHT)
        return false;
    switch (commandId) {
    case COMMAND_NAV_SPACE:
    case COMMAND_NAV_OPEN:
    case COMMAND_CHANGE_ADDRESS_MODE:
    case COMMAND_SHOW_XREFS:
    case COMMAND_SHOW_FUNCTIONS:
    case COMMAND_SHOW_IMPORTS:
    case COMMAND_SHOW_STRINGS:
    case COMMAND_FIND_NEXT:
    case COMMAND_COMMAND_PALETTE:
    case COMMAND_SHOW_CALL_TREE:
    case COMMAND_SHOW_GRAPH:
    case COMMAND_GOTO_ADDRESS:
    case COMMAND_FIND:
    case COMMAND_TOGGLE_KEY_PROFILE:
    case COMMAND_SHOW_ONLY_DISSASM:
    case COMMAND_ADD_SHOW_FILE_CONTENT:
    case COMMAND_JUMP_BACK:
    case COMMAND_JUMP_FORWARD:
    case COMMAND_DISSAM_GOTO_ENTRYPOINT:
    case COMMAND_SHOW_BOOKMARKS:
    case COMMAND_REPLAY_BACK:
    case COMMAND_REPLAY_FORWARD:
    case COMMAND_REPLAY_TO_START:
    case COMMAND_REPLAY_TO_END:
    case RIGHT_CLICK_CLEAR_SELECTION:
    case RIGHT_CLICK_DISSASM_COLLAPSE_ZONE:
    case RIGHT_CLICK_DISSASM_EXPAND_ZONE:
        return false;
    default:
        return true;
    }
}

bool Instance::RefuseInReadOnly(uint32 commandId)
{
    if (!IsReadOnlyRole() || !IsAnnotationEditCommand(commandId))
        return false;
    // one notification for a burst of refused keys (a key held down)
    constexpr uint64 READ_ONLY_NOTICE_MS = 3000;
    const uint64 now = static_cast<uint64>(
          std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
    if (readOnlyNoticeMs == 0 || now - readOnlyNoticeMs >= READ_ONLY_NOTICE_MS) {
        Dialogs::MessageBox::ShowNotification(
              "Teacher solution", "This window shows the teacher's solution: it is read only. Make your changes in your own task window.");
        readOnlyNoticeMs = static_cast<uint64>(
              std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
    }
    return true;
}

bool Instance::ExecuteNavigationCommand(uint32 commandId, bool select)
{
    if (RefuseInReadOnly(commandId)) // a teacher's solution: only the moves and following the code
        return true;
    switch (commandId) {
    case COMMAND_NAV_DOWN:
        if (Cursor.startViewLine + Cursor.lineInView + 1 <= Layout.totalLinesSize)
            MoveTo(0, 1, Key::Down, select);
        return true;
    case COMMAND_NAV_UP:
        if (Cursor.startViewLine + Cursor.lineInView > 0)
            MoveTo(0, -1, Key::Up, select);
        else
            MoveTo(-static_cast<int32>(Cursor.offset), 0, Key::Up, select);
        return true;
    case COMMAND_NAV_LEFT:
        if (this->Cursor.offset > 0)
            MoveTo(-1, 0, Key::Left, select);
        return true;
    case COMMAND_NAV_RIGHT:
        // the last column is textSize - 1: a cursor placed after it was converted to the first column of the next line
        if (this->Cursor.offset + 1 < this->Layout.textSize)
            MoveTo(1, 0, Key::Right, select);
        return true;
    case COMMAND_NAV_PAGE_DOWN:
        if (Cursor.startViewLine + Cursor.lineInView + this->Layout.visibleRows <= Layout.totalLinesSize)
            MoveTo(0, this->Layout.visibleRows, Key::PageDown, select);
        else
            MoveTo(0, Layout.totalLinesSize - Cursor.startViewLine - Cursor.lineInView, Key::PageDown, select);
        return true;
    case COMMAND_NAV_PAGE_UP:
        if (Cursor.startViewLine + Cursor.lineInView >= this->Layout.visibleRows)
            MoveTo(0, -static_cast<int32>(this->Layout.visibleRows), Key::PageUp, select);
        else
            MoveTo(0, -static_cast<int32>(Cursor.startViewLine + Cursor.lineInView), Key::PageUp, select);
        return true;
    case COMMAND_NAV_HOME:
        MoveTo(-static_cast<int32>(Cursor.offset), 0, Key::Home, select);
        return true;
    case COMMAND_NAV_END:
        // move to the last character of the line (offset relative to the cursor; lines = 0)
        MoveTo(static_cast<int32>(this->Layout.textSize) - 1 - static_cast<int32>(Cursor.offset), 0, Key::End, select);
        return true;
    case COMMAND_NAV_SCROLL_UP:
        if (this->Cursor.lineInView + this->Cursor.startViewLine > 0)
            MoveScrollTo(0, -1);
        return true;
    case COMMAND_NAV_SCROLL_DOWN:
        if (Cursor.startViewLine + Cursor.lineInView + 1 < Layout.totalLinesSize)
            MoveScrollTo(0, 1);
        return true;
    case COMMAND_NAV_SCROLL_LEFT:
        if (this->Cursor.offset >= 1)
            MoveScrollTo(-1, 0);
        return true;
    case COMMAND_NAV_SCROLL_RIGHT:
        if (this->Cursor.offset + 1 < Layout.textSize)
            MoveScrollTo(1, 0);
        return true;
    case COMMAND_NAV_SPACE:
        ProcessSpaceKey();
        return true;
    case COMMAND_NAV_OPEN:
        OpenCurrentSelection();
        return true;
    case COMMAND_NAV_ADD_ZONE:
        CommandExecuteCollapsibleZoneOperation(CollapsibleZoneOperation::Add);
        return true;
    case COMMAND_ADD_OR_EDIT_COMMENT:
        AddComment();
        return true;
    case COMMAND_REMOVE_COMMENT:
        RemoveComment();
        return true;
    case COMMAND_ACCEPT_AI_SUGGESTION:
        AcceptOrDismissAISuggestion(true);
        return true;
    case COMMAND_DISMISS_AI_SUGGESTION:
        AcceptOrDismissAISuggestion(false);
        return true;
    case COMMAND_RENAME_LABEL:
        RenameLabel();
        return true;
    case COMMAND_REMOVE_LOCAL_VARIABLE:
        RemoveLocalVariable();
        return true;
    case COMMAND_SAVE_DISSASM_CACHE:
        SaveCacheData();
        return true;
    case COMMAND_TOGGLE_NUMBER_BASE:
        ToggleNumberBase();
        return true;
    case COMMAND_DEFINE_DATA:
        DefineUserData(UserDataEdit::Data);
        return true;
    case COMMAND_DEFINE_STRING:
        DefineUserData(UserDataEdit::String);
        return true;
    case COMMAND_UNDEFINE:
        DefineUserData(UserDataEdit::Undefine);
        return true;
    case COMMAND_CREATE_FUNCTION:
        EditUserFunction(UserFunctionEdit::Create);
        return true;
    case COMMAND_DELETE_FUNCTION:
        EditUserFunction(UserFunctionEdit::Delete);
        return true;
    case COMMAND_TOGGLE_NORETURN:
        EditUserFunction(UserFunctionEdit::ToggleNoReturn);
        return true;
    case COMMAND_SET_STRUCTURE:
        SetVariableStructure();
        return true;
    case COMMAND_SET_OPERAND_STRUCTURE:
        SetOperandStructure();
        return true;
    case COMMAND_SET_OPERAND_CONSTANT:
        SetOperandConstant();
        return true;
    case COMMAND_MARK_POSITION:
        MarkPosition();
        return true;
    case COMMAND_SHOW_BOOKMARKS:
        ShowBookmarks();
        return true;
    case COMMAND_ADD_REPEATABLE_COMMENT:
        AddRepeatableComment();
        return true;
    case COMMAND_SET_PROTOTYPE:
        SetFunctionPrototype();
        return true;
    }
    return false;
}

bool Instance::OnKeyEvent(AppCUI::Input::Key keyCode, char16 charCode)
{
    NoteUserInput();
    NoteReplayActivity();       // the pauses of the replay journal (Idle markers): every key / mouse event of the view
    ApplyPendingWorkDocument(); // the frontends without frame updates: the first key applies the document the window was opened with
    if (replayController) {
        // a window that plays a replay back: its keys (Alt+arrows by default, configurable) are handled here, by the view that has
        // the focus. As command bar commands they never ran: the window takes the Alt+arrows first, to move the focus to the
        // panel on that side (AppCUI Window::OnKeyEvent), before the command bar is asked.
        for (const auto& cmd : config.ReplayCommands) {
            if (cmd.get().Key != Key::None && cmd.get().Key == keyCode) {
                RunReplayCommand(cmd.get().CommandId);
                return true;
            }
        }
    }
    // [ ] one step back / forward, { } to the start / end. Characters (AppCUI has no key for them), so they work on every terminal
    // and keyboard layout that types them - also on macOS, where Option+arrows are not Alt+arrows by default. Ctrl+Alt together is
    // accepted: the Windows console reports AltGr (German, French, ... layouts type the brackets with it) as Ctrl+Alt.
    const auto charModifiers = keyCode & (Key::Ctrl | Key::Alt);
    if (replayController && (charModifiers == Key::None || charModifiers == (Key::Ctrl | Key::Alt))) {
        switch (charCode) {
        case '[':
            RunReplayCommand(COMMAND_REPLAY_BACK);
            return true;
        case ']':
            RunReplayCommand(COMMAND_REPLAY_FORWARD);
            return true;
        case '{':
            RunReplayCommand(COMMAND_REPLAY_TO_START);
            return true;
        case '}':
            RunReplayCommand(COMMAND_REPLAY_TO_END);
            return true;
        default:
            break;
        }
    }
    const auto action = Config::Map.Resolve(keyCode);
    if (keyCode == Key::Escape && aiNaming.zone) {
        StopAINaming(); // the names received so far stay
        RefreshDrawnLines();
        return true;
    }
    if (HasPendingDeepScans()) {
        if (keyCode == Key::Escape) {
            CancelDeepScans(); // the zones keep their instructions without labels
            return true;
        }
        // the moves do not need the labels; the other actions do (rename, comments, zones); a frontend without frame updates (no FPS
        // mode) ends the scans at the first key
        if (!frameUpdatesSeen || (action.commandId != Input::KeyMap::NO_COMMAND && NeedsWholeAnalysis(action.commandId)))
            FinishDeepScans();
    }
    if ((action.commandId != Input::KeyMap::NO_COMMAND) && (ExecuteNavigationCommand(action.commandId, action.extendSelection)))
        return true;

    // the IDA profile: : adds a comment, ; a repeatable one (they are characters, not keys of AppCUI)
    if (Config::ActiveKeyProfile == Config::KeyProfile::IDA && (charCode == ';' || charCode == ':') &&
        (keyCode & (Key::Ctrl | Key::Alt)) == Key::None) {
        if (RefuseInReadOnly(COMMAND_ADD_OR_EDIT_COMMENT))
            return true;
        FinishDeepScans();
        if (charCode == ';')
            AddRepeatableComment();
        else
            AddComment();
        return true;
    }
    if (keyCode == Key::Escape) {
        SaveCacheData();
        // Esc is the jump back (the IDA profile): handled here, before the command bar; with no history the key goes on
        if (config.JumpBackCommand.Key == Key::Escape && JumpInHistory(true)) {
            GView::Security::Learning::Hooks::OnSimpleEvent(obj, GView::Security::Learning::Hooks::SimpleEvent::JumpBack);
            return true;
        }
    }

    return ViewControl::OnKeyEvent(keyCode, charCode);
}

bool Instance::OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar)
{
    // a window of a teacher's solution: no edit, no undo / redo, no assistant
    const bool readOnly = IsReadOnlyRole();
    for (const auto& cmd : config.CommandBarCommands)
        if (!readOnly || !IsAnnotationEditCommand(cmd.get().CommandId))
            commandBar.SetCommand(cmd.get().Key, cmd.get().Caption, cmd.get().CommandId);
    commandBar.SetCommand(config.OpenSelectionCommand.Key, config.OpenSelectionCommand.Caption, COMMAND_NAV_OPEN);
    // the replay buttons only while the view plays a journal back
    if (replayController) {
        constexpr std::string_view captions[] = { "Back", "Forward", "To start", "To end" };
        for (size_t index = 0; index < config.ReplayCommands.size(); index++) {
            const auto& cmd = config.ReplayCommands[index].get();
            if (cmd.Key != Key::None)
                commandBar.SetCommand(cmd.Key, captions[index], cmd.CommandId);
        }
    }

    return false;
}

void Instance::RunReplayCommand(uint32 commandId)
{
    auto* controller = replayController.get();
    if (!controller) {
        Dialogs::MessageBox::ShowNotification("Replay", "This window does not play a replay journal back.");
        return;
    }
    // the edits of the journal need the labels of the analysis, and its places may be in zones never drawn: every code zone is prepared
    // and every pending scan ends first (as the other commands do)
    FinishDeepScans();
    replayWaitingForAnalysis = false;
    switch (commandId) {
    case COMMAND_REPLAY_BACK:
        controller->StepBack();
        break;
    case COMMAND_REPLAY_FORWARD:
        controller->StepForward();
        break;
    case COMMAND_REPLAY_TO_START:
        controller->GoToStart();
        break;
    case COMMAND_REPLAY_TO_END:
        controller->GoToEnd();
        break;
    default:
        return;
    }
    RefreshDrawnLines(); // the edits / the zones changed (ZoneLinesChanged did the zones), the cursor moved
}

bool Instance::OnEvent(Reference<Control>, Event eventType, int ID)
{
    if (eventType == Event::Command) {
        NoteUserInput();
        NoteReplayActivity();                          // a command of the view's command bar (a key or a click)
        if (RefuseInReadOnly(static_cast<uint32>(ID))) // a teacher's solution: no edit, no import / export
            return true;
        switch (ID) { // the replay: no analysis to finish (the steps wait for it), the editor of the journal
        case COMMAND_REPLAY_BACK:
        case COMMAND_REPLAY_FORWARD:
        case COMMAND_REPLAY_TO_START:
        case COMMAND_REPLAY_TO_END:
            RunReplayCommand(static_cast<uint32>(ID));
            return true;
        case COMMAND_EDIT_REPLAY_JOURNAL:
            ShowReplayJournalEditor();
            return true;
        default:
            break;
        }
        if (!frameUpdatesSeen || NeedsWholeAnalysis(static_cast<uint32>(ID)))
            FinishDeepScans(); // the commands that use the analysis (labels, cross references, the cache, the export)
        switch (ID) {
        case COMMAND_ADD_SHOW_FILE_CONTENT:
            config.ShowFileContent = !config.ShowFileContent;
            this->RecomputeDissasmZones();
            return true;
        case COMMAND_CHANGE_ADDRESS_MODE:
            ChangeAddressMode();
            return true;
        case COMMAND_SHOW_XREFS:
            ShowXrefs();
            return true;
        case COMMAND_SHOW_FUNCTIONS:
            ShowFunctions();
            return true;
        case COMMAND_SHOW_IMPORTS:
            ShowImports();
            return true;
        case COMMAND_SHOW_STRINGS:
            ShowStrings();
            return true;
        case COMMAND_FIND_NEXT:
            FindNext();
            return true;
        case COMMAND_UNDO:
            UndoOrRedo(false);
            return true;
        case COMMAND_REDO:
            UndoOrRedo(true);
            return true;
        case COMMAND_COMMAND_PALETTE:
            ShowCommandPalette();
            return true;
        case COMMAND_SHOW_CALL_TREE:
            ShowCallTree();
            return true;
        case COMMAND_SHOW_GRAPH:
            ShowFunctionGraph();
            return true;
        case COMMAND_GOTO_ADDRESS:
            ShowGoToDialog();
            return true;
        case COMMAND_FIND:
            ShowFindDialog();
            return true;
        case COMMAND_TOGGLE_KEY_PROFILE:
            ToggleKeyProfile();
            return true;
        case COMMAND_EXPORT_ANNOTATIONS:
            ExportAnnotations();
            return true;
        case COMMAND_IMPORT_ANNOTATIONS:
            ImportAnnotations();
            return true;
        case COMMAND_CREATE_SIGNATURES:
            CreateSignatures();
            return true;
        case COMMAND_APPLY_SIGNATURES:
            ApplySignatures();
            return true;
        case COMMAND_TOGGLE_AI_SUGGESTIONS:
            showAISuggestions = !showAISuggestions;
            RefreshDrawnLines();
            return true;
        case COMMAND_SUGGEST_NAMES:
            StartAINaming();
            return true;
        case COMMAND_SHOW_ONLY_DISSASM:
            config.ShowOnlyDissasm = !config.ShowOnlyDissasm;
            RefreshDrawnLines();
            return true;
        // case RIGHT_CLICK_MENU_CMD_NEW_COLLAPSE_ZONE:
        //     AddNewCollapsibleTextZone();
        //     return true;
        case RIGHT_CLICK_MENU_CMD_NEW_STRUCTURE:
            NewStructure();
            return true;
        case RIGHT_CLICK_MENU_CMD_EDIT_STRUCTURE:
            EditStructure();
            return true;
        case RIGHT_CLICK_MENU_CMD_DELETE_STRUCTURE:
            DeleteStructure();
            return true;
        case RIGHT_CLICK_ADD_COMMENT:
            AddComment();
            return true;
        case RIGHT_CLICK_CODE_ZONE_EDIT:
            EditDissasmCodeZoneCommand();
            return true;
        case RIGHT_CLICK_CODE_ZONE_SPLIT:
            SplitDissasmCodeZoneCommand();
            return true;
        case RIGHT_CLICK_CODE_ZONE_MERGE:
            MergeDissasmCodeZoneCommand();
            return true;
        case COMMAND_QUERY_FUNCTION_NAME:
        case RIGHT_CLICK_DISSASM_ASSISTANT_QUERY_NAME_FUNCTION:
            QuerySmartAssistant(QueryTypeSmartAssistant::FunctionName);
            return true;
        case RIGHT_CLICK_DISSASM_ASSISTANT_QUERY_EXPLAIN_CODE:
            QuerySmartAssistant(QueryTypeSmartAssistant::ExplainCode);
            return true;
        case RIGHT_CLICK_DISSASM_ASSISTANT_QUERY_CONVERT_HIGH_LEVEL:
            QuerySmartAssistant(QueryTypeSmartAssistant::ConvertToHighLevel);
            return true;
        case RIGHT_CLICK_DISSASM_ASSISTANT_QUERY_FN_NAME_AND_EXPLANATION:
            QuerySmartAssistant(QueryTypeSmartAssistant::FunctionNameAndExplanation);
            return true;
        case COMMAND_QUERY_MITRE_TECHNIQUE:
        case RIGHT_CLICK_DISSASM_ASSISTANT_QUERY_MITRE_TECHNIQUES:
            QuerySmartAssistant(QueryTypeSmartAssistant::MitreTechiques);
            return true;
        case RIGHT_CLICK_REMOVE_COMMENT:
            RemoveComment();
            return true;
        case RIGHT_CLICK_DISSASM_RENAME_LOCAL_VARIABLE:
            RenameLabel();
            return true;
        case RIGHT_CLICK_DISSASM_REMOVE_LOCAL_VARIABLE:
            RemoveLocalVariable();
            return true;
        case RIGHT_CLICK_CLEAR_SELECTION:
            selection.Clear();
            return true;
        case COMMAND_EXPORT_ASM_FILE:
            CommandExportAsmFile();
            return true;
        case RIGHT_CLICK_MENU_CMD_NEW_COLLAPSE_ZONE:
            CommandExecuteCollapsibleZoneOperation(CollapsibleZoneOperation::Add);
            return true;
        case RIGHT_CLICK_DISSASM_REMOVE_COLLAPSE_ZONE:
            CommandExecuteCollapsibleZoneOperation(CollapsibleZoneOperation::Remove);
            return true;
        case RIGHT_CLICK_DISSASM_EXPAND_ZONE:
            CommandExecuteCollapsibleZoneOperation(CollapsibleZoneOperation::Expand);
            return true;
        case RIGHT_CLICK_DISSASM_COLLAPSE_ZONE:
            CommandExecuteCollapsibleZoneOperation(CollapsibleZoneOperation::Collapse);
            return true;
        case COMMAND_JUMP_BACK:
            if (JumpInHistory(true))
                GView::Security::Learning::Hooks::OnSimpleEvent(obj, GView::Security::Learning::Hooks::SimpleEvent::JumpBack);
            return true;
        case COMMAND_JUMP_FORWARD:
            if (JumpInHistory(false))
                GView::Security::Learning::Hooks::OnSimpleEvent(obj, GView::Security::Learning::Hooks::SimpleEvent::JumpForward);
            return true;
        case COMMAND_DISSAM_GOTO_ENTRYPOINT: {
            ProcessSpaceKey(true);
            return true;
        }
        case COMMAND_NAV_OPEN:
            OpenCurrentSelection();
            return true;
        default:
            return false;
        }
    }

    return false;
}

// Ctrl+Shift+P: the keys of GView <-> the keys of IDA; saved in GView.ini, applied to every viewer (the user's keys win)
void Instance::ToggleKeyProfile()
{
    const bool toIDA = Config::ActiveKeyProfile != Config::KeyProfile::IDA;
    if (auto ini = AppCUI::Application::GetAppSettings()) {
        ini->GetSection("View.Dissasm").UpdateValue("Config.KeyProfile", toIDA ? "ida" : "default", false);
        AppCUI::Application::SaveAppSettings();
    }
    GView::App::ReapplyKeyBindings(); // RegisterKeys reads the profile again
    const auto profile = toIDA ? Config::KeyProfile::IDA : Config::KeyProfile::Default;
    if (Config::ActiveKeyProfile != profile) { // no settings file / no app: only the default keys of this profile
        ApplyKeyProfile(profile);
        OnKeysChanged();
    }
    Dialogs::MessageBox::ShowNotification(
          "Keys",
          toIDA ? "The IDA keys: G go to, X xrefs, ; comment, Esc back, Ctrl+Enter forward, Enter follow, Space graph, Alt+T find, Ctrl+T next"
                : "The GView keys: F5 go to, Ctrl+X xrefs, C comment, Ctrl+Q back, Ctrl+E forward, Space follow, Ctrl+B graph, Ctrl+F find");
}
