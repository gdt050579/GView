#include "GridViewer.hpp"
#include <algorithm>
#include <fstream>
#include <filesystem>

using namespace GView::View::GridViewer;
using namespace GView::View::GridViewer::Commands;
using namespace AppCUI::Input;

[[maybe_unused]] constexpr uint32 PROP_ID_REPLACE_HEADER_WITH_1ST_ROW = 0;
[[maybe_unused]] constexpr uint32 PROP_ID_TOGGLE_HORIZONTAL_LINES     = 1;
[[maybe_unused]] constexpr uint32 PROP_ID_TOGGLE_VERTICAL_LINES       = 2;

Config Instance::config;

Instance::Instance(Reference<GView::Object> obj, Settings* _settings)
    : ViewControl("Grid View"), settings(nullptr)
{
    this->obj = obj;
    // settings
    if ((_settings) && (_settings->data)) {
        // move settings data pointer
        settings.reset((SettingsData*) _settings->data);
        _settings->data = nullptr;
    } else {
        // default setup
        settings.reset(new SettingsData());
    }
    if (settings) {
        grid = AppCUI::Controls::Factory::Grid::Create(
              this,
              "d:c,w:100%,h:100%",
              static_cast<uint32>(settings->cols),
              static_cast<uint32>(settings->rows),
              AppCUI::Controls::GridFlags::Sort | AppCUI::Controls::GridFlags::Filter | GridFlags::DisableDuplicates);

        grid->SetSeparator(settings->separator);
    }

    if (config.loaded == false)
        config.Initialize();

    const auto count = GView::App::GetObjectsCount();
    if (count == 0) {
        return;
    }

    // std::filesystem::path handles the platform separator ('\\' on Windows, '/' elsewhere) and non-ASCII names
    const std::filesystem::path path{ std::u16string(GView::App::GetObject(0)->GetPath()) };
    this->exportedPath = path;
    this->exportedPath.replace_extension(); // <folder>/<name>_exported (the extension is dropped)
    this->exportedPath += u"_exported";
    this->exportedFolderPath = path.parent_path();
}

static std::string ExportPathToUTF8(const std::filesystem::path& p)
{
    const auto u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

bool Instance::GoTo(uint64 offset)
{
    return true;
}

bool Instance::Select(uint64 offset, uint64 size)
{
    return true;
}

bool Instance::ShowGoToDialog()
{
    NOT_IMPLEMENTED(false);
}

bool Instance::ShowFindDialog()
{
    CHECK(findDialog.Show() == Dialogs::Result::Ok, true, "");

    auto filterValue = findDialog.GetFilterValue();
    grid->SetFilterOnCurrentColumn(filterValue);
    grid->Filter();

    return true;
}

bool Instance::ShowCopyDialog()
{
    grid->OnKeyEvent(Key::Ctrl | Key::C, 0);
    return true;
}

void Instance::PaintCursorInformation(AppCUI::Graphics::Renderer& renderer, unsigned int width, unsigned int height)
{
    if (height == 1) {
        const uint32 x1 = 1;
        const uint32 x2 = x1 + config.cursorInformationCellSpace + 1;
        const uint32 x3 = x2 + config.cursorInformationCellSpace + 1;
        const uint32 x4 = x3 + config.cursorInformationCellSpace + 1;
        const uint32 x5 = x4 + config.cursorInformationCellSpace + 1;
        const uint32 y  = 0;

        PaintCursorInformationWidth(renderer, x1, y);
        PaintCursorInformationSeparator(renderer, x2 - 1, y);
        PaintCursorInformationHeight(renderer, x2, y);
        PaintCursorInformationSeparator(renderer, x3 - 1, y);
        PaintCursorInformationCells(renderer, x3, y);
        PaintCursorInformationSeparator(renderer, x4 - 1, y);
        PaintCursorInformationCurrentLocation(renderer, x4, y);
        PaintCursorInformationSeparator(renderer, x5 - 1, y);
        PaintCursorInformationSelection(renderer, x5, y);
    } else if (height > 1) {
        const uint32 x1 = 1;
        const uint32 x2 = 1;
        const uint32 x3 = x1 + config.cursorInformationCellSpace + 1;
        const uint32 x4 = x2 + config.cursorInformationCellSpace + 1;
        const uint32 x5 = x3 + config.cursorInformationCellSpace + 1;
        const uint32 y1 = 0;
        const uint32 y2 = 1;

        PaintCursorInformationWidth(renderer, x1, y1);
        PaintCursorInformationHeight(renderer, x2, y2);
        PaintCursorInformationSeparator(renderer, x2 - 1, y1);
        PaintCursorInformationCells(renderer, x3, y1);
        PaintCursorInformationCurrentLocation(renderer, x4, y2);
        PaintCursorInformationSeparator(renderer, x4 - 1, y1);
        PaintCursorInformationSelection(renderer, x5, y1);
    }
}

bool Instance::OnUpdateCommandBar(AppCUI::Application::CommandBar& commandBar)
{
    const bool exportRestricted = GView::App::IsFeatureRestricted(GView::Security::RestrictedMode::Feature::Export);
    for (const auto& cmd : AllGridCommands) {
        // export commands are hidden while the course policy restricts exports
        if (exportRestricted && (cmd->CommandId == COMMAND_ID_EXPORT_CELL_CONTENT || cmd->CommandId == COMMAND_ID_EXPORT_COLUMN_CONTENT))
            continue;
        commandBar.SetCommand(cmd->Key, cmd->Caption, (int32)cmd->CommandId);
    }
    return false;
}

bool Instance::OnEvent(Reference<Control> control, Event eventType, int ID)
{
    if (eventType == Event::Command) {
        if (ID == COMMAND_ID_REPLACE_HEADER_WITH_1ST_ROW) {
            settings->firstRowAsHeader = !settings->firstRowAsHeader;
            PopulateGrid();
            return true;
        } else if (ID == COMMAND_ID_TOGGLE_HORIZONTAL_LINES) {
            grid->ToggleHorizontalLines();
            return true;
        } else if (ID == COMMAND_ID_TOGGLE_VERTICAL_LINES) {
            grid->ToggleVerticalLines();
            return true;
        } else if (ID == COMMAND_ID_VIEW_CELL_CONTENT) {
            auto content = grid->GetSelectedCellContent();
            if (content.has_value()) {
                BufferView buffer(*content);
                GView::App::OpenBuffer(buffer, "Cell Content", "", GView::App::OpenMethod::Select, "");
            } else {
                AppCUI::Dialogs::MessageBox::ShowNotification("View cell content", "Select a cell first !");
            }

        } else if (ID == COMMAND_ID_EXPORT_CELL_CONTENT) {
            if (GView::App::IsBlockedByPolicy(GView::Security::RestrictedMode::Feature::Export, "exporting cell content"))
                return true;
            auto content = grid->GetSelectedCellContent();

            if (content.has_value()) {
                std::time_t t      = std::time(nullptr);
                auto timestampPath = this->exportedPath;
                timestampPath += "_" + std::to_string(t);

                std::ofstream file(timestampPath, std::ios::binary); // Open the file in binary mode
                file.write(reinterpret_cast<const char*>((*content).data()), (*content).size());
                file.close();

                AppCUI::Dialogs::MessageBox::ShowNotification(
                      "File Export Result", std::string("File exported successfully at: ") + ExportPathToUTF8(timestampPath));
            } else {
                AppCUI::Dialogs::MessageBox::ShowError("Error", "Failed to export cell content!");
            }
        } else if (ID == COMMAND_ID_EXPORT_COLUMN_CONTENT) {
            if (GView::App::IsBlockedByPolicy(GView::Security::RestrictedMode::Feature::Export, "exporting column content"))
                return true;
            auto data = grid->GetSelectedColumnContent();
            if (data.has_value()) {
                auto index = 0;

                // the folder name comes from the CSV header (file content): keep only characters that are safe in a
                // file name, so it can not escape the export folder (../, absolute paths) or be invalid (':', '?', ...)
                std::string columnName = data.value().first;
                for (auto& ch : columnName) {
                    const auto c = static_cast<unsigned char>(ch);
                    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == ' '))
                        ch = '_';
                }

                std::time_t t         = std::time(nullptr);
                const auto folderPath = this->exportedFolderPath / (columnName + "_" + std::to_string(t));

                std::error_code ec;
                if (!std::filesystem::exists(folderPath, ec)) {
                    std::filesystem::create_directory(folderPath, ec);
                }
                if (ec) {
                    AppCUI::Dialogs::MessageBox::ShowError("Error", std::string("Failed to create export folder: ") + ExportPathToUTF8(folderPath));
                    return true;
                }

                for (auto& content : data.value().second) {
                    const auto newName = folderPath / ("row_" + std::to_string(index));
                    std::ofstream file(newName, std::ios::binary); // Open the file in binary mode

                    file.write(reinterpret_cast<const char*>(content.data()), content.size());
                    file.close();

                    index++;
                }

                AppCUI::Dialogs::MessageBox::ShowNotification(
                      "Files Export Result", std::string("Files exported successfully at folder: ") + ExportPathToUTF8(folderPath));
            } else {
                AppCUI::Dialogs::MessageBox::ShowError("Error", "Failed to export column content!");
            }
        }
    }

    return false;
}

void Instance::OnStart()
{
    ProcessContent();
    grid->SetGridDimensions({ static_cast<uint32>(settings->cols), static_cast<uint32>(settings->rows) });
    PopulateGrid();
}

void Instance::PopulateGrid()
{
    const auto& content = settings->tokens;
    auto it             = content.begin();

    if (settings->firstRowAsHeader) {
        const auto& header = it->second;
        std::vector<AppCUI::Utils::ConstString> headerCS;
        for (const auto& [start, end] : header) {
            const auto token = obj->GetData().Get(start, static_cast<uint32>(end - start), false);
            headerCS.push_back(token);
        }
        std::advance(it, 1);
        grid->UpdateHeaderValues(headerCS);
    } else {
        grid->SetDefaultHeaderValues();
    }

    const auto dimensions = grid->GetGridDimensions();
    if (static_cast<uint32>(settings->rows - settings->firstRowAsHeader) != dimensions.Height) {
        grid->SetGridDimensions({ static_cast<uint32>(settings->cols), static_cast<uint32>(settings->rows - settings->firstRowAsHeader) });
    }

    while (it != content.end()) {
        const auto i    = it->first;
        const auto& row = it->second;
        for (auto itRow = row.begin(); itRow != row.end(); itRow++) {
            const auto j     = row.size() - std::abs(std::distance(row.end(), itRow));
            const auto token = obj->GetData().Get(itRow->first, static_cast<uint32>(itRow->second - itRow->first), false);
            const ConstString value{ token };
            grid->UpdateCell(static_cast<uint32>(j), static_cast<uint32>(i - settings->firstRowAsHeader), value);
        }
        std::advance(it, 1);
    }
    // the rows stay in the order of the file; a click on a header sorts them by that column
}

void GView::View::GridViewer::Instance::ProcessContent()
{
    // TODO: this function should be a state machine with using cache as a stream-like structure!
    // the implementation below is wrong if a "row" contains more bytes than the cache size!

    std::map<uint64, std::pair<uint64, uint64>> lines;
    std::map<uint64, std::vector<std::pair<uint64, uint64>>> tokens;

    const auto oSize = obj->GetData().GetSize();
    const auto cSize = static_cast<uint64>(obj->GetData().GetCacheSize());

    auto oSizeProcessed = 0ULL;
    auto lineStart      = 0ULL;
    auto currentLine    = 0ULL;

    do {
        const auto dataSize = oSizeProcessed >= oSize ? 0 : std::min<uint64>(oSize - oSizeProcessed, cSize);
        const auto buf      = obj->GetData().Get(oSizeProcessed, static_cast<uint32>(dataSize), false);
        const std::string_view data{ reinterpret_cast<const char*>(buf.GetData()), buf.GetLength() };

        auto nPos       = data.find_first_of('\n', 0);
        const auto rPos = data.find_first_of('\r', 0);
        // the line ends at the first CR or LF (CR-only, LF-only and CRLF endings), or at the end of the data
        const auto lineEnd = std::min<size_t>({ nPos, rPos, data.size() });

        const auto oldOSizeProcessed = oSizeProcessed;

        if (nPos < rPos) {
            if (nPos + 1 < data.size() && data[nPos + 1] == '\r') {
                oSizeProcessed += nPos + 2;
            } else {
                oSizeProcessed += nPos + 1;
            }
        } else if (nPos > rPos) {
            if (rPos + 1 < data.size() && data[rPos + 1] == '\n') {
                oSizeProcessed += rPos + 2;
            } else {
                oSizeProcessed += rPos + 1;
            }
        } else if (nPos == rPos && nPos == std::string::npos) {
            nPos = data.size();
            oSizeProcessed += nPos + 1;
        }

        lines.insert({ currentLine, { lineStart + oldOSizeProcessed, lineEnd + oldOSizeProcessed } });
        const std::string_view line{ reinterpret_cast<const char*>(buf.GetData() + lineStart), lineEnd };

        std::vector<uint64> separators;
        {
            size_t pos = line.find(settings->separator[0]);
            while (pos != std::string::npos) {
                separators.push_back(pos + oldOSizeProcessed);
                pos = line.find(settings->separator[0], pos + 1);
            }
        }

        std::vector<std::pair<uint64, uint64>> lTokens;
        {
            // N separators -> N + 1 cells; the last cell ends where the line ends (line terminator excluded)
            auto tStart = lineStart + oldOSizeProcessed;
            for (const auto& i : separators) {
                lTokens.push_back({ tStart, i });
                tStart = i + 1;
            }
            lTokens.push_back({ tStart, lineEnd + oldOSizeProcessed });
        }

        tokens.insert({ currentLine, std::move(lTokens) });

        currentLine++;

    } while (oSizeProcessed < oSize);

    // as many columns as the widest row: a row with more fields than the first one keeps all of them (a cell outside the
    // grid would land in the next row); shorter rows leave their last cells empty
    size_t columns = 0;
    for (const auto& [line, lineTokens] : tokens)
        columns = std::max<size_t>(columns, lineTokens.size());
    settings->rows   = lines.size();
    settings->cols   = columns;
    settings->lines  = std::move(lines);
    settings->tokens = std::move(tokens);
}

void GView::View::GridViewer::Instance::PaintCursorInformationWidth(AppCUI::Graphics::Renderer& renderer, unsigned int x, unsigned int y)
{
    WriteTextParams params{ WriteTextFlags::SingleLine };
    params.Color = config.color.cursorInformation.name;
    params.X     = x;
    params.Y     = y;
    params.Width = config.cursorInformationCellSpace;
    params.Align = TextAlignament::Left;

    LocalString<256> ls;

    const auto width = grid->GetWidth();
    renderer.WriteText("Width:", params);
    params.Color = config.color.cursorInformation.value;
    params.X += 6;
    ls.Format("%d", width);
    renderer.WriteText(ls, params);
}

void GView::View::GridViewer::Instance::PaintCursorInformationHeight(AppCUI::Graphics::Renderer& renderer, unsigned int x, unsigned int y)
{
    WriteTextParams params{ WriteTextFlags::SingleLine };
    params.Color = config.color.cursorInformation.name;
    params.X     = x;
    params.Y     = y;
    params.Width = config.cursorInformationCellSpace;
    params.Align = TextAlignament::Left;

    LocalString<256> ls;

    const auto height = grid->GetHeight();
    renderer.WriteText("Height:", params);
    params.Color = config.color.cursorInformation.value;
    params.X += 7;
    ls.Format("%d", height);
    renderer.WriteText(ls, params);
}

void GView::View::GridViewer::Instance::PaintCursorInformationCells(AppCUI::Graphics::Renderer& renderer, unsigned int x, unsigned int y)
{
    WriteTextParams params{ WriteTextFlags::SingleLine };
    params.Color = config.color.cursorInformation.name;
    params.X     = x;
    params.Y     = y;
    params.Width = config.cursorInformationCellSpace;
    params.Align = TextAlignament::Left;

    LocalString<256> ls;

    const auto cells = grid->GetCellsCount();
    renderer.WriteText("Cells:", params);
    params.Color = config.color.cursorInformation.value;
    params.X += 6;
    ls.Format("%d", cells);
    renderer.WriteText(ls, params);
}

void GView::View::GridViewer::Instance::PaintCursorInformationCurrentLocation(AppCUI::Graphics::Renderer& renderer, unsigned int x, unsigned int y)
{
    WriteTextParams params{ WriteTextFlags::SingleLine };
    params.Color = config.color.cursorInformation.name;
    params.X     = x;
    params.Y     = y;
    params.Width = config.cursorInformationCellSpace;
    params.Align = TextAlignament::Left;

    LocalString<256> ls;

    const auto location = grid->GetHoveredLocation();
    renderer.WriteText("Hovered:", params);
    params.Color = config.color.cursorInformation.value;
    params.X += 9;
    if (location == Point{ -1, -1 }) {
        ls.Format("- | -");
    } else {
        ls.Format("%d | %d", location.X, location.Y);
    }
    renderer.WriteText(ls, params);
}

void GView::View::GridViewer::Instance::PaintCursorInformationSelection(AppCUI::Graphics::Renderer& renderer, unsigned int x, unsigned int y)
{
    WriteTextParams params{ WriteTextFlags::SingleLine };
    params.Color = config.color.cursorInformation.name;
    params.X     = x;
    params.Y     = y;
    params.Width = config.cursorInformationCellSpace;
    params.Align = TextAlignament::Left;

    LocalString<256> ls;

    const auto start = grid->GetSelectionLocationsStart();
    const auto end   = grid->GetSelectionLocationsEnd();
    renderer.WriteText("Selection:", params);
    params.Color = config.color.cursorInformation.value;
    params.X += 10;
    if (start == Point{ -1, -1 } || end == Point{ -1, -1 }) {
        ls.Format("- & - -> - & -");
    } else {
        ls.Format("%d & %d -> %d & %d", start.X, start.Y, end.X, end.Y);
    }
    renderer.WriteText(ls, params);
}

void GView::View::GridViewer::Instance::PaintCursorInformationSeparator(AppCUI::Graphics::Renderer& renderer, unsigned int x, unsigned int y)
{
    renderer.DrawVerticalLine(x, y, y + 4, config.color.cursorInformation.value);
}

namespace
{
enum class PropertyID : uint32 { None };
}

bool Instance::GetPropertyValue(uint32, PropertyValue&)
{
    return false;
}

bool Instance::SetPropertyValue(uint32, const PropertyValue&, String&)
{
    return false;
}

void Instance::SetCustomPropertyValue(uint32 propertyID)
{
}

bool Instance::IsPropertyValueReadOnly(uint32 propertyID)
{
    return false;
}

const vector<Property> Instance::GetPropertiesList()
{
    // keys are configured from the "Keyboard shortcuts" window
    return {};
}

bool Instance::UpdateKeys(KeyboardControlsInterface* interface)
{
    Commands::RegisterKeys(interface);
    return true;
}
