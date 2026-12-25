#pragma once

#include "GView.hpp"

#include <array>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

// Tutorials: an ordered list of steps, each with two lines of text and a canvas of colored characters. This file has the model with
// the editing operations and the text format of the .tutorial files (docs/source/tutorial_editor.rst); no UI (tests_tutorial.cpp).
// Help > Tutorial shows the tutorial of the user (GetUserTutorialPath) when it is valid, else the built-in one (default.tutorial).
namespace GView::App::Tutorial
{
using AppCUI::Graphics::Color;

constexpr uint32 FORMAT_VERSION  = 1;
constexpr uint32 CANVAS_WIDTH    = 70;
constexpr uint32 CANVAS_HEIGHT   = 14;
constexpr uint32 MAX_STEPS       = 32;
constexpr uint32 MAX_TEXT_LENGTH = 60;         // characters of a title / a hint
constexpr size_t MAX_FILE_SIZE   = 512 * 1024; // more than the largest valid tutorial needs

constexpr std::string_view FILE_EXTENSION = ".tutorial";

struct Cell {
    char16 code{ u' ' };
    Color foreground{ Color::White };
    Color background{ Color::DarkBlue };
    bool operator==(const Cell&) const = default;
};

// the colors of a drawing operation; Color::Transparent leaves that color of a cell as it is
struct Ink {
    Color foreground{ Color::White };
    Color background{ Color::DarkBlue };
};

// a rectangle of cells, the margins included
struct Area {
    uint32 left{ 0 };
    uint32 top{ 0 };
    uint32 right{ 0 };
    uint32 bottom{ 0 };

    static Area FromCorners(uint32 x1, uint32 y1, uint32 x2, uint32 y2);
    static Area Everything();
    bool IsValid() const;
};

enum class BoxLine : uint8 { Single, Double };

// printable, one column wide and in the Basic Multilingual Plane: what a cell or a text may hold
bool IsAllowedCharacter(char16 code);
// what a text field gives -> a text a step accepts: other characters become '?', no margin spaces, at most MAX_TEXT_LENGTH
std::u16string SanitizeText(std::u16string_view text);

class Step
{
    std::u16string title;
    std::u16string hint;
    std::array<Cell, CANVAS_WIDTH * CANVAS_HEIGHT> cells{};

  public:
    bool operator==(const Step&) const = default;

    const std::u16string& GetTitle() const
    {
        return title;
    }
    const std::u16string& GetHint() const
    {
        return hint;
    }
    // false (and no change) for a text that SanitizeText would change
    bool SetTitle(std::u16string_view text);
    bool SetHint(std::u16string_view text);

    // a cell outside the canvas is an empty one
    Cell GetCell(uint32 x, uint32 y) const;

    // every operation is refused (false, no change) for a cell / an area outside the canvas and for a character not allowed
    bool Write(uint32 x, uint32 y, char16 code, Ink ink);
    bool Fill(Area area, char16 code, Ink ink);
    bool Recolor(Area area, Ink ink);
    bool DrawBox(Area area, BoxLine line, Ink ink); // at least 2 x 2 cells; what is inside is not changed
};

class Document
{
    std::vector<Step> steps;

  public:
    Document(); // one empty step: a document always has 1 - MAX_STEPS steps
    bool operator==(const Document&) const = default;

    uint32 GetStepsCount() const
    {
        return static_cast<uint32>(steps.size());
    }
    // nullptr when there is no such step
    const Step* GetStep(uint32 index) const;
    Step* GetStep(uint32 index);

    bool AddStep(uint32 after);       // an empty step, after the given one
    bool DuplicateStep(uint32 index); // the copy comes after it
    bool DeleteStep(uint32 index);
    bool MoveStepUp(uint32 index);
    bool MoveStepDown(uint32 index);

    // strict: anything unexpected refuses the whole text, `error` says the line and `output` is not changed
    static bool Parse(std::string_view text, Document& output, std::string& error);
    // the same document always gives the same bytes; Parse gives the document back
    std::string ToText() const;
};

bool LoadFromFile(const std::filesystem::path& path, Document& output, std::string& error);
bool SaveToFile(const std::filesystem::path& path, const Document& document, std::string& error);

std::string_view GetBuiltinText();
const Document& GetBuiltin();

// GView.tutorial, next to GView.ini (web build: in the home folder, the one kept by the browser)
std::filesystem::path GetUserTutorialPath();
// the tutorial of the user when the file exists and is valid, else the built-in one; `error` is set for an invalid file
Document LoadActive(const std::filesystem::path& userFile, std::string& error);
// puts the tutorial of the user aside (<userFile>.bak, replacing an older one): the built-in one is shown again
bool RestoreBuiltin(const std::filesystem::path& userFile, std::string& error);

// a tutorial can hold any text, so the editor is not available while Learning and Evaluation Mode is in use
bool IsEditorAllowed();
} // namespace GView::App::Tutorial
