#include "LexicalViewer.hpp"

using namespace GView::View::LexicalViewer;
using namespace AppCUI::Input;

void Config::Update(IniSection)
{
    // keys are handled by the key bindings registry ([Keys.View.Lexical], "Keyboard shortcuts" window)
}
namespace
{
constexpr std::string_view LEXICAL_COLORS_CATEGORY = "LexicalColors";
// TokenColor order, then the folded-block marker
constexpr std::string_view LEXICAL_COLOR_NAMES[LEXICAL_COLORS_COUNT] = {
    "Comment", "Number", "String", "Operator", "Keyword", "Keyword2", "Constant", "Word", "Preprocessor", "Datatype", "Error", "FoldMessage",
};
constexpr Color T = Color::Transparent;
// the default colors (dark window backgrounds: every built-in theme except the ones below)
constexpr ColorPair DEFAULT_COLORS[LEXICAL_COLORS_COUNT] = {
    { Color::DarkGreen, T }, { Color::Teal, T },   { Color::Red, T },   { Color::Gray, T },  { Color::Yellow, T },         { Color::Aqua, T },
    { Color::Pink, T },      { Color::Silver, T }, { Color::Olive, T }, { Color::Green, T }, { Color::Black, Color::Red }, { Color::Gray, Color::Black },
};
// Light (Silver windows): no White, Silver, Yellow or Aqua text
constexpr ColorPair LIGHT_COLORS[LEXICAL_COLORS_COUNT] = {
    { Color::DarkGreen, T }, { Color::Pink, T },  { Color::DarkRed, T }, { Color::Black, T }, { Color::DarkBlue, T },       { Color::Blue, T },
    { Color::Magenta, T },   { Color::Black, T }, { Color::Gray, T },    { Color::Teal, T },  { Color::Black, Color::Red }, { Color::White, Color::Gray },
};
// Retro Green: shades of green, emphasis in silver / white (as the theme itself)
constexpr ColorPair RETRO_GREEN_COLORS[LEXICAL_COLORS_COUNT] = {
    { Color::DarkGreen, T }, { Color::Silver, T }, { Color::Silver, T },         { Color::Green, T },
    { Color::White, T },     { Color::White, T },  { Color::Silver, T },         { Color::Green, T },
    { Color::DarkGreen, T }, { Color::White, T },  { Color::Black, Color::Red }, { Color::Black, Color::DarkGreen },
};

// Amethyst (black windows, purple surroundings): keywords in its pink, strings yellow, numbers green, constants red,
// data types olive; no two neighbouring kinds share the blue / cyan family
constexpr ColorPair AMETHYST_COLORS[LEXICAL_COLORS_COUNT] = {
    { Color::Gray, T },
    { Color::Green, T },
    { Color::Yellow, T },
    { Color::White, T },
    { Color::Pink, T },
    { Color::Aqua, T },
    { Color::Red, T },
    { Color::Silver, T },
    { Color::Blue, T },
    { Color::Olive, T },
    { Color::White, Color::DarkRed },
    { Color::Black, Color::Silver },
};

AppCUI::Application::Config::CustomColorNameStorage ToStorage(const ColorPair (&colors)[LEXICAL_COLORS_COUNT])
{
    AppCUI::Application::Config::CustomColorNameStorage storage;
    for (uint32 index = 0; index < LEXICAL_COLORS_COUNT; index++)
        storage[std::string(LEXICAL_COLOR_NAMES[index])] = CustomColor(colors[index]);
    return storage;
}

void ReadFromStorage(const AppCUI::Application::Config::CustomColorNameStorage& storage, LexicalColors& colors)
{
    for (uint32 index = 0; index < LEXICAL_COLORS_COUNT; index++) {
        colors[index] = DEFAULT_COLORS[index];
        const auto it = storage.find(std::string(LEXICAL_COLOR_NAMES[index]));
        if (it != storage.end())
            if (const auto pair = it->second.TryGetColorPair())
                colors[index] = *pair;
    }
}
} // namespace

void Config::Initialize()
{
    using AppCUI::Application::ThemeType;
    // a theme file may already hold some of the colors (it wins); a built-in theme gives these values back
    if (Dialogs::ThemeEditor::RegisterCustomColors(std::string(LEXICAL_COLORS_CATEGORY), ToStorage(DEFAULT_COLORS), this)) {
        Dialogs::ThemeEditor::RegisterCustomColorsForTheme(LEXICAL_COLORS_CATEGORY, ThemeType::Light, ToStorage(LIGHT_COLORS));
        Dialogs::ThemeEditor::RegisterCustomColorsForTheme(LEXICAL_COLORS_CATEGORY, ThemeType::RetroGreen, ToStorage(RETRO_GREEN_COLORS));
        Dialogs::ThemeEditor::RegisterCustomColorsForTheme(LEXICAL_COLORS_CATEGORY, ThemeType::Amethyst, ToStorage(AMETHYST_COLORS));
    }
    this->Loaded = true;
}

void Config::ReadColors(const AppCUI::Application::Config& theme, LexicalColors& colors)
{
    const auto category = theme.CustomColors.find(std::string(LEXICAL_COLORS_CATEGORY));
    if (category == theme.CustomColors.end()) {
        for (uint32 index = 0; index < LEXICAL_COLORS_COUNT; index++)
            colors[index] = DEFAULT_COLORS[index];
        return;
    }
    ReadFromStorage(category->second.data, colors);
}

Config::~Config()
{
    Dialogs::ThemeEditor::RemovePreviewDrawListener(this);
}

void Config::OnPreviewWindowDraw(
      std::string_view, Graphics::Renderer& r, int x, int y, Graphics::Size, const AppCUI::Application::Config::CustomColorNameStorage& storage)
{
    LexicalColors colors;
    ReadFromStorage(storage, colors);
    const auto color = [&colors](TokenColor tokenColor) { return colors[static_cast<uint32>(tokenColor)]; };
    // one line per sample: { text, color } parts
    r.WriteSingleLineText(x + 1, y, "// a comment", color(TokenColor::Comment));
    y++;
    r.WriteSingleLineText(x + 1, y, "#include", color(TokenColor::Preprocesor));
    r.WriteSingleLineText(x + 10, y, "<stdio.h>", color(TokenColor::String));
    y++;
    r.WriteSingleLineText(x + 1, y, "int", color(TokenColor::Datatype));
    r.WriteSingleLineText(x + 5, y, "count", color(TokenColor::Word));
    r.WriteSingleLineText(x + 11, y, "=", color(TokenColor::Operator));
    r.WriteSingleLineText(x + 13, y, "42", color(TokenColor::Number));
    r.WriteSingleLineText(x + 15, y, ";", color(TokenColor::Operator));
    y++;
    r.WriteSingleLineText(x + 1, y, "if", color(TokenColor::Keyword));
    r.WriteSingleLineText(x + 4, y, "(count", color(TokenColor::Word));
    r.WriteSingleLineText(x + 11, y, ">", color(TokenColor::Operator));
    r.WriteSingleLineText(x + 13, y, "MAX_SIZE", color(TokenColor::Constant));
    r.WriteSingleLineText(x + 21, y, ")", color(TokenColor::Operator));
    r.WriteSingleLineText(x + 23, y, "{", color(TokenColor::Operator));
    r.WriteSingleLineText(x + 25, y, "...", colors[FOLD_MESSAGE_COLOR_INDEX]);
    y++;
    r.WriteSingleLineText(x + 1, y, "return", color(TokenColor::Keyword2));
    r.WriteSingleLineText(x + 8, y, "\"text\"", color(TokenColor::String));
    r.WriteSingleLineText(x + 15, y, "@bad", color(TokenColor::Error));
    y += 2;
    r.WriteSingleLineText(x + 1, y, "Keyword, Keyword2, Datatype, Constant, Number,", color(TokenColor::Comment));
    y++;
    r.WriteSingleLineText(x + 1, y, "String, Operator, Word, Preprocessor, Error,", color(TokenColor::Comment));
    y++;
    r.WriteSingleLineText(x + 1, y, "FoldMessage (the marker of a folded block)", color(TokenColor::Comment));
}
void GView::View::LexicalViewer::Commands::RegisterKeys(KeyboardControlsInterface* interface)
{
    for (auto cmd : LexicalViewerCommands)
        interface->RegisterKey(cmd);
    interface->BeginCategory("Navigation & editing");
    for (auto cmd : NavigationKeys)
        interface->RegisterKey(cmd);
    interface->RegisterKeyText("[ / ]", "TokenWidth", "Decrease / increase the maximum width of the sizeable tokens");
    interface->RegisterKeyText("{ / }", "TokenHeight", "Decrease / increase the maximum height of the sizeable tokens");
}
void GView::View::LexicalViewer::Commands::OnKeysChanged()
{
    Map.Build(NavigationKeys);
}

void GView::View::LexicalViewer::RegisterHDFVocabulary([[maybe_unused]] GView::HDF::VocabularyBuilderInterface& builder)
{
    // the Lexical viewer discloses no HDF assertions today
}
