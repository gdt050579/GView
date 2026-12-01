#include "Config.hpp"
#include <algorithm>
#include <cassert>

#include "DissasmViewer.hpp"
using namespace GView::View::DissasmViewer;
using namespace AppCUI::Input;
using namespace AppCUI::Graphics;
using namespace AppCUI::Controls;
using AppCUI::Graphics::Color;
using AppCUI::Graphics::CustomColor;

void ColorManager::InitFromConfigColors(const DissasmColors& configColors, bool hasFocus, uint32 themeVersion)
{
    this->Colors       = configColors;
    this->SavedColors  = configColors;
    this->ThemeVersion = themeVersion;
    if (!hasFocus)
        OnLostFocus();
}

void ColorManager::OnLostFocus()
{
    SavedColors = Colors;
    SetAllColorsInactive();
}

void ColorManager::SetAllColorsInactive()
{
    this->Colors.Normal                        = this->Colors.Inactive;
    this->Colors.Highlight                     = this->Colors.Inactive;
    this->Colors.HighlightCursorLine           = this->Colors.Inactive;
    this->Colors.Cursor                        = this->Colors.Inactive;
    this->Colors.Line                          = this->Colors.Inactive;
    this->Colors.Selection                     = this->Colors.Inactive;
    //this->Colors.OutsideZone                   = this->Colors.Inactive;
    this->Colors.StructureColor                = this->Colors.Inactive;
    this->Colors.DataTypeColor                 = this->Colors.Inactive;
    this->Colors.AsmOffsetColor                = this->Colors.Inactive;
    this->Colors.AsmIrrelevantInstructionColor = this->Colors.Inactive;
    this->Colors.AsmWorkRegisterColor          = this->Colors.Inactive;
    this->Colors.AsmStackRegisterColor         = this->Colors.Inactive;
    this->Colors.AsmCompareInstructionColor    = this->Colors.Inactive;
    this->Colors.AsmFunctionColor              = this->Colors.Inactive;
    this->Colors.AsmLocationInstruction        = this->Colors.Inactive;
    this->Colors.AsmJumpInstruction            = this->Colors.Inactive;
    this->Colors.AsmSystemInstructionColor     = this->Colors.Inactive;
    this->Colors.AsmComment                    = this->Colors.Inactive;
    this->Colors.AsmLocalVariableColor         = this->Colors.Inactive;
    this->Colors.AsmDefaultColor               = this->Colors.Inactive;
    this->Colors.AsmTokenHighlight             = this->Colors.Inactive;
    this->Colors.AsmTitleColumnColor           = this->Colors.Inactive;

    this->Colors.CursorNormal      = this->Colors.Inactive;
    this->Colors.CursorHighlighted = this->Colors.Inactive;
    this->Colors.CursorLine        = this->Colors.Inactive;

    this->Colors.AsmTitleColor.Foreground = this->Colors.Inactive.Foreground;
}

void ColorManager::OnGainedFocus()
{
    // a theme change is picked up when the view paints (Instance::RefreshColorsAfterThemeChange), focused or not
    Colors = SavedColors;
}

void Config::Update(AppCUI::Utils::IniSection sect)
{
    // keys are handled by the key bindings registry ([Keys.View.Dissasm], "Keyboard shortcuts" window)
    sect.UpdateValue("Config.ShowFileContent", true, true);
    sect.UpdateValue("Config.ShowOnlyDissasm", false, true);
    sect.UpdateValue("Config.DeepScanDissasmOnStart", true, true);
    sect.UpdateValue("Config.AlignPadding", true, true);
    sect.UpdateValue("Config.CacheSameLocationAsAnalyzedFile", true, true);
    sect.UpdateValue("Config.KeyProfile", "default", true); // default | ida
    // the columns of the code lines: 0 = automatic (address) / no column (bytes)
    sect.UpdateValue("Config.AddressWidth", static_cast<uint32>(0), true);
    sect.UpdateValue("Config.OpCodeBytes", static_cast<uint32>(AsmColumns::DEFAULT_BYTES), true);
    sect.UpdateValue("Config.TextBytes", static_cast<uint32>(AsmColumns::DEFAULT_BYTES), true);
}

void Config::ClampColumnWidths()
{
    if (AddressWidth != 0)
        AddressWidth = std::clamp(AddressWidth, AsmColumns::MIN_ADDRESS_WIDTH, AsmColumns::MAX_ADDRESS_WIDTH);
    OpCodeBytes = std::min(OpCodeBytes, AsmColumns::MAX_BYTES);
    TextBytes   = std::min(TextBytes, AsmColumns::MAX_BYTES);
}

#define LOAD_COLOR_IF_EXISTS(name) \
{\
    auto colorIt = colors.find(#name);\
    if (colorIt != colors.end()) {\
        auto colorPtr = colorIt->second.TryGetColorPair();\
        if (colorPtr)\
            ConfigColors.name = *colorPtr;\
    }\
}

namespace
{
// The colors of the disassembly are drawn over the window background of the theme. They are registered with AppCUI
// (the "DissamColors" category of the theme editor): the default set is made for the dark windows of most built-in
// themes, and the Light, Retro Green and Amethyst themes get their own (RegisterCustomColorsForTheme).
enum class AsmColorSet { Default, Light, RetroGreen, Amethyst };

void SetAsmColors(DissasmColors& colors, AsmColorSet set)
{
    constexpr Color T = Color::Transparent;
    switch (set) {
    case AsmColorSet::Light:
        // on Silver windows: no White, Silver, Yellow or Aqua text (invisible or faint there)
        colors.StructureColor                = ColorPair{ Color::Magenta, T };
        colors.AsmOffsetColor                = ColorPair{ Color::DarkBlue, T };
        colors.AsmIrrelevantInstructionColor = ColorPair{ Color::Gray, T };
        colors.AsmWorkRegisterColor          = ColorPair{ Color::Blue, T };
        colors.AsmStackRegisterColor         = ColorPair{ Color::Magenta, T };
        colors.AsmCompareInstructionColor    = ColorPair{ Color::DarkGreen, T };
        colors.AsmFunctionColor              = ColorPair{ Color::Pink, T };
        colors.AsmLocationInstruction        = ColorPair{ Color::Teal, T };
        colors.AsmJumpInstruction            = ColorPair{ Color::DarkRed, T };
        colors.AsmSystemInstructionColor     = ColorPair{ Color::Red, T };
        colors.AsmComment                    = ColorPair{ Color::Gray, T };
        colors.AsmLocalVariableColor         = ColorPair{ Color::Olive, T };
        colors.AsmDefaultColor               = ColorPair{ Color::Black, T };
        colors.AsmTokenHighlight             = ColorPair{ Color::Black, Color::Olive };
        break;
    case AsmColorSet::RetroGreen:
        // shades of green, emphasis in silver / white, the highlight in inverse video (as the theme itself)
        colors.StructureColor                = ColorPair{ Color::White, T };
        colors.AsmOffsetColor                = ColorPair{ Color::White, T };
        colors.AsmIrrelevantInstructionColor = ColorPair{ Color::DarkGreen, T };
        colors.AsmWorkRegisterColor          = ColorPair{ Color::Silver, T };
        colors.AsmStackRegisterColor         = ColorPair{ Color::Silver, T };
        colors.AsmCompareInstructionColor    = ColorPair{ Color::Green, T };
        colors.AsmFunctionColor              = ColorPair{ Color::White, T };
        colors.AsmLocationInstruction        = ColorPair{ Color::Silver, T };
        colors.AsmJumpInstruction            = ColorPair{ Color::White, T };
        colors.AsmSystemInstructionColor     = ColorPair{ Color::White, T };
        colors.AsmComment                    = ColorPair{ Color::DarkGreen, T };
        colors.AsmLocalVariableColor         = ColorPair{ Color::Silver, T };
        colors.AsmDefaultColor               = ColorPair{ Color::Green, T };
        colors.AsmTokenHighlight             = ColorPair{ Color::Black, Color::Green };
        break;
    case AsmColorSet::Amethyst:
        // made for teaching: control flow stands out (jumps yellow, call / ret pink), the two kinds of registers differ
        // (work cyan, stack blue), memory operands red, compares teal, numbers green, locals white, comments gray,
        // padding a faint purple, system / anti-debug instructions a red badge, the name under the cursor black on
        // green (the caret on it is black on cyan: Cursor.OverSelection)
        colors.StructureColor                = ColorPair{ Color::Pink, T };
        colors.AsmOffsetColor                = ColorPair{ Color::Green, T };
        colors.AsmIrrelevantInstructionColor = ColorPair{ Color::Magenta, T };
        colors.AsmWorkRegisterColor          = ColorPair{ Color::Aqua, T };
        colors.AsmStackRegisterColor         = ColorPair{ Color::Blue, T };
        colors.AsmCompareInstructionColor    = ColorPair{ Color::Teal, T };
        colors.AsmFunctionColor              = ColorPair{ Color::Pink, T };
        colors.AsmLocationInstruction        = ColorPair{ Color::Red, T };
        colors.AsmJumpInstruction            = ColorPair{ Color::Yellow, T };
        colors.AsmSystemInstructionColor     = ColorPair{ Color::White, Color::DarkRed };
        colors.AsmComment                    = ColorPair{ Color::Gray, T };
        colors.AsmLocalVariableColor         = ColorPair{ Color::White, T };
        colors.AsmDefaultColor               = ColorPair{ Color::Silver, T };
        colors.AsmTokenHighlight             = ColorPair{ Color::Black, Color::Green };
        break;
    default:
        colors.StructureColor                = ColorPair{ Color::Magenta, T };
        colors.AsmOffsetColor                = ColorPair{ Color::White, T };
        colors.AsmIrrelevantInstructionColor = ColorPair{ Color::Gray, T };
        colors.AsmWorkRegisterColor          = ColorPair{ Color::Aqua, T };
        colors.AsmStackRegisterColor         = ColorPair{ Color::Magenta, T };
        colors.AsmCompareInstructionColor    = ColorPair{ Color::Olive, T };
        colors.AsmFunctionColor              = ColorPair{ Color::Pink, T };
        colors.AsmLocationInstruction        = ColorPair{ Color::Teal, T };
        colors.AsmJumpInstruction            = ColorPair{ Color::Silver, T };
        colors.AsmSystemInstructionColor     = ColorPair{ Color::Red, T };
        colors.AsmComment                    = ColorPair{ Color::Silver, T };
        colors.AsmLocalVariableColor         = ColorPair{ Color::Yellow, T };
        colors.AsmDefaultColor               = ColorPair{ Color::Green, T };
        // a background, not only a text color: a yellow foreground is hard to tell from white text on many terminals
        colors.AsmTokenHighlight = ColorPair{ Color::Black, Color::Olive };
        break;
    }
}

Application::Config::CustomColorNameStorage AsmColorStorage(AsmColorSet set)
{
    DissasmColors colors{};
    SetAsmColors(colors, set);
    return {
        { "StructureColor", CustomColor(colors.StructureColor) },
        { "AsmOffsetColor", CustomColor(colors.AsmOffsetColor) },
        { "AsmIrrelevantInstructionColor", CustomColor(colors.AsmIrrelevantInstructionColor) },
        { "AsmWorkRegisterColor", CustomColor(colors.AsmWorkRegisterColor) },
        { "AsmStackRegisterColor", CustomColor(colors.AsmStackRegisterColor) },
        { "AsmCompareInstructionColor", CustomColor(colors.AsmCompareInstructionColor) },
        { "AsmFunctionColor", CustomColor(colors.AsmFunctionColor) },
        { "AsmLocationInstruction", CustomColor(colors.AsmLocationInstruction) },
        { "AsmJumpInstruction", CustomColor(colors.AsmJumpInstruction) },
        { "AsmComment", CustomColor(colors.AsmComment) },
        { "AsmLocalVariableColor", CustomColor(colors.AsmLocalVariableColor) },
        { "AsmSystemInstructionColor", CustomColor(colors.AsmSystemInstructionColor) },
        { "AsmDefaultColor", CustomColor(colors.AsmDefaultColor) },
        { "AsmTokenHighlight", CustomColor(colors.AsmTokenHighlight) },
    };
}
} // namespace

void Config::UpdateColors(const AppCUI::Application::Config& config)
{
    this->ConfigColors.Inactive            = config.Text.Inactive;
    this->ConfigColors.Cursor              = config.Cursor.Normal;
    this->ConfigColors.Line                = config.Lines.Normal;
    this->ConfigColors.Normal              = config.Text.Focused;
    this->ConfigColors.Highlight           = config.Text.Highlighted;
    this->ConfigColors.HighlightCursorLine = ColorPair{ Color::Teal, Color::Gray }; // Commented its use for now
    this->ConfigColors.Selection           = config.Cursor.OverSelection;
    // this->ConfigColors.OutsideZone                   = ColorPair{ Color::Gray, Color::DarkBlue };
    this->ConfigColors.DataTypeColor                 = config.Symbol.Arrows;
    SetAsmColors(this->ConfigColors, AsmColorSet::Default); // the theme's values (below) replace them
    this->ConfigColors.AsmTitleColor                 = config.Header.Text.Focused;
    this->ConfigColors.AsmTitleColumnColor           = config.Border.Focused;

    this->ConfigColors.CursorNormal      = ConfigColors.Normal;
    this->ConfigColors.CursorHighlighted = ConfigColors.Highlight;
    this->ConfigColors.CursorLine        = ConfigColors.Line;

    auto dissamColors = config.CustomColors.find("DissamColors");
    if (dissamColors!= config.CustomColors.end()) {
        auto& colors = dissamColors->second.data;
        LOAD_COLOR_IF_EXISTS(StructureColor);
        LOAD_COLOR_IF_EXISTS(AsmOffsetColor);
        LOAD_COLOR_IF_EXISTS(AsmIrrelevantInstructionColor);
        LOAD_COLOR_IF_EXISTS(AsmWorkRegisterColor);
        LOAD_COLOR_IF_EXISTS(AsmStackRegisterColor);
        LOAD_COLOR_IF_EXISTS(AsmCompareInstructionColor);
        LOAD_COLOR_IF_EXISTS(AsmFunctionColor);
        LOAD_COLOR_IF_EXISTS(AsmLocationInstruction);
        LOAD_COLOR_IF_EXISTS(AsmJumpInstruction);
        LOAD_COLOR_IF_EXISTS(AsmComment);
        LOAD_COLOR_IF_EXISTS(AsmLocalVariableColor);
        LOAD_COLOR_IF_EXISTS(AsmSystemInstructionColor);
        LOAD_COLOR_IF_EXISTS(AsmDefaultColor);
        LOAD_COLOR_IF_EXISTS(AsmTokenHighlight);
    }
}

void Config::Initialize(const AppCUI::Application::Config& config)
{
    bool foundSettings = false;
    auto ini           = AppCUI::Application::GetAppSettings();
    if (ini) {
        auto sect = ini->GetSection("View.Dissasm");
        if (sect.Exists()) {
            this->ShowFileContent                 = sect.GetValue("Config.ShowFileContent").ToBool(true);
            this->ShowOnlyDissasm                 = sect.GetValue("Config.ShowOnlyDissasm").ToBool(false);
            this->EnableDeepScanDissasmOnStart    = sect.GetValue("Config.DeepScanDissasmOnStart").ToBool(true);
            this->CacheSameLocationAsAnalyzedFile = sect.GetValue("Config.CacheSameLocationAsAnalyzedFile").ToBool(true);
            this->AlignPadding                    = sect.GetValue("Config.AlignPadding").ToBool(true);
            this->AddressWidth                    = sect.GetValue("Config.AddressWidth").ToUInt32(0);
            this->OpCodeBytes                     = sect.GetValue("Config.OpCodeBytes").ToUInt32(AsmColumns::DEFAULT_BYTES);
            this->TextBytes                       = sect.GetValue("Config.TextBytes").ToUInt32(AsmColumns::DEFAULT_BYTES);
            this->TimingLog                       = std::string(sect.GetValue("Config.TimingLog").ToStringView());
            foundSettings                         = true;
        }
    }
    if (!foundSettings) {
        this->ShowFileContent                 = true;
        this->ShowOnlyDissasm                 = false;
        this->EnableDeepScanDissasmOnStart    = true;
        this->CacheSameLocationAsAnalyzedFile = true;
        this->AlignPadding                    = true;
    }
    ClampColumnWidths(); // a hand-edited GView.ini

    // the default set for every built-in theme, its own set for Light, Retro Green and Amethyst (a theme file wins)
    if (Dialogs::ThemeEditor::RegisterCustomColors("DissamColors", AsmColorStorage(AsmColorSet::Default), this)) {
        Dialogs::ThemeEditor::RegisterCustomColorsForTheme("DissamColors", Application::ThemeType::Light, AsmColorStorage(AsmColorSet::Light));
        Dialogs::ThemeEditor::RegisterCustomColorsForTheme(
              "DissamColors", Application::ThemeType::RetroGreen, AsmColorStorage(AsmColorSet::RetroGreen));
        Dialogs::ThemeEditor::RegisterCustomColorsForTheme(
              "DissamColors", Application::ThemeType::Amethyst, AsmColorStorage(AsmColorSet::Amethyst));
    } else {
        Dialogs::MessageBox::ShowError("Error", "Failed to register dissasm colors");
        assert(false);//abort on debug
    }
    Dialogs::ThemeEditor::RegisterOnThemeChangeCallback(this);
    // after the registration: on Light / Retro Green / Amethyst the registration changed the current values
    UpdateColors(config);
    this->Loaded = true;
}

Config::~Config()
{
    Dialogs::ThemeEditor::RemovePreviewDrawListener(this);
    Dialogs::ThemeEditor::RemoveOnThemeChangeCallback(this);
}

void Config::OnPreviewWindowDraw(
    std::string_view categoryName,
    Graphics::Renderer& r,
    int startingX,
    int startingY,
    Graphics::Size sz,
    const Application::Config::CustomColorNameStorage& colors)
{
    auto StructureColorTheme                = colors.at("StructureColor").TryGetColorPair();
    auto AsmOffsetColorTheme                = colors.at("AsmOffsetColor").TryGetColorPair();
    auto AsmIrrelevantInstructionColorTheme = colors.at("AsmIrrelevantInstructionColor").TryGetColorPair();
    auto AsmWorkRegisterColorTheme          = colors.at("AsmWorkRegisterColor").TryGetColorPair();
    auto AsmStackRegisterColorTheme         = colors.at("AsmStackRegisterColor").TryGetColorPair();
    auto AsmCompareInstructionColorTheme    = colors.at("AsmCompareInstructionColor").TryGetColorPair();
    auto AsmFunctionColorTheme              = colors.at("AsmFunctionColor").TryGetColorPair();
    auto AsmLocationInstructionTheme        = colors.at("AsmLocationInstruction").TryGetColorPair();
    auto AsmJumpInstructionTheme            = colors.at("AsmJumpInstruction").TryGetColorPair();
    auto AsmCommentTheme                    = colors.at("AsmComment").TryGetColorPair();
    auto AsmDefaultColorTheme               = colors.at("AsmDefaultColor").TryGetColorPair();

    const bool allValid = StructureColorTheme && AsmOffsetColorTheme && AsmIrrelevantInstructionColorTheme && AsmWorkRegisterColorTheme &&
                          AsmStackRegisterColorTheme && AsmCompareInstructionColorTheme && AsmFunctionColorTheme &&
                          AsmLocationInstructionTheme && AsmJumpInstructionTheme && AsmCommentTheme && AsmDefaultColorTheme;
    if (!allValid) {
        assert(false);
        return;
    }
    r.WriteSingleLineText(startingX + 3, startingY, "Collapsible zone:", *StructureColorTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; StructureColor", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "mov", *AsmDefaultColorTheme);
    r.WriteSingleLineText(startingX + 6, startingY, "ebp", *AsmStackRegisterColorTheme);
    r.WriteSingleLineText(startingX + 9, startingY, ",", *AsmStackRegisterColorTheme);
    r.WriteSingleLineText(startingX + 10, startingY, "esp", *AsmStackRegisterColorTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; AsmStackRegisterColorTheme", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "push", *AsmDefaultColorTheme);
    r.WriteSingleLineText(startingX + 6, startingY, "ebx", *AsmWorkRegisterColorTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; AsmWorkRegisterColorTheme", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "cmp", *AsmCompareInstructionColorTheme);
    r.WriteSingleLineText(startingX + 6, startingY, "ebx, eax", *AsmWorkRegisterColorTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; AsmCompareInstructionColorTheme", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "jmp", *AsmJumpInstructionTheme);
    r.WriteSingleLineText(startingX + 6, startingY, "loc_401000", *AsmOffsetColorTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; AsmJumpInstructionTheme", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "call", *AsmFunctionColorTheme);
    r.WriteSingleLineText(startingX + 6, startingY, "sub_401120", *AsmDefaultColorTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; AsmFunctionColorTheme", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "mov", *AsmDefaultColorTheme);
    r.WriteSingleLineText(startingX + 6, startingY, "dword ptr [...]", *AsmLocationInstructionTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; AsmLocationInstructionTheme", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "int3", *AsmIrrelevantInstructionColorTheme);
    r.WriteSingleLineText(startingX + 20, startingY, "; AsmIrrelevantInstructionColorTheme", *AsmCommentTheme);
    ++startingY;

    r.WriteSingleLineText(startingX + 1, startingY, "ret", *AsmFunctionColorTheme);
    ++startingY;

    // older themes may not define it
    const auto localVariableColor         = colors.find("AsmLocalVariableColor");
    const auto AsmLocalVariableColorTheme = localVariableColor != colors.end() ? localVariableColor->second.TryGetColorPair() : nullptr;
    if (AsmLocalVariableColorTheme) {
        r.WriteSingleLineText(startingX + 1, startingY, "var_8", *AsmLocalVariableColorTheme);
        r.WriteSingleLineText(startingX + 20, startingY, "; AsmLocalVariableColor", *AsmCommentTheme);
        ++startingY;
    }
    const auto systemColor                    = colors.find("AsmSystemInstructionColor");
    const auto AsmSystemInstructionColorTheme = systemColor != colors.end() ? systemColor->second.TryGetColorPair() : nullptr;
    if (AsmSystemInstructionColorTheme) {
        r.WriteSingleLineText(startingX + 1, startingY, "cpuid", *AsmSystemInstructionColorTheme);
        r.WriteSingleLineText(startingX + 20, startingY, "; AsmSystemInstructionColor", *AsmCommentTheme);
        ++startingY;
    }
    // find, not at: a theme saved before this color existed does not have it
    const auto tokenHighlight         = colors.find("AsmTokenHighlight");
    const auto AsmTokenHighlightTheme = tokenHighlight != colors.end() ? tokenHighlight->second.TryGetColorPair() : nullptr;
    if (AsmTokenHighlightTheme) {
        r.WriteSingleLineText(startingX + 1, startingY, "sub_401000", *AsmTokenHighlightTheme);
        r.WriteSingleLineText(startingX + 20, startingY, "; AsmTokenHighlight (the name under the cursor)", *AsmCommentTheme);
    }

    // ret + call -> AsmFunctionColor

    //
}

void Config::OnThemeChanged(const Application::Config& config)
{
    UpdateColors(config);
    ThemeVersion++; // every view takes the new colors when it paints: the picker's preview, Apply and Cancel
}

// The default keys of the active profile (the registry applies the keys of the user over them)
void GView::View::DissasmViewer::ApplyKeyProfile(Config::KeyProfile profile)
{
    using Key = Input::Key;
    const std::pair<KeyboardControl*, Key> idaKeys[] = {
        { &Config::GoToAddressCommand, Key::G },
        { &Config::ShowXrefsCommand, Key::X },
        { &Config::AddZoneCommand, Key::Ctrl | Key::Shift | Key::X },
        { &Config::AddOrEditCommentCommand, Key::None },           // : (a character, not a key of AppCUI: OnKeyEvent)
        { &Config::AddOrEditRepeatableCommentCommand, Key::None }, // ;
        { &Config::JumpBackCommand, Key::Escape },
        { &Config::JumpForwardCommand, Key::Ctrl | Key::Enter },
        { &Config::SpaceCommand, Key::Enter }, // follow the operand
        { &Config::OpenSelectionCommand, Key::Ctrl | Key::Shift | Key::O },
        { &Config::ShowGraphCommand, Key::Space },
        { &Config::FindCommand, Key::Alt | Key::T },
        { &Config::FindNextCommand, Key::Ctrl | Key::T },
        { &Config::DefineStringCommand, Key::A }, // IDA A: a string; the suggestions of the assistant move to Alt+A
        { &Config::AcceptAISuggestionCommand, Key::Alt | Key::A },
        { &Config::DismissAISuggestionCommand, Key::Alt | Key::Shift | Key::A },
    };
    // the GView keys are the declared ones, kept before the first change
    static std::vector<Key> gviewKeys;
    if (gviewKeys.empty())
        for (const auto& [control, key] : idaKeys)
            gviewKeys.push_back(control->DefaultKey);
    for (size_t index = 0; index < std::size(idaKeys); index++) {
        const Key key                 = profile == Config::KeyProfile::IDA ? idaKeys[index].second : gviewKeys[index];
        idaKeys[index].first->DefaultKey = key;
        idaKeys[index].first->Key        = key;
    }
    Config::ActiveKeyProfile = profile;
}

Config::KeyProfile GView::View::DissasmViewer::ReadKeyProfile()
{
    auto ini = AppCUI::Application::GetAppSettings();
    if (!ini)
        return Config::KeyProfile::Default;
    const auto value = ini->GetSection("View.Dissasm").GetValue("Config.KeyProfile").AsStringView().value_or(std::string_view("default"));
    return value.size() == 3 && (value[0] == 'i' || value[0] == 'I') && (value[1] == 'd' || value[1] == 'D') && (value[2] == 'a' || value[2] == 'A')
                 ? Config::KeyProfile::IDA
                 : Config::KeyProfile::Default;
}

void GView::View::DissasmViewer::RegisterKeys(KeyboardControlsInterface* interface)
{
    ApplyKeyProfile(ReadKeyProfile());
    for (auto& key : Config::AllKeyboardCommands)
        interface->RegisterKey(&key.get());
    interface->BeginCategory("Navigation & editing");
    for (auto key : Config::NavigationCommands)
        interface->RegisterKey(key);
    interface->RegisterKeyText("Escape", "SaveCacheOnEscape", "Escape also saves the disassembly cache");
    interface->RegisterKeyText("; / :", "CommentIDA", "The IDA profile: add or edit the comment of the line");
}
void GView::View::DissasmViewer::OnKeysChanged()
{
    Config::Map.Build(Config::KeyEventCommands);
}

void GView::View::DissasmViewer::RegisterHDFVocabulary([[maybe_unused]] GView::HDF::VocabularyBuilderInterface& builder)
{
    // the Dissasm viewer discloses no HDF assertions today
}
