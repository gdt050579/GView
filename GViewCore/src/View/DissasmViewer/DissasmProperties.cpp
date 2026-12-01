#include "DissasmViewer.hpp"

using namespace GView::View::DissasmViewer;
using namespace AppCUI::Input;

enum DissasmProperties : uint32 {
    // Config properties
    CacheSameLocationAsAnalyzedFileConfig,
    DeepScanDissasmOnStartConfig,
    AlignPaddingConfig,
    ShowFileContentConfig,
    ShowOnlyDissasmConfig,
    AddressWidthConfig,
    OpCodeBytesConfig,
    TextBytesConfig,
};

bool Instance::GetPropertyValue(uint32 propertyID, PropertyValue& value)
{
    switch (propertyID) {
    case AddressWidthConfig:
        value = config.AddressWidth;
        return true;
    case OpCodeBytesConfig:
        value = config.OpCodeBytes;
        return true;
    case TextBytesConfig:
        value = config.TextBytes;
        return true;
    case ShowFileContentConfig:
        value = config.ShowFileContent;
        return true;
    case ShowOnlyDissasmConfig:
        value = config.ShowOnlyDissasm;
        return true;
    case DeepScanDissasmOnStartConfig:
        value = config.EnableDeepScanDissasmOnStart;
        return true;
    case AlignPaddingConfig:
        value = config.AlignPadding;
        return true;
    case CacheSameLocationAsAnalyzedFileConfig:
        value = config.CacheSameLocationAsAnalyzedFile;
        return true;
    }
    return false;
}
bool Instance::SetPropertyValue(uint32 propertyID, const PropertyValue& value, String& error)
{
    switch (propertyID) {
    case AddressWidthConfig: {
        const uint32 width = std::get<uint32>(value);
        if (width != 0 && (width < AsmColumns::MIN_ADDRESS_WIDTH || width > AsmColumns::MAX_ADDRESS_WIDTH)) {
            error.Format("0 (automatic) or %u to %u characters", AsmColumns::MIN_ADDRESS_WIDTH, AsmColumns::MAX_ADDRESS_WIDTH);
            return false;
        }
        config.AddressWidth = width;
        RefreshDrawnLines();
        return true;
    }
    case OpCodeBytesConfig:
    case TextBytesConfig: {
        const uint32 bytes = std::get<uint32>(value);
        if (bytes > AsmColumns::MAX_BYTES) {
            error.Format("0 (no column) to %u bytes", AsmColumns::MAX_BYTES);
            return false;
        }
        (propertyID == OpCodeBytesConfig ? config.OpCodeBytes : config.TextBytes) = bytes;
        RefreshDrawnLines();
        return true;
    }
    case ShowFileContentConfig:
        config.ShowFileContent = std::get<bool>(value);
        RecomputeDissasmZones(); // as the command does: the zones of the file content are added / removed
        return true;
    case ShowOnlyDissasmConfig:
        config.ShowOnlyDissasm = std::get<bool>(value);
        RefreshDrawnLines();
        return true;
    case DeepScanDissasmOnStartConfig:
        config.EnableDeepScanDissasmOnStart = std::get<bool>(value);
        return true;
    case AlignPaddingConfig:
        config.AlignPadding = std::get<bool>(value);
        RecomputeDissasmZones(); // the lines of the code zones change
        return true;
    case CacheSameLocationAsAnalyzedFileConfig:
        config.CacheSameLocationAsAnalyzedFile = std::get<bool>(value);
        return true;
    }
    return false;
}
void Instance::SetCustomPropertyValue(uint32)
{
}
bool Instance::IsPropertyValueReadOnly(uint32)
{
    return false;
    // return propertyID == PROP_ID_DISSASM_LANGUAGE;
}
const vector<Property> Instance::GetPropertiesList()
{
    vector<Property> properties = {
        //{ PROP_ID_DISSASM_LANGUAGE, "General", "Dissasm language", PropertyType::List, true, "x86=1,x64=2,JavaByteCode=3,IL=4" },
        { ShowFileContentConfig, "Config", "ShowFileContent", PropertyType::Boolean, true },
        { ShowOnlyDissasmConfig, "Config", "ShowOnlyDissasm", PropertyType::Boolean, true },
        { DeepScanDissasmOnStartConfig, "Config", "DeepScanDissasmOnStart", PropertyType::Boolean, true },
        { AlignPaddingConfig, "Config", "AlignPadding", PropertyType::Boolean, true },
        { CacheSameLocationAsAnalyzedFileConfig, "Config", "CacheSameLocationAsAnalyzedFile", PropertyType::Boolean, true },
        // the columns of the code lines (the separators of the header can also be dragged with the mouse); Save keeps them in GView.ini
        { AddressWidthConfig, "Config", "AddressWidth", PropertyType::UInt32, true },
        { OpCodeBytesConfig, "Config", "OpCodeBytes", PropertyType::UInt32, true },
        { TextBytesConfig, "Config", "TextBytes", PropertyType::UInt32, true },
    };

    // keys are configured from the "Keyboard shortcuts" window
    return properties;
}
