#include "jclass.hpp"

using namespace GView::View;
using namespace GView::Utils;
using namespace GView::Type::JClass;

#define FCHECK(x) CHECK(x, false, #x)

GVIEW_PLUGIN_ENTRY_POINTS {
PLUGIN_EXPORT bool Validate(const BufferView& buf, const std::string_view& extension)
{
    AppCUI::Log::ToStdErr();
    // the magic, the minor and the major version (big endian)
    if (buf.GetLength() < sizeof(uint32) + 2 * sizeof(uint16))
        return false;

    uint32 magic;
    memcpy(&magic, buf.GetData(), sizeof(magic));
    if (magic != Endian::NativeToBig(0xCAFEBABE))
        return false;
    // the fat Mach-O files have the same magic, then the number of their architectures: a small one, where the first version of Java is 45
    const auto version = buf.GetData() + sizeof(magic) + sizeof(uint16);
    return ((static_cast<uint32>(version[0]) << 8) | version[1]) >= 45u;
}

PLUGIN_EXPORT GView::TypeInterface* CreateInstance()
{
    return new ClassViewer();
}

PLUGIN_EXPORT bool PopulateWindow(Reference<WindowInterface> win)
{
    [[maybe_unused]] auto plugin = win->GetObject()->GetContentType()->To<ClassViewer>();

    BufferViewer::Settings bufferViewerSettings;
    bufferViewerSettings.SetName("BufferViewer");

    DissasmViewer::Settings disasmViewerSettings;
    disasmViewerSettings.AddDisassemblyZone(0, win->GetObject()->GetData().GetSize(), 0, DissasmViewer::DisassemblyLanguage::JavaByteCode);

#ifndef DISSASM_DEV
    FCHECK(win->CreateViewer(bufferViewerSettings));
    FCHECK(win->CreateViewer(disasmViewerSettings));
#else
    FCHECK(win->CreateViewer(disasmViewerSettings));
    FCHECK(win->CreateViewer(bufferViewerSettings));
#endif

    return true;
}

PLUGIN_EXPORT void RegisterPlugin([[maybe_unused]] Reference<GView::PluginRegistry> registry)
{
    // static metadata of the plugin: no HDF vocabulary yet (see docs/source/hdf.rst)
}

PLUGIN_EXPORT void UpdateSettings(IniSection sect)
{
    sect["Pattern"]  = "magic:CA FE BA BE";
    sect["Priority"] = 1;
}
}

// https://docs.oracle.com/javase/specs/jvms/se18/html/jvms-7.html
// https://docs.oracle.com/javase/specs/jvms/se18/html/jvms-6.html
// https://docs.oracle.com/javase/specs/jvms/se18/html/jvms-4.html