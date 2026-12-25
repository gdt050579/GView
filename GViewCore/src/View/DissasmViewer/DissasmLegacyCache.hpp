#pragma once

#include "DissasmCache.hpp"

// COMPATIBILITY (#350): reads the ".dissasm.cache" files, the cache of the disassembly view before GView::App::FileCache. They are only
// read: the next save writes the cache of the file and the old file stays where it is. To drop the support for these files remove
// DissasmLegacyCache.hpp / .cpp, their tests, and the calls of LoadLegacyDissasmCache.
namespace GView::View::DissasmViewer
{
// <file>.dissasm.cache or, when sameLocation is not set, a file of the old cache folder of the user (`userCacheFolder` empty selects it)
std::filesystem::path GetLegacyCacheFilePath(std::u16string_view fileLocation, bool sameLocation, const std::filesystem::path& userCacheFolder = {});

// false for a file that can not be loaded: corrupted, or a version outside [DISSASM_CACHE_OLDEST_LOADABLE_VERSION, DISSASM_CACHE_VERSION].
// Only the container is checked (SettingsData::ValidateCacheData checks the zones)
bool ReadLegacyCacheFile(DissasmCache& cache, const std::filesystem::path& filePath);

// the records of the old cache of the file, checked against its zones; hasCache is set when they were loaded
bool LoadLegacyDissasmCache(DissasmCache& cache, SettingsData& settings, Reference<GView::Object> obj, bool sameLocation);
} // namespace GView::View::DissasmViewer
