#pragma once
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

#include "Internal.hpp"

namespace GView::View::DissasmViewer
{
struct SettingsData;

// the records of the disassembly view in the cache of the analysed file (GView::App::FileCache)
constexpr std::string_view DISSASM_CACHE_OWNER = "Dissasm";

struct DissasmCacheEntry
{
    std::unique_ptr<std::byte[]> data;
    AppCUI::uint32 size;
};

// Version of the records, stored in the DISSASM_CACHE_VERSION_RECORD record.
//  1: only in the old cache files written before the version record existed (DissasmLegacyCache.hpp)
//  2: the version record; the zone validation records have the version 1 format (the hash of the first data cache window of the zone) and
//     a "DisassemblyZoneHash.<start>" record has the hash of the whole zone
// Records written by a newer version are not loaded (their format may have changed) and the cache file is copied to <cache>.bak before it
// is overwritten.
constexpr AppCUI::uint32 DISSASM_CACHE_VERSION                 = 2;
constexpr AppCUI::uint32 DISSASM_CACHE_OLDEST_LOADABLE_VERSION = 1;
constexpr std::string_view DISSASM_CACHE_VERSION_RECORD        = "DissasmCacheVersion";

struct DissasmCache {
    bool hasCache = false;
    // the version of the loaded records (1 for the old files without a version record), DISSASM_CACHE_VERSION for a new cache
    AppCUI::uint32 fileVersion = DISSASM_CACHE_VERSION;
    // the cache of the file has records that could not be used (corrupted, another version of the file): it is copied to <cache>.bak
    // before it is overwritten, the annotations it holds are not lost
    bool keepBackupOnSave = false;
    std::unordered_map<std::string, DissasmCacheEntry> zonesData;

    void ClearCache();
    bool AddRegion(std::string regionName, const std::byte* data, AppCUI::uint32 size);

    // the records and the version record (DISSASM_CACHE_VERSION) replace the ones of the opened `file`; false when they do not fit
    bool WriteRecords(GView::App::FileCache& file) const;
    // false for records of a version outside [DISSASM_CACHE_OLDEST_LOADABLE_VERSION, DISSASM_CACHE_VERSION] or without a version; the
    // version record is not kept in zonesData (it sets fileVersion)
    bool ReadRecords(const GView::App::FileCache& file);
};

enum class DissasmCacheLoad : AppCUI::uint8 {
    Loaded,    // read and checked against the zones (hasCache is set)
    NoRecords, // the cache of the file has nothing from the disassembly view
    Failed,    // not allowed, or not usable: keepBackupOnSave is set when there is something to keep
};
// the records in the cache of the file (next to it, or in the folder of the user)
DissasmCacheLoad LoadDissasmCache(DissasmCache& cache, SettingsData& settings, Reference<GView::Object> obj, bool sameLocation);

} // namespace GView::View::DissasmViewer
