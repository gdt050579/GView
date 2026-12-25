#include "zip.hpp"

#include <algorithm>
#include <cstring>

namespace GView::Type::ZIP
{
using GView::View::ContainerViewer::ItemDetails;

namespace
{
    constexpr uint32 LOCAL_HEADER_SIGNATURE = 0x04034B50;
    constexpr uint16 FLAG_ENCRYPTED         = 0x0001;
    constexpr uint16 FLAG_DATA_DESCRIPTOR   = 0x0008; // the CRC and the sizes are after the content
    constexpr int64 METHOD_STORED           = 0;
    constexpr int64 METHOD_DEFLATED         = 8;

#pragma pack(push, 1)
    struct LocalHeader {
        uint32 signature;
        uint16 versionNeeded;
        uint16 flags;
        uint16 method;
        uint16 modifiedTime;
        uint16 modifiedDate;
        uint32 crc;
        uint32 compressedSize;
        uint32 uncompressedSize;
        uint16 nameLength;
        uint16 extraLength;
    };
#pragma pack(pop)
    static_assert(sizeof(LocalHeader) == 30);

    // the local header of an entry; false if it is outside the file or if it belongs to an entry with another name
    bool ReadLocalHeader(GView::Utils::DataCache& data, const GView::Decoding::ZIP::Entry& entry, LocalHeader& header, uint64& contentOffset)
    {
        const auto total = data.GetSize();
        const auto name  = entry.GetFilename();
        if (entry.GetDiskNumber() != 0 || entry.GetDiskOffset() < 0 || total < sizeof(LocalHeader))
            return false;
        const auto offset = static_cast<uint64>(entry.GetDiskOffset());
        if (offset > total - sizeof(LocalHeader) || !data.Copy<LocalHeader>(offset, header))
            return false;
        if (header.signature != LOCAL_HEADER_SIGNATURE || name.empty() || header.nameLength != name.size())
            return false;

        const uint64 nameOffset = offset + sizeof(LocalHeader);
        const uint64 namesSize  = static_cast<uint64>(header.nameLength) + header.extraLength;
        if (namesSize > total - nameOffset)
            return false;
        const auto localName = data.Get(nameOffset, header.nameLength, true);
        if (!localName.IsValid() || localName.GetLength() != name.size() || memcmp(localName.GetData(), name.data(), name.size()) != 0)
            return false;
        contentOffset = nameOffset + namesSize;
        return true;
    }

    void AddSize(ItemDetails& details, std::string_view name, int64 size)
    {
        LocalString<128> text;
        if (size < 0)
            details.AddField(name, "invalid", ListViewItem::Type::ErrorInformation);
        else
            details.AddField(name, text.Format("%llu (0x%llX)", static_cast<unsigned long long>(size), static_cast<unsigned long long>(size)));
    }

    void AddModifiedTime(ItemDetails& details, const LocalHeader& header)
    {
        const uint32 year = 1980u + (header.modifiedDate >> 9), month = (header.modifiedDate >> 5) & 15u, day = header.modifiedDate & 31u;
        const uint32 hour = header.modifiedTime >> 11, minute = (header.modifiedTime >> 5) & 63u, second = (header.modifiedTime & 31u) * 2;

        LocalString<128> text;
        if (month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59)
            details.AddField(
                  "Modified",
                  text.Format("invalid (date 0x%04X, time 0x%04X)", static_cast<uint32>(header.modifiedDate), static_cast<uint32>(header.modifiedTime)),
                  ListViewItem::Type::WarningInformation);
        else
            details.AddField("Modified", text.Format("%04u-%02u-%02u %02u:%02u:%02u", year, month, day, hour, minute, second));
    }
} // namespace

bool ZIPFile::OnItemDetails(std::u16string_view, AppCUI::Controls::TreeViewItem item, uint32 maxPreviewSize, ItemDetails& details)
{
    const auto index = item.GetData(static_cast<uint64>(-1));
    GView::Decoding::ZIP::Entry entry{};
    if (index >= this->info.GetCount() || !this->info.GetEntry(static_cast<uint32>(index), entry))
        return false;

    // a folder that only appears in the names of other entries has no header of its own (its offset is 0): the check of the
    // name refuses the header of the first entry for it
    auto& data = obj->GetData();
    LocalHeader header{};
    uint64 contentOffset      = 0;
    const bool hasLocalHeader = ReadLocalHeader(data, entry, header, contentOffset);

    details.AddField("Name", entry.GetFilename());
    if (entry.GetType() == GView::Decoding::ZIP::EntryType::Directory) {
        details.AddField("Type", entry.GetTypeName());
        if (hasLocalHeader)
            AddModifiedTime(details, header);
        return true;
    }

    const bool encrypted = entry.IsEncrypted() || (hasLocalHeader && (header.flags & FLAG_ENCRYPTED) != 0);
    const auto method    = entry.GetCompressionMethod();
    if (!hasLocalHeader)
        details.AddField("Preview", "not available: local header missing or with another name", ListViewItem::Type::ErrorInformation);
    else if (encrypted)
        details.AddField("Preview", "not available: encrypted");
    else if (header.method != method)
        details.AddField("Preview", "not available: the headers have different methods", ListViewItem::Type::WarningInformation);
    else if (method != METHOD_STORED && method != METHOD_DEFLATED)
        details.AddField("Preview", "not available for this method");
    else if (entry.GetCompressedSize() > 0 && entry.GetUncompressedSize() != 0) {
        // the first bytes only, without the reader of the archive (it decompresses the entire entry)
        const uint64 limit = method == METHOD_STORED ? maxPreviewSize : ItemDetails::MAX_COMPRESSED_PREVIEW;
        const auto size    = static_cast<uint32>((std::min<uint64>) (static_cast<uint64>(entry.GetCompressedSize()), limit));
        const auto content = data.Get(contentOffset, size, false);
        if (!(method == METHOD_STORED ? details.SetPreview(content) : details.SetDeflatedPreview(content)))
            details.AddField("Preview", "not available: invalid content", ListViewItem::Type::WarningInformation);
    }

    LocalString<128> text;
    AddSize(details, "Size", entry.GetUncompressedSize());
    AddSize(details, "Compressed size", entry.GetCompressedSize());
    details.AddField("Method", text.Format("%s (%u)", entry.GetCompressionMethodName().c_str(), static_cast<uint32>(method)));
    if (hasLocalHeader) {
        AddModifiedTime(details, header);
        if ((header.flags & FLAG_DATA_DESCRIPTOR) != 0 && header.crc == 0)
            details.AddField("CRC-32", "after the content");
        else
            details.AddField("CRC-32", text.Format("0x%08X", header.crc));
    }
    details.AddField("Encrypted", encrypted ? "yes" : "no");
    details.AddField("Type", entry.GetTypeName());
    details.AddField("Flags", text.Format("0x%04X %s", static_cast<uint32>(entry.GetFlags()), entry.GetFlagNames().c_str()));
    AddSize(details, "Header offset", entry.GetDiskOffset());
    return true;
}
} // namespace GView::Type::ZIP
