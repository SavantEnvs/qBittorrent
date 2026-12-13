// .torrent file loader: TorrentDescriptor::load() (libtorrent bdecode/load_torrent plus
// qBittorrent's TorrentInfo file/piece mapping, trackers and URL seeds), then re-serialization.
#include "qbt_fuzz_common.h"

#include <QUrl>

#include "base/bittorrent/infohash.h"
#include "base/bittorrent/torrentdescriptor.h"
#include "base/bittorrent/torrentinfo.h"
#include "base/bittorrent/trackerentry.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    // load() reads its size/depth/token limits from Preferences (defaults; never changed).
    qbtfuzz::initProfile();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const auto result = BitTorrent::TorrentDescriptor::load(qbtfuzz::bytes(data, size));
    if (!result)
        return 0;

    const BitTorrent::TorrentDescriptor &desc = result.value();
    volatile qsizetype sink = desc.name().size() + desc.comment().size() + desc.creator().size();
    for (const BitTorrent::TrackerEntry &tracker : desc.trackers())
        sink += tracker.url.size();
    sink += desc.urlSeeds().size();
    (void)desc.infoHash().toTorrentID().toString();

    if (const std::optional<BitTorrent::TorrentInfo> &info = desc.info(); info && info->isValid())
    {
        sink += info->totalSize() + info->piecesCount() + info->pieceLength();
        const int files = info->filesCount();
        for (int i = 0; i < files; ++i)
        {
            sink += info->filePath(i).data().size() + info->fileSize(i) + info->fileOffset(i);
            const BitTorrent::TorrentInfo::PieceRange range = info->filePieces(i);
            sink += range.size();
        }
        const int pieces = info->piecesCount();
        for (int p = 0; p < pieces && p < 64; ++p)
            sink += info->fileIndicesForPiece(p).size() + info->pieceLength(p);
    }
    (void)desc.saveToBuffer();
    (void)sink;
    return 0;
}
