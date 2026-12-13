// Magnet URI / bare info-hash string parser: TorrentDescriptor::parse()
// (v1/v2 hash detection, lt::parse_magnet_uri, tracker filtering).
#include "qbt_fuzz_common.h"

#include <QUrl>

#include "base/bittorrent/infohash.h"
#include "base/bittorrent/torrentdescriptor.h"
#include "base/bittorrent/trackerentry.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const auto result = BitTorrent::TorrentDescriptor::parse(QString::fromUtf8(qbtfuzz::bytes(data, size)));
    if (!result)
        return 0;

    const BitTorrent::TorrentDescriptor &desc = result.value();
    volatile qsizetype sink = desc.name().size() + desc.urlSeeds().size();
    for (const BitTorrent::TrackerEntry &tracker : desc.trackers())
        sink += tracker.url.size() + tracker.tier;
    (void)desc.infoHash().toTorrentID().toString();
    (void)sink;
    return 0;
}
