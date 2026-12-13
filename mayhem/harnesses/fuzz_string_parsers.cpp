// Small parsers for strings that come from the network or from user-imported settings:
// HTTP Range header (WebUI file streaming), peer "ip:port" addresses, subnet and IP-range
// strings (WebUI auth bypass lists, IP filter rules) and the HTML link detector applied to
// RSS article text. The first input byte picks the parser; the rest is the UTF-8 string.
#include "qbt_fuzz_common.h"

#include <QHostAddress>

#include "base/bittorrent/peeraddress.h"
#include "base/http/rangerequest.h"
#include "base/utils/misc.h"
#include "base/utils/net.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    const QString str = QString::fromUtf8(qbtfuzz::bytes(data + 1, size - 1));
    volatile qsizetype sink = 0;

    switch (data[0] % 6)
    {
    case 0:
        if (const auto range = Http::parseRangeHeader(str))
        {
            if (const auto *r = std::get_if<Http::Range>(&*range))
                sink += r->start + r->end;
            else
                sink += std::get<qint64>(*range);
        }
        break;
    case 1:
        {
            const BitTorrent::PeerAddress addr = BitTorrent::PeerAddress::parse(str);
            sink += addr.port + addr.toString().size();
        }
        break;
    case 2:
        if (const auto subnet = Utils::Net::parseSubnet(str))
            sink += subnet->second + Utils::Net::subnetToString(*subnet).size();
        break;
    case 3:
    case 4:
        if (const auto ipRange = Utils::Net::parseIPRange(str, (data[0] % 6) == 4))
            sink += ipRange->first.toString().size() + ipRange->second.toString().size();
        break;
    case 5:
        sink += Utils::Misc::parseHtmlLinks(str).size();
        break;
    }
    (void)sink;
    return 0;
}
