// MaxMind DB (GeoIP .mmdb) reader: Net::GeoIPDatabase::load() metadata/data-section decoding
// and search-tree lookups. The last 16 bytes of the input (when present) are also looked up
// as an IPv6 address and, via their last 4 bytes, as an IPv4 address.
#include "qbt_fuzz_common.h"

#include <cstring>

#include <QHostAddress>

#include "base/net/geoipdatabase.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    QString error;
    GeoIPDatabase *db = GeoIPDatabase::load(qbtfuzz::bytes(data, size), error);
    if (!db)
        return 0;

    volatile qsizetype sink = db->type().size() + db->buildEpoch().toSecsSinceEpoch();
    Q_IPV6ADDR v6 {};
    if (size >= 16)
        std::memcpy(v6.c, data + size - 16, 16);
    quint32 v4 = (quint32(v6.c[12]) << 24) | (quint32(v6.c[13]) << 16) | (quint32(v6.c[14]) << 8) | v6.c[15];
    sink += db->lookup(QHostAddress(v6)).size();
    sink += db->lookup(QHostAddress(v4)).size();
    sink += db->lookup(QHostAddress(QStringLiteral("8.8.8.8"))).size();
    sink += db->lookup(QHostAddress(QStringLiteral("2001:4860:4860::8888"))).size();
    (void)sink;
    delete db;
    return 0;
}
