// IP filter file loader (BitTorrent::FilterParserThread), the code behind
// "Options > Connection > IP Filtering". The first input byte picks the format the loader
// dispatches on by file extension: eMule .dat, PeerGuardian .p2p text, or PeerGuardian .p2b
// binary; the rest of the input is the file content.
#include "qbt_fuzz_common.h"

#include <unistd.h>

#include <QFile>

#include "base/bittorrent/filterparserthread.h"

namespace
{
    QByteArray g_scratchDir;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    qbtfuzz::initProfile();  // the parser logs through Logger
    const char *tmp = std::getenv("TMPDIR");
    QByteArray tmpl = QByteArray((tmp && *tmp) ? tmp : "/tmp") + "/qbt_fuzz_ipfilter_XXXXXX";
    if (!mkdtemp(tmpl.data()))
        std::abort();
    g_scratchDir = tmpl;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return -1;
    static const char *const extensions[] = {".dat", ".p2p", ".p2b"};
    const QString path = QString::fromLocal8Bit(g_scratchDir) + u"/filter" + QLatin1String(extensions[data[0] % 3]);
    {
        QFile file {path};
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
            std::abort();
        file.write(reinterpret_cast<const char *>(data + 1), static_cast<qint64>(size - 1));
    }

    FilterParserThread parser;
    parser.processFilterFile(Path(path));
    parser.wait();
    const lt::ip_filter filter = parser.IPfilter();
    (void)filter.export_filter();
    QFile::remove(path);
    return 0;
}
