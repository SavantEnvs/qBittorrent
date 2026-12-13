// Embedded BitTorrent tracker (BitTorrent::Tracker): announce handling, peer registration
// and the bencoded announce reply. The input is a stream of HTTP requests, parsed with the
// same Http::RequestParser the tracker's server uses and handed, one after another, to one
// fresh Tracker through its public Http::IRequestHandler interface, so torrent/peer state
// builds up across the requests of one input. The first 4 bytes are the client's IPv4 address.
#include "qbt_fuzz_common.h"

#include <QHostAddress>

#include "base/bittorrent/tracker.h"
#include "base/http/environment.h"
#include "base/http/irequesthandler.h"
#include "base/http/requestparser.h"
#include "base/http/response.h"
#include "base/http/responsewriter.h"

namespace
{
    class CollectingWriter final : public Http::ResponseWriter
    {
    public:
        void setResponse(const Http::Response &response) override
        {
            m_size += response.content.size() + response.status.code;
            m_finished = true;
        }
        void streamFile(const Path &, const Http::HeaderMap &) override { m_finished = true; }
        bool isFinished() const override { return m_finished; }

        qsizetype m_size = 0;

    private:
        bool m_finished = false;
    };
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    qbtfuzz::initProfile();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return -1;

    Http::Environment env;
    env.clientAddress = QHostAddress((quint32(data[0]) << 24) | (quint32(data[1]) << 16) | (quint32(data[2]) << 8) | data[3]);
    env.clientPort = 6881;
    env.localAddress = QHostAddress(QHostAddress::LocalHost);
    env.localPort = 9000;

    BitTorrent::Tracker tracker;  // never start()ed: no socket is opened
    Http::IRequestHandler &handler = tracker;

    QByteArray stream = qbtfuzz::bytes(data + 4, size - 4);
    for (int i = 0; (i < 64) && !stream.isEmpty(); ++i)
    {
        const Http::RequestParser::ParseResult result = Http::RequestParser::parse(stream);
        if ((result.status != Http::RequestParser::ParseStatus::OK) || (result.frameSize <= 0))
            break;
        CollectingWriter writer;
        handler.processRequest(result.request, env, writer);
        stream.remove(0, result.frameSize);
    }
    return 0;
}
