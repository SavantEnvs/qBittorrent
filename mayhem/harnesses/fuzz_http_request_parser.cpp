// HTTP request parser used by the WebUI server and the embedded tracker:
// request line, headers, query string, urlencoded and multipart/form-data bodies.
#include "qbt_fuzz_common.h"

#include "base/http/requestparser.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray input = qbtfuzz::bytes(data, size);
    const Http::RequestParser::ParseResult result = Http::RequestParser::parse(input);
    if (result.status != Http::RequestParser::ParseStatus::OK)
        return 0;

    // Walk everything the parser produced so a bad length or dangling view is touched.
    volatile qsizetype sink = result.frameSize + result.request.path.size() + result.request.method.size();
    for (auto it = result.request.headers.cbegin(); it != result.request.headers.cend(); ++it)
        sink += it.key().size() + it.value().size();
    for (auto it = result.request.query.cbegin(); it != result.request.query.cend(); ++it)
        sink += it.key().size() + it.value().size();
    for (auto it = result.request.posts.cbegin(); it != result.request.posts.cend(); ++it)
        sink += it.key().size() + it.value().size();
    for (const Http::UploadedFile &file : result.request.files)
        sink += file.filename.size() + file.type.size() + file.data.size();
    (void)sink;
    return 0;
}
