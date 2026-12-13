// RSS 2.0 / Atom feed parser (RSS::Private::Parser): channel and article parsing,
// RFC 822 / ISO dates, HTML entities, article de-duplication.
#include "qbt_fuzz_common.h"

#include <QVariantHash>

#include "base/rss/rss_parser.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    qbtfuzz::initApp();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    RSS::Private::Parser parser {QString()};
    volatile qsizetype sink = 0;
    QObject::connect(&parser, &RSS::Private::Parser::finished, &parser
        , [&sink](const RSS::Private::ParsingResult &result)
    {
        sink += result.title.size() + result.lastBuildDate.size() + result.error.size();
        for (const QVariantHash &article : result.articles)
            for (auto it = article.cbegin(); it != article.cend(); ++it)
                sink += it.key().size() + it.value().toString().size();
    }, Qt::DirectConnection);
    parser.parse(qbtfuzz::bytes(data, size));
    (void)sink;
    return 0;
}
