// RSS auto-download rule import (RSS::AutoDownloadRule::fromJsonObject / fromLegacyDict) and rule
// matching (must-contain / must-not-contain wildcard or regex, episode filter) against an article title.
//
// Input: the first line is the article title; the rest is a rules file in the JSON format that
// AutoDownloader::importRules() reads ({"<rule name>": {<rule>}, ...}). The JSON walk mirrors
// rulesFromJSON() in src/base/rss/rss_autodownloader.cpp, which is file-local there.
//
// The smart-episode filter is turned off on every rule: matchesSmartEpisodeFilter() reads
// AutoDownloader::instance(), which only exists inside a running application (IApplication,
// RSS session, settings). Everything else matches() does needs no singleton.
#include "qbt_fuzz_common.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QVariantHash>

#include "base/rss/rss_article.h"
#include "base/rss/rss_autodownloadrule.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    qbtfuzz::initApp();
    return 0;
}

static void exercise(RSS::AutoDownloadRule rule, const QVariantHash &article, volatile qsizetype &sink)
{
    rule.setUseSmartFilter(false);
    sink += rule.matches(article) ? 1 : 0;
    sink += rule.accepts(article) ? 1 : 0;
    sink += QJsonDocument(rule.toJsonObject()).toJson(QJsonDocument::Compact).size();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const QByteArray input = qbtfuzz::bytes(data, size);
    const qsizetype nl = input.indexOf('\n');
    if (nl < 0)
        return -1;

    QJsonParseError jsonError;
    const QJsonDocument jsonDoc = QJsonDocument::fromJson(input.mid(nl + 1), &jsonError);
    if ((jsonError.error != QJsonParseError::NoError) || !jsonDoc.isObject())
        return 0;

    const QVariantHash article
    {
        {RSS::Article::KeyTitle, QString::fromUtf8(input.left(nl))},
        {RSS::Article::KeyDate, QDateTime(QDate(2024, 6, 1), QTime(12, 0), QTimeZone::UTC)}
    };

    volatile qsizetype sink = 0;
    const QJsonObject jsonObj = jsonDoc.object();
    for (auto it = jsonObj.begin(); it != jsonObj.end(); ++it)
    {
        if (!it.value().isObject())
            break;
        const RSS::AutoDownloadRule rule = RSS::AutoDownloadRule::fromJsonObject(it.value().toObject(), it.key());
        exercise(rule, article, sink);
        // The legacy (QDataStream) export/import path, as AutoDownloader::importRulesFromLegacyFormat reads it.
        exercise(RSS::AutoDownloadRule::fromLegacyDict(rule.toLegacyDict()), article, sink);
    }
    (void)sink;
    return 0;
}
