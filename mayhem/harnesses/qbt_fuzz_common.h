// Shared setup for the qBittorrent fuzz harnesses (mayhem/harnesses/).
#pragma once

#include <cstdint>
#include <cstdlib>
#include <cstddef>

#include <QByteArray>
#include <QCoreApplication>
#include <QDir>
#include <QString>

#include "base/logger.h"
#include "base/path.h"
#include "base/preferences.h"
#include "base/profile.h"
#include "base/settingsstorage.h"

namespace qbtfuzz
{
    // Drop Qt's debug/warning chatter (it only slows the fuzzer down); keep qFatal fatal.
    inline void quietHandler(QtMsgType type, const QMessageLogContext &, const QString &)
    {
        if (type == QtFatalMsg)
            std::abort();
    }

    // One QCoreApplication for the whole process, as every qBittorrent binary has.
    inline void initApp()
    {
        static int argc = 1;
        static char arg0[] = "qbt_fuzz";
        static char *argv[] = {arg0, nullptr};
        static QCoreApplication *app = nullptr;
        if (app)
            return;
        qInstallMessageHandler(quietHandler);
        app = new QCoreApplication(argc, argv);
    }

    // The singletons in the order src/app/application.cpp creates them, on a fresh profile
    // directory under $TMPDIR. Nothing in them is changed by the inputs.
    inline void initProfile()
    {
        static bool done = false;
        if (done)
            return;
        done = true;
        initApp();
        const char *tmp = std::getenv("TMPDIR");
        QByteArray tmpl = QByteArray((tmp && *tmp) ? tmp : "/tmp") + "/qbt_fuzz_profile_XXXXXX";
        char *dir = mkdtemp(tmpl.data());
        if (!dir)
            std::abort();
        Logger::initInstance();
        Profile::initInstance(Path(QString::fromLocal8Bit(dir)), QString(), false);
        SettingsStorage::initInstance();
        Preferences::initInstance();
    }

    inline QByteArray bytes(const uint8_t *data, size_t size)
    {
        return QByteArray(reinterpret_cast<const char *>(data), static_cast<qsizetype>(size));
    }
}
