// Conversation du moteur avec le débogueur (decompilerprocess.h) : une ligne JSON par message. Processus du moteur
// seulement.
#pragma once

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>

struct EngineClosed {}; // le débogueur est parti

inline QJsonObject readEngineLine()
{
    std::string line;
    if (!std::getline(std::cin, line)) throw EngineClosed{};
    return QJsonDocument::fromJson(QByteArray::fromRawData(line.data(), static_cast<qsizetype>(line.size()))).object();
}

inline void writeEngineLine(const QJsonObject& o)
{
    const QByteArray line = QJsonDocument(o).toJson(QJsonDocument::Compact) + '\n';
    std::fwrite(line.constData(), 1, static_cast<size_t>(line.size()), stdout);
    std::fflush(stdout);
}

inline QJsonObject askDebugger(const QJsonObject& question)
{
    writeEngineLine(question);
    return readEngineLine();
}

inline qint64 jsonNumber(uint64_t v) { return static_cast<qint64>(v); } // les entiers JSON de Qt gardent 64 bits
inline uint64_t jsonUnsigned(const QJsonValue& v) { return static_cast<uint64_t>(v.toInteger()); }
