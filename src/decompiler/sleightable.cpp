#include "sleightable.h"

#include <QFile>
#include <QXmlStreamReader>

#include <sstream>

using namespace ghidra;

QByteArray engineResource(const char* name)
{
    QFile f(QStringLiteral(":/decompiler/") + QLatin1String(name));
    if (!f.open(QIODevice::ReadOnly)) throw LowlevelError(std::string("missing resource ") + name);
    return f.readAll();
}

void TableSleigh::initialize(DocumentStorage& store)
{
    if (!isInitialized()) { // depuis la mémoire : pas de fichier à trouver ni à ouvrir
        std::istringstream in(engineResource(bits_ == 64 ? "x86-64.sla" : "x86.sla").toStdString(), std::ios::binary);
        sla::FormatDecode decoder(this);
        decoder.ingestStream(in);
        decode(decoder);
    }
    Sleigh::initialize(store);
}

void TableSleigh::setDefaults(ContextDatabase& context) const
{
    QXmlStreamReader xml(engineResource(bits_ == 64 ? "x86-64.pspec" : "x86.pspec"));
    bool inside = false;
    while (!xml.atEnd()) {
        const auto token = xml.readNext();
        if (xml.name() == QLatin1String("context_set")) inside = token == QXmlStreamReader::StartElement;
        else if (inside && token == QXmlStreamReader::StartElement && xml.name() == QLatin1String("set"))
            context.setVariableDefault(xml.attributes().value("name").toString().toStdString(), static_cast<uintm>(xml.attributes().value("val").toULong()));
    }
}
