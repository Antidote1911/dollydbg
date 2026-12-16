#include "quickdecompiler.h"

#include "workspace.h"

#include <QCoreApplication>

#include <utility>

QuickDecompiler::QuickDecompiler(Workspace& ws)
    : facts_(ws), engine_([this, &ws](const QJsonObject& q) { return ws.isOpen() ? facts_.answer(q) : QJsonObject(); })
{
    QObject::connect(&engine_, &DecompilerClient::answered, &engine_, [this](uint64_t, const DecompiledFunction& f) {
        if (const auto done = std::exchange(done_, nullptr)) done(f);
    });
}

QJsonObject QuickDecompiler::ask(uint64_t start, const QJsonObject& more)
{
    facts_.clear(); // le programme a pu changer depuis la dernière demande
    QJsonObject query = facts_.query(start);
    for (auto it = more.begin(); it != more.end(); ++it) query[it.key()] = it.value();
    return engine_.ask(query);
}

DecompiledFunction QuickDecompiler::at(uint64_t address)
{
    return decompiledFunction(ask(facts_.functionStart(address).value_or(address), {}));
}

void QuickDecompiler::request(uint64_t address, std::function<void(const DecompiledFunction&)> done)
{
    done_ = std::move(done);
    facts_.clear();
    const uint64_t start = facts_.functionStart(address).value_or(address);
    engine_.request(start, 0, facts_.query(start));
}

void QuickDecompiler::stop()
{
    done_ = nullptr;
    engine_.stop();
}

QJsonObject QuickDecompiler::check(uint64_t near, const QJsonObject& what)
{
    QJsonObject more = what;
    more["check"] = true;
    return ask(near, more);
}

QString QuickDecompiler::structure(uint64_t function, const QString& place, const QString& name, QString* error)
{
    const QJsonObject answer = ask(function, {{"structure", place}, {"structureName", name}});
    if (error) *error = decompilerMistake(answer.value("error").toString());
    return answer.contains(QLatin1String("error")) ? QString() : answer.value("structure").toString();
}

QString decompilerMistake(const QString& error)
{
    const QString code = error.section(QLatin1Char('|'), 0, 0), detail = error.section(QLatin1Char('|'), 1);
    auto tr = [](const char* text) { return QCoreApplication::translate("QuickDecompiler", text); };
    if (code == error) return error;
    if (code == QLatin1String("unknown")) return tr("type inconnu : %1").arg(detail);
    if (code == QLatin1String("syntax")) return tr("écriture non comprise : %1").arg(detail);
    if (code == QLatin1String("twice")) return tr("%1 est déclaré deux fois").arg(detail);
    if (code == QLatin1String("nested")) return tr("structure dans une structure : déclarez-la à part, avec un nom (%1)").arg(detail);
    if (code == QLatin1String("empty")) return tr("%1 n'a aucun membre").arg(detail);
    if (code == QLatin1String("unnamed")) return tr("type sans nom : %1").arg(detail);
    if (code == QLatin1String("size")) return tr("ce type occupe %1 octets, la variable %2").arg(detail.section('|', 0, 0), detail.section('|', 1));
    if (code == QLatin1String("unused")) return tr("la fonction ne lit ni n'écrit rien à travers cette variable");
    return error;
}
