#include "assistant.h"

#include "analysis.hpp"
#include "callstack.hpp"
#include "disasm.hpp"
#include "expression.hpp"
#include "i18n.hpp"
#include "process.hpp"
#include "symbols.hpp"
#include "workspace.h"

#include <QJsonDocument>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSettings>
#include <QUrl>

#include <cstdio>

using namespace cm;

namespace {

const int kMaxRounds = 16;       // allers-retours d'outils par question
const int kMaxToolText = 8000;    // caractères rendus par un outil (le contexte du modèle est petit)
const double kCharsPerToken = 2.5; // estimation prudente : l'hexadécimal se découpe mal en jetons

QString hex(uint64_t v) { return QString::number(v, 16).toUpper(); }

QJsonObject tool(const char* name, const char* description, const QJsonObject& properties, const QJsonArray& required = {})
{
    return QJsonObject{{"type", "function"},
                       {"function", QJsonObject{{"name", name},
                                                {"description", description},
                                                {"parameters", QJsonObject{{"type", "object"}, {"properties", properties}, {"required", required}}}}}};
}
bool looksLikeToolCall(const QString& text)
{
    const QString t = text.trimmed();
    return t.startsWith(QLatin1Char('{')) || t.startsWith(QLatin1String("```json")) || t.startsWith(QLatin1String("<tool_call>")) ||
           (t.size() < 7 && QStringLiteral("```json").startsWith(t)) || (t.size() < 11 && QStringLiteral("<tool_call>").startsWith(t));
}
QJsonObject param(const char* type, const char* description) { return QJsonObject{{"type", type}, {"description", description}}; }

const char* const kAddressHelp = "Address: hexadecimal (401000 or 0x401000), a function or global variable name (main), or module+offset (testgame+1A40).";

} // namespace

Assistant::Assistant(Workspace& ws, QObject* parent) : QObject(parent), ws_(ws), net_(new QNetworkAccessManager(this))
{
}

QString Assistant::serverUrl() { return QSettings().value("assistant/url", QStringLiteral("http://localhost:11434")).toString(); }
void Assistant::setServerUrl(const QString& url) { QSettings().setValue("assistant/url", url.trimmed()); }
QString Assistant::model() { return QSettings().value("assistant/model").toString(); }
void Assistant::setModel(const QString& name) { QSettings().setValue("assistant/model", name.trimmed()); }
int Assistant::contextTokens() { return std::clamp(QSettings().value("assistant/context", 16384).toInt(), 4096, 262144); }
void Assistant::setContextTokens(int tokens) { QSettings().setValue("assistant/context", tokens); }

void Assistant::listModels()
{
    auto* reply = net_->get(QNetworkRequest(QUrl(serverUrl() + QStringLiteral("/api/tags"))));
    connect(reply, &QNetworkReply::finished, this, [this, reply] {
        reply->deleteLater();
        if (reply->error() != QNetworkReply::NoError) {
            emit failed(tr("Serveur de modèles injoignable (%1) : %2").arg(serverUrl(), reply->errorString()));
            return;
        }
        QStringList names;
        for (const auto& m : QJsonDocument::fromJson(reply->readAll()).object().value("models").toArray())
            names << m.toObject().value("name").toString();
        names.sort();
        emit modelsListed(names);
    });
}

void Assistant::clear()
{
    stop();
    messages_ = {};
}

void Assistant::stop()
{
    if (!reply_) return;
    auto* r = reply_;
    reply_ = nullptr;
    r->disconnect(this);
    r->abort();
    r->deleteLater();
    if (!answer_.isEmpty()) messages_.append(QJsonObject{{"role", "assistant"}, {"content", answer_}});
}

void Assistant::ask(const QString& question)
{
    if (busy()) return;
    if (model().isEmpty()) {
        emit failed(tr("Aucun modèle choisi."));
        return;
    }
    messages_.append(QJsonObject{{"role", "user"}, {"content", question}});
    rounds_ = 0;
    send();
}

// État courant, redonné au modèle à chaque envoi : il sait ainsi de quoi « cette fonction » parle.
QString Assistant::context() const
{
    QString s = QStringLiteral(
        "You are the assistant built into DollyDbg, an x86/x64 debugger and reverse-engineering tool. You help the user "
        "understand and debug the program that is open. Use the tools to look at the program instead of guessing: "
        "disassemble before explaining code, read memory before stating a value. Addresses are hexadecimal. "
        "Be concise and concrete; quote the addresses you rely on. If the tools do not show something, say that you "
        "do not know. You cannot modify the program. Answer in the language of the user's question.\n\nCurrent state:\n");
    Process& proc = ws_.process();
    if (!proc.isOpen()) return s + QStringLiteral("- No process is open.\n");
    s += QStringLiteral("- Process: %1 (pid %2, %3-bit)\n").arg(QString::fromStdString(proc.name())).arg(proc.pid()).arg(proc.is64Bit() ? 64 : 32);
    s += QStringLiteral("- Debugger: %1\n").arg(!ws_.attached() ? "not attached" : ws_.stopped() ? "attached, program stopped" : "attached, program running");
    const uint64_t at = ws_.codeCursor() ? ws_.codeCursor() : ws_.defaultCodeAddress();
    s += QStringLiteral("- Address shown in the CPU view (\"here\", \"this function\"): %1 (%2)\n").arg(hex(at), QString::fromStdString(proc.describeAddress(at)));
    if (ws_.stopped())
        if (auto stop = ws_.debugger()->lastStop(); stop && !stop->message.empty()) s += QStringLiteral("- Last stop: %1\n").arg(QString::fromStdString(stop->message));
    return s;
}

void Assistant::send()
{
    // Le serveur coupe le début d'une conversation trop longue, question comprise. Pour l'éviter, les résultats
    // d'outils les plus anciens sont retirés dès que la conversation approche de la taille du contexte.
    const QString system = context();
    const int budget = int(contextTokens() * 0.7 * kCharsPerToken) - 4000; // 4000 : schémas des outils
    auto total = [&] {
        qsizetype n = system.size();
        for (const auto& m : std::as_const(messages_)) n += m.toObject().value("content").toString().size() + 40;
        return n;
    };
    static const QString dropped = QStringLiteral("(result removed to save context; call the tool again if you still need it)");
    for (int i = 0; i < messages_.size() - 2 && total() > budget; ++i) {
        QJsonObject m = messages_[i].toObject();
        if (m.value("role") != QLatin1String("tool") || m.value("content").toString().size() <= dropped.size()) continue;
        m.insert("content", dropped);
        messages_[i] = m;
    }
    QJsonArray messages;
    messages.append(QJsonObject{{"role", "system"}, {"content", system}});
    for (const auto& m : std::as_const(messages_)) messages.append(m);
    const QJsonObject body{{"model", model()},
                           {"messages", messages},
                           {"tools", toolSchemas()},
                           {"stream", true},
                           {"options", QJsonObject{{"num_ctx", contextTokens()}, {"temperature", 0.2}}}};
    QNetworkRequest request(QUrl(serverUrl() + QStringLiteral("/api/chat")));
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    pending_.clear();
    answer_.clear();
    shown_ = 0;
    toolCalls_ = {};
    streamError_.clear();
    reply_ = net_->post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));
    connect(reply_, &QNetworkReply::readyRead, this, &Assistant::onData);
    connect(reply_, &QNetworkReply::finished, this, &Assistant::onDone);
}

// Réponse en flux : une ligne JSON par morceau.
void Assistant::onData()
{
    pending_ += reply_->readAll();
    for (;;) {
        const int end = pending_.indexOf('\n');
        if (end < 0) break;
        const QJsonObject line = QJsonDocument::fromJson(pending_.left(end)).object();
        if (qEnvironmentVariableIsSet("DOLLYDBG_AI_DEBUG")) fprintf(stderr, "[ai] %s\n", pending_.left(end).constData());
        pending_.remove(0, end + 1);
        if (line.contains("error")) streamError_ = line.value("error").toString();
        const QJsonObject message = line.value("message").toObject();
        const QString text = message.value("content").toString();
        if (!text.isEmpty()) {
            answer_ += text;
            // Texte qui commence comme un appel d'outil écrit en clair : retenu jusqu'à la fin de la réponse.
            if (!looksLikeToolCall(answer_)) {
                emit textAdded(answer_.mid(shown_));
                shown_ = answer_.size();
            }
        } else if (!message.value("thinking").toString().isEmpty()) {
            emit thinking();
        }
        for (const auto& call : message.value("tool_calls").toArray()) toolCalls_.append(call);
    }
}

void Assistant::onDone()
{
    auto* reply = reply_;
    reply_ = nullptr;
    reply->deleteLater();
    if (reply->error() != QNetworkReply::NoError || !streamError_.isEmpty()) {
        // Erreur HTTP : le corps (une ligne JSON) dit pourquoi — modèle absent, outils non gérés…
        QString why = streamError_;
        if (why.isEmpty()) why = QJsonDocument::fromJson(pending_ + reply->readAll()).object().value("error").toString();
        if (why.isEmpty()) why = reply->errorString();
        messages_.removeLast(); // la question reste sans réponse : elle ne fait pas partie de la conversation
        emit failed(tr("Le serveur de modèles a répondu : %1").arg(why));
        return;
    }
    // Certains modèles (qwen2.5-coder…) écrivent l'appel d'outil dans le texte, en JSON, au lieu de le déclarer.
    if (toolCalls_.isEmpty() && looksLikeToolCall(answer_)) {
        QString json = answer_.trimmed();
        json.remove(QStringLiteral("<tool_call>")).remove(QStringLiteral("</tool_call>")).remove(QStringLiteral("```json")).remove(QStringLiteral("```"));
        const QJsonObject call = QJsonDocument::fromJson(json.trimmed().toUtf8()).object();
        bool known = false;
        for (const auto& t : toolSchemas()) known |= t.toObject().value("function").toObject().value("name") == call.value("name");
        if (known) {
            toolCalls_.append(QJsonObject{{"function", QJsonObject{{"name", call.value("name")}, {"arguments", call.value("arguments").toObject()}}}});
            answer_.clear();
        }
    }
    if (shown_ < answer_.size()) emit textAdded(answer_.mid(shown_)); // texte retenu à tort
    shown_ = answer_.size();
    QJsonObject message{{"role", "assistant"}, {"content", answer_}};
    if (!toolCalls_.isEmpty()) message.insert("tool_calls", toolCalls_);
    messages_.append(message);
    if (toolCalls_.isEmpty()) {
        if (answer_.trimmed().isEmpty()) emit failed(tr("Le modèle n'a rien répondu (il a pu épuiser son contexte en réflexion). Reposez la question ou essayez un autre modèle."));
        else emit finished();
        return;
    }
    if (++rounds_ > kMaxRounds) {
        emit failed(tr("L'assistant a enchaîné trop d'appels d'outils ; question abandonnée."));
        return;
    }
    const QJsonArray calls = toolCalls_;
    for (const auto& c : calls) {
        const QJsonObject fn = c.toObject().value("function").toObject();
        const QString name = fn.value("name").toString();
        QJsonObject args = fn.value("arguments").toObject();
        if (fn.value("arguments").isString()) args = QJsonDocument::fromJson(fn.value("arguments").toString().toUtf8()).object();
        const QString result = callTool(name, args);
        emit toolCalled(name, QString::fromUtf8(QJsonDocument(args).toJson(QJsonDocument::Compact)), result);
        messages_.append(QJsonObject{{"role", "tool"}, {"tool_name", name}, {"content", result}});
    }
    send();
}

// ====================================================================== outils

QJsonArray Assistant::toolSchemas()
{
    const QJsonObject address = param("string", kAddressHelp);
    const QJsonObject filter = param("string", "Optional: keep only the entries whose text contains this (case-insensitive).");
    return {
        tool("debug_state", "State of the debugged program: why it stopped, registers of the current thread, the instruction about to run and the call stack. Call this first for a crash or a stop.", {}),
        tool("disassemble",
             "Disassemble code. Without 'count', and when the address is inside a known function, returns that whole function from its start. Each line: address, instruction, then a comment (call target, referenced string or known constant).",
             {{"address", address}, {"count", param("integer", "Optional: number of instructions from 'address' (max 400).")}}, {"address"}),
        tool("list_functions", "Functions of the analyzed modules: address, size in bytes, number of callers, name. At most 200; use 'filter' to narrow.",
             {{"filter", filter}}),
        tool("list_strings", "Text strings found in the program, with their address. At most 200; use 'filter' to narrow.", {{"filter", filter}}),
        tool("xrefs", "Code that refers to an address (calls, jumps, data reads and writes): where a function is called from, where a string or variable is used.",
             {{"address", address}}, {"address"}),
        tool("read_memory", "Read memory of the process as a hexadecimal dump with ASCII.",
             {{"address", address}, {"size", param("integer", "Bytes to read (default 64, max 512).")}}, {"address"}),
        tool("known_constants", "Constants of known algorithms found in the code and data (CRC32, FNV-1a, AES, SHA-256, MD5…), with their address.", {}),
    };
}

QString Assistant::callTool(const QString& name, const QJsonObject& args) const
{
    Process& proc = ws_.process();
    if (!proc.isOpen()) return QStringLiteral("error: no process is open");
    SymbolTable* symbols = ws_.symbols();
    const auto analyses = ws_.analyses();
    auto analysisAt = [&](uint64_t a) { return ws_.analysis(a); };
    // Nom d'une adresse : fonction+décalage, sinon module+décalage.
    auto where = [&](uint64_t a) -> QString {
        const auto an = analysisAt(a);
        // Début d'une fonction nommée par l'analyse (strcmp@plt, main, _start) : ce nom d'abord.
        if (an)
            if (auto* f = an->functionAt(a); f && f->start == a && f->named()) return QString::fromStdString(f->displayName());
        if (symbols)
            if (auto s = symbols->lookup(a)) return QString::fromStdString(s->shortName) + (s->offset ? QStringLiteral("+%1").arg(hex(s->offset)) : QString());
        if (an)
            if (auto* f = an->functionAt(a)) return QString::fromStdString(f->displayName()) + (a != f->start ? QStringLiteral("+%1").arg(hex(a - f->start)) : QString());
        return QString::fromStdString(proc.describeAddress(a));
    };
    QString error;
    auto address = [&](const char* key) -> std::optional<uint64_t> {
        const QJsonValue v = args.value(QLatin1String(key));
        if (v.isDouble()) return static_cast<uint64_t>(v.toDouble());
        const QString text = v.toString().trimmed();
        if (text.isEmpty()) {
            error = QStringLiteral("error: missing '%1'").arg(QLatin1String(key));
            return std::nullopt;
        }
        std::string err;
        if (auto a = evaluateAddress(&proc, text.toStdString(), &err)) return a;
        // Nom donné par l'analyse (sub_401000) ou nom court d'une fonction.
        for (const auto& an : analyses)
            for (const AnalyzedFunction& f : an->functions)
                if (QString::fromStdString(f.displayName()).compare(text, Qt::CaseInsensitive) == 0) return f.start;
        error = QStringLiteral("error: cannot resolve address '%1' (%2). %3").arg(text, QString::fromStdString(err), QLatin1String(kAddressHelp));
        return std::nullopt;
    };
    const QString filter = args.value("filter").toString();
    QStringList out;
    auto finish = [&]() {
        QString text = out.join('\n');
        if (text.size() > kMaxToolText) text = text.left(kMaxToolText) + QStringLiteral("\n… (truncated)");
        return text;
    };

    if (name == QLatin1String("disassemble")) {
        auto a = address("address");
        if (!a) return error;
        uint64_t at = *a, stop = 0;
        int count = args.value("count").toInt(0);
        const auto an = analysisAt(at);
        if (count <= 0) {
            count = 60;
            if (an)
                if (auto* f = an->functionAt(at); f && f->size) {
                    at = f->start;
                    stop = f->start + f->size;
                    count = 250;
                    out << QStringLiteral("function %1, %2 bytes, %3 caller(s)").arg(QString::fromStdString(f->displayName())).arg(f->size).arg(f->callers);
                }
        }
        count = std::min(count, 400);
        for (int i = 0; i < count && (!stop || at < stop); ++i) {
            auto ins = disassembleOne(proc, at);
            if (!ins) {
                out << QStringLiteral("%1  ?? (unreadable)").arg(hex(at));
                break;
            }
            QString comment;
            if (ins->target) comment = where(*ins->target);
            else if (auto rip = ins->ripTarget()) {
                const FoundString* str = an ? an->stringAt(*rip) : nullptr;
                comment = str ? QStringLiteral("\"%1\"").arg(QString::fromStdString(str->text).left(80)) : QStringLiteral("[%1] %2").arg(hex(*rip), where(*rip));
            } else if (ins->imm && an) {
                if (auto* str = an->stringAt(static_cast<uint64_t>(*ins->imm))) comment = QStringLiteral("\"%1\"").arg(QString::fromStdString(str->text).left(80));
            }
            if (an)
                if (auto* k = an->constantAt(ins->address)) comment += (comment.isEmpty() ? QString() : QStringLiteral(" ; ")) + QString::fromStdString(k->name);
            out << QStringLiteral("%1  %2%3").arg(hex(at), QString::fromStdString(ins->text()), comment.isEmpty() ? QString() : QStringLiteral("    ; ") + comment);
            at = ins->end();
        }
        if (stop && at < stop) out << QStringLiteral("… (function continues to %1; call again with address=%2)").arg(hex(stop), hex(at));
        return finish();
    }
    if (name == QLatin1String("list_functions") || name == QLatin1String("list_strings") || name == QLatin1String("known_constants")) {
        if (analyses.isEmpty()) return QStringLiteral("error: no module has been analyzed yet (the analysis may still be running; try again)");
        int kept = 0, more = 0;
        auto add = [&](const QString& line) {
            if (!filter.isEmpty() && !line.contains(filter, Qt::CaseInsensitive)) return;
            if (kept < 200) out << line, ++kept;
            else ++more;
        };
        for (const auto& an : analyses) {
            if (name == QLatin1String("list_functions"))
                for (const AnalyzedFunction& f : an->functions)
                    add(QStringLiteral("%1  size=%2  callers=%3  %4").arg(hex(f.start)).arg(f.size).arg(f.callers).arg(QString::fromStdString(f.displayName())));
            else if (name == QLatin1String("list_strings"))
                for (const FoundString& s : an->strings) add(QStringLiteral("%1  \"%2\"").arg(hex(s.address), QString::fromStdString(s.text).left(120)));
            else
                for (const KnownConstant& k : an->constants)
                    add(QStringLiteral("%1  %2  %3 (%4)").arg(hex(k.address), k.data ? "data" : "code", QString::fromStdString(k.name), where(k.address)));
        }
        if (out.isEmpty()) return QStringLiteral("nothing found");
        if (more) out << QStringLiteral("… %1 more not shown; use 'filter'").arg(more);
        return finish();
    }
    if (name == QLatin1String("xrefs")) {
        auto a = address("address");
        if (!a) return error;
        const auto an = analysisAt(*a);
        if (!an) return QStringLiteral("error: the module of this address has not been analyzed");
        const auto refs = an->refsTo(*a);
        if (refs.empty()) return QStringLiteral("no reference to %1 (%2)").arg(hex(*a), where(*a));
        for (size_t i = 0; i < refs.size() && i < 100; ++i) {
            auto ins = disassembleOne(proc, refs[i].from);
            out << QStringLiteral("%1  %2  %3  in %4").arg(hex(refs[i].from), QLatin1String(refKindName(refs[i].kind)), ins ? QString::fromStdString(ins->text()) : QStringLiteral("??"), where(refs[i].from));
        }
        if (refs.size() > 100) out << QStringLiteral("… %1 more").arg(refs.size() - 100);
        return finish();
    }
    if (name == QLatin1String("read_memory")) {
        auto a = address("address");
        if (!a) return error;
        const int size = std::clamp(args.value("size").toInt(64), 1, 512);
        std::vector<uint8_t> bytes(static_cast<size_t>(size));
        const size_t got = proc.read(*a, bytes.data(), bytes.size());
        if (!got) return QStringLiteral("error: memory at %1 is not readable").arg(hex(*a));
        for (size_t i = 0; i < got; i += 16) {
            QString hexPart, ascii;
            for (size_t j = i; j < i + 16 && j < got; ++j) {
                hexPart += QStringLiteral("%1 ").arg(bytes[j], 2, 16, QLatin1Char('0')).toUpper();
                ascii += bytes[j] >= 0x20 && bytes[j] < 0x7F ? QChar(bytes[j]) : QChar('.');
            }
            out << QStringLiteral("%1  %2 %3").arg(hex(*a + i), hexPart.leftJustified(48), ascii);
        }
        return finish();
    }
    if (name == QLatin1String("debug_state")) {
        out << QStringLiteral("process: %1 (pid %2, %3-bit)").arg(QString::fromStdString(proc.name())).arg(proc.pid()).arg(proc.is64Bit() ? 64 : 32);
        if (!ws_.attached()) {
            out << QStringLiteral("debugger: not attached (memory and code can still be read)");
            return finish();
        }
        if (!ws_.stopped()) {
            out << QStringLiteral("debugger: attached, the program is running (registers are only available when it is stopped)");
            return finish();
        }
        DebugSession* dbg = ws_.debugger();
        const uint32_t tid = dbg->currentThread();
        if (auto stop = dbg->lastStop()) {
            out << QStringLiteral("stopped: %1").arg(QString::fromStdString(stop->message));
            if (stop->faultAddress) out << QStringLiteral("fault address: %1").arg(hex(stop->faultAddress));
        } else
            out << QStringLiteral("stopped");
        out << QStringLiteral("threads: %1, current: %2").arg(dbg->threads().size()).arg(tid);
        if (auto regs = dbg->registers(tid)) {
            out << QString::fromStdString(regs->toString(proc.is64Bit()));
            if (auto ins = disassembleOne(proc, regs->rip)) out << QStringLiteral("next instruction: %1  %2  (%3)").arg(hex(regs->rip), QString::fromStdString(ins->text()), where(regs->rip));
            out << QStringLiteral("call stack (innermost first):");
            for (const CallFrame& f : callStack(proc, symbols, *regs, 24)) out << QStringLiteral("  %1  %2").arg(hex(f.address), where(f.address));
        }
        return finish();
    }
    return QStringLiteral("error: unknown tool '%1'").arg(name);
}
