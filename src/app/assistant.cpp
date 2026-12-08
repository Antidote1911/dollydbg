#include "assistant.h"
#include "framevariables.h"

#include "analysis.hpp"
#include "callstack.hpp"
#include <cstring>
#include "disasm.hpp"
#include "expression.hpp"
#include "i18n.hpp"
#include "process.hpp"
#include "sourcelines.hpp"
#include "symbols.hpp"
#include "cheattable.h"
#include "workspace.h"

#include <QHash>
#include <QJsonDocument>
#include <QMap>
#include <QSet>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRegularExpression>
#include <QTimer>
#include <QSettings>
#include <QUrl>

#include <cstdio>
#include <map>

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
// Texte imprimable lu à 'a' (64 caractères au plus) : vide si les premiers octets ne sont pas du texte.
QString textAt(const Process& proc, uint64_t a, size_t max = 64)
{
    std::string buf(max, '\0');
    buf.resize(proc.read(a, buf.data(), max));
    QString out;
    for (char c : buf) {
        if (c == 0) break;
        if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) > 0x7e) return out.size() >= 4 ? out : QString();
        out += QLatin1Char(c);
    }
    return out.size() >= 3 ? out : QString();
}

// Vérification du tas de la glibc (zone [heap], blocs contigus : taille à +8, bits bas = drapeaux). Le premier
// en-tête invalide vient presque toujours d'un débordement du bloc qui le précède (copie trop longue) : free ou
// malloc plantent ensuite, loin de la faute.
QString heapCheck(const Process& proc)
{
    for (const MemoryRegion& r : proc.regions()) {
        if (r.file != "[heap]" || !r.readable) continue;
        uint64_t chunk = r.base, prev = 0;
        for (int n = 0; n < 200000 && chunk + 16 <= r.end(); ++n) {
            uint64_t size = 0;
            if (proc.read(chunk + 8, &size, 8) != 8) break;
            size &= ~uint64_t(7);
            if (chunk + size == r.end() || (size >= 0x20 && chunk + size + 16 > r.end() && chunk + size <= r.end())) break; // bloc final
            if (size >= 0x20 && size % 16 == 0 && chunk + size <= r.end()) {
                prev = chunk;
                chunk += size;
                continue;
            }
            // En-tête invalide.
            QString what;
            uint8_t raw[8] = {};
            proc.read(chunk + 8, raw, 8);
            QString text;
            for (uint8_t c : raw) {
                if (c == 0) break;
                text += (c >= 0x20 && c < 0x7f) ? QLatin1Char(char(c)) : QLatin1Char('.');
            }
            QString out = QStringLiteral("heap check: the heap is CORRUPTED. The header (size field) of the heap block at %1 (user pointer %2) "
                                         "is not a valid size")
                              .arg(hex(chunk), hex(chunk + 16));
            if (text.size() >= 3) out += QStringLiteral(": it holds the text \"%1\"").arg(text);
            if (prev) {
                uint64_t psize = 0;
                proc.read(prev + 8, &psize, 8);
                psize &= ~uint64_t(7);
                out += QStringLiteral(". Something wrote past the end of the previous block, user pointer %1, which has room for at most %2 bytes")
                           .arg(hex(prev + 16))
                           .arg(psize - 8);
                const QString inside = textAt(proc, prev + 16, 96);
                if (!inside.isEmpty())
                    out += QStringLiteral(" but holds the text \"%1\" (%2 bytes with its final zero)").arg(inside).arg(inside.size() + 1);
            }
            out += QStringLiteral(". A copy longer than its block (strcpy, memcpy, a loop) overflowed it; free or malloc crash later. "
                                  "Find the code that allocates that block with a too small size and copies into it.");
            return out;
        }
    }
    return {};
}

// Adresse fautive hors de toute zone : un indice ou une taille trop grands. Le gros bloc alloué par malloc (sa
// propre projection, drapeau IS_MMAPPED) le plus proche en dessous est donné avec sa taille : c'est souvent le
// tableau parcouru ; sinon la zone qui se termine juste avant l'adresse.
QString pastEndNote(const Process& proc, uint64_t fault, uint8_t accessSize)
{
    const auto regions = proc.regions();
    const MemoryRegion* below = nullptr;
    const MemoryRegion* block = nullptr;
    uint64_t blockBytes = 0;
    for (const MemoryRegion& r : regions) {
        if (fault >= r.base && fault < r.end()) return {}; // dans une zone : autre cause (droits)
        if (r.end() > fault) continue;
        if (!below || r.end() > below->end()) below = &r;
        uint64_t head[2] = {};
        if (r.file.empty() && r.readable && fault - r.end() < 0x10000000 && proc.read(r.base, head, 16) == 16 && head[0] == 0 &&
            (head[1] & 2) && (head[1] & ~uint64_t(7)) <= r.size && (head[1] & ~uint64_t(7)) + 0x1000 > r.size &&
            (head[1] & ~uint64_t(7)) >= 0x1000 && (!block || r.base > block->base)) {
            block = &r;
            blockBytes = (head[1] & ~uint64_t(7)) - 16;
        }
    }
    if (block) {
        const uint64_t endOfBlock = block->base + 16 + blockBytes;
        QString out = QStringLiteral("note: the fault address is %1 bytes past the end of the nearest large block allocated by malloc below it: "
                                     "pointer %2, room for about %3 bytes")
                          .arg(fault - endOfBlock)
                          .arg(hex(block->base + 16))
                          .arg(blockBytes);
        if (accessSize > 1) out += QStringLiteral(" = about %1 elements of %2 bytes").arg(blockBytes / accessSize).arg(accessSize);
        return out + QStringLiteral(". If the code walks that block, an index, a count or a size is too large for it: compare them with its real size "
                                    "(a size in bytes used as a number of elements?).");
    }
    if (below && fault - below->end() < 0x1000)
        return QStringLiteral("note: the fault address is %1 bytes past the end of the memory zone %2-%3 (%4 bytes): an index, a count or a size is "
                              "too large for that zone.")
            .arg(fault - below->end())
            .arg(hex(below->base), hex(below->end()))
            .arg(below->size);
    return {};
}

bool looksLikeToolCall(const QString& text)
{
    const QString t = text.trimmed();
    return t.startsWith(QLatin1Char('{')) || t.startsWith(QLatin1String("```json")) || t.startsWith(QLatin1String("<tool_call>")) ||
           (t.size() < 7 && QStringLiteral("```json").startsWith(t)) || (t.size() < 11 && QStringLiteral("<tool_call>").startsWith(t));
}
// Fin de réponse qui annonce une action au lieu de la faire (« Let me check the caller: », « Je vais lire main. ») :
// le modèle s'arrête là sans appeler d'outil. Seule la dernière phrase compte.
bool announcesAction(const QString& text)
{
    const QString t = text.trimmed();
    if (t.isEmpty()) return false;
    qsizetype cut = -1;
    for (const QChar end : {QLatin1Char('.'), QLatin1Char('!'), QLatin1Char('?'), QLatin1Char('\n')}) {
        const qsizetype at = t.lastIndexOf(end, t.size() - 2);
        cut = std::max(cut, at);
    }
    const QString last = t.mid(cut + 1).trimmed().toLower();
    if (last.isEmpty() || last.size() > 240) return false;
    static const char* const starts[] = {"let me ", "let's ", "i'll ", "i will ", "i am going to ", "i'm going to ", "next, i", "now i ",
                                         "je vais ", "je regarde", "laissez-moi ", "voyons ", "regardons ", "vérifions ", "examinons ",
                                         "maintenant, je ", "ensuite, je "};
    for (const char* s : starts)
        if (last.startsWith(QLatin1String(s))) return true;
    return last.endsWith(QLatin1Char(':')) && (last.contains(QLatin1String("check")) || last.contains(QLatin1String("look")) ||
                                                last.contains(QLatin1String("vérifi")) || last.contains(QLatin1String("regard")));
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
    hashNotes_.clear();
}

void Assistant::stop()
{
    // Action en attente (confirmation, trace en cours) : abandonnée ; une trace lancée finit seule.
    pendingCalls_ = {};
    awaiting_ = Awaiting::None;
    QObject::disconnect(traceConn_);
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
    finalOnly_ = false;
    verified_ = false;
    nudges_ = 0;
    draft_.clear();
    send();
}

// État courant, redonné au modèle à chaque envoi : il sait ainsi de quoi « cette fonction » parle.
QString Assistant::context() const
{
    QString s = QStringLiteral(
        "You are the assistant built into DollyDbg, an x86/x64 debugger and reverse-engineering tool. You help the user "
        "understand and debug the program that is open. Use the tools to look at the program instead of guessing: "
        "disassemble before explaining code, read memory before stating a value. Addresses are hexadecimal. "
        "To find where the program checks or uses something, look for the texts it shows (list_strings; they may be in another language than the question, so list them all when a filter finds nothing), then xrefs on a string to reach the code that uses it. In a program with a window, the interesting code is usually in a callback function, not in main or _start: keep following calls and references until you have read the code that does the work. "
        "When the expected value is not stored in clear but built from constants (XOR/add loop over immediate bytes), do not try to compute it in your head: pass the stored bytes to decode_bytes and read the result. Give the immediates in memory order with size tags (q:/d:/w:/b:). "
        "When the question is about a challenge, a crackme or a check (where to patch to win, how to pass a test, which comparison decides), call find_verdict first: it finds the success and failure messages, the conditional jumps that choose between them and the change that would always take the success side. Then disassemble the deciding function to explain what is compared, and give the user the address, the current bytes and the change to apply (they apply it themselves in the CPU view, F2 or right-click). If find_verdict finds no message, call list_strings, then find_verdict again with the right words in 'win' and 'lose'. "
        "Only when the question is about the recorded trace, start from trace_summary and answer from what it shows as a whole (functions executed, memory written and its values), not from the first lines of the trace. Be concise and concrete; quote the addresses you rely on. If the tools do not show something, say that you "
        "do not know. You cannot modify the program. Never compute XOR, sums or hashes by hand: use the notes of disassemble, decode_bytes (XOR/add obfuscation) or hash_text (hashes of a text). When a value depends on what the user types (a serial computed from a name), find the algorithm, then compute it for the user's input with these tools. For a value formatted by printf/snprintf on x86-64 Linux, the arguments after the format are, in order: rcx, r8, r9, then the stack; follow each register back to the hash and the part (high or low 16 bits) it holds. "
        "Do not write explanations between tool calls: call the tools you need, then answer once. "
        "For a crash, an abort or a hang, do not stop at the instruction where it happens: that is the symptom. Find the cause: read the callers in the call stack "
        "(disassemble shows the source lines when the program has debug information), find which function produced the bad value (a null pointer, a zero, a size) "
        "or should have changed the variable, and name that function, the variable and the values involved. "
        "Give the result first, in a few lines, without showing your calculations. Answer in the same language as the user's question (a question in French gets an answer in French).\n\nCurrent state:\n");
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
    // Sans trace enregistrée, les outils de trace ne sont pas proposés : le modèle n'a pas à en réclamer une.
    QJsonArray tools;
    const bool traced = ws_.attached() && !ws_.debugger()->traceLog().empty();
    // Actions sur le programme : seulement si quelqu'un peut les autoriser (panneau) ou si le script les permet ;
    // refusées à chaque fois, elles faisaient perdre des tours au modèle.
    const bool actions = actionsAllowed_ || receivers(SIGNAL(actionRequested(QString))) > 0;
    for (const auto& t : toolSchemas()) {
        const QString name = t.toObject().value("function").toObject().value("name").toString();
        if (!traced && name.startsWith(QLatin1String("trace_"))) continue;
        if (!actions && isAction(name)) continue;
        if (finalOnly_) continue; // réponse finale demandée : plus d'outils
        tools.append(t);
    }
    const QJsonObject body{{"model", model()},
                           {"messages", messages},
                           {"tools", tools},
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
            // Appel d'outil écrit en clair (au début, ou après une phrase dans un bloc ```json) : ce texte est
            // retenu jusqu'à la fin de la réponse.
            qsizetype end = looksLikeToolCall(answer_) ? 0 : answer_.size();
            for (const char* mark : {"```", "<tool_call>"})
                if (const qsizetype at = answer_.indexOf(QLatin1String(mark), shown_); at >= 0) end = std::min(end, at);
            if (end > shown_) {
                emit textAdded(answer_.mid(shown_, end - shown_));
                shown_ = end;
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
    if (toolCalls_.isEmpty()) {
        static const QRegularExpression start(QStringLiteral("\\{\\s*\"name\"\\s*:"));
        qsizetype at = -1;
        for (auto it = start.globalMatch(answer_); it.hasNext();) at = it.next().capturedStart();
        if (at >= 0) {
            QString json = answer_.mid(at);
            json.remove(QStringLiteral("</tool_call>")).remove(QStringLiteral("```"));
            const QJsonObject call = QJsonDocument::fromJson(json.trimmed().toUtf8()).object();
            bool known = false;
            for (const auto& t : toolSchemas()) known |= t.toObject().value("function").toObject().value("name") == call.value("name");
            if (known) {
                toolCalls_.append(QJsonObject{{"function", QJsonObject{{"name", call.value("name")}, {"arguments", call.value("arguments").toObject()}}}});
                // Le texte qui précède l'appel (« je regarde main ») reste dans la réponse.
                answer_.truncate(at);
                for (const char* mark : {"```json", "```", "<tool_call>"})
                    if (answer_.trimmed().endsWith(QLatin1String(mark))) answer_ = answer_.trimmed().chopped(qstrlen(mark));
                answer_ = answer_.trimmed();
                shown_ = std::min(shown_, answer_.size());
            }
        }
    }
    // Format propre à qwen3-coder, laissé dans le texte quand le serveur ne l'a pas reconnu :
    // <tool_call><function=nom><parameter=clé>valeur</parameter>…</function></tool_call>.
    bool danglingCall = false;
    if (toolCalls_.isEmpty()) {
        static const QRegularExpression fn(QStringLiteral("<function=([A-Za-z_]+)>(.*?)(?:</function>|$)"),
                                           QRegularExpression::DotMatchesEverythingOption);
        static const QRegularExpression param(QStringLiteral("<parameter=([A-Za-z_]+)>\\s*(.*?)\\s*</parameter>"),
                                              QRegularExpression::DotMatchesEverythingOption);
        const QRegularExpressionMatch m = fn.match(answer_);
        bool known = false;
        if (m.hasMatch())
            for (const auto& t : toolSchemas()) known |= t.toObject().value("function").toObject().value("name").toString() == m.captured(1);
        if (known) {
            QJsonObject args;
            for (auto it = param.globalMatch(m.captured(2)); it.hasNext();) {
                const auto p = it.next();
                const QString v = p.captured(2);
                bool isInt = false;
                const qlonglong n = v.toLongLong(&isInt);
                if (isInt && !v.startsWith(QLatin1Char('0'))) args.insert(p.captured(1), n);
                else if (v == QLatin1String("true") || v == QLatin1String("false")) args.insert(p.captured(1), v == QLatin1String("true"));
                else args.insert(p.captured(1), v);
            }
            toolCalls_.append(QJsonObject{{"function", QJsonObject{{"name", m.captured(1)}, {"arguments", args}}}});
            qsizetype at = m.capturedStart();
            if (const qsizetype tag = answer_.lastIndexOf(QLatin1String("<tool_call>"), at); tag >= 0) at = tag;
            answer_ = answer_.left(at).trimmed();
            shown_ = std::min(shown_, answer_.size());
        } else if (const qsizetype tag = answer_.indexOf(QLatin1String("<tool_call>")); tag >= 0) {
            // Appel commencé mais illisible (réponse coupée) : la balise n'est pas montrée, le modèle est relancé.
            answer_ = answer_.left(tag).trimmed();
            shown_ = std::min(shown_, answer_.size());
            danglingCall = true;
        }
    }
    if (shown_ < answer_.size()) emit textAdded(answer_.mid(shown_)); // texte retenu à tort
    shown_ = answer_.size();
    QJsonObject message{{"role", "assistant"}, {"content", answer_}};
    if (!toolCalls_.isEmpty()) message.insert("tool_calls", toolCalls_);
    messages_.append(message);
    if (toolCalls_.isEmpty() && nudges_ < 2 && (danglingCall || announcesAction(answer_))) {
        // Action annoncée sans appel d'outil : relance, deux fois au plus par question.
        ++nudges_;
        messages_.append(QJsonObject{
            {"role", "user"},
            {"content", QStringLiteral("You announced what you would do next but did not call any tool. Do it now: call the tool (do not describe "
                                       "the call). If you already have everything you need, write the final answer instead.")}});
        emit textAdded(QStringLiteral("\n"));
        send();
        return;
    }
    if (toolCalls_.isEmpty()) {
        // Un petit modèle s'arrête volontiers au symptôme (« n vaut zéro, probablement parce que… ») : une fois par
        // question, il lui est demandé de vérifier avec les outils ce qui reste supposé, puis de tout redonner.
        if (!verified_ && !answer_.trimmed().isEmpty() && !qEnvironmentVariableIsSet("DOLLYDBG_AI_NOVERIFY")) {
            verified_ = true;
            draft_ = answer_;
            messages_.append(QJsonObject{
                {"role", "user"},
                {"content", QStringLiteral(
                                "Before this answer is shown, check it. List for yourself what in it is still a guess or left open (\"probably\", \"it seems\", "
                                "\"one should look at\"). For each point, call the tools now to get the fact: for a wrong value (null, zero, a size), read the "
                                "caller that passed it and find which function produced it and why; for a variable that never changes, use xrefs to find the "
                                "code that writes it, then find why that code does not run. Then write the complete final answer, short, in the language of "
                                "my question: it replaces the previous one. If nothing was a guess, repeat your answer unchanged.")}});
            emit revising();
            send();
            return;
        }
        if (answer_.trimmed().isEmpty() && !draft_.isEmpty()) {
            // La vérification n'a rien donné : le premier jet tient lieu de réponse.
            emit textAdded(draft_);
            emit finished();
        } else if (answer_.trimmed().isEmpty())
            emit failed(tr("Le modèle n'a rien répondu (il a pu épuiser son contexte en réflexion). Reposez la question ou essayez un autre modèle."));
        else
            emit finished();
        return;
    }
    if (++rounds_ > kMaxRounds) {
        if (finalOnly_) {
            emit failed(tr("L'assistant a enchaîné trop d'appels d'outils ; question abandonnée."));
            return;
        }
        // Budget d'outils épuisé : plutôt que d'abandonner, le modèle répond avec ce qu'il a trouvé, sans outils.
        for (const auto& c : std::as_const(toolCalls_)) {
            const QString name = c.toObject().value("function").toObject().value("name").toString();
            messages_.append(QJsonObject{{"role", "tool"}, {"tool_name", name}, {"content", QStringLiteral("not run: no tool calls left")}});
        }
        messages_.append(QJsonObject{{"role", "user"},
                                     {"content", QStringLiteral("You have no tool calls left. Write the final answer now, in the language of my question, "
                                                                "with what the tools have shown; say briefly what remains uncertain.")}});
        finalOnly_ = true;
        verified_ = true;
        send();
        return;
    }
    pendingCalls_ = toolCalls_;
    runPendingCalls();
}

namespace {
QJsonObject callArguments(const QJsonObject& fn)
{
    if (fn.value("arguments").isString()) return QJsonDocument::fromJson(fn.value("arguments").toString().toUtf8()).object();
    return fn.value("arguments").toObject();
}
} // namespace

void Assistant::toolDone(const QString& name, const QJsonObject& args, const QString& result)
{
    emit toolCalled(name, QString::fromUtf8(QJsonDocument(args).toJson(QJsonDocument::Compact)), result);
    messages_.append(QJsonObject{{"role", "tool"}, {"tool_name", name}, {"content", result}});
}

bool Assistant::isAction(const QString& name)
{
    return name == QLatin1String("record_trace") || name == QLatin1String("run_to") || name == QLatin1String("step") ||
           name == QLatin1String("continue") || name == QLatin1String("set_breakpoint");
}

void Assistant::runPendingCalls()
{
    while (!pendingCalls_.isEmpty()) {
        const QJsonObject fn = pendingCalls_.first().toObject().value("function").toObject();
        const QString name = fn.value("name").toString();
        const QJsonObject args = callArguments(fn);
        if (isAction(name)) {
            actionName_ = name;
            actionArgs_ = args;
            startAction(); // la suite reprend à la fin de l'action (ou tout de suite si elle est refusée)
            return;
        }
        pendingCalls_.removeFirst();
        toolDone(name, args, callTool(name, args));
    }
    send();
}

void Assistant::finishAction(const QString& result)
{
    pendingCalls_.removeFirst();
    toolDone(actionName_, actionArgs_, result);
    runPendingCalls();
}

void Assistant::startAction()
{
    if (!ws_.attached() || !ws_.stopped() || !ws_.debugger())
        return finishAction(QStringLiteral("error: the program must be stopped in the debugger (a breakpoint, a pause or a crash)"));
    QString what;
    if (actionName_ == QLatin1String("record_trace")) {
        const int count = std::clamp(actionArgs_.value("count").toInt(2000), 1, 20000);
        actionArgs_.insert("count", count);
        what = tr("L'assistant veut tracer %1 instructions à partir de l'arrêt actuel").arg(count);
        if (actionArgs_.value("step_over_calls").toBool(false)) what += tr(", sans entrer dans les appels");
        if (actionArgs_.value("module_only").toBool(false)) what += tr(", dans le module courant seulement");
        what += tr(". Le programme avancera d'autant (30 s au plus, puis pause).");
    } else if (actionName_ == QLatin1String("continue")) {
        what = tr("L'assistant veut relancer le programme jusqu'au prochain arrêt (10 s au plus, puis pause).");
    } else if (actionName_ == QLatin1String("run_to") || actionName_ == QLatin1String("set_breakpoint")) {
        // Même résolution que les autres outils (expression, nom de l'analyse), puis code exécutable seulement.
        const QString text = actionArgs_.value("address").toString().trimmed();
        std::string err;
        std::optional<uint64_t> a = evaluateAddress(&ws_.process(), text.toStdString(), &err);
        if (!a)
            for (const auto& an : ws_.analyses())
                for (const AnalyzedFunction& f : an->functions)
                    if (!a && QString::fromStdString(f.displayName()).compare(text, Qt::CaseInsensitive) == 0) a = f.start;
        if (!a) return finishAction(QStringLiteral("error: cannot resolve address '%1' (%2). %3").arg(text, QString::fromStdString(err), QLatin1String(kAddressHelp)));
        bool code = false;
        for (const MemoryRegion& r : ws_.process().regions())
            if (*a >= r.base && *a < r.end()) code = r.executable;
        if (!code) return finishAction(QStringLiteral("error: %1 is not in executable code").arg(hex(*a)));
        actionArgs_.insert("resolved", hex(*a));
        // Nom lisible : symbole ou fonction de l'analyse, sinon module+décalage.
        QString name;
        if (ws_.symbols())
            if (auto sym = ws_.symbols()->lookup(*a)) name = QString::fromStdString(sym->shortName) + (sym->offset ? QStringLiteral("+%1").arg(hex(sym->offset)) : QString());
        if (name.isEmpty())
            if (auto an = ws_.analysis(*a))
                if (auto* f = an->functionAt(*a)) name = QString::fromStdString(f->displayName()) + (*a != f->start ? QStringLiteral("+%1").arg(hex(*a - f->start)) : QString());
        if (name.isEmpty()) name = QString::fromStdString(ws_.process().describeAddress(*a));
        if (actionName_ == QLatin1String("run_to")) {
            what = tr("L'assistant veut faire tourner le programme jusqu'à %1 (10 s au plus, puis pause).").arg(name);
        } else {
            const QString cond = actionArgs_.value("condition").toString().trimmed();
            if (!cond.isEmpty()) {
                // Vérifiée maintenant (registres nuls) : une erreur de syntaxe revient au modèle sans rien demander.
                std::string cerr;
                if (cond.indexOf(QLatin1Char('[')) < 0 && !DebugSession::evaluateCondition(&ws_.process(), cond.toStdString(), CpuRegisters{}, &cerr))
                    return finishAction(QStringLiteral("error: invalid condition: ") + QString::fromStdString(cerr));
            }
            what = cond.isEmpty() ? tr("L'assistant veut poser un point d'arrêt sur %1.").arg(name)
                                  : tr("L'assistant veut poser un point d'arrêt sur %1, condition : %2.").arg(name, cond);
        }
    } else {
        const QString kind = actionArgs_.value("kind").toString(QStringLiteral("over"));
        if (kind != QLatin1String("into") && kind != QLatin1String("over") && kind != QLatin1String("out"))
            return finishAction(QStringLiteral("error: kind is 'into', 'over' or 'out'"));
        what = kind == QLatin1String("into") ? tr("L'assistant veut exécuter un pas (en entrant dans les appels).")
             : kind == QLatin1String("over") ? tr("L'assistant veut exécuter un pas (sans entrer dans les appels).")
                                             : tr("L'assistant veut exécuter jusqu'au retour de la fonction courante.");
        what += tr(" 10 s au plus, puis pause.");
    }
    if (actionsAllowed_) return executeAction();
    if (receivers(SIGNAL(actionRequested(QString))) == 0)
        return finishAction(QStringLiteral("error: actions on the program are not allowed here; ask the user to do it (Debug menu)"));
    awaiting_ = Awaiting::Confirmation;
    emit actionRequested(what);
}

void Assistant::answerAction(bool allowed)
{
    if (awaiting_ != Awaiting::Confirmation) return;
    awaiting_ = Awaiting::None;
    if (allowed) executeAction();
    else finishAction(QStringLiteral("refused by the user: do not do it again; answer with what the other tools show"));
}

void Assistant::executeAction()
{
    DebugSession* d = ws_.debugger();
    if (actionName_ == QLatin1String("set_breakpoint")) {
        // Immédiat : le programme ne bouge pas.
        const uint64_t a = actionArgs_.value("resolved").toString().toULongLong(nullptr, 16);
        int id = d->breakpointAt(a);
        if (!id && ws_.addBreakpoint(a, WatchKind::Execute, 1, false)) id = d->breakpointAt(a);
        if (!id) return finishAction(QStringLiteral("error: the breakpoint could not be set at %1").arg(hex(a)));
        const QString cond = actionArgs_.value("condition").toString().trimmed();
        std::string err;
        if (!d->setBreakpointCondition(id, cond.toStdString(), &err))
            return finishAction(QStringLiteral("error: invalid condition: ") + QString::fromStdString(err));
        emit ws_.breakpointsChanged();
        return finishAction(QStringLiteral("breakpoint set at %1%2. Use continue to run until it is hit.")
                                .arg(hex(a), cond.isEmpty() ? QString() : QStringLiteral(" (stops only if %1)").arg(cond)));
    }
    awaiting_ = Awaiting::Run;
    auto* timeout = new QTimer(this);
    timeout->setSingleShot(true);
    traceConn_ = connect(&ws_, &Workspace::debugEvent, this, [this, timeout](const StopEvent& e) {
        QObject::disconnect(traceConn_);
        const bool timedOut = timeout->property("fired").toBool();
        timeout->deleteLater();
        if (awaiting_ != Awaiting::Run) return;
        awaiting_ = Awaiting::None;
        QString result;
        if (actionName_ == QLatin1String("record_trace")) {
            const std::vector<TraceEntry> log = ws_.debugger() ? ws_.debugger()->traceLog() : std::vector<TraceEntry>();
            if (timedOut) result = QStringLiteral("the trace did not end within 30 s and was paused; ");
            if (log.empty()) result += QStringLiteral("no instruction recorded.");
            else
                result += QStringLiteral("trace recorded: %1 instructions, from %2 to %3. Read it with trace_summary, then trace_read and trace_slice.")
                             .arg(log.size())
                             .arg(hex(log.front().address), hex(log.back().address));
        } else if (e.reason == StopReason::Exited) {
            result = QStringLiteral("the program exited.");
        } else {
            result = QStringLiteral("now stopped at %1 (%2)").arg(hex(e.address), QString::fromStdString(ws_.process().describeAddress(e.address)));
            if (timedOut)
                result += actionName_ == QLatin1String("run_to")
                              ? QStringLiteral(": %1 was not reached within 10 s, the program was paused").arg(actionArgs_.value("resolved").toString())
                              : actionName_ == QLatin1String("continue")
                              ? QStringLiteral(": nothing stopped the program within 10 s, it was paused")
                              : QStringLiteral(": the step did not end within 10 s (a call that waits or loops), the program was paused");
            result += QStringLiteral(". Call debug_state for the registers and the call stack.");
        }
        switch (e.reason) {
        case StopReason::Signal: result += QStringLiteral(" Stopped by a signal (a crash?)."); break;
        case StopReason::Breakpoint:
            if (actionName_ != QLatin1String("run_to") || e.address != actionArgs_.value("resolved").toString().toULongLong(nullptr, 16))
                result += QStringLiteral(" Stopped on a breakpoint.");
            break;
        case StopReason::Exited:
            if (actionName_ == QLatin1String("record_trace")) result += QStringLiteral(" The program exited.");
            break;
        default: break;
        }
        if (!e.message.empty()) result += QStringLiteral(" (") + QString::fromStdString(e.message) + QStringLiteral(")");
        finishAction(result);
    });
    // Une action qui ne finit pas (appel bloqué, boucle, adresse jamais atteinte) : pause au bout du délai.
    connect(timeout, &QTimer::timeout, this, [this, timeout] {
        timeout->setProperty("fired", true);
        if (awaiting_ == Awaiting::Run && ws_.debugger()) ws_.debugger()->pause();
    });
    timeout->start(actionName_ == QLatin1String("record_trace") ? 30000 : 10000);
    if (actionName_ == QLatin1String("record_trace")) {
        std::optional<ModuleInfo> mod;
        if (actionArgs_.value("module_only").toBool(false))
            if (auto r = d->registers(d->currentThread())) mod = ws_.process().moduleAt(r->rip);
        d->trace(actionArgs_.value("count").toInt(), actionArgs_.value("step_over_calls").toBool(false), mod ? mod->base : 0, mod ? mod->end() : 0);
    } else if (actionName_ == QLatin1String("continue")) {
        d->resume();
    } else if (actionName_ == QLatin1String("run_to")) {
        d->runTo(actionArgs_.value("resolved").toString().toULongLong(nullptr, 16));
    } else {
        const QString kind = actionArgs_.value("kind").toString(QStringLiteral("over"));
        if (kind == QLatin1String("into")) d->stepInto();
        else if (kind == QLatin1String("out")) d->stepOut();
        else d->stepOver();
    }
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
        tool("find_verdict",
             "Find where the program decides between success and failure (a challenge, a crackme, a check): the success and failure messages, the "
             "conditional jumps (\"gates\") that choose between them, the comparison that decides each one, which side leads to success, and the byte "
             "change that would make each gate always take the success side. Call this FIRST for \"where do I patch to win\", \"how do I pass this check\" "
             "or \"which test decides\". It only looks: it changes nothing.",
             {{"win", param("string", "Optional: comma-separated words of the success message (default: common French and English success words).")},
              {"lose", param("string", "Optional: comma-separated words of the failure message.")}}),
        tool("read_memory", "Read memory of the process as a hexadecimal dump with ASCII.",
             {{"address", address}, {"size", param("integer", "Bytes to read (default 64, max 512).")}}, {"address"}),
        tool("trace_summary", "Summary of the execution trace recorded by the user (Debug > Trace): number of instructions, functions and addresses executed most often (a virtual machine dispatcher and its handlers stand out), memory addresses written most often. Call this before the other trace tools.", {}),
        tool("trace_read",
             "Lines of the recorded trace: index, address, instruction, registers it changed, memory it read or wrote (value before -> after). Filters: 'address' keeps only the executions of the instruction at that address; 'memory' keeps only the accesses to that memory address.",
             {{"first", param("integer", "Index of the first line (1 = start of the trace; default 1).")},
              {"count", param("integer", "Number of lines (default 80, max 150).")},
              {"address", param("string", "Optional: instruction address to keep.")},
              {"memory", param("string", "Optional: memory address whose accesses to keep.")}}),
        tool("trace_slice",
             "Data-flow slice of the recorded trace from the line 'index': with direction 'backward', the earlier instructions that produced the values it reads (where does this value come from); with 'forward', the later instructions that depend on what it writes (what is this value used for).",
             {{"index", param("integer", "Line index in the trace.")},
              {"direction", param("string", "'backward' (default) or 'forward'.")},
              {"control", param("boolean", "Also control dependencies: forward, the instructions run because a conditional jump depended on the value (body of an if, next loop iteration); backward, the conditional jumps that decided whether the instruction ran, and what their condition came from.")}},
             {"index"}),
        tool("record_trace",
             "Record an execution trace from where the program is stopped: runs 'count' instructions one by one and records each (registers, memory read and written). The program moves forward. The user is asked to confirm. Then read it with trace_summary, trace_read and trace_slice.",
             {{"count", param("integer", "Instructions to run (default 2000, max 20000).")},
              {"step_over_calls", param("boolean", "Do not enter the called functions (default false).")},
              {"module_only", param("boolean", "Record only the instructions of the current module; calls to libraries run at once (default false).")}}),
        tool("run_to",
             "Let the program run until it reaches an address (a function or an instruction), then stop there: to see the registers, arguments and variables at that point. The user is asked to confirm. At most 10 seconds, then the program is paused.",
             {{"address", address}}, {"address"}),
        tool("step",
             "Execute one step from where the program is stopped: 'into' one instruction (entering a call), 'over' one instruction (a call runs whole), 'out' until the current function returns. The user is asked to confirm.",
             {{"kind", param("string", "'into', 'over' (default) or 'out'.")}}),
        tool("set_breakpoint",
             "Set a breakpoint (the program stops when it executes this address), optionally with a condition: then call continue. The user is asked to confirm.",
             {{"address", address},
              {"condition", param("string", "Optional: stop only if true, e.g. rdi == 0 or [rsp+8] > #100 (numbers in hexadecimal, #10 = decimal).")}},
             {"address"}),
        tool("continue",
             "Let the program run until the next stop (breakpoint, crash, end). The user is asked to confirm. At most 10 seconds, then the program is paused.", {}),
        tool("set_label",
             "Name an address (a function or data you have understood), shown everywhere in the debugger instead of sub_XXXX. Only names: it does not change the program. Empty name removes the label.",
             {{"address", address}, {"name", param("string", "Short identifier, e.g. check_password")}}, {"address", "name"}),
        tool("set_comment",
             "Write a comment on an instruction, shown in the CPU view (e.g. what a check compares). It does not change the program. Empty text removes it.",
             {{"address", address}, {"text", param("string", "One short line")}}, {"address", "text"}),
        tool("type_layout",
             "Layout of a structure, class or union of the program from its debug information: size, then each member with its offset, size and type. Use it to read a structure in memory (read_memory at the address of a variable or pointer).",
             {{"name", param("string", "Type name, e.g. Player or struct node")}}, {"name"}),
        tool("known_constants", "Constants of known algorithms found in the code and data (CRC32, FNV-1a, AES, SHA-256, MD5…), with their address.", {}),
        tool("hash_text",
             "Compute hashes of a text exactly, as a key generator does from a user name: djb2 (h=5381; h=h*33+c), djb2-xor (h=h*33^c), sdbm, FNV-1 and FNV-1a (32 and 64 bits), CRC32. Each value is shown in hex with its high and low 16 bits, ready for a format like %04X-%04X. Apply first the same changes as the program (upper case, trimming). Never compute a hash by hand: use this tool.",
             {{"text", param("string", "The text to hash (for example the user name).")},
              {"case", param("string", "\"upper\", \"lower\" or \"as is\" (default): change of case applied before hashing, as the program does.")},
              {"trim", param("boolean", "Remove spaces at both ends first (QString::trimmed). Default false.")}},
             {"text"}),
        tool("decode_bytes",
             "Transform a byte sequence and show the result as text, to undo a simple obfuscation (rolling XOR, Caesar add/sub) without running the program. Many crackmes store the expected password XORed and decode it only at compare time; give the stored bytes here and read the plaintext. You cannot compute this by hand reliably — always use this tool.",
             {{"bytes", param("string", "The bytes to transform. Either raw hex (\"22511a30470edbfc\"), or little-endian immediates assembled in order with size tags: \"q:fcdb0e47301a5122 d:f8cbada1 w:879a b:41\" (q=8 bytes, d=4, w=2, b=1) — the order you give them is the memory order.")},
              {"operation", param("string", "How each byte is combined with the key: \"xor\" (default), \"add\" or \"sub\" (byte minus key).")},
              {"key", param("string", "Key for the first byte, hex (e.g. 5a). Default 0.")},
              {"key_step", param("integer", "Amount added to the key after each byte (rolling key). Default 0 (same key for every byte).")}},
             {"bytes"}),
    };
}

// Octets d'une description « 22511a30 » (hexadécimal brut) ou « q:… d:… w:… b:… » (immédiats petit-boutistes,
// assemblés dans l'ordre donné). Renvoie faux et remplit 'error' si la description est invalide.
static bool parseBytes(const QString& spec, std::vector<uint8_t>& out, QString& error)
{
    const QString s = spec.trimmed();
    if (s.contains(QLatin1Char(':'))) {
        for (const QString& token : s.split(QRegularExpression(QStringLiteral("\\s+")), Qt::SkipEmptyParts)) {
            const QString tag = token.section(QLatin1Char(':'), 0, 0).toLower();
            bool ok = false;
            const uint64_t value = token.section(QLatin1Char(':'), 1).toULongLong(&ok, 16);
            const int size = tag == QLatin1String("q") ? 8 : tag == QLatin1String("d") ? 4 : tag == QLatin1String("w") ? 2 : tag == QLatin1String("b") ? 1 : 0;
            if (!ok || !size) {
                error = QStringLiteral("error: bad token '%1' (use q:/d:/w:/b: then a hex value)").arg(token);
                return false;
            }
            for (int i = 0; i < size; ++i) out.push_back(static_cast<uint8_t>(value >> (8 * i)));
        }
        return true;
    }
    QString hex = s;
    hex.remove(QRegularExpression(QStringLiteral("0[xX]")));            // préfixes 0x
    hex.remove(QRegularExpression(QStringLiteral("[^0-9a-fA-F]")));     // espaces, virgules…
    if (hex.size() % 2) {
        error = QStringLiteral("error: hex has an odd number of digits");
        return false;
    }
    for (int i = 0; i < hex.size(); i += 2) out.push_back(static_cast<uint8_t>(hex.mid(i, 2).toUInt(nullptr, 16)));
    return true;
}

// Arguments et variables locales des cadres qui ont des informations de débogage, avec leur valeur.
static QStringList frameVariablesText(Process& proc, SourceLines* sources, const std::vector<CallFrame>& frames, const CpuRegisters& regs)
{
    QStringList out;
    for (const FrameVariableValues& f : readFrameVariables(proc, sources, frames, regs, 4)) {
        out << QStringLiteral("  #%1 %2:").arg(f.frame).arg(f.function);
        for (const VariableValue& v : f.variables) {
            QString value;
            switch (v.state) {
            case VariableValue::State::Value: value = v.value; break;
            case VariableValue::State::Unavailable: value = QStringLiteral("(not available here)"); break;
            case VariableValue::State::Opaque: value = QStringLiteral("(%1 bytes at 0x%2)").arg(v.var.size).arg(*v.address, 0, 16); break;
            case VariableValue::State::LargeArray:
                value = QStringLiteral("(%1 elements of %2 bytes at 0x%3; read_memory to see them)").arg(v.var.count).arg(v.var.size).arg(*v.address, 0, 16);
                break;
            }
            out << QStringLiteral("    %1%2 (%3) = %4").arg(v.var.parameter ? QStringLiteral("argument ") : QString(), QString::fromStdString(v.var.name),
                                                       QString::fromStdString(v.var.type), value);
        }
    }
    if (!out.isEmpty()) out.prepend(QStringLiteral("arguments and local variables (debug information; values at the moment of the stop):"));
    return out;
}

QString Assistant::callTool(const QString& name, const QJsonObject& args) const
{
    Process& proc = ws_.process();
    if (!proc.isOpen()) return QStringLiteral("error: no process is open");
    SymbolTable* symbols = ws_.symbols();
    const auto analyses = ws_.analyses();
    auto analysisAt = [&](uint64_t a) { return ws_.analysis(a); };
    // Nom d'une adresse : fonction+décalage, sinon module+décalage.
    std::vector<MemoryRegion> regions; // lues à la première demande
    auto where = [&](uint64_t a) -> QString {
        const auto an = analysisAt(a);
        // Données : module+décalage (le symbole de fonction le plus proche n'aurait aucun sens).
        if (regions.empty()) regions = proc.regions();
        bool code = false;
        for (const auto& r : regions)
            if (a >= r.base && a < r.end()) code = r.executable;
        if (!code) {
            if (symbols)
                if (auto v = symbols->variableAt(a)) return QString::fromStdString(v->shortName) + (v->offset ? QStringLiteral("+%1").arg(hex(v->offset)) : QString());
            return QString::fromStdString(proc.describeAddress(a));
        }
        // Début d'une fonction nommée par l'analyse (strcmp@plt, main, _start) : ce nom d'abord.
        if (an)
            if (auto* f = an->functionAt(a); f && f->start == a && f->named()) return QString::fromStdString(f->displayName());
        if (symbols)
            if (auto s = symbols->lookup(a)) return QString::fromStdString(s->shortName) + (s->offset ? QStringLiteral("+%1").arg(hex(s->offset)) : QString());
        if (an)
            if (auto* f = an->functionAt(a)) return QString::fromStdString(f->displayName()) + (a != f->start ? QStringLiteral("+%1").arg(hex(a - f->start)) : QString());
        return QString::fromStdString(proc.describeAddress(a));
    };
    // « fichier.cpp:17 » et le texte de la ligne, si le programme a ses informations de débogage.
    SourceLines* sources = ws_.sources();
    auto sourceOf = [&](uint64_t a, QString* text = nullptr) -> QString {
        if (!sources) return {};
        auto line = sources->lineAt(a);
        if (!line) return {};
        if (text)
            if (auto t = sources->sourceText(*line)) *text = QString::fromStdString(*t).trimmed();
        return QStringLiteral("%1:%2").arg(QString::fromStdString(line->file).section(QLatin1Char('/'), -1)).arg(line->line);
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
        QHash<QString, QString> loaded;                           // registre -> texte ASCII qu'il contient
        // Octets constants écrits dans la pile (ou à des décalages d'un même registre), pour un secret construit
        // à partir d'immédiats puis décodé par une boucle (XOR glissant de dollytest02).
        QHash<int, uint64_t> regValue;                 // famille de registre -> valeur immédiate qu'il contient
        QMap<QString, QMap<qint64, uint8_t>> stored;   // registre de base -> décalage -> octet
        QHash<int, QList<uint64_t>> keyInits;          // famille -> valeurs chargées (« mov ecx, 0x5a »)
        QHash<int, QList<int64_t>> keySteps;           // famille -> pas ajoutés (« add ecx, 7 »)
        QSet<int> xorKeys;                             // familles utilisées comme clé (« xor edx, ecx »)
        QStringList hashFamilies;                      // algorithmes reconnus dans la fonction (djb2, FNV-1a…)
        QString lastLocation;                          // dernière ligne source écrite (« fichier.cpp:17 »)
        std::vector<Instruction> seen;                 // instructions de la fonction, pour reconnaître les variantes
        QMap<QString, QList<std::pair<qint64, QString>>> pieces;  // « compared at [rax » -> (décalage, texte)
        // Octets de 'v' dans l'ordre de la mémoire s'ils sont imprimables (au moins deux, puis des zéros).
        auto asciiOf = [](uint64_t v, int size) {
            QString text;
            int n = 0;
            for (; n < size && n < 8; ++n) {
                const uint8_t c = static_cast<uint8_t>(v >> (8 * n));
                if (c < 0x20 || c > 0x7E) break;
                text += QChar(c);
            }
            const uint64_t rest = n >= 8 ? 0 : (v >> (8 * n)) & (size >= 8 ? ~0ull : (1ull << (8 * size)) - 1);
            return n >= 2 && (n == size || rest == 0) ? text : QString();
        };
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
            // Valeur immédiate faite de caractères imprimables : morceau de texte comparé ou copié par blocs
            // (« OpenSesa »), donné dans l'ordre de la mémoire.
            if (comment.isEmpty())
                if (auto text = immediateAscii(*ins))
                    comment = QStringLiteral("ASCII \"%1\" (bytes in memory order)").arg(QString::fromStdString(*text));
            // Blocs de texte comparés ou écrits à des décalages d'un même registre (« cmp [rax], … » puis
            // « cmp [rax+6], … ») : relevés pour être assemblés en fin de liste.
            {
                const QString ops = QString::fromStdString(ins->operands);
                const QString dst = ops.section(QLatin1String(", "), 0, 0), src = ops.section(QLatin1String(", "), 1);
                const bool compare = ins->mnemonic == "cmp", store = ins->mnemonic == "mov" && ins->mem.present && ins->mem.write;
                if (!ins->mem.present && ins->imm && (ins->mnemonic == "movabs" || ins->mnemonic == "mov")) {
                    const QString text = asciiOf(static_cast<uint64_t>(*ins->imm), 8);
                    if (text.isEmpty()) loaded.remove(dst);
                    else loaded.insert(dst, text);
                } else if ((compare || store) && ins->mem.present && ins->mem.base != kNoReg && ins->mem.base != kRegRip && ins->mem.index == kNoReg) {
                    const QString text = ins->imm ? asciiOf(static_cast<uint64_t>(*ins->imm), ins->mem.size ? ins->mem.size : 4) : loaded.value(src).left(ins->mem.size ? ins->mem.size : 8);
                    if (!text.isEmpty()) {
                        const QString base = (compare ? QStringLiteral("compared at [") : QStringLiteral("written at [")) + dst.section(QLatin1Char('['), 1).section(QLatin1Char(' '), 0, 0).remove(QLatin1Char(']'));
                        pieces[base].append({ins->mem.disp, text});
                    }
                }
            }
            {
                const QString ops = QString::fromStdString(ins->operands);
                const QString dst = ops.section(QLatin1String(", "), 0, 0), src = ops.section(QLatin1String(", "), 1);
                const int fdst = ins->mem.present && ins->mem.write ? -1 : registerFamily(dst.toStdString());
                const int fsrc = registerFamily(src.toStdString());
                const bool mov = ins->mnemonic == "mov" || ins->mnemonic == "movabs";
                if (ins->isCall) {
                    regValue.clear(); // registres écrasés par l'appel
                } else if (mov && !ins->mem.present && ins->imm && fdst >= 0 && fdst < 16) {
                    regValue[fdst] = static_cast<uint64_t>(*ins->imm);
                    keyInits[fdst].append(static_cast<uint64_t>(*ins->imm));
                } else if (mov && ins->mem.present && ins->mem.write && ins->mem.base != kNoReg && ins->mem.base != kRegRip && ins->mem.index == kNoReg && ins->mem.size) {
                    std::optional<uint64_t> v;
                    if (ins->imm) v = static_cast<uint64_t>(*ins->imm);
                    else if (fsrc >= 0 && regValue.contains(fsrc)) v = regValue.value(fsrc);
                    const QString base = dst.section(QLatin1Char('['), 1).section(QLatin1Char(' '), 0, 0).remove(QLatin1Char(']'));
                    auto& bytes = stored[base];
                    for (int k = 0; k < ins->mem.size; ++k)
                        if (v) bytes[ins->mem.disp + k] = static_cast<uint8_t>(*v >> (8 * k));
                        else bytes.remove(ins->mem.disp + k); // valeur inconnue : l'octet ne compte plus
                } else {
                    if ((ins->mnemonic == "add" || ins->mnemonic == "sub") && ins->imm && fdst >= 0)
                        keySteps[fdst].append(ins->mnemonic == "add" ? *ins->imm : -*ins->imm);
                    if (ins->mnemonic == "xor" && fsrc >= 0 && fsrc != fdst) xorKeys.insert(fsrc);
                    if (fdst >= 0 && ins->mnemonic != "cmp" && ins->mnemonic != "test" && ins->mnemonic != "push") regValue.remove(fdst);
                }
            }
            if (an)
                if (auto* k = an->constantAt(ins->address)) {
                    comment += (comment.isEmpty() ? QString() : QStringLiteral(" ; ")) + QString::fromStdString(k->name);
                    const QString family = QString::fromStdString(k->name).section(QLatin1Char(' '), 0, 0);
                    if (!hashFamilies.contains(family)) hashFamilies << family;
                }
            {
                QString text;
                const QString location = sourceOf(at, &text);
                if (!location.isEmpty() && location != lastLocation) {
                    out << QStringLiteral("; %1    %2").arg(location, text);
                    lastLocation = location;
                }
            }
            // Commentaire de l'utilisateur (ou posé par set_comment) : en tête.
            if (ws_.table()) {
                const QString key = ws_.addressExpression(at);
                for (const auto& n : ws_.table()->comments())
                    if (n.address == key) comment = QStringLiteral("note: ") + n.text + (comment.isEmpty() ? QString() : QStringLiteral(" ; ") + comment);
            }
            out << QStringLiteral("%1  %2%3").arg(hex(at), QString::fromStdString(ins->text()), comment.isEmpty() ? QString() : QStringLiteral("    ; ") + comment);
            seen.push_back(*ins);
            at = ins->end();
        }
        if (stop && at < stop) out << QStringLiteral("… (function continues to %1; call again with address=%2)").arg(hex(stop), hex(at));
        const qsizetype bodyEnd = out.size(); // les notes qui suivent seront placées en tête (le texte peut être tronqué)
        // Texte reconstitué : les blocs sont posés à leur décalage ; ils peuvent se chevaucher.
        for (auto it = pieces.begin(); it != pieces.end(); ++it) {
            if (it->size() < 2) continue;
            QMap<qint64, QChar> bytes;
            bool consistent = true;
            for (const auto& [disp, text] : *it)
                for (int k = 0; k < text.size(); ++k) {
                    if (bytes.contains(disp + k) && bytes[disp + k] != text[k]) consistent = false;
                    bytes[disp + k] = text[k];
                }
            if (!consistent || bytes.lastKey() - bytes.firstKey() + 1 != bytes.size()) continue; // contradiction ou trou
            QString whole;
            for (QChar c : std::as_const(bytes)) whole += c;
            out << QStringLiteral("note: the %1 ASCII blocks %2+offset] are parts of one text; placed at their offsets (they may overlap) they read \"%3\"").arg(it->size()).arg(it.key(), whole);
        }
        // Suites d'octets constants (au moins 6) : données d'un secret chiffré. Avec une clé glissante relevée dans
        // la même fonction (« mov ecx, K » … « xor edx, ecx » … « add ecx, N »), le texte décodé est donné : le
        // modèle n'a pas à le calculer.
        if (!hashFamilies.isEmpty())
            out << QStringLiteral("note: this code hashes data with %1. To get the value for a given text (a user name), call hash_text; never compute it by hand.").arg(hashFamilies.join(QLatin1String(", ")));
        // Variante exacte d'après la boucle qui suit la valeur initiale : djb2 avec « xor h, c » ou « add h, c » ;
        // FNV-1a (xor puis multiplication) ou FNV-1 (multiplication puis xor). Le registre qui reçoit la valeur
        // initiale garde le résultat.
        for (size_t k = 0; an && k < seen.size(); ++k) {
            const KnownConstant* c = an->constantAt(seen[k].address);
            if (!c || c->data) continue;
            const QString cname = QString::fromStdString(c->name);
            const bool djb2 = cname.startsWith(QLatin1String("djb2")), fnvBase = cname.startsWith(QLatin1String("FNV")) && cname.contains(QLatin1String("base"));
            if (!djb2 && !fnvBase) continue;
            const QString reg = QString::fromStdString(seen[k].operands).section(QLatin1String(", "), 0, 0);
            const int f = registerFamily(reg.toStdString());
            if (f < 0) continue;
            QString variant;
            for (size_t j = k + 1; j < seen.size() && j < k + 24 && variant.isEmpty(); ++j) {
                const Instruction& i = seen[j];
                const QString ops = QString::fromStdString(i.operands);
                if (registerFamily(ops.section(QLatin1String(", "), 0, 0).toStdString()) != f) continue;
                if (djb2) {
                    if (i.mnemonic == "xor") variant = QStringLiteral("djb2-xor (h=(h*33)^c)");
                } else if (i.mnemonic == "xor") variant = QStringLiteral("fnv1a-32 (xor, then multiply)");
                else if (i.mnemonic == "imul") variant = QStringLiteral("fnv1-32 (multiply, then xor)");
            }
            if (djb2 && variant.isEmpty()) variant = QStringLiteral("djb2 (h=h*33+c)");
            if (!variant.isEmpty()) {
                const QString note = QStringLiteral("note: the hash started at %1 is %2; its result is in %3 after the loop. In hash_text, read the line %4.")
                                         .arg(hex(seen[k].address), variant, reg, variant.section(QLatin1Char(' '), 0, 0));
                out << note;
                if (!hashNotes_.contains(note)) hashNotes_ << note;
            }
        }
        // Seulement si la fonction combine des octets avec une clé en registre : sinon ce sont des initialisations.
        for (auto it = stored.begin(); !xorKeys.isEmpty() && it != stored.end(); ++it) {
            const auto& bytes = it.value();
            for (auto b = bytes.begin(); b != bytes.end();) {
                auto e = b;
                std::vector<uint8_t> run;
                qint64 next = b.key();
                for (; e != bytes.end() && e.key() == next; ++e, ++next) run.push_back(e.value());
                const qint64 first = b.key();
                b = e;
                if (run.size() < 6) continue;
                QString hexRun;
                for (uint8_t c : run) hexRun += QStringLiteral("%1").arg(c, 2, 16, QLatin1Char('0'));
                out << QStringLiteral("note: %1 constant bytes are written at [%2+0x%3 … +0x%4]: %5")
                           .arg(run.size()).arg(it.key()).arg(first, 0, 16).arg(first + qint64(run.size()) - 1, 0, 16).arg(hexRun);
                bool decoded = false;
                for (int f : std::as_const(xorKeys)) {
                    QList<int64_t> steps = keySteps.value(f);
                    if (steps.isEmpty()) steps.append(0);
                    for (uint64_t k0 : keyInits.value(f))
                        for (int64_t step : std::as_const(steps)) {
                            QString text;
                            for (size_t i = 0; i < run.size(); ++i) {
                                const uint8_t c = run[i] ^ static_cast<uint8_t>(k0 + static_cast<uint64_t>(step) * i);
                                if (c < 0x20 || c > 0x7E) {
                                    text.clear();
                                    break;
                                }
                                text += QChar(c);
                            }
                            if (text.isEmpty()) continue;
                            out << QStringLiteral("note: decoded with the rolling XOR key found in this function (start 0x%1, %2%3 per byte), these bytes read \"%4\" — this is computed, quote it as is")
                                       .arg(k0 & 0xFF, 0, 16).arg(step >= 0 ? "+" : "").arg(step).arg(text);
                            decoded = true;
                        }
                }
                if (!decoded) out << QStringLiteral("note: if a loop decodes these bytes, call decode_bytes with bytes=\"%1\" and the key you see").arg(hexRun);
            }
        }
        // Notes juste après l'en-tête de la fonction : une longue fonction est tronquée à la fin.
        if (out.size() > bodyEnd) {
            const QStringList notes = out.mid(bodyEnd);
            out = out.mid(0, bodyEnd);
            const qsizetype at = !out.isEmpty() && out.front().startsWith(QLatin1String("function ")) ? 1 : 0;
            for (qsizetype k = 0; k < notes.size(); ++k) out.insert(at + k, notes[k]);
        }
        return finish();
    }
    if (isAction(name))
        return QStringLiteral("error: %1 runs only during a question (it waits for the program and the user's confirmation)").arg(name);
    if (name == QLatin1String("set_label") || name == QLatin1String("set_comment")) {
        auto a = address("address");
        if (!a) return error;
        const bool label = name == QLatin1String("set_label");
        QString text = args.value(label ? "name" : "text").toString().trimmed();
        if (label) {
            static const QRegularExpression valid(QStringLiteral("^[A-Za-z_][A-Za-z0-9_:.@]{0,63}$"));
            if (!text.isEmpty() && !valid.match(text).hasMatch())
                return QStringLiteral("error: a label is an identifier (letters, digits, _), at most 64 characters");
            ws_.setLabel(*a, text);
        } else {
            if (!ws_.table()) return QStringLiteral("error: comments are not available");
            ws_.table()->setComment(ws_.addressExpression(*a), text.left(200));
        }
        return text.isEmpty() ? QStringLiteral("removed at %1").arg(hex(*a))
                              : QStringLiteral("done: %1 at %2").arg(label ? QStringLiteral("label") : QStringLiteral("comment"), hex(*a));
    }
    if (name == QLatin1String("type_layout")) {
        const QString type = args.value("name").toString().trimmed();
        if (type.isEmpty()) return QStringLiteral("error: missing 'name'");
        if (!sources) return QStringLiteral("error: no debug information");
        std::optional<SourceVariable> layout;
        if (auto m = proc.mainModule()) layout = sources->typeLayout(m->base, type.toStdString());
        if (!layout) layout = sources->typeLayout(ws_.defaultCodeAddress(), type.toStdString());
        if (!layout) return QStringLiteral("error: type '%1' not found in the debug information of the program").arg(type);
        out << QStringLiteral("%1  size=%2").arg(QString::fromStdString(layout->type)).arg(layout->size);
        for (const auto& f : layout->fields)
            out << QStringLiteral("  +0x%1  %2  size=%3  %4").arg(QString::number(f.offset, 16).toUpper(), QString::fromStdString(f.name)).arg(f.count ? f.size * f.count : f.size).arg(QString::fromStdString(f.type));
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
            const RefKind k = refs[i].kind;
            const char* kind = k == RefKind::Call ? "call" : k == RefKind::Write ? "WRITE" : k == RefKind::Read ? "read" : k == RefKind::Address ? "address taken" : k == RefKind::Case ? "switch case" : "jump";
            QString text;
            const QString location = sourceOf(refs[i].from, &text);
            out << QStringLiteral("%1  %2  %3  in %4%5").arg(hex(refs[i].from), QLatin1String(kind), ins ? QString::fromStdString(ins->text()) : QStringLiteral("??"), where(refs[i].from),
                                                           location.isEmpty() ? QString() : QStringLiteral("    %1:  %2").arg(location, text));
        }
        if (refs.size() > 100) out << QStringLiteral("… %1 more").arg(refs.size() - 100);
        return finish();
    }
    // Où le programme choisit entre réussite et échec. Le modèle n'a pas à remonter le graphe lui-même : les
    // messages donnent les deux issues, et les sauts conditionnels dont un côté mène à l'échec sans pouvoir
    // atteindre la réussite sont les contrôles à passer. Plusieurs portes : chacune doit passer (mot de passe
    // vérifié par morceaux). Lecture seule : rien n'est modifié, seul le changement d'octets est décrit.
    if (name == QLatin1String("find_verdict")) {
        if (analyses.isEmpty()) return QStringLiteral("error: no module has been analyzed yet (the analysis may still be running; try again)");
        // Même écriture que les autres outils et que la vue CPU : adresse d'exécution, puis fonction+décalage.
        auto at = [&](uint64_t a) { return QStringLiteral("%1 (%2)").arg(hex(a), where(a)); };
        // Adresse d'un patch : la forme module+décalage en plus, la seule à désigner encore le bon octet après
        // un relancement (ASLR).
        auto toPatch = [&](uint64_t a) {
            return QStringLiteral("%1 (%2; %3)").arg(hex(a), where(a), QString::fromStdString(proc.describeAddress(a)));
        };
        auto words = [&](const char* key, std::initializer_list<const char*> fallback) {
            QStringList w;
            const QString hint = args.value(QLatin1String(key)).toString();
            if (!hint.trimmed().isEmpty()) {
                const auto parts = hint.split(QLatin1Char(','), Qt::SkipEmptyParts);
                for (const QString& p : parts)
                    if (!p.trimmed().isEmpty()) w << p.trimmed();
            }
            if (w.isEmpty())
                for (const char* d : fallback) w << QString::fromUtf8(d);
            return w;
        };
        const QStringList winWords = words("win", {"bravo", "gagn", "réuss", "reuss", "correct", "félicit", "felicit", "bien jou", "success",
                                                   "granted", "good job", "well done", "congrat", "flag{", "unlock", "welcome", "valide"});
        const QStringList loseWords = words("lose", {"perdu", "échec", "echec", "faux", "mauvais", "incorrect", "wrong", "denied", "refus",
                                                     "fail", "try again", "essaye", "réessa", "reessa", "invalid", "sorry", "nope"});
        // Code qui mène à un message : l'instruction qui désigne la chaîne, et (un niveau) les appels à la
        // fonction qui l'affiche, pour « if (ok) print_win(); else print_lose(); ».
        QSet<uint64_t> winSites, loseSites;
        QStringList winMsgs, loseMsgs;
        // 'excluded' écarte les négations qui contiennent le mot cherché (« Code incorrect » contient « correct »,
        // « invalide » contient « valide ») : l'échec l'emporte toujours sur la réussite.
        QList<uint64_t> winStrings, loseStrings;
        auto collect = [&](const QStringList& wanted, const QStringList& excluded, QSet<uint64_t>& sites, QStringList& msgs, QList<uint64_t>& found) {
            for (const auto& an : analyses)
                for (const FoundString& s : an->strings) {
                    const QString text = QString::fromStdString(s.text);
                    bool hit = false;
                    for (const QString& w : wanted)
                        if (text.contains(w, Qt::CaseInsensitive)) { hit = true; break; }
                    for (const QString& w : excluded)
                        if (text.contains(w, Qt::CaseInsensitive)) { hit = false; break; }
                    if (!hit) continue;
                    bool used = false;
                    const auto refs = an->refsTo(s.address);
                    for (const CodeRef& r : refs) {
                        if (r.kind != RefKind::Read && r.kind != RefKind::Address) continue;
                        sites.insert(r.from);
                        used = true;
                        if (const AnalyzedFunction* f = an->functionAt(r.from)) {
                            const auto callers = an->refsTo(f->start);
                            for (const CodeRef& c : callers)
                                if (c.kind == RefKind::Call) sites.insert(c.from);
                        }
                    }
                    if (!used) continue;
                    found << s.address;
                    if (msgs.size() < 6) msgs << QStringLiteral("%1 \"%2\"").arg(hex(s.address), text.left(70));
                }
        };
        collect(loseWords, {}, loseSites, loseMsgs, loseStrings);
        collect(winWords, loseWords, winSites, winMsgs, winStrings);
        if (winSites.isEmpty() || loseSites.isEmpty()) {
            out << QStringLiteral("find_verdict: could not find both a success and a failure message by keyword (success: %1, failure: %2).")
                       .arg(winSites.isEmpty() ? QStringLiteral("none") : QStringLiteral("found"), loseSites.isEmpty() ? QStringLiteral("none") : QStringLiteral("found"));
            out << QStringLiteral("Call list_strings to see the texts the program shows, then call find_verdict again with the right words, "
                                  "e.g. win=\"Bravo,gagné\" lose=\"Perdu,essaie\".");
            if (!winMsgs.isEmpty()) out << QStringLiteral("success message(s) found: ") + winMsgs.join(QStringLiteral(" | "));
            if (!loseMsgs.isEmpty()) out << QStringLiteral("failure message(s) found: ") + loseMsgs.join(QStringLiteral(" | "));
            return finish();
        }
        if (!winMsgs.isEmpty()) out << QStringLiteral("success message(s): ") + winMsgs.join(QStringLiteral(" | "));
        if (!loseMsgs.isEmpty()) out << QStringLiteral("failure message(s): ") + loseMsgs.join(QStringLiteral(" | "));

        int functions = 0, gatesShown = 0;
        for (const auto& an : analyses) {
            for (const AnalyzedFunction& f : an->functions) {
                if (functions >= 3 || gatesShown >= 12) break;
                bool hasWin = false, hasLose = false;
                for (uint64_t a : winSites) if (f.contains(a)) hasWin = true;
                for (uint64_t a : loseSites) if (f.contains(a)) hasLose = true;
                if (!hasWin || !hasLose) continue; // les deux issues doivent partir de cette fonction
                auto g = buildFunctionGraph(proc, an.get(), f.start);
                if (!g || g->blocks.empty()) continue;
                const auto& blocks = g->blocks;
                QHash<uint64_t, int> byStart;
                for (int i = 0; i < int(blocks.size()); ++i) byStart.insert(blocks[i].start, i);
                // Verdict qu'un bloc met en main : sa dernière instruction qui désigne un message (1 réussite,
                // 2 échec, 0 aucune). Le verdict voyage dans un registre bien plus souvent qu'on ne croit : le
                // compilateur charge le message d'échec AVANT le test et ne l'écrase que sur le chemin de la
                // réussite, avec un seul affichage à la fin. Le bloc qui échoue ne désigne alors aucun message,
                // et chercher quel bloc référence quelle chaîne manque complètement cette porte.
                auto own = [&](const BasicBlock& b) {
                    int v = 0;
                    for (const Instruction& i : b.instructions) {
                        if (winSites.contains(i.address)) v = 1;
                        else if (loseSites.contains(i.address)) v = 2;
                    }
                    return v;
                };
                // Verdict en vigueur à l'entrée de chaque bloc, depuis l'entrée de la fonction (masque : 1
                // réussite, 2 échec, 3 les deux selon le chemin).
                std::vector<int> carriedIn(blocks.size(), 0);
                for (bool again = true; again;) {
                    again = false;
                    for (size_t i = 0; i < blocks.size(); ++i) {
                        const int mine = own(blocks[i]);
                        const int leaving = mine ? mine : carriedIn[i];
                        for (const BlockEdge& e : blocks[i].successors) {
                            if (!byStart.contains(e.to)) continue;
                            const size_t j = size_t(byStart.value(e.to));
                            if ((carriedIn[j] | leaving) != carriedIn[j]) { carriedIn[j] |= leaving; again = true; }
                        }
                    }
                }
                // Verdicts possibles au moment où le message est affiché, en partant de 'from' avec 'carried'
                // déjà en main. Un bloc sans message laisse passer ce qu'il a reçu.
                auto verdicts = [&](uint64_t from, int carried) {
                    if (!byStart.contains(from)) return carried;
                    int result = 0;
                    QSet<int> seen;                                          // (bloc << 2) | masque porté
                    QList<int> todo{(byStart.value(from) << 2) | carried};
                    while (!todo.isEmpty()) {
                        const int state = todo.takeLast();
                        if (seen.contains(state)) continue;
                        seen.insert(state);
                        const BasicBlock& b = blocks[size_t(state >> 2)];
                        const int mine = own(b);
                        const int v = mine ? mine : (state & 3);
                        bool leaves = b.successors.empty();
                        for (const BlockEdge& e : b.successors) {
                            if (byStart.contains(e.to)) todo << ((byStart.value(e.to) << 2) | v);
                            else leaves = true; // sortie de la fonction : le message est affiché avec ce verdict
                        }
                        if (leaves) result |= v;
                    }
                    return result;
                };
                QStringList gates, noBranch;
                for (size_t bi = 0; bi < blocks.size(); ++bi) {
                    const BasicBlock& b = blocks[bi];
                    if (b.instructions.empty()) continue;
                    // Verdict choisi sans branchement : les deux messages sont chargés, puis un « cmov » garde
                    // l'un des deux. Il n'y a alors aucun saut à patcher, et il faut le dire.
                    {
                        bool here = false, there = false;
                        QString move;
                        for (const Instruction& i : b.instructions) {
                            if (winSites.contains(i.address)) here = true;
                            if (loseSites.contains(i.address)) there = true;
                            if (i.mnemonic.rfind("cmov", 0) == 0)
                                move = QStringLiteral("%1  %2").arg(toPatch(i.address), QString::fromStdString(i.text()));
                        }
                        if (here && there && !move.isEmpty() && noBranch.size() < 6) noBranch << move;
                    }
                    const BlockEdge* taken = nullptr;
                    const BlockEdge* through = nullptr;
                    for (const BlockEdge& e : b.successors) {
                        if (e.kind == EdgeKind::Taken) taken = &e;
                        else if (e.kind == EdgeKind::NotTaken) through = &e;
                    }
                    if (!taken || !through) continue;
                    const int mine = own(b);
                    const int carried = mine ? mine : carriedIn[bi];
                    const int vt = verdicts(taken->to, carried), vn = verdicts(through->to, carried);
                    // Côté dont le seul verdict possible est l'échec, l'autre pouvant encore réussir.
                    bool jumpFails = false;
                    if (vt == 2 && (vn & 1)) jumpFails = true;
                    else if (!(vn == 2 && (vt & 1))) continue;
                    const Instruction& jcc = b.instructions.back();
                    // Instruction qui a posé les drapeaux, dans le même bloc.
                    QString decided;
                    for (auto it = b.instructions.rbegin(); it != b.instructions.rend(); ++it) {
                        const std::string& m = it->mnemonic;
                        if (m == "cmp" || m == "test" || m == "sub" || m == "and" || m == "or" || m == "add" || m == "dec" || m == "inc" ||
                            m == "cmpsb" || m == "cmpsd" || m == "comisd" || m == "comiss" || m == "ucomisd" || m == "ucomiss") {
                            QString note;
                            if (auto rip = it->ripTarget()) {
                                if (const FoundString* s = an->stringAt(*rip)) note = QStringLiteral("  -> \"%1\"").arg(QString::fromStdString(s->text).left(40));
                                else note = QStringLiteral("  -> %1").arg(where(*rip));
                            } else if (it->imm) {
                                if (auto t = immediateAscii(*it)) note = QStringLiteral("  (ASCII \"%1\")").arg(QString::fromStdString(*t));
                            }
                            decided = QStringLiteral("%1  %2%3").arg(at(it->address), QString::fromStdString(it->text()), note);
                            // « call check » puis « test eax, eax » : c'est la valeur rendue par cette fonction qui
                            // décide, et le vrai contrôle est à l'intérieur (un test par caractère, par exemple).
                            for (auto c = it; c != b.instructions.rend(); ++c)
                                if (c->isCall && c->target) {
                                    decided += QStringLiteral("\n    the tested value is what %1 returned (called at %2): disassemble it to see every check it makes")
                                                   .arg(where(*c->target), hex(c->address));
                                    break;
                                }
                            break;
                        }
                    }
                    // Le changement d'octets qui fait toujours prendre le côté de la réussite.
                    const QString patch = jumpFails
                        ? QStringLiteral("replace the %1 bytes of the jump at %2 with NOP (90…), so it never jumps to the failure side")
                              .arg(jcc.bytes.size()).arg(toPatch(jcc.address))
                        : QStringLiteral("make the jump unconditional: at %1, replace the %2-byte %3 with a jmp to the same target")
                              .arg(toPatch(jcc.address)).arg(jcc.bytes.size()).arg(QString::fromStdString(jcc.mnemonic));
                    QString line = QStringLiteral("gate at %1: %2   jumping goes to the %3 (jump target %4, fall-through %5)")
                                       .arg(at(jcc.address), QString::fromStdString(jcc.text()),
                                            jumpFails ? QStringLiteral("FAILURE side") : QStringLiteral("side that CONTINUES toward success (later gates may still fail)"),
                                            at(taken->to), at(jcc.end()));
                    if (!decided.isEmpty()) line += QStringLiteral("\n    decided by: ") + decided;
                    const QString location = sourceOf(jcc.address);
                    if (!location.isEmpty()) line += QStringLiteral("\n    source: ") + location;
                    line += QStringLiteral("\n    to always take the success side: ") + patch;
                    gates << line;
                    if (gates.size() >= 12) break;
                }
                if (gates.isEmpty() && noBranch.isEmpty()) continue;
                ++functions;
                gatesShown += gates.size();
                out << QStringLiteral("deciding function: %1 at %2 (%3)")
                           .arg(QString::fromStdString(f.displayName()), hex(f.start),
                                gates.isEmpty() ? QStringLiteral("no jump decides the outcome")
                                                : QStringLiteral("%1 gate(s) between the two outcomes").arg(gates.size()));
                for (const QString& gate : std::as_const(gates)) out << QStringLiteral("  ") + gate;
                if (!gates.isEmpty())
                    out << QStringLiteral("  For any gate above you may instead invert the condition (je<->jne, jg<->jle, ja<->jbe…), which always "
                                          "keeps the instruction length. When replacing a jcc with a jmp, keep the same total length: a 2-byte jcc "
                                          "becomes EB xx, a 6-byte jcc becomes E9 + 4 bytes + one 90.");
                if (!noBranch.isEmpty()) {
                    out << QStringLiteral("  The outcome is chosen WITHOUT any jump: both messages are loaded, then a conditional move keeps one. "
                                          "Do not look for a jump to patch here.");
                    for (const QString& m : std::as_const(noBranch)) out << QStringLiteral("    ") + m;
                    out << QStringLiteral("    To always win: invert that move's condition (cmovne <-> cmove, cmovg <-> cmovle…), same length, "
                                          "or use the patch described below.");
                }
                out << QStringLiteral("  Every address above is written: runtime address (function+offset), exactly as the CPU view and the other tools "
                                      "show it — quote it that way so the user finds the line. A patch address has a third form, module+offset: that "
                                      "is the one to note down, as it still points at the right byte after a restart (the program is relocated at "
                                      "every launch). A patch applied in DollyDbg is kept in the session and reapplied at the next launch.");
                if (gates.size() > 1)
                    out << QStringLiteral("  Every gate above must take the success side to win: patching only one is not enough. "
                                          "The check is done in several steps (one per character or per part); disassemble %1 to see what each step compares.")
                               .arg(hex(f.start));
            }
        }
        if (!functions) {
            out << QStringLiteral("No single function holds both outcomes with a clear gate. The code that shows each message:");
            auto show = [&](const char* label, const QSet<uint64_t>& sites) {
                QList<uint64_t> sorted(sites.cbegin(), sites.cend());
                std::sort(sorted.begin(), sorted.end());
                int n = 0;
                for (uint64_t a : std::as_const(sorted)) {
                    if (n++ >= 8) break;
                    auto ins = disassembleOne(proc, a);
                    out << QStringLiteral("  %1  %2  %3  in %4").arg(QLatin1String(label), hex(a), ins ? QString::fromStdString(ins->text()) : QStringLiteral("??"), where(a));
                }
            };
            show("success:", winSites);
            show("failure:", loseSites);
            out << QStringLiteral("Call xrefs on these addresses and disassemble the function around them to find the test that decides.");
        }
        // Patch qui ne dépend pas du tout du flot : chaque instruction qui désigne le message d'échec peut
        // désigner celui de la réussite. Même longueur, seul le déplacement change, et le nombre de portes
        // n'a plus d'importance — bien plus sûr que de modifier trois sauts dont un fait 6 octets.
        if (!winStrings.isEmpty()) {
            const uint64_t winAt = winStrings.first();
            QList<uint64_t> sorted(loseSites.cbegin(), loseSites.cend());
            std::sort(sorted.begin(), sorted.end());
            QStringList lines;
            for (uint64_t a : std::as_const(sorted)) {
                auto ins = disassembleOne(proc, a);
                if (!ins || !ins->ripTarget() || !loseStrings.contains(*ins->ripTarget()) || ins->dispSize != 4) continue;
                const int64_t moved = int64_t(winAt) - int64_t(ins->end());
                if (moved < -2147483648LL || moved > 2147483647LL) continue;
                lines << QStringLiteral("  %1  %2  ->  %3 [rip + 0x%4]: the %5 displacement bytes at offset %6 of the instruction become 0x%4")
                             .arg(toPatch(a), QString::fromStdString(ins->text()),
                                  QString::fromStdString(ins->mnemonic), QString::number(uint32_t(moved), 16).toUpper())
                             .arg(ins->dispSize).arg(ins->dispOffset);
            }
            if (!lines.isEmpty()) {
                out << QStringLiteral("SIMPLER PATCH, independent of the control flow and usually the one to give the user: make every instruction that "
                                      "loads the FAILURE message load the SUCCESS message at %1 instead. Each instruction keeps its length (only its "
                                      "rip-relative displacement changes), and no gate matters any more: whatever the program decides, it shows the "
                                      "success message. Prefer this when there are several gates, or when a gate is a 6-byte jcc.")
                           .arg(hex(winAt));
                out << lines;
            }
        }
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
    if (name == QLatin1String("hash_text")) {
        if (hashNotes_.isEmpty())
            return QStringLiteral("error: first disassemble the function that computes the value (find it from the texts shown to the user and xrefs). "
                                  "Its notes say which hash variant is used and which register holds the result; then call hash_text again.");
        QString text = args.value("text").toString();
        if (args.value("trim").toBool()) text = text.trimmed();
        const QString kase = args.value("case").toString().toLower();
        if (kase.startsWith(QLatin1String("up"))) text = text.toUpper();
        else if (kase.startsWith(QLatin1String("low"))) text = text.toLower();
        const QByteArray data = text.toUtf8();
        uint32_t djb2 = 5381, djb2x = 5381, sdbm = 0, fnv1 = 0x811C9DC5u, fnv1a = 0x811C9DC5u, crc = 0xFFFFFFFFu;
        uint64_t fnv1a64 = 0xCBF29CE484222325ull;
        for (char ch : data) {
            const uint8_t c = static_cast<uint8_t>(ch);
            djb2 = djb2 * 33 + c;
            djb2x = (djb2x * 33) ^ c;
            sdbm = c + (sdbm << 6) + (sdbm << 16) - sdbm;
            fnv1 = (fnv1 * 0x01000193u) ^ c;
            fnv1a = (fnv1a ^ c) * 0x01000193u;
            fnv1a64 = (fnv1a64 ^ c) * 0x100000001B3ull;
            crc ^= c;
            for (int k = 0; k < 8; ++k) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
        crc = ~crc;
        auto hx = [](uint64_t v, int width) { return QStringLiteral("%1").arg(v, width, 16, QLatin1Char('0')).toUpper(); };
        auto line = [&](const char* label, const char* how, uint32_t v) {
            out << QStringLiteral("%1 %2 = %3   high16=%4 low16=%5")
                       .arg(QString::fromLatin1(label).leftJustified(9), QString::fromLatin1(how).leftJustified(34), hx(v, 8), hx(v >> 16, 4), hx(v & 0xFFFF, 4));
        };
        out << QStringLiteral("text hashed: \"%1\" (%2 bytes, UTF-8). These values are exact: quote them as is.").arg(text).arg(data.size());
        line("djb2", "h=5381; h=h*33+c", djb2);
        line("djb2-xor", "h=5381; h=(h*33)^c", djb2x);
        line("sdbm", "h=c+(h<<6)+(h<<16)-h", sdbm);
        line("fnv1-32", "h=0x811c9dc5; h=(h*0x1000193)^c", fnv1);
        line("fnv1a-32", "h=0x811c9dc5; h=(h^c)*0x1000193", fnv1a);
        line("crc32", "standard (zlib)", crc);
        out << QStringLiteral("fnv1a-64  h=0xcbf29ce484222325; h=(h^c)*0x100000001b3 = %1").arg(hx(fnv1a64, 16));
        out << QStringLiteral("What the program uses (from disassemble):");
        for (const QString& n : std::as_const(hashNotes_)) out << QStringLiteral("  ") + n.mid(6);
        out << QStringLiteral("Build the result in the order of the printf/snprintf arguments (rcx, r8, r9, then the stack), "
                              "following each register back to the hash register and the part it keeps (shr 0x10: high16; movzx …w: low16).");
        return finish();
    }
    if (name == QLatin1String("decode_bytes")) {
        std::vector<uint8_t> bytes;
        if (!parseBytes(args.value("bytes").toString(), bytes, error)) return error;
        if (bytes.empty()) return QStringLiteral("error: no bytes given");
        if (bytes.size() > 4096) bytes.resize(4096);
        const QString op = args.value("operation").toString(QStringLiteral("xor")).toLower();
        if (op != QLatin1String("xor") && op != QLatin1String("add") && op != QLatin1String("sub"))
            return QStringLiteral("error: operation must be xor, add or sub");
        bool ok = true;
        int key = static_cast<int>(args.value("key").toString(QStringLiteral("0")).toUInt(&ok, 16));
        if (!ok) return QStringLiteral("error: key must be hexadecimal");
        const int step = args.value("key_step").toInt(0);
        QString text, outHex;
        for (size_t i = 0; i < bytes.size(); ++i) {
            const uint8_t k = static_cast<uint8_t>(key + static_cast<int>(i) * step);
            const uint8_t r = op == QLatin1String("xor") ? bytes[i] ^ k : op == QLatin1String("add") ? bytes[i] + k : bytes[i] - k;
            text += r >= 0x20 && r < 0x7F ? QChar(r) : QChar(U'·');
            outHex += QStringLiteral("%1 ").arg(r, 2, 16, QLatin1Char('0')).toUpper();
        }
        out << QStringLiteral("input : %1 byte(s)").arg(bytes.size());
        out << QStringLiteral("result: \"%1\"").arg(text);
        out << QStringLiteral("hex   : %1").arg(outHex.trimmed());
        return finish();
    }
    if (name.startsWith(QLatin1String("trace_"))) {
        if (!ws_.attached()) return QStringLiteral("error: the debugger is not attached, there is no trace");
        const std::vector<TraceEntry> log = ws_.debugger()->traceLog();
        if (log.empty()) return QStringLiteral("error: no trace has been recorded. The user records one with Debug > Trace (the assistant cannot run the program).");
        const bool is64 = proc.is64Bit();
        struct Reg {
            const char* name;
            uint64_t CpuRegisters::*field;
        };
        static const Reg regs[] = {{"rax", &CpuRegisters::rax}, {"rbx", &CpuRegisters::rbx}, {"rcx", &CpuRegisters::rcx}, {"rdx", &CpuRegisters::rdx},
                                   {"rsi", &CpuRegisters::rsi}, {"rdi", &CpuRegisters::rdi}, {"rbp", &CpuRegisters::rbp}, {"rsp", &CpuRegisters::rsp},
                                   {"r8", &CpuRegisters::r8},   {"r9", &CpuRegisters::r9},   {"r10", &CpuRegisters::r10}, {"r11", &CpuRegisters::r11},
                                   {"r12", &CpuRegisters::r12}, {"r13", &CpuRegisters::r13}, {"r14", &CpuRegisters::r14}, {"r15", &CpuRegisters::r15}};
        auto textOf = [&](const TraceEntry& e) {
            auto ins = e.length ? disassemble(e.bytes.data(), e.length, e.address, is64, 1) : std::vector<Instruction>();
            return ins.empty() ? QStringLiteral("??") : QString::fromStdString(ins.front().text());
        };
        // « #indice adresse instruction ; registres modifiés ; [mémoire] avant -> après »
        auto lineOf = [&](size_t i) {
            const TraceEntry& e = log[i];
            QString line = QStringLiteral("#%1 %2  %3").arg(i + 1).arg(hex(e.address), textOf(e));
            QStringList effects;
            if (i + 1 < log.size())
                for (const Reg& r : regs)
                    if (e.regs.*r.field != log[i + 1].regs.*r.field) effects << QStringLiteral("%1=%2").arg(QLatin1String(r.name), hex(log[i + 1].regs.*r.field));
            auto access = [&](uint64_t address, bool write, uint64_t before, uint64_t after) {
                QString mem = QStringLiteral("[%1] %2").arg(hex(address), hex(before));
                if (write) mem += QStringLiteral(" -> ") + (e.memDone ? hex(after) : QStringLiteral("?"));
                effects << mem;
            };
            if (const std::string wide = cm::wideHex(e, false); !wide.empty()) {
                QString mem = QStringLiteral("[%1] bytes %2").arg(hex(e.memAddress), QString::fromStdString(wide));
                if (e.memWrite) mem += QStringLiteral(" -> ") + (e.memDone ? QString::fromStdString(cm::wideHex(e, true)) : QStringLiteral("?"));
                effects << mem;
            } else if (e.memSize) {
                access(e.memAddress, e.memWrite, e.memBefore, e.memAfter);
            }
            if (e.mem2Size) access(e.mem2Address, e.mem2Write, e.mem2Before, e.mem2After);
            return effects.isEmpty() ? line : line + QStringLiteral("    ; ") + effects.join(QStringLiteral(" ; "));
        };
        if (name == QLatin1String("trace_summary")) {
            std::map<uint64_t, std::pair<int, size_t>> byAddress; // adresse -> (passages, première ligne)
            std::map<QString, int> byFunction;
            // Écritures hors de la pile (variables globales, tas) : nombre, première et dernière valeur écrite.
            struct Written {
                int count = 0;
                uint8_t size = 0;
                uint64_t first = 0, last = 0;
                size_t line = 0;
            };
            std::map<uint64_t, Written> written;
            int reads = 0, writes = 0, stackWrites = 0;
            // Lectures du code exécutable : programme qui vérifie son code (recherche d'int3, somme de contrôle).
            std::vector<std::pair<uint64_t, uint64_t>> code;
            for (const auto& r : regions.empty() ? (regions = proc.regions()) : regions)
                if (r.executable) code.emplace_back(r.base, r.end());
            int codeReads = 0;
            size_t firstCodeRead = 0;
            uint64_t codeLo = ~0ull, codeHi = 0;
            for (size_t i = 0; i < log.size(); ++i) {
                const TraceEntry& e = log[i];
                auto [it, fresh] = byAddress.try_emplace(e.address, 0, i);
                ++it->second.first;
                auto access = [&](uint64_t address, uint8_t size, bool write, uint64_t after) {
                    if (!write) {
                        ++reads;
                        for (const auto& [lo, hi] : code)
                            if (address >= lo && address < hi) {
                                if (!codeReads++) firstCodeRead = i;
                                codeLo = std::min(codeLo, address);
                                codeHi = std::max(codeHi, address + size);
                            }
                        return;
                    }
                    ++writes;
                    // Pile : à moins d'un Mo du pointeur de pile.
                    if (address + 0x100000 >= e.regs.rsp && address < e.regs.rsp + 0x100000) {
                        ++stackWrites;
                        return;
                    }
                    Written& w = written[address];
                    if (!w.count++) w.first = after, w.line = i;
                    w.last = after;
                    w.size = size;
                };
                if (e.memSize) access(e.memAddress, e.memSize, e.memWrite, e.memAfter);
                if (e.mem2Size) access(e.mem2Address, e.mem2Size, e.mem2Write, e.mem2After);
            }
            for (auto& [address, n] : byAddress) {
                QString fn = where(address);
                if (const int plus = fn.lastIndexOf(QLatin1Char('+')); plus > 0) fn.truncate(plus);
                byFunction[fn] += n.first;
            }
            out << QStringLiteral("%1 instructions recorded, %2 distinct addresses, %3 memory reads, %4 memory writes").arg(log.size()).arg(byAddress.size()).arg(reads).arg(writes);
            out << QStringLiteral("starts at %1 (%2), ends at %3 (%4)").arg(hex(log.front().address), where(log.front().address), hex(log.back().address), where(log.back().address));
            auto top = [&](auto& counts, int limit, auto&& print) {
                std::vector<std::pair<int, decltype(counts.begin())>> order;
                for (auto it = counts.begin(); it != counts.end(); ++it) order.emplace_back(-print(it, true), it);
                std::stable_sort(order.begin(), order.end(), [](auto& x, auto& y) { return x.first < y.first; });
                for (int k = 0; k < limit && k < int(order.size()); ++k) print(order[size_t(k)].second, false);
            };
            out << QStringLiteral("instructions per function:");
            top(byFunction, 12, [&](auto it, bool count) {
                if (!count) out << QStringLiteral("  %1  %2").arg(it->second, 7).arg(it->first);
                return it->second;
            });
            out << QStringLiteral("addresses executed most often (count, address, instruction, first line):");
            top(byAddress, 15, [&](auto it, bool count) {
                if (!count) out << QStringLiteral("  %1  %2  %3  (%4, first at #%5)").arg(it->second.first, 7).arg(hex(it->first), textOf(log[it->second.second]), where(it->first)).arg(it->second.second + 1);
                return it->second.first;
            });
            if (codeReads)
                out << QStringLiteral("the program reads its own executable code %1 times (%2..%3, first at #%4): it may check its code for "
                                      "breakpoints (0xCC) or compute a checksum; software breakpoints there would be seen")
                           .arg(codeReads)
                           .arg(hex(codeLo), hex(codeHi))
                           .arg(firstCodeRead + 1);
            out << QStringLiteral("memory written outside the stack (%1 writes went to the stack): writes, address, size, first value written -> last value written, first line").arg(stackWrites);
            if (written.empty()) out << QStringLiteral("  none");
            top(written, 20, [&](auto it, bool count) {
                const Written& w = it->second;
                // Tas : pas de nom, l'adresse seule.
                const QString name = where(it->first);
                if (!count)
                    out << QStringLiteral("  %1  %2  %3 bytes  %4 -> %5  (first at #%6)%7")
                               .arg(w.count, 7)
                               .arg(hex(it->first))
                               .arg(w.size)
                               .arg(hex(w.first), hex(w.last))
                               .arg(w.line + 1)
                               .arg(name.compare(hex(it->first), Qt::CaseInsensitive) ? QStringLiteral("  ") + name : QString());
                return w.count;
            });

            return finish();
        }
        if (name == QLatin1String("trace_read")) {
            const size_t first = static_cast<size_t>(std::max(args.value("first").toInt(1), 1)) - 1;
            const int count = std::clamp(args.value("count").toInt(80), 1, 150);
            std::optional<uint64_t> onlyAddress, onlyMemory;
            if (args.contains("address") && !args.value("address").toString().isEmpty() && !(onlyAddress = address("address"))) return error;
            if (args.contains("memory") && !args.value("memory").toString().isEmpty() && !(onlyMemory = address("memory"))) return error;
            int kept = 0;
            size_t i = first;
            for (; i < log.size() && kept < count; ++i) {
                const TraceEntry& e = log[i];
                if (onlyAddress && e.address != *onlyAddress) continue;
                if (onlyMemory && !(e.memSize && *onlyMemory >= e.memAddress && *onlyMemory < e.memAddress + e.memSize) &&
                    !(e.mem2Size && *onlyMemory >= e.mem2Address && *onlyMemory < e.mem2Address + e.mem2Size))
                    continue;
                out << lineOf(i);
                ++kept;
            }
            if (!kept) return QStringLiteral("no matching line from #%1 (the trace has %2 lines)").arg(first + 1).arg(log.size());
            if (i < log.size()) out << QStringLiteral("… continue with first=%1 (the trace has %2 lines)").arg(i + 1).arg(log.size());
            return finish();
        }
        if (name == QLatin1String("trace_slice")) {
            const int index = args.value("index").toInt(0);
            if (index < 1 || index > int(log.size())) return QStringLiteral("error: 'index' must be between 1 and %1").arg(log.size());
            const bool backward = !args.value("direction").toString().startsWith(QLatin1String("for"), Qt::CaseInsensitive);
            // Booléen, ou « true » / 1 écrit par un petit modèle.
            const QJsonValue c = args.value("control");
            const bool control = (c.toBool() || c.toInt() == 1 || c.toString().compare(QLatin1String("true"), Qt::CaseInsensitive) == 0);
            const auto slice = traceSlice(log, static_cast<size_t>(index - 1), is64, backward, 0, 0, !backward, control, &proc);
            out << QStringLiteral("%1 line(s) %2 #%3:").arg(slice.size()).arg(backward ? "that produced what is read by" : "that depend on what is written by").arg(index);
            // Les plus proches de la ligne demandée d'abord gardées : la fin d'une remontée, le début d'une descente.
            const size_t limit = 120, from = backward && slice.size() > limit ? slice.size() - limit : 0;
            if (from) out << QStringLiteral("… (%1 earlier lines not shown)").arg(from);
            for (size_t k = from; k < slice.size() && k < from + limit; ++k) out << lineOf(slice[k]);
            if (!backward && slice.size() > limit) out << QStringLiteral("… (%1 later lines not shown)").arg(slice.size() - limit);
            return finish();
        }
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
            // Sans message : la raison de l'arrêt (un point d'arrêt, un pas ou la fin d'une trace n'est pas une pause).
            QString why;
            switch (stop->reason) {
            case StopReason::Breakpoint: why = QStringLiteral("at a breakpoint (no crash)"); break;
            case StopReason::Step: why = QStringLiteral("after a single step (no crash)"); break;
            case StopReason::Trace: why = QStringLiteral("at the end of a recorded trace (no crash)"); break;
            case StopReason::Syscall: why = QStringLiteral("at a watched system call (no crash)"); break;
            default: why = QStringLiteral("paused by the user while it was running (no crash)"); break;
            }
            out << QStringLiteral("stopped: %1").arg(stop->message.empty() ? why : QString::fromStdString(stop->message));
            // Adresse fautive 0 : inconnue, ou un vrai NULL. Pour SIGSEGV, l'opérande mémoire de l'instruction
            // fautive le dit (strlen(NULL) : [rdi] avec rdi = 0).
            uint64_t fault = stop->faultAddress;
            bool faultKnown = fault != 0;
            if (!faultKnown && stop->reason == StopReason::Signal && stop->signal == 11)
                if (auto regs = dbg->registers(tid))
                    if (auto ins = disassembleOne(proc, regs->rip); ins && ins->mem.present)
                        if (auto ea = effectiveAddress(*ins, *regs, proc.is64Bit()); ea && *ea < 0x10000) {
                            fault = *ea;
                            faultKnown = true;
                        }
            if (stop->reason == StopReason::Signal)
                if (const QString heap = heapCheck(proc); !heap.isEmpty()) out << heap;
            if (faultKnown && fault >= 0x10000 && stop->reason == StopReason::Signal) {
                uint8_t access = 0;
                if (auto regs = dbg->registers(tid))
                    if (auto ins = disassembleOne(proc, regs->rip); ins && ins->mem.present) access = ins->mem.size;
                if (const QString past = pastEndNote(proc, fault, access); !past.isEmpty()) out << past;
            }
            if (faultKnown) {
                out << QStringLiteral("fault address: %1").arg(hex(fault));
                // Une adresse fautive proche de 0 : un pointeur nul, plus un décalage (champ, index, p + 1).
                if (fault < 0x10000) {
                    out << QStringLiteral("note: this address is near 0, so a NULL pointer was used (NULL + %1). Find where that pointer comes from: "
                                          "often the result (rax) of a call that returned NULL on failure (strchr, strstr, malloc, getenv, fopen, a lookup function). "
                                          "Then find which input makes that call fail (the texts below are the data being processed).")
                               .arg(hex(fault));
                    // Dernier appel de la fonction avant l'instruction fautive : le pointeur nul en vient souvent.
                    if (auto regs = dbg->registers(tid)) {
                        const auto an = analysisAt(regs->rip);
                        if (auto* f = an ? an->functionAt(regs->rip) : nullptr; f && regs->rip > f->start && regs->rip - f->start < 0x4000) {
                            std::optional<uint64_t> lastCall, lastTarget;
                            for (uint64_t at = f->start; at < regs->rip;) {
                                auto ins = disassembleOne(proc, at);
                                if (!ins || ins->bytes.empty()) break;
                                if (ins->isCall) {
                                    lastCall = at;
                                    lastTarget = ins->target;
                                }
                                at += ins->bytes.size();
                            }
                            if (lastCall)
                                out << QStringLiteral("note: the last call before the faulting instruction in this function is at %1: call %2. "
                                                      "If the faulting pointer comes from its result, that call returned NULL: say why, for the data being processed.")
                                           .arg(hex(*lastCall), lastTarget ? where(*lastTarget) : QStringLiteral("(indirect)"));
                            // Résultat de cet appel rangé dans la pile juste après (mov [rbp-10], rax, code non optimisé) :
                            // sa valeur actuelle dit si l'appel a renvoyé NULL, sans laisser le modèle le deviner.
                            if (lastCall) {
                                uint64_t at = *lastCall;
                                if (auto call = disassembleOne(proc, at)) at = call->end();
                                for (int n = 0; n < 4 && at < regs->rip; ++n) {
                                    auto ins = disassembleOne(proc, at);
                                    if (!ins || ins->bytes.empty()) break;
                                    if (ins->mnemonic == "mov" && ins->mem.write && ins->mem.size == 8 &&
                                        QString::fromStdString(ins->operands).endsWith(QLatin1String(", rax"))) {
                                        uint64_t value = 0;
                                        if (auto slot = effectiveAddress(*ins, *regs, proc.is64Bit()); slot && proc.read(*slot, &value, 8)) {
                                            const QString operand = QString::fromStdString(ins->operands).section(QLatin1Char(','), 0, 0);
                                            out << (value == 0 ? QStringLiteral("note: the result (rax) of that call was stored at %1 by %2 (%3), and that slot holds 0 now: "
                                                                                "the call returned NULL. Say for which input (the data being processed) and why.")
                                                               : QStringLiteral("note: the result (rax) of that call was stored at %1 by %2 (%3); that slot holds %4 now."))
                                                       .arg(operand, hex(ins->address), hex(*slot), hex(value));
                                        }
                                        break;
                                    }
                                    if (ins->isCall || ins->isJump || ins->isRet) break;
                                    at = ins->end();
                                }
                            }
                        }
                    }
                }
            }
        } else
            out << QStringLiteral("stopped");
        out << QStringLiteral("threads: %1, current: %2").arg(dbg->threads().size()).arg(tid);
        if (auto regs = dbg->registers(tid)) {
            out << QString::fromStdString(regs->toString(proc.is64Bit()));
            if (auto ins = disassembleOne(proc, regs->rip)) out << QStringLiteral("next instruction: %1  %2  (%3)").arg(hex(regs->rip), QString::fromStdString(ins->text()), where(regs->rip));
            // Les données en cours de traitement : chaînes pointées par les registres et par les variables
            // locales de la fonction arrêtée (sans symboles, c'est souvent le seul moyen de les voir).
            {
                auto textAt = [&](uint64_t a) -> QString {
                    if (a < 0x10000) return {};
                    char buf[81] = {};
                    const size_t got = proc.read(a, buf, 80);
                    QString t;
                    for (size_t i = 0; i < got && buf[i]; ++i) {
                        const auto c = static_cast<unsigned char>(buf[i]);
                        if (c < 0x20 || c > 0x7e) return {};
                        t += QChar(c);
                    }
                    return t.size() >= 3 ? t : QString();
                };
                QStringList found;
                const std::pair<const char*, uint64_t> named[] = {{"rax", regs->rax}, {"rbx", regs->rbx}, {"rcx", regs->rcx}, {"rdx", regs->rdx},
                                                                  {"rsi", regs->rsi}, {"rdi", regs->rdi}, {"r8", regs->r8},   {"r9", regs->r9},
                                                                  {"r12", regs->r12}, {"r13", regs->r13}, {"r14", regs->r14}, {"r15", regs->r15}};
                for (const auto& [n, v] : named)
                    if (const QString t = textAt(v); !t.isEmpty()) found << QStringLiteral("  %1 -> \"%2\"").arg(QLatin1String(n), t);
                if (proc.is64Bit() && regs->rbp > regs->rsp && regs->rbp - regs->rsp <= 0x400)
                    for (uint64_t off = 8; off <= 0x80; off += 8) {
                        uint64_t v = 0;
                        if (proc.read(regs->rbp - off, &v, 8) != 8) break;
                        if (const QString t = textAt(v); !t.isEmpty()) found << QStringLiteral("  [rbp - %1] -> \"%2\"").arg(hex(off), t);
                    }
                if (!found.isEmpty()) {
                    out << QStringLiteral("texts pointed to by registers and local variables of the stopped function (the data being processed; these pointers are valid, not NULL):");
                    out << found;
                }
            }
            out << QStringLiteral("call stack (innermost first):");
            int depth = 0;
            const auto frames = callStack(proc, symbols, *regs, 24);
            for (const CallFrame& f : frames) {
                // Cadre appelant : l'adresse de retour suit l'appel ; la ligne est celle de l'appel.
                QString text;
                const QString location = sourceOf(depth ? f.address - 1 : f.address, &text);
                out << QStringLiteral("  #%1 %2  %3%4").arg(depth).arg(hex(f.address), where(f.address), location.isEmpty() ? QString() : QStringLiteral("    %1:  %2").arg(location, text));
                ++depth;
            }
            out << frameVariablesText(proc, sources, frames, *regs);
            out << QStringLiteral("The cause is often not in frame #0: read the callers (the frames of the program itself) to see which value they passed.");
        }
        return finish();
    }
    return QStringLiteral("error: unknown tool '%1'").arg(name);
}
