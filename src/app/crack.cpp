#include "crack.h"

#include "analysis.hpp"
#include "emulation.h"
#include "i18n.hpp"
#include "process.hpp"
#include "workspace.h"

#include <QElapsedTimer>
#include <QFileInfo>
#include <QProcess>

using namespace cm;

namespace {

QString said(const char* french) { return QString::fromUtf8(T(french)); }

// 1 : réussite, -1 : échec, 0 : autre chose. Les mots d'échec d'abord : « incorrect » contient « correct ».
int verdict(const QString& text)
{
    static const char* const kLosses[] = {"wrong",   "incorrect", "invalid", "fail",  "échec",  "echec",         "raté",     "denied",
                                          "refus",   "nope",      "bad ",    "try again", "essaie encore", "réessa", "mauvais", "faux",
                                          "sorry",   "désolé",    "no luck", "not correct", "perdu",  "access denied"};
    static const char* const kWins[] = {"bravo",   "congrat", "félicit",  "felicit",  "correct",   "success", "succès",      "réussi",
                                        "reussi",  "well done", "good job", "great job", "nice job", "granted", "autorisé",    "you win",
                                        "you won", "gagné",   "validé",   "validated", "valid password", "valid key", "flag{",     "ctf{",
                                        "unlocked", "déverrouill", "cracked", "accepté",  "accepted",  "good password", "bon mot de passe",
                                        "bonne clé", "good key"};
    const QString t = text.toLower();
    for (const char* w : kLosses)
        if (t.contains(QString::fromUtf8(w))) return -1;
    for (const char* w : kWins)
        if (t.contains(QString::fromUtf8(w))) return 1;
    return 0;
}

// Partie du message que le programme affiche telle quelle : avant le premier format (« Bravo %s ! » → « Bravo »).
QString core(const QString& text) { return text.section(QLatin1Char('%'), 0, 0).trimmed(); }

QString quoted(const QStringList& texts)
{
    QStringList shown;
    for (const QString& t : texts.mid(0, 3)) shown << QStringLiteral("« %1 »").arg(t.trimmed());
    return shown.join(QStringLiteral(", "));
}

QString origin(const QString& from)
{
    if (from == QLatin1String("stdin")) return said("saisie au clavier");
    if (from == QLatin1String("argv")) return said("premier argument du programme");
    if (from.startsWith(QLatin1String("window"))) return said("champ de la fenêtre");
    return said("argument de la fonction");
}

// Le vrai programme, hors du débogueur, avec la réponse : il doit afficher la réussite, et pas l'échec.
bool verify(const QString& exe, const QByteArray& input, const QString& how, const CrackMessages& m, QString& out)
{
    QProcess p;
    p.setProgram(exe);
    if (how == QLatin1String("argv")) p.setArguments({QString::fromLocal8Bit(input)});
    p.setProcessChannelMode(QProcess::MergedChannels);
    p.setWorkingDirectory(QFileInfo(exe).absolutePath());
    p.start();
    if (!p.waitForStarted(5000)) return false;
    if (how == QLatin1String("stdin")) p.write(input + '\n');
    p.closeWriteChannel();
    if (!p.waitForFinished(5000)) {
        p.kill();
        p.waitForFinished(1000);
    }
    out = QString::fromUtf8(p.readAll());
    auto shows = [&](const QStringList& texts) {
        return std::any_of(texts.begin(), texts.end(), [&](const QString& t) { return core(t).size() >= 2 && out.contains(core(t)); });
    };
    return shows(m.winTexts) && !shows(m.lossTexts);
}

} // namespace

CrackMessages crackMessages(const ModuleAnalysis& an)
{
    CrackMessages m;
    for (const FoundString& s : an.strings) {
        if (s.text.size() > 200 || an.refsTo(s.address).empty()) continue;
        const QString text = QString::fromStdString(s.text);
        const int v = verdict(text);
        if (!v) continue;
        (v > 0 ? m.wins : m.losses).append({s.address, std::max<uint64_t>(s.length, 1)});
        (v > 0 ? m.winTexts : m.lossTexts).append(text);
    }
    return m;
}

CrackResult crackProgram(Workspace& ws, const CrackOptions& o, const std::atomic<bool>* cancel, const CrackStep& step)
{
    if (!ws.isOpen()) {
        CrackResult r;
        r.story << said("Aucun programme ouvert.");
        if (step) step(r.story.back());
        return r;
    }
    const auto module = ws.process().mainModule();
    CrackOptions withThread = o;
    withThread.thread = ws.threadBase();
    return crackProgram(ws.process(), ws.symbols(), module ? ws.analysis(module->base) : nullptr, withThread, cancel, step);
}

CrackResult crackProgram(const Process& process, SymbolTable* symbols, std::shared_ptr<const ModuleAnalysis> an, const CrackOptions& o,
                         const std::atomic<bool>* cancel, const CrackStep& step)
{
    CrackResult r;
    auto say = [&](const QString& s) {
        r.story << s;
        if (step) step(s);
    };
    if (!Emulation::solverBuilt()) return say(said("Ce DollyDbg a été compilé sans le solveur (Z3).")), r;
    const auto module = process.mainModule();
    if (!module || !an) return say(said("Le programme n'est pas encore analysé (Analyse › Analyser le module du CPU).")), r;

    // 1. Ce qu'il faut atteindre : le message de réussite.
    const CrackMessages m = crackMessages(*an);
    if (m.wins.isEmpty())
        return say(said("Aucun message de réussite reconnu (« Bravo », « Correct »…) : je ne sais pas ce qu'il faut atteindre.")), r;
    say(said("Message de réussite : %1.").arg(quoted(m.winTexts)));
    if (!m.losses.isEmpty()) say(said("Message d'échec : %1.").arg(quoted(m.lossTexts)));

    // 2. Où chercher : les fonctions qui l'affichent.
    QList<uint64_t> functions;
    for (const auto& [at, size] : m.wins)
        for (const CodeRef& ref : an->refsTo(at))
            if (const AnalyzedFunction* f = an->functionAt(ref.from); f && !functions.contains(f->start)) functions.append(f->start);
    if (functions.isEmpty()) return say(said("Aucune fonction connue n'affiche ce message.")), r;

    // 3. Le solveur, avec chaque origine possible de l'entrée ; 4. vérification dans le vrai programme.
    // Programme à fenêtre (champ de saisie Qt) : le texte du champ d'abord.
    const bool window = std::any_of(an->functions.begin(), an->functions.end(), [](const AnalyzedFunction& f) {
        return f.name.find("QLineEdit::text") != std::string::npos || f.shortName.find("QLineEdit::text") != std::string::npos;
    });
    QStringList froms{QStringLiteral("stdin"), QStringLiteral("argv"), QStringLiteral("argument")};
    if (window) froms = QStringList{QStringLiteral("window"), QStringLiteral("window-object")} + froms;
    const QString exe = QString::fromStdString(module->path);
    QElapsedTimer clock;
    clock.start();
    for (const uint64_t f : functions) {
        const AnalyzedFunction* known = an->functionAt(f);
        const QString name = known ? QString::fromStdString(known->displayName()) : QStringLiteral("0x%1").arg(f, 0, 16);
        for (const QString& from : froms) {
            if (cancel && *cancel) return say(said("Arrêté.")), r;
            const qint64 left = o.ms - clock.elapsed();
            if (left < 1000) return say(said("Temps écoulé : aucune réponse vérifiée.")), r;
            SolveOptions s;
            s.from = from;
            s.wins = m.wins;
            s.losses = m.losses;
            s.size = o.size;
            s.thread = o.thread;
            s.runs = 5000;
            s.ms = int(std::min<qint64>(left, std::max(o.ms / 3, 5000)));
            const SolveResult got = Emulation(process, symbols, f).solve(f, s, cancel);
            if (got.status == QLatin1String("error")) {
                say(said("%1, %2 : le solveur s'est arrêté (%3).").arg(name, origin(from), got.error));
                continue;
            }
            if (!got.solved()) {
                say(said("%1, %2 : rien trouvé (%3 essais).").arg(name, origin(from), QString::number(got.runs)));
                continue;
            }
            const QString answer = QString::fromLocal8Bit(got.input);
            say(said("%1, %2 : le solveur propose « %3 » (%4 essais).").arg(name, origin(from), answer, QString::number(got.runs)));
            if (from.startsWith(QLatin1String("window"))) {
                // Une fenêtre ne se pilote pas au clavier : l'essai réussi du solveur est une exécution concrète de son code,
                // avec cette réponse, qui a affiché la réussite.
                r.found = true;
                r.input = got.input;
                r.from = QStringLiteral("window");
                r.function = f;
                say(said("Vérifié en simulation : avec « %1 », le code du programme affiche la réussite. La vraie fenêtre n'a pas été pilotée : "
                         "tapez la réponse dans son champ pour la confirmer.").arg(answer));
                return r;
            }
            const QStringList ways = from == QLatin1String("argument") ? QStringList{QStringLiteral("stdin"), QStringLiteral("argv")} : QStringList{from};
            // La réponse la plus simple qui marche d'abord : scanf("%s") s'arrête au premier blanc, et ignore ceux du bord.
            QList<QByteArray> tries;
            const QByteArray trimmed = got.input.trimmed();
            const qsizetype blank = std::find_if(trimmed.begin(), trimmed.end(), [](char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }) - trimmed.begin();
            for (const QByteArray& t : {trimmed.left(blank), trimmed, got.input})
                if (!t.isEmpty() && !tries.contains(t)) tries.append(t);
            for (const QString& how : ways) {
                for (const QByteArray& input : tries) {
                    QString out;
                    if (input.isEmpty() || !verify(exe, input, how, m, out)) continue;
                    // Le solveur remplit toute la zone : le reste n'est souvent pas lu (après un nombre, un mot…). Le plus
                    // court début que le vrai programme accepte encore est la réponse à donner.
                    QByteArray best = input;
                    for (qsizetype k = 1; k < input.size(); ++k) {
                        QString shorter;
                        if (verify(exe, input.left(k), how, m, shorter)) {
                            best = input.left(k);
                            out = shorter;
                            break;
                        }
                    }
                    r.found = true;
                    r.input = best;
                    r.from = how;
                    r.function = f;
                    r.output = out;
                    say(said("Vérifié : lancé avec « %1 » (%2), le programme affiche la réussite.").arg(QString::fromLocal8Bit(best), origin(how)));
                    return r;
                }
            }
            say(said("Le vrai programme n'affiche pas la réussite avec « %1 » : réponse écartée.").arg(answer));
        }
    }
    say(said("Aucune réponse vérifiée."));
    return r;
}
