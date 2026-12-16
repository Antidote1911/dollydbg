#include "workfolder.h"

#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QStringList>

#include <algorithm>
#include <functional>
#include <vector>

namespace {
const qint64 kMaxFile = 2 * 1024 * 1024; // fichier lu, cherché ou modifié
const int kMaxOutput = 12000;            // caractères rendus au modèle par appel
const int kMaxEntries = 400;
const int kMaxMatches = 100;

QString text(const QJsonObject& args, const char* key) { return args.value(QLatin1String(key)).toVariant().toString(); }

// Nom d'un fichier ou dossier qui contient d'ordinaire des secrets.
bool secretName(const QString& name)
{
    static const QRegularExpression env(QStringLiteral("^\\.env(\\..+)?$"), QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression sample(QStringLiteral("\\.(example|sample|template|dist)$"), QRegularExpression::CaseInsensitiveOption);
    if (env.match(name).hasMatch()) return !sample.match(name).hasMatch();
    static const QRegularExpression secret(
        QStringLiteral("^(\\.ssh|\\.gnupg|\\.aws|\\.kube|\\.password-store|\\.netrc|_netrc|\\.pgpass|\\.npmrc|\\.pypirc|\\.git-credentials|"
                       "\\.htpasswd|credentials(\\.json)?|id_(rsa|dsa|ecdsa|ed25519)(_sk)?|DollyDbg-keys\\.ini|"
                       ".+\\.(pem|key|p12|pfx|kdbx|jks|keystore|ppk))$"),
        QRegularExpression::CaseInsensitiveOption);
    return secret.match(name).hasMatch();
}

bool isGit(const QString& name) { return name.compare(QLatin1String(".git"), Qt::CaseInsensitive) == 0; }

// Dossiers volumineux et sans intérêt : montrés, pas parcourus.
bool skippedFolder(const QString& name)
{
    static const QStringList names{"node_modules", "__pycache__", ".venv", "venv", ".cache", ".tox", ".mypy_cache"};
    return isGit(name) || names.contains(name);
}

bool within(const QString& path, const QString& root)
{
    return path == root || path.startsWith(root.endsWith(QLatin1Char('/')) ? root : root + QLatin1Char('/'));
}

bool binary(const QByteArray& data) { return data.left(8192).contains('\0'); }

// Contenu d'un fichier ordinaire de taille raisonnable.
bool load(const QString& path, QByteArray& data, QString& error)
{
    const QFileInfo info(path);
    if (!info.exists()) error = QStringLiteral("error: no such file");
    else if (info.isDir()) error = QStringLiteral("error: this is a folder, use list_files");
    else if (!info.isFile()) error = QStringLiteral("error: not a regular file");
    else if (info.size() > kMaxFile) error = QStringLiteral("error: file too large (%1 bytes, limit %2)").arg(info.size()).arg(kMaxFile);
    if (!error.isEmpty()) return false;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        error = QStringLiteral("error: cannot read: ") + file.errorString();
        return false;
    }
    data = file.read(kMaxFile + 1);
    return true;
}

// Écriture d'un bloc (fichier temporaire puis renommage) : un échec laisse l'ancien contenu intact.
bool store(const QString& path, const QByteArray& data, QString& error)
{
    QSaveFile file(path);
    if (file.open(QIODevice::WriteOnly) && file.write(data) == data.size() && file.commit()) return true;
    error = file.errorString();
    return false;
}

QRegularExpression globOf(const QString& pattern)
{
    return QRegularExpression(QRegularExpression::wildcardToRegularExpression(pattern, QRegularExpression::NonPathWildcardConversion),
                              QRegularExpression::CaseInsensitiveOption);
}
} // namespace

bool WorkFolder::isRead(const QString& name)
{
    return name == QLatin1String("list_files") || name == QLatin1String("read_file") || name == QLatin1String("search_files");
}

bool WorkFolder::isWrite(const QString& name) { return name == QLatin1String("write_file") || name == QLatin1String("edit_file"); }

QString WorkFolder::check(const QString& path, QString& error)
{
    QString wanted = path.trimmed();
    if (wanted == QLatin1String("~") || wanted.startsWith(QLatin1String("~/"))) wanted = QDir::homePath() + wanted.mid(1);
    if (wanted.isEmpty() || !QDir::isAbsolutePath(wanted)) {
        error = QStringLiteral("error: give the full path of the folder");
        return {};
    }
    const QFileInfo info(wanted);
    if (!info.isDir()) {
        error = info.exists() ? QStringLiteral("error: this is not a folder") : QStringLiteral("error: no such folder");
        return {};
    }
    const QString real = info.canonicalFilePath();
    if (real.isEmpty() || !QFileInfo(real).isReadable()) {
        error = QStringLiteral("error: this folder cannot be read");
        return {};
    }
    // Trop large : tout le disque, ou tout le dossier personnel (réglages, clés, navigateurs).
    if (QDir(real).isRoot() || within(QFileInfo(QDir::homePath()).canonicalFilePath(), real)) {
        error = QStringLiteral("error: this folder is too broad; the user must choose a project folder inside it");
        return {};
    }
    for (const char* system : {"/proc", "/sys", "/dev"})
        if (within(real, QLatin1String(system))) {
            error = QStringLiteral("error: system folders cannot be opened");
            return {};
        }
    for (const QString& part : real.split(QLatin1Char('/'), Qt::SkipEmptyParts))
        if (secretName(part) || isGit(part)) {
            error = QStringLiteral("error: this folder holds secrets or repository data and cannot be opened");
            return {};
        }
    return real;
}

QString WorkFolder::open(const QString& path)
{
    QString error;
    const QString real = check(path, error);
    if (real.isEmpty()) return error;
    if (real != root_) undo_.clear();
    root_ = real;
    return {};
}

void WorkFolder::close()
{
    root_.clear();
    undo_.clear();
}

QString WorkFolder::relative(const QString& absolute) const { return QDir(root_).relativeFilePath(absolute); }

// Chemin réel, dans le dossier, d'un fichier existant ou à créer.
QString WorkFolder::resolve(const QString& path, QString& error) const
{
    if (!isOpen()) {
        error = QStringLiteral("error: no folder is open");
        return {};
    }
    const QString trimmed = path.trimmed();
    const QString full = QDir::cleanPath(QDir::isAbsolutePath(trimmed) ? trimmed : root_ + QLatin1Char('/') + trimmed);
    // Partie existante du chemin, liens symboliques suivis ; le reste est à créer.
    QString existing = full, rest;
    while (!QFileInfo::exists(existing)) {
        if (QFileInfo(existing).isSymLink()) {
            error = QStringLiteral("error: broken symbolic link");
            return {};
        }
        const qsizetype slash = existing.lastIndexOf(QLatin1Char('/'));
        if (slash <= 0) break;
        rest = existing.mid(slash) + rest;
        existing.truncate(slash);
    }
    const QString real = QFileInfo(existing).canonicalFilePath();
    if (real.isEmpty() || !within(real, root_)) {
        error = QStringLiteral("error: this path is outside the open folder");
        return {};
    }
    const QString result = real + rest;
    // Nom demandé et nom réel : un lien « notes.txt » vers « .env » est refusé aussi.
    for (const QString& where : {result, full}) {
        if (!within(where, root_)) continue;
        for (const QString& part : where.mid(root_.size()).split(QLatin1Char('/'), Qt::SkipEmptyParts)) {
            if (isGit(part)) error = QStringLiteral("error: the .git folder is off limits");
            else if (secretName(part)) error = QStringLiteral("error: this file usually holds secrets (keys, passwords) and is off limits");
            if (!error.isEmpty()) return {};
        }
    }
    return result;
}

QString WorkFolder::read(const QString& name, const QJsonObject& args) const
{
    if (!isOpen()) return QStringLiteral("error: no folder is open; open_folder opens the one the user named");
    if (name == QLatin1String("list_files")) return list(args);
    if (name == QLatin1String("read_file")) return readFile(args);
    if (name == QLatin1String("search_files")) return search(args);
    return QStringLiteral("error: unknown tool ") + name;
}

QString WorkFolder::list(const QJsonObject& args) const
{
    QString error;
    const QString start = resolve(text(args, "path"), error);
    if (start.isEmpty()) return error;
    if (!QFileInfo(start).isDir()) return QStringLiteral("error: not a folder");
    const int depth = std::clamp(args.value("depth").toVariant().toInt() ? args.value("depth").toVariant().toInt() : 2, 1, 8);
    const QString pattern = text(args, "pattern").trimmed();
    const QRegularExpression glob = globOf(pattern);
    QStringList out;
    bool cut = false;
    const std::function<void(const QString&, int)> walk = [&](const QString& folder, int level) {
        const auto entries = QDir(folder).entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::System | QDir::NoDotAndDotDot, QDir::DirsFirst | QDir::Name);
        for (const QFileInfo& e : entries) {
            if (out.size() >= kMaxEntries) {
                cut = true;
                return;
            }
            const QString shown = relative(e.absoluteFilePath());
            if (e.isDir() && !e.isSymLink()) {
                const bool closed = skippedFolder(e.fileName()) || secretName(e.fileName());
                if (pattern.isEmpty()) out << shown + QLatin1Char('/') + (closed ? QStringLiteral("  (not explored)") : QString());
                if (!closed && level < depth) walk(e.absoluteFilePath(), level + 1);
            } else if (pattern.isEmpty() || glob.match(e.fileName()).hasMatch()) {
                out << shown + (e.isSymLink() ? QStringLiteral("  (link)")
                                : secretName(e.fileName()) ? QStringLiteral("  (secret, off limits)")
                                                           : QStringLiteral("  %1 bytes").arg(e.size()));
            }
        }
    };
    walk(start, 1);
    if (out.isEmpty()) return pattern.isEmpty() ? QStringLiteral("(empty folder)") : QStringLiteral("no file matches (depth %1)").arg(depth);
    QString result = out.join(QLatin1Char('\n'));
    if (result.size() > kMaxOutput) {
        result.truncate(result.lastIndexOf(QLatin1Char('\n'), kMaxOutput));
        cut = true;
    }
    if (cut) result += QStringLiteral("\n… (list cut: give a sub-folder in 'path' or a 'pattern')");
    return result;
}

QString WorkFolder::readFile(const QJsonObject& args) const
{
    QString error;
    if (text(args, "path").trimmed().isEmpty()) return QStringLiteral("error: missing 'path'");
    const QString path = resolve(text(args, "path"), error);
    QByteArray data;
    if (path.isEmpty() || !load(path, data, error)) return error;
    if (binary(data)) return QStringLiteral("error: binary file (%1 bytes), not text").arg(data.size());
    if (data.isEmpty()) return QStringLiteral("(empty file)");
    QStringList lines = QString::fromUtf8(data).split(QLatin1Char('\n'));
    if (lines.last().isEmpty()) lines.removeLast();
    const int first = std::max(1, args.value("first_line").toVariant().toInt());
    const int wanted = args.value("lines").toVariant().toInt();
    const int count = wanted > 0 ? std::min(wanted, 1000) : 400;
    if (first > lines.size()) return QStringLiteral("error: the file has only %1 lines").arg(lines.size());
    QString out;
    int at = first;
    for (; at <= lines.size() && at < first + count; ++at) {
        QString line = lines[at - 1];
        if (line.endsWith(QLatin1Char('\r'))) line.chop(1);
        if (line.size() > 2000) line = line.left(2000) + QStringLiteral("… (line cut)");
        const QString row = QStringLiteral("%1\t%2\n").arg(at).arg(line);
        if (!out.isEmpty() && out.size() + row.size() > kMaxOutput) break;
        out += row;
    }
    const QString head = QStringLiteral("%1: lines %2 to %3 of %4 (line number, tab, text)\n").arg(relative(path)).arg(first).arg(at - 1).arg(lines.size());
    if (at <= lines.size()) out += QStringLiteral("… (continue with first_line=%1)\n").arg(at);
    return head + out.chopped(1);
}

QString WorkFolder::search(const QJsonObject& args) const
{
    const QString wanted = text(args, "text");
    if (wanted.isEmpty()) return QStringLiteral("error: missing 'text'");
    QString error;
    const QString start = resolve(text(args, "path"), error);
    if (start.isEmpty()) return error;
    const QRegularExpression needle(args.value("regex").toVariant().toBool() ? wanted : QRegularExpression::escape(wanted),
                                    QRegularExpression::CaseInsensitiveOption);
    if (!needle.isValid()) return QStringLiteral("error: invalid regular expression: ") + needle.errorString();
    const QString pattern = text(args, "pattern").trimmed();
    const QRegularExpression glob = globOf(pattern);
    QStringList out;
    int files = 0;
    QString cut;
    QElapsedTimer clock; // l'interface attend : recherche bornée
    clock.start();
    const auto inFile = [&](const QString& path) {
        QByteArray data;
        QString ignored;
        if (!load(path, data, ignored) || binary(data)) return;
        ++files;
        const QStringList lines = QString::fromUtf8(data).split(QLatin1Char('\n'));
        for (int i = 0; i < lines.size() && cut.isEmpty(); ++i) {
            if (!needle.match(lines[i].left(4000)).hasMatch()) continue;
            out << QStringLiteral("%1:%2: %3").arg(relative(path)).arg(i + 1).arg(lines[i].trimmed().left(200));
            if (out.size() >= kMaxMatches) cut = QStringLiteral("too many matches");
            else if ((i & 63) == 0 && clock.elapsed() > 3000) cut = QStringLiteral("time limit");
        }
    };
    const std::function<void(const QString&)> walk = [&](const QString& folder) {
        const auto entries = QDir(folder).entryInfoList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot, QDir::DirsFirst | QDir::Name);
        for (const QFileInfo& e : entries) {
            if (cut.isEmpty() && clock.elapsed() > 3000) cut = QStringLiteral("time limit");
            if (!cut.isEmpty()) return;
            if (e.isSymLink() || secretName(e.fileName())) continue;
            if (e.isDir()) {
                if (!skippedFolder(e.fileName())) walk(e.absoluteFilePath());
            } else if (pattern.isEmpty() || glob.match(e.fileName()).hasMatch()) {
                inFile(e.absoluteFilePath());
            }
        }
    };
    if (QFileInfo(start).isDir()) walk(start);
    else if (QFileInfo::exists(start)) inFile(start);
    else return QStringLiteral("error: no such file or folder");
    QString result = out.isEmpty() ? QStringLiteral("no match in %1 text files").arg(files) : out.join(QLatin1Char('\n'));
    if (result.size() > kMaxOutput) {
        result.truncate(result.lastIndexOf(QLatin1Char('\n'), kMaxOutput));
        cut = QStringLiteral("too many matches");
    }
    if (!cut.isEmpty()) result += QStringLiteral("\n… (search stopped: %1; narrow it with 'path' or 'pattern')").arg(cut);
    return result;
}

QString WorkFolder::prepare(const QString& name, const QJsonObject& args, Change& change) const
{
    change = {};
    QString error;
    const QString wanted = text(args, "path").trimmed();
    if (wanted.isEmpty()) return QStringLiteral("error: missing 'path'");
    const QString path = resolve(wanted, error);
    if (path.isEmpty()) return error;
    if (path == root_ || wanted.endsWith(QLatin1Char('/'))) return QStringLiteral("error: give the path of a file, not of a folder");
    change.absolute = path;
    change.relative = relative(path);
    change.existed = QFileInfo::exists(path);
    if (change.existed) {
        if (!load(path, change.before, error)) return error;
        if (binary(change.before)) return QStringLiteral("error: binary file, it cannot be edited as text");
        if (!QFileInfo(path).isWritable()) return QStringLiteral("error: this file is read-only");
    }
    if (name == QLatin1String("write_file")) {
        if (!args.contains("content")) return QStringLiteral("error: missing 'content' (the whole text of the file)");
        change.after = text(args, "content").toUtf8();
        change.executable = args.value("executable").toVariant().toBool() && !(change.existed && QFileInfo(path).isExecutable());
    } else {
        if (!change.existed) return QStringLiteral("error: no such file; write_file creates it");
        QByteArray from = text(args, "old_text").toUtf8(), to = text(args, "new_text").toUtf8();
        if (from.isEmpty() || !args.contains("new_text")) return QStringLiteral("error: give 'old_text' and 'new_text'");
        // Fichier aux fins de ligne Windows : read_file les montre sans \r.
        if (change.before.contains("\r\n") && !from.contains('\r')) {
            from.replace("\n", "\r\n");
            if (!to.contains('\r')) to.replace("\n", "\r\n");
        }
        const auto count = change.before.count(from);
        if (!count) return QStringLiteral("error: 'old_text' is not in the file; copy it exactly from read_file, without the line numbers");
        if (count > 1 && !args.value("replace_all").toVariant().toBool())
            return QStringLiteral("error: 'old_text' appears %1 times; include more lines around it, or set replace_all").arg(count);
        change.after = change.before;
        change.after.replace(from, to);
    }
    if (change.after.size() > kMaxFile) return QStringLiteral("error: file too large");
    if (change.existed && change.after == change.before && !change.executable)
        return QStringLiteral("nothing to do: %1 already has exactly this content").arg(change.relative);
    change.diff = unifiedDiff(QString::fromUtf8(change.before), QString::fromUtf8(change.after));
    return {};
}

QString WorkFolder::apply(const Change& change)
{
    QString error;
    // Tout est relu : le fichier ou un dossier du chemin a pu changer pendant la demande d'accord.
    if (resolve(change.absolute, error) != change.absolute) return error.isEmpty() ? QStringLiteral("error: the path changed, nothing written") : error;
    QByteArray now;
    if (QFileInfo::exists(change.absolute) != change.existed || (change.existed && (!load(change.absolute, now, error) || now != change.before)))
        return QStringLiteral("error: the file changed in the meantime, nothing written; read it again");
    if (change.existed) {
        const QString folder = backupFolder() + QLatin1Char('/') + QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss-zzz"));
        const QString copy = folder + QLatin1Char('/') + change.relative;
        if (!QDir().mkpath(QFileInfo(copy).path()) || !store(copy, change.before, error))
            return QStringLiteral("error: the previous version could not be saved, nothing written: ") + error;
        QFile::setPermissions(backupFolder(), QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
    } else if (!QDir().mkpath(QFileInfo(change.absolute).path())) {
        return QStringLiteral("error: cannot create the folder");
    }
    if (!store(change.absolute, change.after, error)) return QStringLiteral("error: cannot write: ") + error;
    undo_.append(change);
    QString result = QStringLiteral("%1 %2 (%3 bytes)").arg(change.existed ? QStringLiteral("modified") : QStringLiteral("created"), change.relative)
                         .arg(change.after.size());
    if (change.executable) {
        const auto rights = QFile::permissions(change.absolute) | QFileDevice::ExeOwner | QFileDevice::ExeUser;
        result += QFile::setPermissions(change.absolute, rights) ? QStringLiteral(", executable") : QStringLiteral(", but it could not be made executable");
    }
    return result;
}

QString WorkFolder::undo(QString& error)
{
    if (undo_.isEmpty()) return {};
    const Change change = undo_.last();
    QString why;
    QByteArray now;
    if (resolve(change.absolute, why) != change.absolute || !load(change.absolute, now, why) || now != change.after) {
        error = QStringLiteral("changed");
        return change.relative;
    }
    if (!change.existed) {
        QFile file(change.absolute);
        if (!file.remove()) error = file.errorString();
    } else if (store(change.absolute, change.before, error) && change.executable) {
        QFile::setPermissions(change.absolute, QFile::permissions(change.absolute) &
                                                   ~(QFileDevice::ExeOwner | QFileDevice::ExeUser));
    }
    if (error.isEmpty()) undo_.removeLast();
    return change.relative;
}

QString WorkFolder::backupFolder()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/DollyDbg/assistant-backups");
}

// Différences ligne à ligne, avec trois lignes de contexte : « - » retirée, « + » ajoutée.
QString WorkFolder::unifiedDiff(const QString& before, const QString& after)
{
    auto split = [](const QString& s) {
        QStringList lines = s.split(QLatin1Char('\n'));
        if (lines.last().isEmpty()) lines.removeLast();
        return lines;
    };
    const QStringList a = split(before), b = split(after);
    qsizetype head = 0, tail = 0;
    while (head < a.size() && head < b.size() && a[head] == b[head]) ++head;
    while (tail < a.size() - head && tail < b.size() - head && a[a.size() - 1 - tail] == b[b.size() - 1 - tail]) ++tail;
    const qsizetype n = a.size() - head - tail, m = b.size() - head - tail;
    struct Row {
        QChar mark;
        QString line;
        qsizetype a, b; // numéros de ligne avant et après
    };
    std::vector<Row> rows;
    for (qsizetype i = 0; i < head; ++i) rows.push_back({QLatin1Char(' '), a[i], i, i});
    qsizetype i = 0, j = 0;
    if (n * m <= 4'000'000) { // plus longue suite commune
        std::vector<int> common(size_t((n + 1) * (m + 1)), 0);
        const auto at = [&](qsizetype x, qsizetype y) -> int& { return common[size_t(x * (m + 1) + y)]; };
        for (qsizetype x = n - 1; x >= 0; --x)
            for (qsizetype y = m - 1; y >= 0; --y)
                at(x, y) = a[head + x] == b[head + y] ? at(x + 1, y + 1) + 1 : std::max(at(x + 1, y), at(x, y + 1));
        while (i < n && j < m) {
            if (a[head + i] == b[head + j]) {
                rows.push_back({QLatin1Char(' '), a[head + i], head + i, head + j});
                ++i, ++j;
            } else if (at(i + 1, j) >= at(i, j + 1)) {
                rows.push_back({QLatin1Char('-'), a[head + i], head + i, head + j});
                ++i;
            } else {
                rows.push_back({QLatin1Char('+'), b[head + j], head + i, head + j});
                ++j;
            }
        }
    }
    for (; i < n; ++i) rows.push_back({QLatin1Char('-'), a[head + i], head + i, head + j});
    for (; j < m; ++j) rows.push_back({QLatin1Char('+'), b[head + j], head + i, head + j});
    for (qsizetype k = 0; k < tail; ++k) rows.push_back({QLatin1Char(' '), a[a.size() - tail + k], a.size() - tail + k, b.size() - tail + k});
    QStringList out;
    const int context = 3;
    qsizetype shownTo = 0;
    for (qsizetype r = 0; r < qsizetype(rows.size()); ++r) {
        if (rows[size_t(r)].mark == QLatin1Char(' ')) continue;
        const qsizetype from = std::max(shownTo, r - context);
        if (from > shownTo || out.isEmpty())
            out << QStringLiteral("@@ -%1 +%2 @@").arg(rows[size_t(from)].a + 1).arg(rows[size_t(from)].b + 1);
        qsizetype to = std::max(from, r);
        for (qsizetype k = from; k <= to; ++k) out << rows[size_t(k)].mark + rows[size_t(k)].line;
        // Contexte après la modification, jusqu'à la suivante.
        while (to + 1 < qsizetype(rows.size()) && to + 1 <= r + context && rows[size_t(to + 1)].mark == QLatin1Char(' ')) {
            ++to;
            out << rows[size_t(to)].mark + rows[size_t(to)].line;
        }
        shownTo = to + 1;
    }
    // Fin de ligne finale ajoutée ou retirée, ou fins de ligne seules : rien d'autre à montrer.
    if (out.isEmpty() && before != after) out << QStringLiteral("@@ (\\n) @@");
    return out.join(QLatin1Char('\n'));
}
