// Dossier de travail de l'assistant : confinement, secrets, lecture, écriture, annulation.
#include "workfolder.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <cstdio>

static int failures = 0;
#define CHECK(cond) \
    do { if (!(cond)) { std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond); ++failures; } } while (0)

static void put(const QString& path, const QByteArray& data)
{
    QDir().mkpath(QFileInfo(path).path());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(data) != data.size()) ++failures;
}
static QByteArray get(const QString& path)
{
    QFile f(path);
    return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray("<absent>");
}

int main()
{
    QTemporaryDir tmp;
    qputenv("XDG_DATA_HOME", tmp.filePath("data").toUtf8());
    const QString root = tmp.filePath("projet"), outside = tmp.filePath("projet-voisin");
    put(root + "/src/main.py", "a = 1\nb = 2\nprint(a + b)\n");
    put(root + "/dos.txt", "un\r\ndeux\r\ntrois\r\n");
    put(root + "/.env", "CLE=secret\n");
    put(root + "/.env.example", "CLE=\n");
    put(root + "/.git/config", "secret\n");
    put(root + "/data.bin", QByteArray("\0\1secret", 8));
    put(outside + "/prive.txt", "secret\n");
    QFile::link(outside, root + "/lien");
    QFile::link(outside + "/prive.txt", root + "/lien.txt");
    QFile::link(outside + "/absent.txt", root + "/casse.txt");
    QFile::link(root + "/.env", root + "/notes.txt");

    WorkFolder f;
    CHECK(f.read("list_files", {}).startsWith("error:"));
    for (const QString& bad : {QString("/"), QDir::homePath(), QString("~"), QString("projet"), root + "/absent", root + "/dos.txt", root + "/.git",
                               QString("/proc/self"), QString()})
        CHECK(f.open(bad).startsWith("error:"));
    CHECK(!f.isOpen());
    CHECK(f.open(root).isEmpty());

    // Rien hors du dossier, ni secret, en lecture comme en écriture.
    WorkFolder::Change c;
    for (const QString& bad : {QString("../projet-voisin/prive.txt"), outside + "/prive.txt", QString("lien/prive.txt"), QString("lien.txt"),
                               QString("casse.txt"), QString("lien/nouveau.txt"), QString("src/../../x"), QString("/etc/passwd"), QString(".env"),
                               QString("notes.txt"), QString(".git/config"), QString(".git/hooks/pre-commit"), QString("sub/id_rsa")}) {
        const QString r = f.read("read_file", {{"path", bad}});
        CHECK(r.startsWith("error:") && !r.contains("secret\n"));
        CHECK(f.prepare("write_file", {{"path", bad}, {"content", "x"}}, c).startsWith("error:"));
    }
    const QString list = f.read("list_files", {});
    CHECK(list.contains("src/main.py") && list.contains(".env  (secret") && !list.contains("prive") && !list.contains(".git/config"));
    CHECK(f.read("list_files", {{"pattern", "*.py"}}) == "src/main.py  25 bytes");
    CHECK(f.read("search_files", {{"text", "secret"}}).startsWith("no match"));
    CHECK(f.read("search_files", {{"text", "PRINT("}}) == "src/main.py:3: print(a + b)");
    CHECK(f.read("read_file", {{"path", "src/main.py"}, {"first_line", 2}, {"lines", 1}}).contains("2\tb = 2\n… (continue with first_line=3)"));
    CHECK(f.read("read_file", {{"path", "data.bin"}}).startsWith("error: binary"));
    CHECK(f.read("read_file", {{"path", ".env.example"}}).contains("CLE="));

    // Création (avec son dossier), exécutable, puis annulation.
    CHECK(f.prepare("write_file", {{"path", "outils/x.sh"}, {"content", "#!/bin/sh\necho ok\n"}, {"executable", true}}, c).isEmpty());
    CHECK(!c.existed && c.diff.contains("+echo ok") && !QFileInfo::exists(root + "/outils"));
    CHECK(f.apply(c).startsWith("created outils/x.sh"));
    CHECK(get(root + "/outils/x.sh") == "#!/bin/sh\necho ok\n");
#ifndef _WIN32
    CHECK(QFileInfo(root + "/outils/x.sh").isExecutable());
#endif
    QString error;
    CHECK(f.undo(error) == "outils/x.sh" && error.isEmpty() && !QFileInfo::exists(root + "/outils/x.sh") && !f.canUndo());

    // Modification : texte unique exigé, fins de ligne gardées, ancienne version sauvegardée.
    const QString main = root + "/src/main.py";
    CHECK(f.prepare("edit_file", {{"path", "src/main.py"}, {"old_text", "a"}, {"new_text", "z"}}, c).contains("appears"));
    CHECK(f.prepare("edit_file", {{"path", "src/main.py"}, {"old_text", "absent"}, {"new_text", "z"}}, c).startsWith("error:"));
    CHECK(f.prepare("edit_file", {{"path", "src/main.py"}, {"old_text", "b = 2"}, {"new_text", "b = 3"}}, c).isEmpty());
    CHECK(c.diff == "@@ -1 +1 @@\n a = 1\n-b = 2\n+b = 3\n print(a + b)");
    CHECK(f.apply(c).startsWith("modified") && get(main) == "a = 1\nb = 3\nprint(a + b)\n");
    CHECK(f.apply(c).startsWith("error:")); // le fichier n'est plus celui qui a été montré
    const auto saved = QDir(WorkFolder::backupFolder()).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    CHECK(saved.size() == 1 && get(WorkFolder::backupFolder() + "/" + saved.value(0) + "/src/main.py") == "a = 1\nb = 2\nprint(a + b)\n");
    CHECK(f.prepare("edit_file", {{"path", "dos.txt"}, {"old_text", "un\ndeux"}, {"new_text", "1\n2"}}, c).isEmpty());
    CHECK(f.apply(c).startsWith("modified") && get(root + "/dos.txt") == "1\r\n2\r\ntrois\r\n");
    CHECK(f.undo(error) == "dos.txt" && get(root + "/dos.txt") == "un\r\ndeux\r\ntrois\r\n");
    put(main, "autre\n"); // modifié par l'utilisateur depuis : l'annulation n'y touche pas
    CHECK(f.undo(error) == "src/main.py" && !error.isEmpty() && get(main) == "autre\n");

    // Un dossier du chemin remplacé par un lien pendant la demande d'accord.
    CHECK(f.prepare("write_file", {{"path", "neuf/y.txt"}, {"content", "x"}}, c).isEmpty());
    QFile::link(outside, root + "/neuf");
    CHECK(f.apply(c).startsWith("error:") && !QFileInfo::exists(outside + "/y.txt"));

    // Deux modifications éloignées : deux blocs.
    QStringList lines;
    for (int i = 0; i < 40; ++i) lines << QString::number(i);
    QStringList changed = lines;
    changed[2] = "x";
    changed[30] = "y";
    const QString diff = WorkFolder::unifiedDiff(lines.join('\n') + '\n', changed.join('\n') + '\n');
    CHECK(diff.count("@@ -") == 2 && diff.contains("-30\n+y") && !diff.contains("\n 15"));

    std::printf("%s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
