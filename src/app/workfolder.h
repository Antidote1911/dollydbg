// Dossier de travail de l'assistant : lister, lire, chercher, créer et modifier des fichiers texte dans un dossier
// choisi par l'utilisateur, jamais ailleurs (« .. » et liens symboliques compris). Les fichiers de secrets (.env, clés)
// et le dossier .git ne sont ni lus ni écrits. Les résultats sont des textes pour le modèle, erreurs comprises.
#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QString>

class WorkFolder {
public:
    // Une écriture préparée : montrée à l'utilisateur (diff), puis appliquée si le fichier n'a pas changé entre-temps.
    struct Change {
        QString relative;
        QString absolute;
        bool existed = false;
        bool executable = false; // à rendre exécutable
        QByteArray before, after;
        QString diff;
    };

    static bool isRead(const QString& name);  // list_files, read_file, search_files
    static bool isWrite(const QString& name); // write_file, edit_file

    // Chemin réel d'un dossier que l'assistant peut ouvrir ; vide avec 'error' sinon (racine, dossier personnel entier…).
    static QString check(const QString& path, QString& error);
    QString open(const QString& path); // texte d'erreur, vide si le dossier est ouvert
    void close();
    bool isOpen() const { return !root_.isEmpty(); }
    const QString& root() const { return root_; }

    QString read(const QString& name, const QJsonObject& args) const;
    QString prepare(const QString& name, const QJsonObject& args, Change& change) const; // texte d'erreur ou vide
    QString apply(const Change& change);

    // Annulation de la dernière écriture de la séance (fichier créé : supprimé).
    bool canUndo() const { return !undo_.isEmpty(); }
    QString undo(QString& error); // chemin relatif du fichier rétabli
    static QString backupFolder(); // versions précédentes, gardées sur le disque

    static QString unifiedDiff(const QString& before, const QString& after);

private:
    QString resolve(const QString& path, QString& error) const;
    QString relative(const QString& absolute) const;
    QString list(const QJsonObject& args) const;
    QString readFile(const QJsonObject& args) const;
    QString search(const QJsonObject& args) const;

    QString root_; // chemin réel, sans lien symbolique
    QList<Change> undo_;
};
