// Outils de l'éditeur hexadécimal : fichiers ouverts, mémoire du processus, inspecteur de données, signets,
// modèles, informations (entropie, sommes), recherche et comparaison. Tous suivent l'éditeur actif
// (le dernier qui a reçu le focus) par l'intermédiaire du HexHub du Workspace.
#pragma once

#include "hexeditor.h"

#include <QList>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QString>

#include <cstdint>

class QWidget;
class Workspace;

class HexHub : public QObject {
    Q_OBJECT
public:
    static HexHub* of(Workspace& ws);
    Workspace& workspace() { return ws_; }

    // Document de la mémoire du processus ouvert (unique).
    HexDocument* memory();
    QList<HexDocument*> files() const { return files_; }
    QList<HexDocument*> documents();
    HexDocument* openFile(const QString& path, QString* error);
    HexDocument* newDocument(const QString& name, const QByteArray& bytes);
    // Ferme un fichier (demande s'il faut l'enregistrer) ; faux si l'utilisateur annule.
    bool closeDocument(HexDocument* doc, QWidget* parent);
    // Avant de quitter : enregistrer ou abandonner les modifications ; faux si l'utilisateur annule.
    bool confirmCloseAll(QWidget* parent);
    bool saveDocument(HexDocument* doc, QWidget* parent, bool saveAs = false);
    // Ctrl+S dans l'éditeur hexa : enregistre le fichier de l'éditeur actif (sinon celui de l'onglet affiché).
    bool saveActive(QWidget* parent);

    // Éditeur actif.
    HexEditor* active() const { return active_; }
    void registerEditor(HexEditor* e);
    void setActive(HexEditor* e);
    // Montre un document (onglet des fichiers, ou vue mémoire) et le rend actif.
    void showDocument(HexDocument* doc);
    HexEditor* editorFor(HexDocument* doc) const;

    // Ctrl+F dans un éditeur : ouvre la recherche (motif proposé).
    void requestFind(const QString& hexPattern);

signals:
    void activeChanged(HexEditor* editor);
    void cursorChanged();     // curseur ou sélection de l'éditeur actif
    void dataChanged();       // octets du document actif modifiés
    void documentsChanged();  // ouvert, fermé, renommé
    void documentOpened(HexDocument* doc);
    void documentClosing(HexDocument* doc);
    void showRequested(HexDocument* doc);
    void exploreElfRequested(HexDocument* doc);
    void explainElfRequested(const QJsonObject& instruction, HexDocument* document);
    void findRequested(const QString& pattern);
    void findNextRequested(bool backward);
    void gotoRequested();

private:
    explicit HexHub(Workspace& ws);
    void connectDocument(HexDocument* doc);
    Workspace& ws_;
    HexDocument* memory_ = nullptr;
    QList<HexDocument*> files_;
    QList<QPointer<HexEditor>> editors_;
    QPointer<HexEditor> active_;
    int untitled_ = 0;
};

// Fabriques des outils (registre des outils).
QWidget* createHexMemoryTool(Workspace& ws);
QWidget* createHexFilesTool(Workspace& ws);
QWidget* createElfExplorer(HexEditor* editor, HexHub* hub);
QWidget* createInspectorTool(Workspace& ws);
QWidget* createBookmarksTool(Workspace& ws);
QWidget* createTemplatesTool(Workspace& ws);
QWidget* createHexInfoTool(Workspace& ws);
QWidget* createHexSearchTool(Workspace& ws);
QWidget* createHexCompareTool(Workspace& ws);
QWidget* createHexReportTool(Workspace& ws);
// Vue hexadécimale d'un document avec sa ligne d'état, sans barre « Aller à » (outils à plusieurs vues).
QWidget* createHexPane(Workspace& ws, HexDocument* doc);
