// Chargement des greffons (voir src/plugin/dollydbgplugin.h).
#pragma once

#include <QList>
#include <QString>

struct PluginRecord {
    QString file;
    QString name, description, version;
    QString error;     // vide : chargé
    QString warning;   // chargé, mais un ou plusieurs outils ont été refusés
    bool disabled = false; // désactivé pour le prochain lancement
    QStringList tools; // identifiants des outils ajoutés
};

namespace plugins {
// Dossiers où les greffons sont cherchés, dans l'ordre.
QStringList searchPaths();
// Charge les greffons et déclare leurs outils (après les outils fournis). Une seule fois.
void loadAll();
const QList<PluginRecord>& loaded();
// Désactive le chargement (option --no-plugins).
void setEnabled(bool enabled);
void setPluginEnabled(const QString& file, bool enabled);
bool pluginEnabled(const QString& file);
} // namespace plugins
