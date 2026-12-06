// Dollydebug - interface des greffons.
//
// Un greffon est une bibliothèque partagée Qt (QPluginLoader) qui ajoute des outils : chacun devient un
// panneau ancrable, présent dans le menu Affichage et utilisable sur toutes les pages, comme les outils
// fournis. Le greffon reçoit l'espace de travail (Workspace) : processus, débogueur, symboles, analyse,
// table de triche, journal et demandes de navigation (codeRequested, dataRequested…).
//
// Le greffon est compilé avec les en-têtes de la même version de Dollydebug et la même version de Qt :
// il appelle directement les fonctions de l'application (ABI C++). Qt refuse de charger un greffon
// construit avec une version de Qt incompatible ; Dollydebug refuse une version d'interface différente.
//
// Emplacements cherchés, dans l'ordre :
//   $DOLLYDEBUG_PLUGIN_PATH (dossiers séparés par « : », « ; » sous Windows)
//   <données de l'application>/plugins      (~/.local/share/Dollydebug/Dollydebug/plugins sous Linux)
//   <dossier de dollydebug>/plugins
//   <dossier de dollydebug>/../lib/dollydebug/plugins
//
// Exemple complet : examples/plugins/calculator.
#pragma once

#include "toolregistry.h"

#include <QString>
#include <QtPlugin>

// Version de l'interface : augmentée à chaque changement incompatible de DollydebugPlugin ou de ToolInfo.
#define DOLLYDEBUG_PLUGIN_API 1
#define DollydebugPlugin_iid "org.dollydebug.Plugin/1"

class DollydebugPlugin {
public:
    virtual ~DollydebugPlugin() = default;
    virtual int apiVersion() const { return DOLLYDEBUG_PLUGIN_API; }
    virtual QString name() const = 0;
    virtual QString description() const = 0;
    virtual QString version() const { return QStringLiteral("1.0"); }
    // Déclare les outils du greffon avec tools::add(). Les identifiants doivent être uniques : un outil
    // dont l'identifiant existe déjà est ignoré.
    virtual void registerTools() = 0;
};

Q_DECLARE_INTERFACE(DollydebugPlugin, DollydebugPlugin_iid)
