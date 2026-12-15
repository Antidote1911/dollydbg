// UPX : recherche de l'exécutable (fourni avec DollyDbg, téléchargé par lui, ou installé), téléchargement d'une
// version fixée et vérifiée, compression des exécutables générés (trainers, patchers, loaders).
#pragma once

#include <QString>
#include <QStringList>

class QWidget;

namespace upx {

// Version téléchargée par DollyDbg (empreintes SHA-256 de la release officielle dans upx.cpp).
inline constexpr const char* kVersion = "5.3.1";

// Chemin de upx : à côté de DollyDbg, puis dans le dossier de données (téléchargé), puis dans le PATH ; vide sinon.
QString find();
// Dossier où DollyDbg range l'UPX téléchargé.
QString downloadDirectory();
// find(), sinon propose de télécharger UPX (avec l'accord de l'utilisateur) ; vide si refusé ou en échec
// (message déjà affiché). Sans fenêtre (parent nul et pas d'interface), ne propose rien.
QString ensure(QWidget* parent);

// Lance upx avec ces arguments ; faux et message dans 'error' en cas d'échec ou de dépassement du délai.
bool run(const QString& exe, const QStringList& args, QString* error, int timeoutMs = 180000);
// Compresse 'input' dans 'output' (fichier distinct, remplacé) puis vérifie le résultat (upx -t) ; faux si UPX
// refuse ou si la vérification échoue (aucun 'output' laissé). Les données ajoutées après un PE sont gardées ;
// pas celles d'un ELF : compresser un ELF avant d'y ajouter des données.
bool compress(const QString& exe, const QString& input, const QString& output, QString* error);

} // namespace upx
