// Compresseur d'exécutable reconnu dans un fichier.
#pragma once

#include <QByteArray>
#include <QString>

// « UPX » si le fichier est compressé par UPX (ELF ou PE, même avec une signature modifiée) ; vide sinon.
QString detectPacker(const QString& path);

// Signature UPX remplacée ou effacée (et sections UPX0 / UPX1 d'un PE renommées) : upx -d refuse le fichier. Remet
// les valeurs d'origine dans 'data' et renvoie celles qui étaient à la place (« CMK!, .text »), pour l'affichage.
// Vide, et 'data' intact, si rien n'était modifié ou si l'en-tête UPX n'est pas reconnu.
QString repairUpxHeader(QByteArray& data);
