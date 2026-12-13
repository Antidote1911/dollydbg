// Compresseur d'exécutable reconnu dans un fichier.
#pragma once

#include <QString>

// « UPX » si le fichier est compressé par UPX (ELF, même avec une signature modifiée, ou PE) ; vide sinon.
QString detectPacker(const QString& path);
