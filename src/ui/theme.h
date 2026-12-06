// Dollydebug - thème graphite et orange, repris de Hydra64 (inspiré de DaVinci Resolve).
#pragma once

#include <QColor>
#include <QFont>
#include <QIcon>
#include <QString>

class QApplication;

namespace theme {

inline const QColor Window{0x18, 0x18, 0x1a};
inline const QColor Panel{0x21, 0x21, 0x24};
inline const QColor PanelAlt{0x26, 0x26, 0x29};
inline const QColor Header{0x2a, 0x2a, 0x2e};
inline const QColor Raised{0x33, 0x33, 0x38};
inline const QColor Border{0x0e, 0x0e, 0x10};
inline const QColor BorderSoft{0x36, 0x36, 0x3b};
inline const QColor Text{0xd6, 0xd6, 0xda};
inline const QColor TextDim{0x8e, 0x8e, 0x96};
inline const QColor TextFaint{0x5c, 0x5c, 0x64};
inline const QColor Accent{0xe6, 0x8a, 0x35};
inline const QColor AccentSoft{0xe6, 0x8a, 0x35, 0x40};
inline const QColor Good{0x5c, 0xb8, 0x7e};
inline const QColor Bad{0xe0, 0x5a, 0x50};
inline const QColor Comment{0x86, 0xb0, 0x95};

// Couleurs du code (désassembleur, hexa, registres), accordées à la palette.
namespace code {
inline const QColor Address = Good;                    // adresse dans un module (statique)
inline const QColor Changed = Bad;                     // valeur ou registre modifié
inline const QColor Jump = Accent;                     // sauts
inline const QColor Call{0x6f, 0xa8, 0xdc};            // appels
inline const QColor Patch{0xc0, 0x7c, 0xd8};           // code modifié
inline const QColor Note = Comment;                    // commentaires et marque-pages de l'utilisateur
inline const QColor Selection{0xe6, 0x8a, 0x35, 0x55}; // ligne sélectionnée
} // namespace code

void apply(QApplication& app);
// Feuille de style ajoutée à celle d'ADS (Qt Advanced Docking System).
QString dockStyleSheet();
QFont monospaceFont();

// Icônes vectorielles au trait, recolorées selon l'état.
QIcon icon(const QString& name);
QIcon appIcon();

} // namespace theme
