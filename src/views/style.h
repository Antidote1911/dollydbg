// Compatibilité avec les vues reprises de CheatMagic : leurs couleurs passent par le thème de DollyDbg.
#pragma once

#include "theme.h"

inline QFont monospaceFont() { return theme::monospaceFont(); }

namespace Colors {
inline const QColor Static = theme::code::Address;
inline const QColor Changed = theme::code::Changed;
inline const QColor Accent = theme::code::Note;
inline const QColor& Dim = theme::surfaces().TextDim;
inline const QColor Jump = theme::code::Jump;
inline const QColor Call = theme::code::Call;
inline const QColor Patch = theme::code::Patch;
} // namespace Colors
