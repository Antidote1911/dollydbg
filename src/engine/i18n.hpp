// Traduction de l'interface. Les textes sources sont en français ; la table i18n_en.inc donne
// l'anglais. Partagé par l'interface Qt (via un QTranslator), le cœur et le stub de trainer.
#pragma once

#include <string_view>

namespace cm {

enum class Lang { French, English };

// Langue courante (français tant que setLanguage() n'a pas été appelé).
void setLanguage(Lang lang);
Lang language();
// Langue du système : français si la locale est française, anglais sinon.
Lang systemLanguage();

// Traduction anglaise d'un texte source, ou nullptr s'il n'y en a pas.
const char* englishFor(std::string_view french);
// Texte dans la langue courante (le texte source s'il n'y a pas de traduction).
const char* T(const char* french);

} // namespace cm
