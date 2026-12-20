// Les réglages de connexion de l'assistant sont communs au panneau, à Lua et à la ligne de commande.
#pragma once

#include <QVariant>

namespace assistantSettings {

QVariant value(const QString& name, const QVariant& fallback = {});
void setValue(const QString& name, const QVariant& value);
QString apiKey(const QString& server);
void setApiKey(const QString& server, const QString& key);

// Sous Linux, avant de créer QApplication et ses fils. Avec sudo, les choix de l'utilisateur restent en mémoire.
void loadSudoProfile();
bool usingSudoProfile();

#ifdef Q_OS_LINUX
// Pour le processus fils du moteur local, avant exec.
bool dropPrivileges();
#endif

} // namespace assistantSettings
