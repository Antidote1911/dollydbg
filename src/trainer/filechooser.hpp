// Sélecteur de fichier des exécutables autonomes (patcher, loader). Windows : boîte standard, bloquante.
// Linux : le stub est statique, sans bibliothèque graphique ; le sélecteur est celui du bureau (kdialog ou
// zenity), lancé à côté pour que la fenêtre continue de s'animer.
#pragma once

#include <optional>
#include <string>

class FileChooser {
public:
    ~FileChooser() { cancel(); }
    // Ouvre le sélecteur dans 'dir' ; sans effet s'il est déjà ouvert.
    void open(const std::string& dir);
    // À appeler régulièrement : le fichier choisi, une fois le sélecteur fermé. 'error' : aucun sélecteur.
    std::optional<std::string> poll(bool* error = nullptr);
    void cancel();

private:
    std::optional<std::string> chosen_; // Windows : choix fait pendant open()
    int fd_ = -1, pid_ = -1;            // Linux : sortie et processus du sélecteur
    std::string out_;
};
