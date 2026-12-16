// Défi du chef d'orchestre, à fenêtre : le mot de passe se tape dans un champ Qt et se valide par un bouton.
// Le texte lu (QLineEdit::text() → std::string) est transformé puis comparé ; le label montre la réussite ou l'échec.
#include <QApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

#include <cstdint>
#include <string>

// Vérification à part : XOR glissant avec la position, longueur imposée. Réponse : « fenetre-42 ».
__attribute__((noinline)) bool check(const std::string& s)
{
    static const unsigned char want[] = {0x77, 0x12, 0xb2, 0x2f, 0xdb, 0x51, 0xf0, 0xd7, 0x13, 0x69};
    if (s.size() != sizeof want) return false;
    unsigned char key = 0x11;
    for (size_t i = 0; i < s.size(); ++i) {
        if ((static_cast<unsigned char>(s[i]) ^ key) != want[i]) return false;
        key = static_cast<unsigned char>(key + s[i]);
    }
    return true;
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QWidget window;
    window.setWindowTitle(QStringLiteral("Défi à fenêtre"));
    auto* layout = new QVBoxLayout(&window);
    auto* field = new QLineEdit;
    auto* button = new QPushButton(QStringLiteral("Valider"));
    auto* result = new QLabel;
    layout->addWidget(field);
    layout->addWidget(button);
    layout->addWidget(result);
    QObject::connect(button, &QPushButton::clicked, [&] {
        result->setText(check(field->text().toStdString()) ? QStringLiteral("Correct ! Mot de passe accepté.")
                                                            : QStringLiteral("Mauvais mot de passe."));
    });
    window.resize(320, 120);
    window.show();
    return app.exec();
}
