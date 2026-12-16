// Défi du chef d'orchestre, à fenêtre : le mot de passe attendu est chiffré par XOR (clé de 3 octets), déchiffré au clic
// dans un std::string, puis comparé au texte du champ par ==. Réponse : « x0r-K3y-Labo ».
#include <QApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

#include <string>

static std::string secret()
{
    static const unsigned char hidden[] = {0x22, 0x95, 0x4e, 0x77, 0xee, 0x0f, 0x23, 0x88, 0x70, 0x3b, 0xc7, 0x53};
    static const unsigned char key[] = {0x5a, 0xa5, 0x3c};
    std::string s;
    for (size_t i = 0; i < sizeof hidden; ++i) s += static_cast<char>(hidden[i] ^ key[i % sizeof key]);
    return s;
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QWidget window;
    window.setWindowTitle(QString::fromUtf8("Défi XOR"));
    auto* layout = new QVBoxLayout(&window);
    auto* field = new QLineEdit;
    auto* button = new QPushButton(QString::fromUtf8("Vérifier"));
    auto* result = new QLabel;
    layout->addWidget(field);
    layout->addWidget(button);
    layout->addWidget(result);
    QObject::connect(button, &QPushButton::clicked, [&] {
        if (field->text().toStdString() == secret()) result->setText(QString::fromUtf8("✅ Bien joué, la clé est correcte !"));
        else result->setText(QString::fromUtf8("❌ Mauvaise clé."));
    });
    window.resize(320, 120);
    window.show();
    return app.exec();
}
