// Défi du chef d'orchestre, à fenêtre : messages UTF-8 (✅ ❌) convertis par QString::fromUtf8, texte du champ comparé
// d'un bloc après transformation (longueur fixe, memcmp que le compilateur peut développer).
#include <QApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

#include <cstring>
#include <string>

// Chaque caractère décalé de sa position : réponse « Qt-utf8-ok!? ».
static bool check(const std::string& s)
{
    static const char want[] = "Qu/xxk>4wt+J";
    if (s.size() != 12) return false;
    char out[12];
    for (size_t i = 0; i < 12; ++i) out[i] = static_cast<char>(s[i] + static_cast<char>(i));
    return std::memcmp(out, want, 12) == 0;
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QWidget window;
    window.setWindowTitle(QString::fromUtf8("Défi à fenêtre (UTF-8)"));
    auto* layout = new QVBoxLayout(&window);
    auto* field = new QLineEdit;
    auto* button = new QPushButton(QString::fromUtf8("Essayer"));
    auto* result = new QLabel;
    layout->addWidget(field);
    layout->addWidget(button);
    layout->addWidget(result);
    QObject::connect(button, &QPushButton::clicked, [&] {
        const char* message = check(field->text().toStdString()) ? "✅ Bravo, accès autorisé." : "❌ Accès refusé.";
        result->setText(QString::fromUtf8(message));
    });
    window.resize(320, 120);
    window.show();
    return app.exec();
}
