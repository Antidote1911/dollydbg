// Défi du chef d'orchestre, à fenêtre, protégé contre le débogage. Numéro de série de 8 chiffres hexadécimaux, tiret et
// autres séparateurs ignorés : chaque caractère passe par trois tests (chiffre, majuscule, minuscule), et la valeur lue
// est transformée puis comparée. La valeur attendue dépend de trois contrôles faits une fois : TracerPid lu dans
// /proc/self/status, ptrace(PTRACE_TRACEME), et une boucle chronométrée. Sous un débogueur, aucune entrée ne convient.
// Réponse : « 6F1B-D0A4 », ou toute écriture des mêmes chiffres (minuscules, autres séparateurs).
#include <QApplication>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/ptrace.h>
#include <unistd.h>

static bool traced()
{
    const int fd = ::open("/proc/self/status", O_RDONLY);
    if (fd < 0) return false;
    char buffer[4096];
    const ssize_t n = ::read(fd, buffer, sizeof buffer - 1);
    ::close(fd);
    if (n <= 0) return false;
    buffer[n] = 0;
    const char* p = std::strstr(buffer, "TracerPid:");
    if (!p) return false;
    for (p += 10; *p == ' ' || *p == '\t'; ++p) {}
    return *p != '0';
}

static bool slow()
{
    const auto start = std::chrono::steady_clock::now();
    volatile uint32_t x = 0;
    for (int i = 0; i < 100000; ++i) x += static_cast<uint32_t>(i) * 40503u;
    return std::chrono::steady_clock::now() - start > std::chrono::milliseconds(250);
}

__attribute__((noinline)) static uint32_t watched()
{
    static const uint32_t seen = [] {
        uint32_t v = traced() ? 1 : 0;
        if (::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1) v |= 2;
        if (slow()) v |= 4;
        return v;
    }();
    return seen;
}

static bool serial(const std::string& text, uint32_t& value)
{
    uint32_t v = 0;
    int digits = 0;
    for (const char c : text) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else continue;
        v = v << 4 | static_cast<uint32_t>(d);
        if (++digits > 8) return false;
    }
    value = v;
    return digits == 8;
}

static bool check(const std::string& text)
{
    uint32_t v;
    if (!serial(text, v)) return false;
    const uint32_t mixed = ((v ^ 0x5A17C3E9u) >> 11 | (v ^ 0x5A17C3E9u) << 21) + 0x1234567u;
    return mixed == (0x6AC9E6E9u ^ watched() * 0x01000193u);
}

int main(int argc, char** argv)
{
    QApplication app(argc, argv);
    QWidget window;
    auto* layout = new QVBoxLayout(&window);
    auto* field = new QLineEdit;
    auto* button = new QPushButton("Vérifier");
    auto* result = new QLabel;
    layout->addWidget(field);
    layout->addWidget(button);
    layout->addWidget(result);
    QObject::connect(button, &QPushButton::clicked, [=] {
        result->setText(check(field->text().toStdString()) ? "Numéro accepté, bravo." : "Numéro refusé.");
    });
    window.show();
    return app.exec();
}
