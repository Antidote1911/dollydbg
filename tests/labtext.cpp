// Cible des tests du Labo : textes de Qt et de la bibliothèque C++, comparés directement ou dans une fonction appelée.
#include <QString>

#include <cstdio>
#include <string>

#define NI __attribute__((noinline, used))

extern "C" {
NI bool qtext(const QString& s) { return s == QStringLiteral("tournesol"); }
NI bool qlatin(const QString& s) { return s == QLatin1String("girouette"); }
NI bool qcase(const QString& s) { return s.compare(QStringLiteral("Moulin"), Qt::CaseInsensitive) == 0; }
NI bool text(const std::string& s) { return s == "un moulin sans ses ailes"; }
NI bool ordered(const std::string& s) { return s.compare("vent") == 0; }
NI bool nested(const QString& s) { return s.size() > 2 && qtext(s); } // la comparaison est ailleurs
NI bool entered(const std::string& s) { return s.size() < 100 && text(s); }
}

int main()
{
    const QString typed = QString::fromLatin1("abcdef");
    const std::string word = "abc"; // sur place ; le mot attendu n'y tient pas
    const int good = qtext(typed) + qlatin(typed) + qcase(typed) + nested(typed) + text(word) + ordered(word) + entered(word);
    std::printf("%d\n", good);
    return good ? 1 : 42;
}
