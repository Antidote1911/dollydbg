// DollyDbg - décodage des noms C++ décorés par MSVC (« ?fonction@Classe@@QEAAXH@Z »).
//
// Couvre ce qu'on rencontre dans les symboles publics PDB et les exports : fonctions libres et membres,
// constructeurs, destructeurs, opérateurs, variables, tables virtuelles, modèles (templates), espaces de noms
// anonymes, types de base, pointeurs, références, tableaux, pointeurs de fonction et renvois (backrefs) de noms et
// de types. Le résultat est volontairement court : « Classe::fonction(int, char const*) », sans accès, convention
// d'appel ni type de retour. Une forme non reconnue rend std::nullopt (le nom brut est alors affiché).

#include "demangle_msvc.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>
#include <vector>

namespace cm {

namespace {

struct Fail {};

class Msvc {
public:
    explicit Msvc(std::string_view s) : s_(s) {}

    std::string run()
    {
        if (!eat('?')) throw Fail{};
        if (s_.substr(p_, 4) == "?_C@") return "`string'";
        if (eat("?_R0")) return type() + " `RTTI Type Descriptor'";
        std::string name = qualifiedName(true);
        if (p_ >= s_.size()) return name;
        const char c = peek();
        if (c >= '0' && c <= '4') { // variable : type puis classe de stockage
            ++p_;
            type();
            return name;
        }
        if (c >= '6' && c <= '9') return name; // vftable, vbtable, RTTI…
        return name + "(" + functionEncoding() + ")";
    }

private:
    std::string_view s_;
    size_t p_ = 0;
    std::vector<std::string> names_; // renvois de noms (0 à 9)
    std::vector<std::string> types_; // renvois de types de paramètres (0 à 9)
    int depth_ = 0;
    enum class Special { None, Ctor, Dtor };

    struct Depth {
        int& d;
        explicit Depth(int& v) : d(v)
        {
            if (++d > 64) throw Fail{};
        }
        ~Depth() { --d; }
    };

    char peek(size_t ahead = 0) const { return p_ + ahead < s_.size() ? s_[p_ + ahead] : '\0'; }
    char get()
    {
        if (p_ >= s_.size()) throw Fail{};
        return s_[p_++];
    }
    bool eat(char c)
    {
        if (peek() != c) return false;
        ++p_;
        return true;
    }
    bool eat(std::string_view t)
    {
        if (s_.substr(p_, t.size()) != t) return false;
        p_ += t.size();
        return true;
    }
    static bool isDigit(char c) { return c >= '0' && c <= '9'; }

    void rememberName(const std::string& n)
    {
        if (names_.size() < 10 && std::find(names_.begin(), names_.end(), n) == names_.end()) names_.push_back(n);
    }
    void rememberType(const std::string& t, size_t encodedLength)
    {
        if (encodedLength > 1 && types_.size() < 10) types_.push_back(t);
    }

    // Nombre : chiffre 0-9 (valeur 1 à 10) ou chiffres hexadécimaux A-P terminés par '@' ; '?' devant = négatif.
    std::string number()
    {
        const bool neg = eat('?');
        uint64_t v = 0;
        const char c = get();
        if (isDigit(c)) v = uint64_t(c - '0') + 1;
        else {
            --p_;
            for (char d = get(); d != '@'; d = get()) {
                if (d < 'A' || d > 'P') throw Fail{};
                v = v * 16 + uint64_t(d - 'A');
            }
        }
        return (neg ? "-" : "") + std::to_string(v);
    }

    std::string simpleName(bool remember)
    {
        const size_t end = s_.find('@', p_);
        if (end == std::string_view::npos || end == p_) throw Fail{};
        std::string n(s_.substr(p_, end - p_));
        p_ = end + 1;
        if (remember) rememberName(n);
        return n;
    }

    std::string backrefName()
    {
        const size_t i = size_t(get() - '0');
        if (i >= names_.size()) throw Fail{};
        return names_[i];
    }

    // « ?$nom@args@ » : les renvois sont propres aux arguments du modèle.
    std::string templateName(bool remember)
    {
        auto savedNames = std::move(names_);
        auto savedTypes = std::move(types_);
        names_.clear();
        types_.clear();
        std::string n;
        Special sp = Special::None;
        if (eat('?')) n = operatorName(sp);
        else n = simpleName(true);
        if (sp != Special::None) throw Fail{}; // constructeur modèle : rare, non géré
        std::string args = templateArgs();
        names_ = std::move(savedNames);
        types_ = std::move(savedTypes);
        std::string full = n + "<" + args + (!args.empty() && args.back() == '>' ? " >" : ">");
        if (remember) rememberName(full);
        return full;
    }

    std::string templateArgs()
    {
        std::string out;
        while (!eat('@')) {
            Depth guard(depth_);
            std::string a;
            if (eat("$$V") || eat("$$Z") || eat("$S")) continue; // paquet vide
            if (eat("$0")) a = number();
            else if (eat("$$Y")) a = qualifiedName(false);
            else if (eat("$$C")) {
                const char cv = get();
                a = type() + cvSuffix(cv);
            } else if (isDigit(peek())) {
                const size_t i = size_t(get() - '0');
                if (i >= types_.size()) throw Fail{};
                a = types_[i];
            } else {
                const size_t start = p_;
                a = type();
                rememberType(a, p_ - start);
            }
            if (!out.empty()) out += ",";
            out += a;
        }
        return out;
    }

    std::string operatorName(Special& sp)
    {
        const char c = get();
        switch (c) {
        case '0': sp = Special::Ctor; return {};
        case '1': sp = Special::Dtor; return {};
        case '2': return "operator new";
        case '3': return "operator delete";
        case '4': return "operator=";
        case '5': return "operator>>";
        case '6': return "operator<<";
        case '7': return "operator!";
        case '8': return "operator==";
        case '9': return "operator!=";
        case 'A': return "operator[]";
        case 'B': return "operator cast";
        case 'C': return "operator->";
        case 'D': return "operator*";
        case 'E': return "operator++";
        case 'F': return "operator--";
        case 'G': return "operator-";
        case 'H': return "operator+";
        case 'I': return "operator&";
        case 'J': return "operator->*";
        case 'K': return "operator/";
        case 'L': return "operator%";
        case 'M': return "operator<";
        case 'N': return "operator<=";
        case 'O': return "operator>";
        case 'P': return "operator>=";
        case 'Q': return "operator,";
        case 'R': return "operator()";
        case 'S': return "operator~";
        case 'T': return "operator^";
        case 'U': return "operator|";
        case 'V': return "operator&&";
        case 'W': return "operator||";
        case 'X': return "operator*=";
        case 'Y': return "operator+=";
        case 'Z': return "operator-=";
        case '_': {
            const char d = get();
            switch (d) {
            case '0': return "operator/=";
            case '1': return "operator%=";
            case '2': return "operator>>=";
            case '3': return "operator<<=";
            case '4': return "operator&=";
            case '5': return "operator|=";
            case '6': return "operator^=";
            case '7': return "`vftable'";
            case '8': return "`vbtable'";
            case '9': return "`vcall'";
            case 'D': return "`vbase destructor'";
            case 'E': return "`vector deleting destructor'";
            case 'F': return "`default constructor closure'";
            case 'G': return "`scalar deleting destructor'";
            case 'H': return "`vector constructor iterator'";
            case 'I': return "`vector destructor iterator'";
            case 'R': {
                const char r = get();
                if (r == '1') { // quatre décalages puis la classe
                    for (int i = 0; i < 4; ++i) number();
                    return "`RTTI Base Class Descriptor'";
                }
                if (r == '2') return "`RTTI Base Class Array'";
                if (r == '3') return "`RTTI Class Hierarchy Descriptor'";
                if (r == '4') return "`RTTI Complete Object Locator'";
                throw Fail{};
            }
            case 'U': return "operator new[]";
            case 'V': return "operator delete[]";
            default: throw Fail{};
            }
        }
        default: throw Fail{};
        }
    }

    // Élément d'un nom qualifié autre que le premier (portée : classe, espace de noms…).
    std::string scopeFragment()
    {
        if (isDigit(peek())) return backrefName();
        if (eat("?$")) return templateName(true);
        if (eat("?A")) { // espace de noms anonyme « ?A0x1234abcd@ »
            simpleName(false);
            const std::string n = "`anonymous namespace'";
            rememberName(n);
            return n;
        }
        if (peek() == '?') throw Fail{}; // portée locale à une fonction : non gérée
        return simpleName(true);
    }

    // Nom qualifié terminé par '@' ; « top » : premier élément pouvant être un opérateur.
    std::string qualifiedName(bool top)
    {
        Depth guard(depth_);
        Special sp = Special::None;
        std::string first;
        if (isDigit(peek())) first = backrefName();
        else if (eat("?$")) first = templateName(true);
        else if (top && eat('?')) first = operatorName(sp);
        else first = simpleName(true);
        std::vector<std::string> parts{first};
        while (!eat('@')) parts.push_back(scopeFragment());
        if (sp != Special::None) {
            if (parts.size() < 2) throw Fail{};
            std::string cls = parts[1];
            if (const size_t lt = cls.find('<'); lt != std::string::npos) cls.resize(lt);
            parts[0] = (sp == Special::Dtor ? "~" : "") + cls;
        }
        std::string out;
        for (size_t i = parts.size(); i-- > 0;) {
            out += parts[i];
            if (i) out += "::";
        }
        return out;
    }

    static std::string cvSuffix(char cv)
    {
        switch (cv) {
        case 'B': case 'R': case 'J': case 'N': case 'V': return " const";
        case 'C': case 'S': case 'K': case 'O': case 'W': return " volatile";
        case 'D': case 'T': case 'L': case 'P': case 'X': return " const volatile";
        default: return {};
        }
    }

    // Ajoute le cv d'un type sans le répéter (« T* const » déjà constant par son code de pointeur).
    static std::string withCv(std::string t, char cv)
    {
        const std::string suffix = cvSuffix(cv);
        for (std::string_view word : {std::string_view(" const"), std::string_view(" volatile")}) {
            if (suffix.find(word) == std::string::npos) continue;
            if (t.size() >= word.size() && t.compare(t.size() - word.size(), word.size(), word) == 0) continue;
            if (word == " const" && t.size() >= 15 && t.compare(t.size() - 15, 15, " const volatile") == 0) continue;
            t += word;
        }
        return t;
    }

    void pointerQualifiers()
    {
        while (peek() == 'E' || peek() == 'I' || peek() == 'F') ++p_; // __ptr64, __restrict, __unaligned
    }

    // Type de retour (« @ » : aucun) puis liste des paramètres d'une fonction.
    std::string functionTail()
    {
        if (!eat('@')) {
            if (eat('?')) get(); // cv du retour par valeur
            type();
        }
        std::string params = paramList();
        if (!eat('Z')) eat("_E"); // spécification d'exception
        return params;
    }

    std::string functionEncoding()
    {
        const char a = get();
        bool member = false;
        if (a >= 'A' && a <= 'V') {
            const int kind = (a - 'A') % 8; // 0-1 normale, 2-3 statique, 4-5 virtuelle, 6-7 ajusteur
            member = kind != 2 && kind != 3;
            if (kind >= 6) number(); // décalage de l'ajusteur
        } else if (a != 'Y' && a != 'Z') throw Fail{};
        if (member) {
            pointerQualifiers();
            eat('G') || eat('H'); // qualificatif & / &&
            const char cv = get();
            if (cv < 'A' || cv > 'D') throw Fail{};
        }
        get(); // convention d'appel
        return functionTail();
    }

    std::string paramList()
    {
        if (eat('X')) return {};
        std::string out;
        auto add = [&](const std::string& t) {
            if (!out.empty()) out += ", ";
            out += t;
        };
        while (true) {
            if (eat('@')) break;
            if (eat('Z')) {
                add("...");
                break;
            }
            if (isDigit(peek())) {
                const size_t i = size_t(get() - '0');
                if (i >= types_.size()) throw Fail{};
                add(types_[i]);
                continue;
            }
            const size_t start = p_;
            const std::string t = type();
            rememberType(t, p_ - start);
            add(t);
        }
        return out;
    }

    // Tableau (après 'Y') : nombre de dimensions, dimensions, type des éléments.
    std::pair<std::string, std::string> arrayParts()
    {
        const int dims = std::stoi(number());
        if (dims <= 0 || dims > 8) throw Fail{};
        std::string sizes;
        for (int i = 0; i < dims; ++i) sizes += "[" + number() + "]";
        return {type(), sizes};
    }

    std::string pointer(const char* symbol, bool constPointer)
    {
        if (eat('6')) { // pointeur de fonction
            get();
            std::string ret = "void";
            if (!eat('@')) {
                if (eat('?')) get();
                ret = type();
            }
            std::string params = paramList();
            if (!eat('Z')) eat("_E");
            return ret + " (" + symbol + ")(" + params + ")";
        }
        pointerQualifiers();
        const char cv = get();
        if (peek() == 'Y' && cv >= 'A' && cv <= 'D') { // pointeur ou référence vers un tableau : T (*)[N]
            ++p_;
            auto [elem, sizes] = arrayParts();
            return elem + cvSuffix(cv) + " (" + symbol + (constPointer ? " const" : "") + ")" + sizes;
        }
        std::string cls;
        if (cv >= 'Q' && cv <= 'T') cls = qualifiedName(false); // pointeur de membre de données
        else if (cv < 'A' || cv > 'D') throw Fail{};
        std::string out = withCv(type(), cv);
        out += cls.empty() ? symbol : " " + cls + "::" + symbol;
        if (constPointer) out += " const";
        return out;
    }

    std::string type()
    {
        Depth guard(depth_);
        const char c = get();
        switch (c) {
        case 'C': return "signed char";
        case 'D': return "char";
        case 'E': return "unsigned char";
        case 'F': return "short";
        case 'G': return "unsigned short";
        case 'H': return "int";
        case 'I': return "unsigned int";
        case 'J': return "long";
        case 'K': return "unsigned long";
        case 'M': return "float";
        case 'N': return "double";
        case 'O': return "long double";
        case 'X': return "void";
        case '_': {
            switch (get()) {
            case 'D': return "__int8";
            case 'E': return "unsigned __int8";
            case 'F': return "__int16";
            case 'G': return "unsigned __int16";
            case 'H': return "__int32";
            case 'I': return "unsigned __int32";
            case 'J': return "__int64";
            case 'K': return "unsigned __int64";
            case 'L': return "__int128";
            case 'M': return "unsigned __int128";
            case 'N': return "bool";
            case 'Q': return "char8_t";
            case 'S': return "char16_t";
            case 'U': return "char32_t";
            case 'W': return "wchar_t";
            default: throw Fail{};
            }
        }
        case 'T': case 'U': case 'V': return qualifiedName(false); // union, struct, class
        case 'W':
            get(); // type sous-jacent de l'énumération
            return qualifiedName(false);
        case 'P': return pointer("*", false);
        case 'Q': return pointer("*", true);
        case 'R': return pointer("*", false) + " volatile";
        case 'S': return pointer("*", true) + " volatile";
        case 'A': return pointer("&", false);
        case 'B': return pointer("&", false) + " volatile";
        case 'Y': {
            auto [elem, sizes] = arrayParts();
            return elem + sizes;
        }
        case '?': { // type qualifié (retour par valeur, arguments de modèle)
            const char cv = get();
            return type() + cvSuffix(cv);
        }
        case '$':
            if (eat("$Q")) return pointer("&&", false);
            if (eat("$R")) return pointer("&&", false) + " volatile";
            if (eat("$T")) return "std::nullptr_t";
            if (eat("$A6")) { // type fonction
                get();
                std::string ret = "void";
                if (!eat('@')) {
                    if (eat('?')) get();
                    ret = type();
                }
                std::string params = paramList();
                if (!eat('Z')) eat("_E");
                return ret + "(" + params + ")";
            }
            if (eat("$B")) return type();
            if (eat("$C")) {
                const char cv = get();
                return type() + cvSuffix(cv);
            }
            throw Fail{};
        default: throw Fail{};
        }
    }
};

} // namespace

std::optional<std::string> demangleMsvc(std::string_view name)
{
    if (name.size() < 2 || name[0] != '?') return std::nullopt;
    try {
        return Msvc(name).run();
    } catch (const Fail&) {
    } catch (const std::exception&) { // std::stoi
    }
    return std::nullopt;
}

std::optional<std::string> undecorateC(std::string_view name)
{
    // __stdcall « _nom@12 », __fastcall « @nom@12 », __vectorcall « nom@@16 » (32 bits).
    const size_t at = name.rfind('@');
    if (at == std::string_view::npos || at + 1 >= name.size() || at == 0) return std::nullopt;
    // Octets de paramètres : nombre décimal court, multiple de 4 (exclut « __real@4000000000000000 »).
    if (name.size() - at - 1 > 4) return std::nullopt;
    unsigned bytes = 0;
    for (size_t i = at + 1; i < name.size(); ++i) {
        if (name[i] < '0' || name[i] > '9') return std::nullopt;
        bytes = bytes * 10 + unsigned(name[i] - '0');
    }
    if (bytes % 4 != 0) return std::nullopt;
    std::string_view base = name.substr(0, at);
    if (name[0] == '_' || name[0] == '@') base.remove_prefix(1);
    else if (base.size() >= 2 && base.back() == '@') base.remove_suffix(1);
    else return std::nullopt;
    if (base.empty() || base.find('@') != std::string_view::npos || base.find('?') != std::string_view::npos)
        return std::nullopt;
    return std::string(base);
}

} // namespace cm
