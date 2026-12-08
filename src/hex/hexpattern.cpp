#include "hexpattern.hpp"

#include "hexcore.hpp"
#include "i18n.hpp"

#include <charconv>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <stdexcept>

using cm::T;

namespace hex::tpl {

namespace {

// ====================================================================== lexique

enum class Tok { End, Ident, Number, Float, String, Char, Punct };

struct Token {
    Tok kind = Tok::End;
    std::string text;
    uint64_t num = 0;
    double fnum = 0;
    int line = 1;
};

struct Error : std::runtime_error {
    int line;
    Error(const std::string& m, int l) : std::runtime_error(m), line(l) {}
};

std::string fmt(const char* f, const std::string& a)
{
    std::string s = f;
    const size_t p = s.find("%1");
    if (p != std::string::npos) s.replace(p, 2, a);
    return s;
}

std::vector<Token> lex(const std::string& s)
{
    std::vector<Token> out;
    int line = 1;
    size_t i = 0;
    static const char* puncts[] = {"<<=", ">>=", "::", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "[[", "]]",
                                   "+=",  "-=",  "++", "--"};
    while (i < s.size()) {
        const char c = s[i];
        if (c == '\n') {
            ++line;
            ++i;
            continue;
        }
        if (std::isspace(static_cast<unsigned char>(c))) {
            ++i;
            continue;
        }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '/') {
            while (i < s.size() && s[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            i += 2;
            while (i + 1 < s.size() && !(s[i] == '*' && s[i + 1] == '/')) {
                if (s[i] == '\n') ++line;
                ++i;
            }
            i += 2;
            continue;
        }
        Token t;
        t.line = line;
        if (std::isalpha(static_cast<unsigned char>(c)) || c == '_' || c == '$' || c == '#') {
            size_t j = i + 1;
            while (j < s.size() && (std::isalnum(static_cast<unsigned char>(s[j])) || s[j] == '_')) ++j;
            t.kind = Tok::Ident;
            t.text = s.substr(i, j - i);
            i = j;
        } else if (std::isdigit(static_cast<unsigned char>(c))) {
            size_t j = i;
            int base = 10;
            if (c == '0' && i + 1 < s.size() && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
                base = 16;
                j += 2;
            } else if (c == '0' && i + 1 < s.size() && (s[i + 1] == 'b' || s[i + 1] == 'B')) {
                base = 2;
                j += 2;
            }
            const size_t digits = j;
            bool isFloat = false;
            while (j < s.size()) {
                const char d = s[j];
                if (std::isxdigit(static_cast<unsigned char>(d)) && (base == 16 || std::isdigit(static_cast<unsigned char>(d)) ||
                                                                      (base == 10 && (d == 'e' || d == 'E'))))
                    ++j;
                else if (d == '\'' || d == '_') ++j;
                else if (base == 10 && d == '.' && j + 1 < s.size() && std::isdigit(static_cast<unsigned char>(s[j + 1]))) {
                    isFloat = true;
                    ++j;
                } else break;
            }
            std::string digitsText;
            for (size_t k = digits; k < j; ++k)
                if (s[k] != '\'' && s[k] != '_') digitsText += s[k];
            if (isFloat || (base == 10 && digitsText.find_first_of("eE") != std::string::npos)) {
                t.kind = Tok::Float;
                // Indépendant de la locale (strtod attend une virgule en français).
                std::from_chars(digitsText.data(), digitsText.data() + digitsText.size(), t.fnum);
            } else {
                t.kind = Tok::Number;
                try {
                    t.num = std::stoull(digitsText, nullptr, base);
                } catch (...) {
                    throw Error(T("Nombre invalide."), line);
                }
            }
            // Suffixes C (u, l, ul…).
            while (j < s.size() && (s[j] == 'u' || s[j] == 'U' || s[j] == 'l' || s[j] == 'L')) ++j;
            i = j;
        } else if (c == '"' || c == '\'') {
            size_t j = i + 1;
            std::string v;
            while (j < s.size() && s[j] != c) {
                if (s[j] == '\\' && j + 1 < s.size()) {
                    ++j;
                    switch (s[j]) {
                    case 'n': v += '\n'; break;
                    case 't': v += '\t'; break;
                    case 'r': v += '\r'; break;
                    case '0': v += '\0'; break;
                    case 'x':
                        if (j + 2 < s.size()) {
                            v += static_cast<char>(std::stoi(s.substr(j + 1, 2), nullptr, 16));
                            j += 2;
                        }
                        break;
                    default: v += s[j]; break;
                    }
                } else v += s[j];
                ++j;
            }
            if (j >= s.size()) throw Error(T("Chaîne non terminée."), line);
            if (c == '\'') {
                t.kind = Tok::Char;
                t.num = v.empty() ? 0 : static_cast<uint8_t>(v[0]);
            } else {
                t.kind = Tok::String;
                t.text = v;
            }
            i = j + 1;
        } else {
            t.kind = Tok::Punct;
            bool found = false;
            for (const char* p : puncts) {
                const size_t n = std::strlen(p);
                if (s.compare(i, n, p) == 0) {
                    t.text = p;
                    i += n;
                    found = true;
                    break;
                }
            }
            if (!found) {
                t.text = std::string(1, c);
                ++i;
            }
        }
        out.push_back(std::move(t));
    }
    Token end;
    end.line = line;
    out.push_back(end);
    return out;
}

// ====================================================================== syntaxe

struct Expr;
using ExprP = std::shared_ptr<Expr>;
struct Expr {
    enum class K { Num, Float, Str, Ident, Dollar, Parent, Member, Index, Unary, Binary, Ternary, Call, Scoped, SizeOf };
    K k = K::Num;
    std::string name; // identifiant, opérateur, fonction
    uint64_t num = 0;
    double fnum = 0;
    std::vector<ExprP> args;
    int line = 0;
};

struct TypeRef {
    std::string name;
    int endian = 0; // 0 : hérité, 1 : petit, 2 : grand
    int line = 0;
};

struct Attrs {
    uint32_t color = 0;
    std::string display, comment;
    bool hidden = false;
};

struct Stmt;
using Body = std::vector<Stmt>;
struct Stmt {
    enum class K { Field, Computed, If, While, Padding, SetCursor, Block } k = K::Field;
    TypeRef type;
    std::string name;
    bool array = false;
    ExprP count; // nul avec array : chaîne terminée par zéro
    std::vector<ExprP> args;
    ExprP at;
    Attrs attrs;
    ExprP cond;
    std::shared_ptr<Body> then, els;
    int line = 0;
};

struct Scalar {
    int size = 1;
    enum Cls { U, I, F, Bool, Char, Char16 } cls = U;
};

struct EnumDef {
    TypeRef base;
    std::shared_ptr<std::vector<std::pair<std::string, int64_t>>> values = std::make_shared<std::vector<std::pair<std::string, int64_t>>>();
};

struct StructDef {
    bool isUnion = false;
    std::shared_ptr<Body> body;
    std::vector<std::string> params;
};

struct FunctionDef {
    std::vector<std::string> params;
    ExprP result;
};

struct BitDef {
    std::vector<std::pair<std::string, ExprP>> fields;
};

const std::map<std::string, Scalar>& builtins()
{
    static const std::map<std::string, Scalar> m = [] {
        std::map<std::string, Scalar> b;
        using S = Scalar;
        for (int n : {1, 2, 3, 4, 6, 8}) {
            b["u" + std::to_string(n * 8)] = {n, S::U};
            b["i" + std::to_string(n * 8)] = {n, S::I};
            b["s" + std::to_string(n * 8)] = {n, S::I};
            b["uint" + std::to_string(n * 8)] = {n, S::U};
            b["int" + std::to_string(n * 8)] = {n, S::I};
            b["uint" + std::to_string(n * 8) + "_t"] = {n, S::U};
            b["int" + std::to_string(n * 8) + "_t"] = {n, S::I};
        }
        // Noms de 010 Editor et de Windows.
        b["uchar"] = b["ubyte"] = b["UCHAR"] = b["BYTE"] = {1, S::U};
        b["byte"] = b["CHAR"] = {1, S::I};
        b["ushort"] = b["WORD"] = b["USHORT"] = {2, S::U};
        b["short"] = b["SHORT"] = {2, S::I};
        b["uint"] = b["ulong"] = b["DWORD"] = b["UINT"] = b["ULONG"] = {4, S::U};
        b["int"] = b["long"] = b["INT"] = b["LONG"] = {4, S::I};
        b["uint64"] = b["uquad"] = b["QWORD"] = b["UINT64"] = b["ULONGLONG"] = {8, S::U};
        b["int64"] = b["quad"] = b["INT64"] = b["LONGLONG"] = {8, S::I};
        b["float"] = b["f32"] = b["FLOAT"] = {4, S::F};
        b["double"] = b["f64"] = b["DOUBLE"] = {8, S::F};
        b["hfloat"] = b["f16"] = b["half"] = {2, S::F};
        b["bool"] = {1, S::Bool};
        b["char"] = {1, S::Char};
        b["wchar_t"] = b["char16"] = b["wchar"] = {2, S::Char16};
        return b;
    }();
    return m;
}

class Parser {
public:
    explicit Parser(std::vector<Token> toks) : t_(std::move(toks)) {}

    std::map<std::string, StructDef> structs;
    std::map<std::string, EnumDef> enums;
    std::map<std::string, BitDef> bitfields;
    std::map<std::string, TypeRef> aliases;
    std::map<std::string, FunctionDef> functions;
    Body program; // champs et instructions au niveau global (dans l'ordre)
    bool bigEndian = false;

    void parse()
    {
        while (!at(Tok::End)) topLevel();
    }

private:
    std::vector<Token> t_;
    size_t p_ = 0;
    int anon_ = 0;

    const Token& cur() const { return t_[p_]; }
    const Token& peek(size_t k) const { return p_ + k < t_.size() ? t_[p_ + k] : t_.back(); }
    bool at(Tok k) const { return cur().kind == k; }
    bool is(const char* s) const { return (cur().kind == Tok::Punct || cur().kind == Tok::Ident) && cur().text == s; }
    bool accept(const char* s)
    {
        if (!is(s)) return false;
        ++p_;
        return true;
    }
    void expect(const char* s)
    {
        if (!accept(s)) throw Error(fmt(T("« %1 » attendu."), s) + " " + near(), cur().line);
    }
    std::string near() const
    {
        if (at(Tok::End)) return T("(fin du modèle)");
        return fmt(T("(trouvé « %1 »)"), cur().text.empty() ? std::to_string(cur().num) : cur().text);
    }
    std::string ident()
    {
        if (!at(Tok::Ident)) throw Error(T("Nom attendu.") + std::string(" ") + near(), cur().line);
        return t_[p_++].text;
    }

    std::vector<std::string> parameters()
    {
        std::vector<std::string> names;
        expect("(");
        if (!accept(")")) {
            do {
                const int line = cur().line;
                const auto name = ident();
                if (std::find(names.begin(), names.end(), name) != names.end())
                    throw Error(fmt(T("Paramètre en double : %1."), name), line);
                names.push_back(name);
            } while (accept(","));
            expect(")");
        }
        return names;
    }

    // La parenthèse ouvrante a déjà été consommée.
    std::vector<ExprP> arguments()
    {
        std::vector<ExprP> args;
        if (!accept(")")) {
            do args.push_back(expr());
            while (accept(","));
            expect(")");
        }
        return args;
    }

    void topLevel()
    {
        if (accept("#pragma")) {
            const int line = cur().line;
            const std::string what = ident();
            if (what == "endian") {
                const std::string v = ident();
                bigEndian = v == "big";
            }
            // Autres directives ignorées, jusqu'à la fin de la ligne.
            while (!at(Tok::End) && cur().line == line) ++p_;
            return;
        }
        if (is("#include") || is("import")) throw Error(T("Les inclusions de fichiers ne sont pas gérées."), cur().line);
        if (accept(";")) return;
        if (is("fn") && peek(1).kind == Tok::Ident && peek(2).text == "(") {
            ++p_;
            const int line = cur().line;
            const auto name = ident();
            auto params = parameters();
            expect("{");
            expect("return");
            auto result = expr();
            expect(";");
            expect("}");
            if (!functions.emplace(name, FunctionDef{std::move(params), result}).second)
                throw Error(fmt(T("Fonction en double : %1."), name), line);
            return;
        }
        if (is("struct") || is("union")) {
            // Définition (struct Nom { … };) ou champ (struct Nom champ;).
            if (peek(1).kind == Tok::Ident && (peek(2).text == "{" || peek(2).text == "(")) {
                const bool u = cur().text == "union";
                p_ += 1;
                const std::string name = ident();
                auto params = is("(") ? parameters() : std::vector<std::string>{};
                structs[name] = {u, block(), std::move(params)};
                accept(";");
                return;
            }
            ++p_; // « struct » devant un type : ignoré
        } else if (is("enum") && (peek(2).text == "{" || peek(2).text == ":" || peek(1).text == "<")) {
            ++p_;
            parseEnum(std::nullopt);
            accept(";");
            return;
        } else if (accept("bitfield")) {
            const std::string name = ident();
            parseBitfield(name);
            accept(";");
            return;
        } else if (accept("using")) {
            const std::string name = ident();
            expect("=");
            aliases[name] = typeRef();
            expect(";");
            return;
        } else if (accept("typedef")) {
            parseTypedef();
            return;
        }
        statement(program);
    }

    void parseTypedef()
    {
        if (is("struct") || is("union")) {
            const bool u = cur().text == "union";
            ++p_;
            if (at(Tok::Ident) && peek(1).text == "{") ++p_; // étiquette
            auto body = block();
            const std::string name = ident();
            structs[name] = {u, body, {}};
            expect(";");
            return;
        }
        if (accept("enum")) {
            parseEnum(std::nullopt, true);
            return;
        }
        const TypeRef base = typeRef();
        const std::string name = ident();
        aliases[name] = base;
        expect(";");
    }

    // enum Nom : type { A = 1, B }  ou (010) enum <type> Nom { … } ; typedef : le nom vient après.
    void parseEnum(std::optional<std::string>, bool typedefForm = false)
    {
        EnumDef def;
        def.base.name = "u32";
        if (accept("<")) {
            def.base = typeRef();
            expect(">");
        }
        std::string name;
        if (at(Tok::Ident)) name = ident();
        if (accept(":")) def.base = typeRef();
        expect("{");
        int64_t next = 0;
        while (!accept("}")) {
            const std::string n = ident();
            if (accept("=")) next = static_cast<int64_t>(constExpr());
            def.values->push_back({n, next++});
            if (!accept(",")) {
                expect("}");
                break;
            }
        }
        if (typedefForm) {
            name = ident();
            expect(";");
        }
        if (name.empty()) name = "enum" + std::to_string(++anon_);
        enums[name] = def;
    }

    void parseBitfield(const std::string& name)
    {
        BitDef def;
        expect("{");
        while (!accept("}")) {
            std::string n = ident();
            // ImHex accepte « type nom : bits; » : le type est ignoré.
            if (at(Tok::Ident)) n = ident();
            expect(":");
            def.fields.push_back({n, expr()});
            expect(";");
        }
        bitfields[name] = def;
    }

    // Expression évaluée tout de suite (valeurs d'énumération) : nombres et opérations simples.
    uint64_t constExpr()
    {
        ExprP e = expr();
        std::function<int64_t(const Expr&)> ev = [&](const Expr& x) -> int64_t {
            switch (x.k) {
            case Expr::K::Num: return static_cast<int64_t>(x.num);
            case Expr::K::Unary:
                if (x.name == "-") return -ev(*x.args[0]);
                if (x.name == "~") return ~ev(*x.args[0]);
                return ev(*x.args[0]);
            case Expr::K::Binary: {
                const int64_t a = ev(*x.args[0]), b = ev(*x.args[1]);
                if (x.name == "+") return a + b;
                if (x.name == "-") return a - b;
                if (x.name == "*") return a * b;
                if (x.name == "<<") return a << b;
                if (x.name == ">>") return a >> b;
                if (x.name == "|") return a | b;
                if (x.name == "&") return a & b;
                if (x.name == "/" && b) return a / b;
                break;
            }
            default: break;
            }
            throw Error(T("Valeur constante attendue."), x.line);
        };
        return static_cast<uint64_t>(ev(*e));
    }

    TypeRef typeRef()
    {
        TypeRef t;
        t.line = cur().line;
        if (accept("le")) t.endian = 1;
        else if (accept("be")) t.endian = 2;
        accept("struct");
        accept("enum");
        t.name = ident();
        // Noms qualifiés (std::u32…) : seule la dernière partie compte.
        while (accept("::")) t.name = ident();
        // Types du C en plusieurs mots.
        if (t.name == "unsigned" || t.name == "signed") {
            const bool u = t.name == "unsigned";
            std::string base = at(Tok::Ident) ? ident() : "int";
            if (base == "long" && is("long")) {
                ++p_;
                base = "int64";
            }
            static const std::map<std::string, std::string> us = {{"char", "u8"}, {"short", "u16"}, {"int", "u32"}, {"long", "u32"}, {"int64", "u64"}};
            static const std::map<std::string, std::string> ss = {{"char", "i8"}, {"short", "i16"}, {"int", "i32"}, {"long", "i32"}, {"int64", "i64"}};
            auto& m = u ? us : ss;
            auto it = m.find(base);
            if (it == m.end()) throw Error(T("Type inconnu."), t.line);
            t.name = it->second;
        } else if (t.name == "long" && is("long")) {
            ++p_;
            t.name = "i64";
        }
        return t;
    }

    std::shared_ptr<Body> block()
    {
        auto body = std::make_shared<Body>();
        expect("{");
        while (!accept("}")) {
            if (at(Tok::End)) throw Error(T("« } » manquant."), cur().line);
            statement(*body);
        }
        return body;
    }

    std::shared_ptr<Body> blockOrStatement()
    {
        if (is("{")) return block();
        auto body = std::make_shared<Body>();
        statement(*body);
        return body;
    }

    Attrs attributes()
    {
        Attrs a;
        while (accept("[[")) {
            do {
                const std::string n = ident();
                std::vector<ExprP> args;
                if (accept("(")) {
                    if (!accept(")")) {
                        do args.push_back(expr());
                        while (accept(","));
                        expect(")");
                    }
                }
                auto str = [&]() -> std::string { return !args.empty() && args[0]->k == Expr::K::Str ? args[0]->name : std::string(); };
                if (n == "color" || n == "colour") {
                    std::string v = str();
                    if (v.empty() && !args.empty() && args[0]->k == Expr::K::Num) a.color = static_cast<uint32_t>(args[0]->num) & 0xFFFFFF;
                    else if (!v.empty()) {
                        if (v[0] == '#') v.erase(0, 1);
                        a.color = static_cast<uint32_t>(std::strtoul(v.c_str(), nullptr, 16)) & 0xFFFFFF;
                    }
                    if (!a.color) a.color = 1; // noir demandé : différent de « aucune couleur »
                } else if (n == "name") a.display = str();
                else if (n == "comment") a.comment = str();
                else if (n == "hidden") a.hidden = true;
                // Autres attributs (format, transform…) : ignorés.
            } while (accept(","));
            expect("]]");
        }
        return a;
    }

    void statement(Body& body)
    {
        Stmt s;
        s.line = cur().line;
        if (accept(";")) return;
        if (is("{")) {
            s.k = Stmt::K::Block;
            s.then = block();
            body.push_back(s);
            return;
        }
        if (is("let") && (peek(1).text == "char" || peek(2).text == "=")) {
            ++p_;
            s.k = Stmt::K::Computed;
            s.type.name = accept("char") ? "char" : "i64";
            s.name = ident();
            expect("=");
            s.cond = expr();
            expect(";");
            body.push_back(s);
            return;
        }
        if (accept("if")) {
            s.k = Stmt::K::If;
            expect("(");
            s.cond = expr();
            expect(")");
            s.then = blockOrStatement();
            if (accept("else")) s.els = blockOrStatement();
            body.push_back(s);
            return;
        }
        if (accept("while")) {
            s.k = Stmt::K::While;
            expect("(");
            s.cond = expr();
            expect(")");
            s.then = blockOrStatement();
            body.push_back(s);
            return;
        }
        if (is("$") && (peek(1).text == "=" || peek(1).text == "+=")) {
            ++p_;
            s.k = Stmt::K::SetCursor;
            const bool add = cur().text == "+=";
            ++p_;
            s.cond = expr();
            if (add) {
                auto sum = std::make_shared<Expr>();
                sum->k = Expr::K::Binary;
                sum->name = "+";
                auto d = std::make_shared<Expr>();
                d->k = Expr::K::Dollar;
                sum->args = {d, s.cond};
                s.cond = sum;
            }
            expect(";");
            body.push_back(s);
            return;
        }
        if (is("padding") && peek(1).text == "[") {
            ++p_;
            s.k = Stmt::K::Padding;
            expect("[");
            s.count = expr();
            expect("]");
            expect(";");
            body.push_back(s);
            return;
        }
        // Définitions locales (struct dans une struct) : enregistrées globalement.
        if ((is("struct") || is("union")) && peek(1).kind == Tok::Ident && (peek(2).text == "{" || peek(2).text == "(")) {
            topLevel();
            return;
        }
        if (is("enum") && (peek(2).text == "{" || peek(2).text == ":")) {
            ++p_;
            parseEnum(std::nullopt);
            accept(";");
            return;
        }
        // Champ : type nom[taille] @ position [[attributs]];  (plusieurs noms séparés par des virgules)
        s.k = Stmt::K::Field;
        s.type = typeRef();
        for (;;) {
            Stmt f = s;
            f.line = cur().line;
            f.name = ident();
            if (accept("(")) f.args = arguments();
            if (accept("[")) {
                f.array = true;
                if (!accept("]")) {
                    f.count = expr();
                    expect("]");
                }
            }
            if (accept("@")) f.at = expr();
            f.attrs = attributes();
            body.push_back(f);
            if (!accept(",")) break;
        }
        expect(";");
    }

    // ------------------------------------------------------------ expressions
    ExprP make(Expr::K k, std::string name = {}, std::vector<ExprP> args = {})
    {
        auto e = std::make_shared<Expr>();
        e->k = k;
        e->name = std::move(name);
        e->args = std::move(args);
        e->line = cur().line;
        return e;
    }

public:
    ExprP expr() { return ternary(); }

private:
    ExprP ternary()
    {
        ExprP c = binary(0);
        if (accept("?")) {
            ExprP a = expr();
            expect(":");
            ExprP b = expr();
            return make(Expr::K::Ternary, "?", {c, a, b});
        }
        return c;
    }

    ExprP binary(int level)
    {
        static const std::vector<std::vector<const char*>> levels = {
            {"||"}, {"&&"}, {"|"}, {"^"}, {"&"}, {"==", "!="}, {"<", ">", "<=", ">="}, {"<<", ">>"}, {"+", "-"}, {"*", "/", "%"}};
        if (level >= static_cast<int>(levels.size())) return unary();
        ExprP l = binary(level + 1);
        for (;;) {
            const char* op = nullptr;
            if (cur().kind == Tok::Punct)
                for (const char* o : levels[static_cast<size_t>(level)])
                    if (cur().text == o) op = o;
            if (!op) return l;
            ++p_;
            ExprP r = binary(level + 1);
            l = make(Expr::K::Binary, op, {l, r});
        }
    }

    ExprP unary()
    {
        for (const char* op : {"-", "!", "~", "+"})
            if (cur().kind == Tok::Punct && cur().text == op) {
                ++p_;
                return make(Expr::K::Unary, op, {unary()});
            }
        return postfix();
    }

    ExprP postfix()
    {
        ExprP e = primary();
        for (;;) {
            if (accept(".")) {
                auto m = make(Expr::K::Member, ident(), {e});
                e = m;
            } else if (accept("[")) {
                ExprP idx = expr();
                expect("]");
                e = make(Expr::K::Index, {}, {e, idx});
            } else return e;
        }
    }

    ExprP primary()
    {
        const Token& t = cur();
        if (t.kind == Tok::Number || t.kind == Tok::Char) {
            auto e = make(Expr::K::Num);
            e->num = t.num;
            ++p_;
            return e;
        }
        if (t.kind == Tok::Float) {
            auto e = make(Expr::K::Float);
            e->fnum = t.fnum;
            ++p_;
            return e;
        }
        if (t.kind == Tok::String) {
            auto e = make(Expr::K::Str, t.text);
            ++p_;
            return e;
        }
        if (accept("(")) {
            ExprP e = expr();
            expect(")");
            return e;
        }
        if (accept("$")) return make(Expr::K::Dollar);
        if (accept("true")) {
            auto e = make(Expr::K::Num);
            e->num = 1;
            return e;
        }
        if (accept("false")) return make(Expr::K::Num);
        if (accept("parent")) return make(Expr::K::Parent);
        if (is("sizeof") || is("addressof")) {
            const std::string fn = ident();
            expect("(");
            // sizeof(type) ou sizeof(champ) : décidé à l'exécution.
            ExprP inner = expr();
            expect(")");
            return make(fn == "sizeof" ? Expr::K::SizeOf : Expr::K::Call, fn, {inner});
        }
        std::string name = ident();
        // Noms qualifiés : Enum::Valeur, std::mem::size().
        std::vector<std::string> parts{name};
        while (accept("::")) parts.push_back(ident());
        if (accept("(")) {
            return make(Expr::K::Call, parts.back(), arguments());
        }
        if (parts.size() > 1) {
            auto e = make(Expr::K::Scoped, parts[parts.size() - 2]);
            auto v = make(Expr::K::Ident, parts.back());
            e->args = {v};
            return e;
        }
        return make(Expr::K::Ident, name);
    }
};

// ====================================================================== exécution

struct Value {
    enum K { Int, Float, Str } k = Int;
    int64_t i = 0;
    double f = 0;
    std::string s;
    static Value of(int64_t v)
    {
        Value r;
        r.i = v;
        return r;
    }
    double asDouble() const { return k == Float ? f : static_cast<double>(i); }
    int64_t asInt() const { return k == Float ? static_cast<int64_t>(f) : i; }
    bool truthy() const { return k == Str ? !s.empty() : k == Float ? f != 0 : i != 0; }
};

const uint32_t kPalette[] = {0xE68A35, 0x4FA3E0, 0x7CC36A, 0xC678DD, 0xE5C07B, 0x56B6C2, 0xE06C75, 0x98C379, 0xD19A66, 0x61AFEF};

class Runner {
public:
    Runner(const Parser& p, const ByteSource& src, uint64_t base, Result& r) : p_(p), src_(src), base_(base), r_(r) {}

    void run()
    {
        uint64_t cursor = base_;
        Frame top{nullptr, &r_.roots, cursor, p_.bigEndian};
        exec(p_.program, top);
    }

private:
    using Bindings = std::map<std::string, Value>;

    struct Frame {
        Node* node;                                 // structure en cours (nul : niveau global)
        std::vector<std::unique_ptr<Node>>* fields; // où ajouter les champs
        uint64_t cursor;
        bool big;
        uint64_t unionEnd = 0;
        bool isUnion = false;
        uint64_t start = 0;
        const Bindings* bindings = nullptr;
        int callDepth = 0;
    };

    const Parser& p_;
    const ByteSource& src_;
    uint64_t base_;
    Result& r_;
    int depth_ = 0;
    unsigned functionCalls_ = 0;
    std::vector<Frame*> frames_;

    void count(int line)
    {
        if (++r_.nodes > 500000) throw Error(T("Trop de champs (500 000 au plus)."), line);
    }

    void readAt(uint64_t at, void* out, size_t n, int line) const
    {
        std::vector<bool> ok;
        src_.read(at, static_cast<uint8_t*>(out), n, &ok);
        for (bool b : ok)
            if (!b) {
                char buf[48];
                std::snprintf(buf, sizeof buf, "0x%llX", static_cast<unsigned long long>(at));
                throw Error(fmt(T("Lecture impossible en %1 (au-delà des données ?)."), buf), line);
            }
    }

    uint64_t readUnsigned(uint64_t at, int size, bool big, int line) const
    {
        uint8_t b[8] = {};
        readAt(at, b, static_cast<size_t>(size), line);
        uint64_t v = 0;
        for (int i = 0; i < size; ++i) v |= uint64_t(b[big ? size - 1 - i : i]) << (8 * i);
        return v;
    }

    // Résolution d'un type : scalaire, énumération, structure, champ de bits.
    struct Resolved {
        std::optional<Scalar> scalar;
        const EnumDef* en = nullptr;
        const StructDef* st = nullptr;
        const BitDef* bits = nullptr;
        std::string name;
        int endian = 0;
    };
    Resolved resolve(const TypeRef& t, int line) const
    {
        Resolved r;
        r.name = t.name;
        r.endian = t.endian;
        std::string n = t.name;
        for (int guard = 0; guard < 32; ++guard) {
            auto a = p_.aliases.find(n);
            if (a == p_.aliases.end()) break;
            if (!r.endian) r.endian = a->second.endian;
            n = a->second.name;
        }
        if (auto it = builtins().find(n); it != builtins().end()) r.scalar = it->second;
        else if (auto e = p_.enums.find(n); e != p_.enums.end()) {
            r.en = &e->second;
            Resolved b = resolve(e->second.base, line);
            if (!b.scalar) throw Error(T("Type de base d'une énumération invalide."), line);
            r.scalar = b.scalar;
            if (!r.endian) r.endian = b.endian;
        } else if (auto s = p_.structs.find(n); s != p_.structs.end()) r.st = &s->second;
        else if (auto b = p_.bitfields.find(n); b != p_.bitfields.end()) r.bits = &b->second;
        else throw Error(fmt(T("Type inconnu : %1."), t.name), line);
        return r;
    }

    static std::string hexText(uint64_t v)
    {
        char buf[32];
        std::snprintf(buf, sizeof buf, "0x%llX", static_cast<unsigned long long>(v));
        return buf;
    }

    static std::string charLiteral(uint32_t c)
    {
        if (c >= 0x20 && c < 0x7F) return std::string("'") + static_cast<char>(c) + "'";
        char buf[16];
        std::snprintf(buf, sizeof buf, "'\\x%02X'", c & 0xFF);
        return buf;
    }

    // Lit un scalaire à 'at' dans 'n'.
    void readScalar(Node& n, const Scalar& s, uint64_t at, bool big, int line) const
    {
        n.offset = at;
        n.size = static_cast<uint64_t>(s.size);
        n.bigEndian = big;
        const uint64_t u = readUnsigned(at, s.size, big, line);
        n.u = u;
        const uint64_t sign = s.size >= 8 ? 0 : uint64_t(1) << (8 * s.size - 1);
        n.i = s.size >= 8 ? static_cast<int64_t>(u) : static_cast<int64_t>((u ^ sign) - sign);
        switch (s.cls) {
        case Scalar::U:
            n.kind = Node::Kind::Unsigned;
            n.value = std::to_string(u) + " (" + hexText(u) + ")";
            n.f = static_cast<double>(u);
            break;
        case Scalar::I:
            n.kind = Node::Kind::Signed;
            n.value = std::to_string(n.i);
            n.f = static_cast<double>(n.i);
            break;
        case Scalar::F: {
            n.kind = Node::Kind::Float;
            if (s.size == 4) {
                float f;
                uint32_t v = static_cast<uint32_t>(u);
                std::memcpy(&f, &v, 4);
                n.f = f;
            } else if (s.size == 8) std::memcpy(&n.f, &u, 8);
            else { // demi-précision
                const int e = (u >> 10) & 0x1F;
                const double m = static_cast<double>(u & 0x3FF);
                n.f = e == 0 ? std::ldexp(m, -24) : e == 31 ? (m ? NAN : INFINITY) : std::ldexp(m + 1024, e - 25);
                if (u & 0x8000) n.f = -n.f;
            }
            char buf[64];
            std::snprintf(buf, sizeof buf, "%.*g", s.size == 8 ? 17 : s.size == 4 ? 9 : 5, n.f);
            n.value = buf;
            n.i = static_cast<int64_t>(n.f);
            break;
        }
        case Scalar::Bool:
            n.kind = Node::Kind::Bool;
            n.value = u ? "true" : "false";
            break;
        case Scalar::Char:
        case Scalar::Char16:
            n.kind = Node::Kind::Char;
            n.value = charLiteral(static_cast<uint32_t>(u)) + " (" + std::to_string(u) + ")";
            break;
        }
    }

    uint32_t colorFor(size_t index) const { return kPalette[index % (sizeof kPalette / sizeof kPalette[0])]; }

    // ------------------------------------------------------------ instructions
    void exec(const Body& body, Frame& f)
    {
        for (const Stmt& s : body) {
            switch (s.k) {
            case Stmt::K::Field: field(s, f); break;
            case Stmt::K::Computed: {
                const Value v = eval(*s.cond, f);
                if (v.k != Value::Int) throw Error(T("Entier attendu pour le champ calculé."), s.line);
                count(s.line);
                auto n = std::make_unique<Node>();
                n->computed = true;
                n->name = s.name;
                n->type = s.type.name;
                n->line = s.line;
                n->parent = f.node;
                n->i = v.i;
                n->u = static_cast<uint64_t>(v.i);
                if (n->type == "char") {
                    if (v.i < 0 || v.i > 255) throw Error(T("Caractère calculé hors de la plage 0 à 255."), s.line);
                    n->kind = Node::Kind::Char;
                    n->value = charLiteral(static_cast<uint32_t>(v.i)) + " (" + hexText(n->u) + ")";
                } else {
                    n->kind = Node::Kind::Signed;
                    n->value = std::to_string(v.i);
                }
                f.fields->push_back(std::move(n));
                break;
            }
            case Stmt::K::Block: exec(*s.then, f); break;
            case Stmt::K::If:
                if (eval(*s.cond, f).truthy()) exec(*s.then, f);
                else if (s.els) exec(*s.els, f);
                break;
            case Stmt::K::While: {
                int guard = 0;
                while (eval(*s.cond, f).truthy()) {
                    if (++guard > 100000) throw Error(T("Boucle while trop longue (100 000 tours au plus)."), s.line);
                    exec(*s.then, f);
                }
                break;
            }
            case Stmt::K::Padding: {
                const int64_t n = eval(*s.count, f).asInt();
                if (n < 0) throw Error(T("Taille négative."), s.line);
                auto node = std::make_unique<Node>();
                node->kind = Node::Kind::Padding;
                node->name = "padding";
                node->type = "padding";
                node->offset = f.cursor;
                node->size = static_cast<uint64_t>(n);
                node->line = s.line;
                node->parent = f.node;
                node->hidden = true;
                count(s.line);
                advance(f, f.cursor, static_cast<uint64_t>(n));
                f.fields->push_back(std::move(node));
                break;
            }
            case Stmt::K::SetCursor: {
                const int64_t v = eval(*s.cond, f).asInt();
                if (v < 0) throw Error(T("Position négative."), s.line);
                f.cursor = base_ + static_cast<uint64_t>(v);
                break;
            }
            }
        }
    }

    void advance(Frame& f, uint64_t at, uint64_t size)
    {
        if (f.isUnion) f.unionEnd = std::max(f.unionEnd, at + size);
        else f.cursor = at + size;
    }

    // Crée un nœud pour un élément (scalaire, énumération, structure, champ de bits) à 'at'.
    std::unique_ptr<Node> instance(const Resolved& t, const std::string& name, uint64_t at, bool big, Node* parent, int line, const Bindings* bindings = nullptr)
    {
        count(line);
        auto n = std::make_unique<Node>();
        n->name = name;
        n->type = t.name;
        n->line = line;
        n->parent = parent;
        if (t.scalar) {
            readScalar(*n, *t.scalar, at, big, line);
            if (t.en) {
                n->kind = Node::Kind::Enum;
                n->enumValues = t.en->values;
                const int64_t v = t.scalar->cls == Scalar::I ? n->i : static_cast<int64_t>(n->u);
                n->i = v;
                n->value = std::to_string(v);
                for (const auto& [en, ev] : *t.en->values)
                    if (ev == v) {
                        n->value = en + " (" + std::to_string(v) + ")";
                        break;
                    }
            }
            return n;
        }
        if (t.bits) {
            n->kind = Node::Kind::Bitfield;
            n->offset = at;
            n->bigEndian = big;
            // Largeur totale puis lecture des bits (du poids faible au poids fort, comme en C sur x86).
            Frame tmp{n.get(), &n->children, at, big};
            std::vector<std::pair<std::string, int64_t>> widths;
            int64_t total = 0;
            for (const auto& [bn, be] : t.bits->fields) {
                const int64_t w = eval(*be, tmp).asInt();
                if (w < 0 || w > 64) throw Error(T("Largeur de champ de bits invalide."), line);
                widths.push_back({bn, w});
                total += w;
            }
            if (total > 64) throw Error(T("Champ de bits de plus de 64 bits."), line);
            const int bytes = static_cast<int>((total + 7) / 8);
            n->size = static_cast<uint64_t>(std::max(bytes, 1));
            const uint64_t raw = readUnsigned(at, static_cast<int>(n->size), big, line);
            n->u = raw;
            n->value = hexText(raw);
            int64_t shift = 0;
            for (const auto& [bn, w] : widths) {
                count(line);
                auto m = std::make_unique<Node>();
                m->kind = Node::Kind::BitMember;
                m->name = bn;
                m->type = w == 1 ? "bit" : std::to_string(w) + " bits";
                m->offset = at + static_cast<uint64_t>(shift / 8);
                m->size = static_cast<uint64_t>((shift % 8 + w + 7) / 8);
                m->u = w >= 64 ? raw >> shift : (raw >> shift) & ((uint64_t(1) << w) - 1);
                m->i = static_cast<int64_t>(m->u);
                m->value = std::to_string(m->u);
                m->line = line;
                m->parent = n.get();
                m->hidden = true; // coloré par le champ de bits entier
                n->children.push_back(std::move(m));
                shift += w;
            }
            return n;
        }
        // Structure ou union.
        if (++depth_ > 64) throw Error(T("Structures imbriquées trop profondément (64 niveaux)."), line);
        n->kind = t.st->isUnion ? Node::Kind::Union : Node::Kind::Struct;
        n->offset = at;
        n->bigEndian = big;
        Frame sf{n.get(), &n->children, at, big};
        sf.bindings = bindings;
        sf.isUnion = t.st->isUnion;
        sf.unionEnd = at;
        sf.start = at;
        frames_.push_back(&sf);
        try {
            exec(*t.st->body, sf);
        } catch (...) {
            frames_.pop_back();
            --depth_;
            // Taille partielle : jusqu'au dernier champ lu.
            throw;
        }
        frames_.pop_back();
        --depth_;
        const uint64_t end = sf.isUnion ? sf.unionEnd : sf.cursor;
        n->size = end > at ? end - at : 0;
        // Couleurs des champs de la structure (par ordre).
        size_t idx = 0;
        for (auto& c : n->children)
            if (!c->color && !c->hidden) c->color = colorFor(idx++);
        return n;
    }

    Bindings bind(const std::vector<std::string>& params, const std::vector<ExprP>& args, Frame& caller,
                  const std::string& name, int line)
    {
        if (args.size() != params.size())
            throw Error(fmt(T("Nombre d’arguments incorrect pour %1."), name), line);
        Bindings values;
        for (size_t i = 0; i < params.size(); ++i)
            values.emplace(params[i], eval(*args[i], caller));
        return values;
    }

    void field(const Stmt& s, Frame& f)
    {
        const Resolved t = resolve(s.type, s.line);
        Bindings bindings;
        if (t.st) bindings = bind(t.st->params, s.args, f, t.name, s.line);
        else if (!s.args.empty()) throw Error(fmt(T("Nombre d’arguments incorrect pour %1."), t.name), s.line);
        const bool big = t.endian ? t.endian == 2 : f.big;
        uint64_t at = f.cursor;
        if (s.at) {
            const Value v = eval(*s.at, f);
            if (v.asInt() < 0) throw Error(T("Position négative."), s.line);
            at = base_ + static_cast<uint64_t>(v.asInt());
        } else if (f.isUnion) at = f.start;
        std::unique_ptr<Node> node;
        if (!s.array) node = instance(t, s.name, at, big, f.node, s.line, &bindings);
        else {
            count(s.line);
            node = std::make_unique<Node>();
            node->kind = Node::Kind::Array;
            node->name = s.name;
            node->offset = at;
            node->line = s.line;
            node->parent = f.node;
            node->bigEndian = big;
            const bool chars = t.scalar && (t.scalar->cls == Scalar::Char || t.scalar->cls == Scalar::Char16) && !t.en;
            if (!s.count) {
                // Chaîne terminée par zéro.
                if (!chars) throw Error(T("Taille de tableau manquante (seuls les tableaux de char peuvent s'en passer)."), s.line);
                const int cs = t.scalar->size;
                uint64_t n = 0;
                std::string text;
                for (;; ++n) {
                    if (n > 1 << 20) throw Error(T("Chaîne sans fin (1 Mio au plus)."), s.line);
                    const uint64_t c = readUnsigned(at + n * static_cast<uint64_t>(cs), cs, big, s.line);
                    if (!c) break;
                    text += c >= 0x20 && c < 0x7F ? static_cast<char>(c) : '.';
                }
                node->kind = Node::Kind::String;
                node->type = t.name + "[]";
                node->count = n + 1;
                node->elementSize = cs;
                node->size = (n + 1) * static_cast<uint64_t>(cs);
                node->value = "\"" + text + "\"";
            } else {
                const Value cv = eval(*s.count, f);
                if (cv.asInt() < 0) throw Error(T("Taille de tableau négative."), s.line);
                const uint64_t n = static_cast<uint64_t>(cv.asInt());
                node->count = n;
                node->type = t.name + "[" + std::to_string(n) + "]";
                if (t.scalar) {
                    const int es = t.scalar->size;
                    node->elementSize = es;
                    node->size = n * static_cast<uint64_t>(es);
                    if (n > 100000000) throw Error(T("Tableau trop grand."), s.line);
                    if (chars) {
                        // Texte jusqu'au premier zéro (64 caractères affichés).
                        node->kind = Node::Kind::String;
                        std::string text;
                        for (uint64_t k = 0; k < n && k < 256; ++k) {
                            const uint64_t c = readUnsigned(at + k * static_cast<uint64_t>(es), es, big, s.line);
                            if (!c) break;
                            text += c >= 0x20 && c < 0x7F ? static_cast<char>(c) : '.';
                        }
                        if (node->size) { // tout le tableau doit être lisible
                            uint8_t last;
                            readAt(at + node->size - 1, &last, 1, s.line);
                        }
                        node->value = "\"" + text + "\"";
                    } else {
                        // Vérifie que tout le tableau est lisible (dernier octet).
                        if (node->size) {
                            uint8_t last;
                            readAt(at + node->size - 1, &last, 1, s.line);
                        }
                        const uint64_t shown = std::min(n, kMaxArrayChildren);
                        std::string summary;
                        for (uint64_t k = 0; k < shown; ++k) {
                            auto e = instance(t, "[" + std::to_string(k) + "]", at + k * static_cast<uint64_t>(es), big, node.get(), s.line);
                            e->hidden = true;
                            if (k < 8) summary += (k ? ", " : "") + e->value.substr(0, e->value.find(" ("));
                            node->children.push_back(std::move(e));
                        }
                        node->value = "{" + summary + (n > 8 ? ", …" : "") + "}";
                    }
                } else {
                    if (n > 1000000) throw Error(T("Tableau de structures trop grand (1 000 000 au plus)."), s.line);
                    uint64_t pos = at;
                    // Les champs du tableau voient les éléments précédents : le nœud est ajouté avant.
                    for (uint64_t k = 0; k < n; ++k) {
                        auto e = instance(t, "[" + std::to_string(k) + "]", pos, big, node.get(), s.line, &bindings);
                        pos += e->size;
                        e->color = 0;
                        node->children.push_back(std::move(e));
                    }
                    node->size = pos - at;
                    node->value = fmt(T("%1 élément(s)"), std::to_string(n));
                }
            }
        }
        node->line = s.line;
        if (!s.attrs.display.empty()) node->name = s.attrs.display;
        if (s.attrs.color) node->color = s.attrs.color;
        node->comment = s.attrs.comment;
        node->hidden = node->hidden || s.attrs.hidden;
        // Couleur des champs du niveau global (ceux des structures sont posés par la structure).
        if (!f.node && !node->color && !node->hidden) node->color = colorFor(f.fields->size());
        const uint64_t size = node->size;
        f.fields->push_back(std::move(node));
        if (!s.at) advance(f, at, size);
    }

    // ------------------------------------------------------------ expressions
    // Champ nommé visible depuis la structure en cours (le dernier déclaré), puis ses parents, puis le global.
    const Node* lookup(const std::string& name, const Frame& f) const
    {
        auto search = [&](const std::vector<std::unique_ptr<Node>>& v) -> const Node* {
            for (auto it = v.rbegin(); it != v.rend(); ++it)
                if ((*it)->name == name) return it->get();
            return nullptr;
        };
        if (f.fields)
            if (const Node* n = search(*f.fields)) return n;
        for (Node* p = f.node ? f.node->parent : nullptr; p; p = p->parent)
            if (const Node* n = search(p->children)) return n;
        return search(r_.roots);
    }

    const Node* nodeOf(const Expr& e, const Frame& f) const
    {
        switch (e.k) {
        case Expr::K::Ident:
            if (f.bindings && f.bindings->count(e.name)) return nullptr;
            return lookup(e.name, f);
        case Expr::K::Parent: {
            // Structure qui contient la structure en cours (les tableaux sont traversés).
            Node* p = f.node ? f.node->parent : nullptr;
            while (p && p->kind == Node::Kind::Array) p = p->parent;
            return p;
        }
        case Expr::K::Member: {
            const Node* b = nodeOf(*e.args[0], f);
            if (!b) return nullptr;
            for (auto it = b->children.rbegin(); it != b->children.rend(); ++it)
                if ((*it)->name == e.name) return it->get();
            return nullptr;
        }
        case Expr::K::Index: {
            const Node* b = nodeOf(*e.args[0], f);
            if (!b) return nullptr;
            const int64_t i = const_cast<Runner*>(this)->eval(*e.args[1], const_cast<Frame&>(f)).asInt();
            if (i < 0 || static_cast<size_t>(i) >= b->children.size()) return nullptr;
            return b->children[static_cast<size_t>(i)].get();
        }
        default: return nullptr;
        }
    }

    Value valueOf(const Node& n, int line) const
    {
        Value v;
        switch (n.kind) {
        case Node::Kind::Float:
            v.k = Value::Float;
            v.f = n.f;
            return v;
        case Node::Kind::String: {
            v.k = Value::Str;
            v.s = n.value.size() >= 2 ? n.value.substr(1, n.value.size() - 2) : std::string();
            return v;
        }
        case Node::Kind::Signed: return Value::of(n.i);
        case Node::Kind::Enum: return Value::of(n.i);
        case Node::Kind::Struct:
        case Node::Kind::Union:
        case Node::Kind::Array:
            throw Error(fmt(T("« %1 » n'est pas une valeur simple."), n.name), line);
        default: return Value::of(static_cast<int64_t>(n.u));
        }
    }

    std::optional<int64_t> enumConstant(const std::string& name, const std::string* scope) const
    {
        for (const auto& [en, def] : p_.enums) {
            if (scope && en != *scope) continue;
            for (const auto& [n, v] : *def.values)
                if (n == name) return v;
        }
        return std::nullopt;
    }

    Value eval(const Expr& e, Frame& f)
    {
        switch (e.k) {
        case Expr::K::Num: return Value::of(static_cast<int64_t>(e.num));
        case Expr::K::Float: {
            Value v;
            v.k = Value::Float;
            v.f = e.fnum;
            return v;
        }
        case Expr::K::Str: {
            Value v;
            v.k = Value::Str;
            v.s = e.name;
            return v;
        }
        case Expr::K::Dollar: return Value::of(static_cast<int64_t>(f.cursor - base_));
        case Expr::K::Scoped: {
            if (auto c = enumConstant(e.args[0]->name, &e.name)) return Value::of(*c);
            throw Error(fmt(T("Constante inconnue : %1."), e.name + "::" + e.args[0]->name), e.line);
        }
        case Expr::K::Ident:
        case Expr::K::Member:
        case Expr::K::Index:
        case Expr::K::Parent: {
            if (e.k == Expr::K::Ident && f.bindings) {
                auto it = f.bindings->find(e.name);
                if (it != f.bindings->end()) return it->second;
            }
            if (const Node* n = nodeOf(e, f)) return valueOf(*n, e.line);
            if (e.k == Expr::K::Ident)
                if (auto c = enumConstant(e.name, nullptr)) return Value::of(*c);
            if (e.k == Expr::K::Index) {
                // Élément d'un tableau de scalaires non créé (au-delà de 4096) : lu directement.
                const Node* b = nodeOf(*e.args[0], f);
                if (b && b->elementSize) {
                    const int64_t i = eval(*e.args[1], f).asInt();
                    if (i >= 0 && static_cast<uint64_t>(i) < b->count)
                        return Value::of(static_cast<int64_t>(readUnsigned(b->offset + static_cast<uint64_t>(i) * static_cast<uint64_t>(b->elementSize),
                                                                           b->elementSize, b->bigEndian, e.line)));
                }
                throw Error(T("Indice hors du tableau."), e.line);
            }
            throw Error(fmt(T("Nom inconnu : %1."), e.k == Expr::K::Member ? e.name : e.name.empty() ? std::string("parent") : e.name), e.line);
        }
        case Expr::K::SizeOf: {
            const Expr& in = *e.args[0];
            if (in.k == Expr::K::Ident || in.k == Expr::K::Member || in.k == Expr::K::Index)
                if (const Node* n = nodeOf(in, f)) return Value::of(static_cast<int64_t>(n->size));
            if (in.k == Expr::K::Ident) {
                TypeRef t;
                t.name = in.name;
                const Resolved r = resolve(t, e.line);
                if (r.scalar) return Value::of(r.scalar->size);
                throw Error(T("sizeof d'une structure : utiliser un champ déjà lu."), e.line);
            }
            throw Error(T("sizeof : type ou champ attendu."), e.line);
        }
        case Expr::K::Unary: {
            const Value v = eval(*e.args[0], f);
            if (e.name == "!") return Value::of(!v.truthy());
            if (e.name == "~") return Value::of(~v.asInt());
            if (e.name == "-") {
                if (v.k == Value::Float) {
                    Value r = v;
                    r.f = -r.f;
                    return r;
                }
                return Value::of(-v.asInt());
            }
            return v;
        }
        case Expr::K::Ternary: return eval(*e.args[0], f).truthy() ? eval(*e.args[1], f) : eval(*e.args[2], f);
        case Expr::K::Binary: {
            const std::string& op = e.name;
            if (op == "&&") return Value::of(eval(*e.args[0], f).truthy() && eval(*e.args[1], f).truthy());
            if (op == "||") return Value::of(eval(*e.args[0], f).truthy() || eval(*e.args[1], f).truthy());
            const Value a = eval(*e.args[0], f), b = eval(*e.args[1], f);
            if (a.k == Value::Str || b.k == Value::Str) {
                if (op == "==") return Value::of(a.s == b.s);
                if (op == "!=") return Value::of(a.s != b.s);
                throw Error(T("Opération impossible sur une chaîne."), e.line);
            }
            if (a.k == Value::Float || b.k == Value::Float) {
                const double x = a.asDouble(), y = b.asDouble();
                Value r;
                r.k = Value::Float;
                if (op == "+") r.f = x + y;
                else if (op == "-") r.f = x - y;
                else if (op == "*") r.f = x * y;
                else if (op == "/") r.f = x / y;
                else if (op == "==") return Value::of(x == y);
                else if (op == "!=") return Value::of(x != y);
                else if (op == "<") return Value::of(x < y);
                else if (op == ">") return Value::of(x > y);
                else if (op == "<=") return Value::of(x <= y);
                else if (op == ">=") return Value::of(x >= y);
                else return Value::of(binaryInt(op, a.asInt(), b.asInt(), e.line));
                return r;
            }
            return Value::of(binaryInt(op, a.i, b.i, e.line));
        }
        case Expr::K::Call: return call(e, f);
        }
        return {};
    }

    static int64_t binaryInt(const std::string& op, int64_t a, int64_t b, int line)
    {
        if (op == "+") return a + b;
        if (op == "-") return a - b;
        if (op == "*") return a * b;
        if (op == "/" || op == "%") {
            if (!b) throw Error(T("Division par zéro."), line);
            return op == "/" ? a / b : a % b;
        }
        if (op == "&") return a & b;
        if (op == "|") return a | b;
        if (op == "^") return a ^ b;
        if (op == "<<") return static_cast<int64_t>(static_cast<uint64_t>(a) << (b & 63));
        if (op == ">>") return static_cast<int64_t>(static_cast<uint64_t>(a) >> (b & 63));
        if (op == "==") return a == b;
        if (op == "!=") return a != b;
        if (op == "<") return a < b;
        if (op == ">") return a > b;
        if (op == "<=") return a <= b;
        if (op == ">=") return a >= b;
        throw Error(fmt(T("Opérateur inconnu : %1."), op), line);
    }

    Value call(const Expr& e, Frame& f)
    {
        const std::string& n = e.name;
        auto arg = [&](size_t i) {
            if (i >= e.args.size()) throw Error(fmt(T("Argument manquant pour %1()."), n), e.line);
            return eval(*e.args[i], f);
        };
        const uint64_t dataEnd = src_.end();
        if (n == "size" || n == "FileSize" || n == "filesize") return Value::of(static_cast<int64_t>(dataEnd > base_ ? dataEnd - base_ : 0));
        if (n == "eof" || n == "FEof") return Value::of(f.cursor >= dataEnd);
        if (n == "FTell" || n == "tell") return Value::of(static_cast<int64_t>(f.cursor - base_));
        if (n == "addressof") {
            if (const Node* node = nodeOf(*e.args[0], f); node && !node->computed) return Value::of(static_cast<int64_t>(node->offset - base_));
            throw Error(T("addressof : champ attendu."), e.line);
        }
        static const std::map<std::string, std::pair<int, bool>> readers = {
            {"read_u8", {1, false}},   {"read_u16", {2, false}},   {"read_u32", {4, false}},    {"read_u64", {8, false}},
            {"read_i8", {1, true}},    {"read_i16", {2, true}},    {"read_i32", {4, true}},     {"read_i64", {8, true}},
            {"ReadUByte", {1, false}}, {"ReadUShort", {2, false}}, {"ReadUInt", {4, false}},    {"ReadUInt64", {8, false}},
            {"ReadByte", {1, true}},   {"ReadShort", {2, true}},   {"ReadInt", {4, true}},      {"ReadInt64", {8, true}},
            {"ReadUQuad", {8, false}}, {"ReadQuad", {8, true}}};
        if (auto it = readers.find(n); it != readers.end()) {
            // Sans argument (010) : à la position courante.
            const uint64_t pos = e.args.empty() ? f.cursor : base_ + static_cast<uint64_t>(arg(0).asInt());
            const int size = it->second.first;
            uint64_t v = readUnsigned(pos, size, f.big, e.line);
            if (it->second.second && size < 8) {
                const uint64_t sign = uint64_t(1) << (8 * size - 1);
                return Value::of(static_cast<int64_t>((v ^ sign) - sign));
            }
            return Value::of(static_cast<int64_t>(v));
        }
        if (n == "min" || n == "max") {
            const Value a = arg(0), b = arg(1);
            return Value::of(n == "min" ? std::min(a.asInt(), b.asInt()) : std::max(a.asInt(), b.asInt()));
        }
        if (n == "align") { // align(valeur, multiple)
            const int64_t v = arg(0).asInt(), m = arg(1).asInt();
            return Value::of(m > 0 ? (v + m - 1) / m * m : v);
        }
        if (auto it = p_.functions.find(n); it != p_.functions.end()) {
            if (f.callDepth >= 64 || ++functionCalls_ > 1000000)
                throw Error(T("Limite d’appels de fonctions dépassée."), e.line);
            const Bindings values = bind(it->second.params, e.args, f, n, e.line);
            Frame local = f;
            local.bindings = &values;
            ++local.callDepth;
            return eval(*it->second.result, local);
        }
        throw Error(fmt(T("Fonction inconnue : %1()."), n), e.line);
    }
};

} // namespace

Result run(const std::string& source, const ByteSource& src, uint64_t base)
{
    Result r;
    try {
        Parser p(lex(source));
        p.parse();
        Runner(p, src, base, r).run();
    } catch (const Error& e) {
        r.error = e.what();
        r.errorLine = e.line;
    }
    return r;
}

std::vector<Span> spans(const Result& r)
{
    std::vector<Span> out;
    std::function<void(const Node&, uint32_t)> walk = [&](const Node& n, uint32_t inherited) {
        const uint32_t color = n.color ? n.color : inherited;
        const bool leaf = n.scalar() || n.kind == Node::Kind::Bitfield || (n.kind == Node::Kind::Array && n.elementSize);
        if (leaf) {
            if (n.size && color && n.kind != Node::Kind::Padding) out.push_back({n.offset, n.size, color, &n});
            return;
        }
        for (const auto& c : n.children) walk(*c, color);
    };
    for (const auto& n : r.roots) walk(*n, 0);
    std::stable_sort(out.begin(), out.end(), [](const Span& a, const Span& b) { return a.offset < b.offset; });
    return out;
}

bool encodeField(const Node& n, const std::string& text, std::vector<uint8_t>& out, std::string* error)
{
    if (n.computed) {
        if (error) *error = T("Champ calculé en lecture seule.");
        return false;
    }
    std::string id;
    const int size = static_cast<int>(n.size);
    switch (n.kind) {
    case Node::Kind::Unsigned: id = "u" + std::to_string(size * 8); break;
    case Node::Kind::Signed: id = "i" + std::to_string(size * 8); break;
    case Node::Kind::Float: id = size == 2 ? "f16" : size == 4 ? "f32" : "f64"; break;
    case Node::Kind::Bool: {
        std::string t = text;
        std::transform(t.begin(), t.end(), t.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        out.assign(1, t == "true" || t == "1" || t == "vrai");
        if (t != "true" && t != "false" && t != "0" && t != "1" && t != "vrai" && t != "faux") {
            if (error) *error = T("true ou false attendu.");
            return false;
        }
        return true;
    }
    case Node::Kind::Char:
        if (size == 1) {
            auto b = encodeValue("char", text, n.bigEndian, error);
            if (!b) {
                auto v = encodeValue("u8", text, n.bigEndian, error);
                if (!v) return false;
                out = *v;
                return true;
            }
            out = *b;
            return true;
        }
        id = "u16";
        break;
    case Node::Kind::Enum: {
        std::string t = text;
        const size_t sp = t.find(' ');
        if (sp != std::string::npos) t = t.substr(0, sp);
        if (n.enumValues)
            for (const auto& [en, ev] : *n.enumValues)
                if (en == t) {
                    t = std::to_string(ev);
                    break;
                }
        id = "u" + std::to_string(size * 8);
        if (!t.empty() && t[0] == '-') id = "i" + std::to_string(size * 8);
        auto v = encodeValue(id, t, n.bigEndian, error);
        if (!v) return false;
        out = *v;
        return true;
    }
    default:
        if (error) *error = T("Ce champ ne se modifie pas ici.");
        return false;
    }
    if (size != 1 && size != 2 && size != 3 && size != 4 && size != 8 && n.kind != Node::Kind::Float) {
        if (error) *error = T("Ce champ ne se modifie pas ici.");
        return false;
    }
    auto v = encodeValue(id, text, n.bigEndian, error);
    if (!v) return false;
    out = *v;
    return true;
}

} // namespace hex::tpl
