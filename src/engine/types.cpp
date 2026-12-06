#include "i18n.hpp"
#include "types.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>

namespace cm {

size_t fixedSize(ValueType t)
{
    switch (t) {
    case ValueType::Byte: return 1;
    case ValueType::Int16: return 2;
    case ValueType::Int32:
    case ValueType::Float: return 4;
    case ValueType::Int64:
    case ValueType::Double: return 8;
    default: return 0;
    }
}

const char* valueTypeId(ValueType t)
{
    switch (t) {
    case ValueType::Byte: return "byte";
    case ValueType::Int16: return "int16";
    case ValueType::Int32: return "int32";
    case ValueType::Int64: return "int64";
    case ValueType::Float: return "float";
    case ValueType::Double: return "double";
    case ValueType::String: return "string";
    case ValueType::String16: return "string16";
    case ValueType::ByteArray: return "aob";
    }
    return "int32";
}

const char* valueTypeLabel(ValueType t)
{
    switch (t) {
    case ValueType::Byte: return T("Octet");
    case ValueType::Int16: return T("2 octets");
    case ValueType::Int32: return T("4 octets");
    case ValueType::Int64: return T("8 octets");
    case ValueType::Float: return "Float";
    case ValueType::Double: return "Double";
    case ValueType::String: return T("Texte");
    case ValueType::String16: return T("Texte Unicode");
    case ValueType::ByteArray: return T("Tableau d'octets");
    }
    return "?";
}

const std::vector<ValueType>& allValueTypes()
{
    static const std::vector<ValueType> v = {ValueType::Byte,   ValueType::Int16,    ValueType::Int32,
                                             ValueType::Int64,  ValueType::Float,    ValueType::Double,
                                             ValueType::String, ValueType::String16, ValueType::ByteArray};
    return v;
}

std::optional<ValueType> valueTypeFromId(std::string_view id)
{
    for (auto t : allValueTypes())
        if (iequals(id, valueTypeId(t)))
            return t;
    return std::nullopt;
}

std::string trim(std::string_view s)
{
    size_t b = 0, e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])))
        ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])))
        --e;
    return std::string(s.substr(b, e - b));
}

std::string toLower(std::string_view s)
{
    std::string r(s);
    for (auto& c : r)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return r;
}

bool iequals(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

std::optional<int64_t> parseInt(std::string_view sv, bool hex)
{
    std::string s = trim(sv);
    if (s.empty())
        return std::nullopt;
    bool neg = false;
    size_t i = 0;
    if (s[0] == '-' || s[0] == '+') {
        neg = s[0] == '-';
        i = 1;
    }
    int base = hex ? 16 : 10;
    if (s.size() > i + 1 && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        base = 16;
        i += 2;
    } else if (s.size() > i && s[i] == '$') {
        base = 16;
        ++i;
    } else if (s.size() > i && s[i] == '#') {
        base = 10;
        ++i;
    }
    if (i >= s.size())
        return std::nullopt;
    uint64_t v = 0;
    auto [ptr, ec] = std::from_chars(s.data() + i, s.data() + s.size(), v, base);
    if (ec != std::errc() || ptr != s.data() + s.size())
        return std::nullopt;
    return neg ? static_cast<int64_t>(0 - v) : static_cast<int64_t>(v);
}

std::optional<double> parseDouble(std::string_view sv)
{
    std::string s = trim(sv);
    std::replace(s.begin(), s.end(), ',', '.');
    if (s.empty())
        return std::nullopt;
    size_t i = (s[0] == '+') ? 1 : 0;
    double v = 0;
    auto [ptr, ec] = std::from_chars(s.data() + i, s.data() + s.size(), v);
    if (ec != std::errc() || ptr != s.data() + s.size())
        return std::nullopt;
    return v;
}

std::string formatDouble(double v)
{
    char buf[64];
    auto r = std::to_chars(buf, buf + sizeof(buf), v);
    return std::string(buf, r.ptr);
}

std::string formatFloat(float v)
{
    char buf[64];
    auto r = std::to_chars(buf, buf + sizeof(buf), v);
    return std::string(buf, r.ptr);
}

std::u16string utf8ToUtf16(std::string_view s)
{
    std::u16string out;
    size_t i = 0;
    while (i < s.size()) {
        uint32_t c = static_cast<unsigned char>(s[i]);
        size_t n = 0;
        if (c < 0x80) n = 0;
        else if ((c >> 5) == 0x6) { c &= 0x1F; n = 1; }
        else if ((c >> 4) == 0xE) { c &= 0x0F; n = 2; }
        else if ((c >> 3) == 0x1E) { c &= 0x07; n = 3; }
        else { ++i; continue; }
        ++i;
        for (size_t k = 0; k < n && i < s.size(); ++k, ++i)
            c = (c << 6) | (static_cast<unsigned char>(s[i]) & 0x3F);
        if (c >= 0x10000) {
            c -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (c >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (c & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(c));
        }
    }
    return out;
}

std::string utf16ToUtf8(const char16_t* s, size_t len)
{
    std::string out;
    for (size_t i = 0; i < len; ++i) {
        uint32_t c = s[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < len) {
            uint32_t lo = s[i + 1];
            if (lo >= 0xDC00 && lo < 0xE000) {
                c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00);
                ++i;
            }
        }
        if (c < 0x80) out.push_back(static_cast<char>(c));
        else if (c < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (c >> 6)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
        } else if (c < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (c >> 12)));
            out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (c >> 18)));
            out.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (c & 0x3F)));
        }
    }
    return out;
}

static int hexDigit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<Pattern> parsePattern(std::string_view text)
{
    std::string s = trim(text);
    std::vector<std::string> tokens;
    std::string cur;
    bool hasSep = false;
    for (char c : s) {
        if (std::isspace(static_cast<unsigned char>(c)) || c == ',') {
            hasSep = true;
            if (!cur.empty()) tokens.push_back(std::move(cur)), cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) tokens.push_back(cur);
    if (!hasSep && tokens.size() == 1 && tokens[0].size() > 2) {
        // Forme compacte "488B05??"
        std::string t = tokens[0];
        tokens.clear();
        if (t.size() % 2) return std::nullopt;
        for (size_t i = 0; i < t.size(); i += 2) tokens.push_back(t.substr(i, 2));
    }
    Pattern p;
    for (auto& tk : tokens) {
        if (tk == "?" || tk == "??" || tk == "*" || tk == "**" || tk == "xx" || tk == "XX") {
            p.bytes.push_back(0);
            p.mask.push_back(0);
            continue;
        }
        if (tk.size() > 2 && (tk[0] == '0') && (tk[1] == 'x' || tk[1] == 'X')) tk = tk.substr(2);
        if (tk.size() == 1) tk = "0" + tk;
        if (tk.size() != 2) return std::nullopt;
        uint8_t b = 0, m = 0;
        for (int k = 0; k < 2; ++k) {
            char c = tk[k];
            int shift = k == 0 ? 4 : 0;
            if (c == '?' || c == '*') continue;
            int d = hexDigit(c);
            if (d < 0) return std::nullopt;
            b |= static_cast<uint8_t>(d << shift);
            m |= static_cast<uint8_t>(0xF << shift);
        }
        p.bytes.push_back(b);
        p.mask.push_back(m);
    }
    if (p.bytes.empty()) return std::nullopt;
    return p;
}

std::string toHex(const uint8_t* data, size_t len, bool spaced)
{
    static const char* digits = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 3);
    for (size_t i = 0; i < len; ++i) {
        if (spaced && i) out.push_back(' ');
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0xF]);
    }
    return out;
}

std::string hexAddress(uint64_t v)
{
    char buf[32];
    auto r = std::to_chars(buf, buf + sizeof(buf), v, 16);
    std::string s(buf, r.ptr);
    for (auto& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (s.size() < 8) s.insert(0, 8 - s.size(), '0');
    return s;
}

bool intFitsType(ValueType t, int64_t v)
{
    const size_t bits = fixedSize(t) * 8;
    if (bits == 0 || bits >= 64) return true;
    return v >= -(int64_t(1) << (bits - 1)) && v < (int64_t(1) << bits);
}

bool intInRange(ValueType t, int64_t v, bool isSigned)
{
    const size_t bits = fixedSize(t) * 8;
    if (bits == 0 || bits >= 64) return true;
    if (isSigned) return v >= -(int64_t(1) << (bits - 1)) && v < (int64_t(1) << (bits - 1));
    return v >= 0 && v < (int64_t(1) << bits);
}

std::optional<std::vector<uint8_t>> encodeValue(ValueType t, std::string_view text, bool hex)
{
    std::vector<uint8_t> out;
    switch (t) {
    case ValueType::Byte:
    case ValueType::Int16:
    case ValueType::Int32:
    case ValueType::Int64: {
        auto v = parseInt(text, hex);
        if (!v || !intFitsType(t, *v)) return std::nullopt; // pas de troncature silencieuse (300 -> 44)
        out.resize(fixedSize(t));
        std::memcpy(out.data(), &*v, out.size()); // petit-boutiste
        return out;
    }
    case ValueType::Float: {
        auto v = parseDouble(text);
        if (!v) return std::nullopt;
        float f = static_cast<float>(*v);
        out.resize(4);
        std::memcpy(out.data(), &f, 4);
        return out;
    }
    case ValueType::Double: {
        auto v = parseDouble(text);
        if (!v) return std::nullopt;
        out.resize(8);
        std::memcpy(out.data(), &*v, 8);
        return out;
    }
    case ValueType::String:
        out.assign(text.begin(), text.end());
        return out;
    case ValueType::String16: {
        auto u = utf8ToUtf16(text);
        out.resize(u.size() * 2);
        std::memcpy(out.data(), u.data(), out.size());
        return out;
    }
    case ValueType::ByteArray: {
        auto p = parsePattern(text);
        if (!p) return std::nullopt;
        for (auto m : p->mask)
            if (m != 0xFF) return std::nullopt; // pas de joker pour une écriture
        return p->bytes;
    }
    }
    return std::nullopt;
}

std::string formatValue(ValueType t, const uint8_t* d, size_t len, bool hex, Sign sign)
{
    if (!d) return "??";
    auto need = fixedSize(t);
    if (need && len < need) return "??";
    switch (t) {
    case ValueType::Byte:
    case ValueType::Int16:
    case ValueType::Int32:
    case ValueType::Int64: {
        uint64_t u = 0;
        std::memcpy(&u, d, need); // petit-boutiste
        if (hex) {
            if (need == 1) return toHex(d, 1);
            auto s = hexAddress(u);
            return need == 2 ? s.substr(4) : s;
        }
        if (!isSignedType(t, sign)) return std::to_string(u);
        if (need < 8 && (u >> (need * 8 - 1)) & 1) u |= ~uint64_t(0) << (need * 8); // extension de signe
        return std::to_string(static_cast<int64_t>(u));
    }
    case ValueType::Float: {
        float v; std::memcpy(&v, d, 4);
        if (hex) { uint32_t u; std::memcpy(&u, d, 4); return hexAddress(u); }
        return formatFloat(v);
    }
    case ValueType::Double: {
        double v; std::memcpy(&v, d, 8);
        if (hex) { uint64_t u; std::memcpy(&u, d, 8); return hexAddress(u); }
        return formatDouble(v);
    }
    case ValueType::String: {
        std::string s;
        for (size_t i = 0; i < len; ++i) {
            char c = static_cast<char>(d[i]);
            if (c == 0) break;
            s.push_back((d[i] < 0x20) ? '.' : c);
        }
        return s;
    }
    case ValueType::String16: {
        std::u16string u(len / 2, u'\0');
        std::memcpy(u.data(), d, u.size() * 2);
        auto z = u.find(u'\0');
        if (z != std::u16string::npos) u.resize(z);
        return utf16ToUtf8(u.data(), u.size());
    }
    case ValueType::ByteArray:
        return toHex(d, len);
    }
    return "??";
}

} // namespace cm
