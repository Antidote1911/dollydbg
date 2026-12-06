#include "i18n.hpp"
#include "trainer.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>

namespace cm {

namespace {

constexpr char kMagic[8] = {'C', 'M', 'T', 'R', 'A', 'I', 'N', '1'};
constexpr uint32_t kVersion = 3;

std::filesystem::path fsPath(const std::string& s)
{
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}

struct Writer {
    std::vector<uint8_t> out;
    void u8(uint8_t v) { out.push_back(v); }
    void u32(uint32_t v)
    {
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void str(const std::string& s)
    {
        u32(static_cast<uint32_t>(s.size()));
        out.insert(out.end(), s.begin(), s.end());
    }
};

struct Reader {
    const std::vector<uint8_t>& d;
    size_t p = 0;
    bool ok = true;
    uint8_t u8()
    {
        if (p + 1 > d.size()) return ok = false, 0;
        return d[p++];
    }
    uint32_t u32()
    {
        if (p + 4 > d.size()) return ok = false, 0;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(d[p++]) << (8 * i);
        return v;
    }
    std::string str()
    {
        uint32_t n = u32();
        if (!ok || p + n > d.size()) return ok = false, std::string();
        std::string s(reinterpret_cast<const char*>(d.data() + p), n);
        p += n;
        return s;
    }
};

} // namespace

bool hotkeyValid(HotKey k)
{
    const auto raw = static_cast<uint16_t>(k);
    if (raw & ~(0xFF | kHotkeyModMask)) return false;
    const int v = raw & 0xFF;
    if (v == 0) return raw == 0; // pas de modificateur sans touche
    return (v >= 1 && v <= 12) || (v >= 20 && v <= 29) || (v >= 40 && v <= 49) || (v >= 60 && v <= 85);
}

std::string hotkeyModsName(uint16_t mods)
{
    std::string s;
    if (mods & kHotkeyCtrl) s += "Ctrl+";
    if (mods & kHotkeyAlt) s += "Alt+";
    if (mods & kHotkeyShift) s += T("Maj+");
    return s;
}

std::string hotkeyName(HotKey k)
{
    if (k == HotKey::None) return T("(aucun)");
    if (!hotkeyValid(k)) return "?";
    const int v = static_cast<int>(hotkeyBase(k));
    std::string s = hotkeyModsName(hotkeyMods(k));
    if (v <= 12) return s + "F" + std::to_string(v);
    if (v <= 29) return s + T("Pavé num ") + std::to_string(v - 20);
    if (v <= 49) return s + std::to_string(v - 40);
    return s + std::string(1, static_cast<char>('A' + v - 60));
}

std::vector<HotKey> allHotkeys()
{
    std::vector<HotKey> v{HotKey::None};
    for (int i = 1; i <= 12; ++i) v.push_back(static_cast<HotKey>(i));
    for (int i = 20; i <= 29; ++i) v.push_back(static_cast<HotKey>(i));
    for (int i = 40; i <= 49; ++i) v.push_back(static_cast<HotKey>(i));
    for (int i = 60; i <= 85; ++i) v.push_back(static_cast<HotKey>(i));
    return v;
}

const char* trainerActionLabel(TrainerAction a)
{
    switch (a) {
    case TrainerAction::ToggleFreeze: return T("Geler / dégeler");
    case TrainerAction::SetValue: return T("Définir la valeur");
    case TrainerAction::ToggleScript: return "Activer / désactiver le script";
    case TrainerAction::AddValue: return T("Ajouter la valeur");
    }
    return "?";
}

std::vector<uint8_t> serializeTrainer(const TrainerConfig& cfg)
{
    Writer w;
    w.u32(kVersion);
    w.str(cfg.title);
    w.str(cfg.processName);
    w.str(cfg.about);
    w.u32(static_cast<uint32_t>(cfg.cheats.size()));
    for (auto& c : cfg.cheats) {
        w.str(c.name);
        w.u32(static_cast<uint32_t>(c.key));
        w.u8(static_cast<uint8_t>(c.action));
        w.str(c.address);
        w.u8(static_cast<uint8_t>(c.type));
        w.str(c.value);
        // Octet d'options : bit 0 = hexa, bits 1-2 = signe (absent des anciens trainers = Default).
        w.u8(static_cast<uint8_t>((c.hex ? 1 : 0) | (static_cast<uint8_t>(c.sign) << 1)));
        w.str(c.script);
    }
    w.u32(cfg.accent);
    w.u32(static_cast<uint32_t>(cfg.music.size()));
    w.out.insert(w.out.end(), cfg.music.begin(), cfg.music.end());
    const bool banner = cfg.bannerW && cfg.bannerH && cfg.banner.size() == size_t(cfg.bannerW) * cfg.bannerH * 4;
    w.u32(banner ? cfg.bannerW : 0);
    w.u32(banner ? cfg.bannerH : 0);
    if (banner) w.out.insert(w.out.end(), cfg.banner.begin(), cfg.banner.end());
    const TrainerIcon* icon = nullptr;
    for (auto& i : cfg.icons)
        if (i.size == kTrainerPayloadIcon && i.bgra.size() == size_t(i.size) * i.size * 4) icon = &i;
    w.u8(icon ? 1 : 0);
    if (icon) w.out.insert(w.out.end(), icon->bgra.begin(), icon->bgra.end());
    return w.out;
}

std::optional<TrainerConfig> deserializeTrainer(const std::vector<uint8_t>& data)
{
    Reader r{data};
    const uint32_t version = r.u32();
    if (version < 1 || version > kVersion) return std::nullopt;
    TrainerConfig cfg;
    cfg.title = r.str();
    cfg.processName = r.str();
    cfg.about = r.str();
    uint32_t n = r.u32();
    if (!r.ok || n > 10000) return std::nullopt;
    for (uint32_t i = 0; i < n && r.ok; ++i) {
        TrainerCheat c;
        c.name = r.str();
        const uint32_t rawKey = r.u32();
        c.key = static_cast<HotKey>(rawKey > 0xFFFF ? 0xFFFF : rawKey);
        c.action = static_cast<TrainerAction>(r.u8());
        c.address = r.str();
        c.type = static_cast<ValueType>(r.u8());
        c.value = r.str();
        const uint8_t opts = r.u8();
        c.hex = opts & 1;
        c.sign = static_cast<Sign>((opts >> 1) & 3);
        c.script = r.str();
        // Valeurs d'énumération forgées ou corrompues : refusées.
        if (!hotkeyValid(c.key) || opts > 5 || static_cast<uint8_t>(c.action) > static_cast<uint8_t>(TrainerAction::AddValue) ||
            c.type > ValueType::ByteArray)
            return std::nullopt;
        cfg.cheats.push_back(std::move(c));
    }
    if (r.ok && version >= 2) {
        cfg.accent = r.u32() & 0xFFFFFF;
        uint32_t len = r.u32();
        if (!r.ok || len > kMaxTrainerMusic || r.p + len > data.size()) return std::nullopt;
        cfg.music.assign(data.begin() + static_cast<std::ptrdiff_t>(r.p), data.begin() + static_cast<std::ptrdiff_t>(r.p + len));
        r.p += len;
    }
    if (r.ok && version >= 3) {
        auto blob = [&](size_t len, std::vector<uint8_t>& out) {
            if (!r.ok || r.p + len > data.size()) return r.ok = false;
            out.assign(data.begin() + static_cast<std::ptrdiff_t>(r.p), data.begin() + static_cast<std::ptrdiff_t>(r.p + len));
            r.p += len;
            return true;
        };
        uint32_t bw = r.u32(), bh = r.u32();
        if (!r.ok || bw > kTrainerBannerMaxW || bh > kTrainerBannerMaxH) return std::nullopt;
        if (bw && bh && blob(size_t(bw) * bh * 4, cfg.banner)) {
            cfg.bannerW = static_cast<uint16_t>(bw);
            cfg.bannerH = static_cast<uint16_t>(bh);
        }
        if (r.u8()) {
            TrainerIcon icon;
            icon.size = kTrainerPayloadIcon;
            if (blob(size_t(icon.size) * icon.size * 4, icon.bgra)) cfg.icons.push_back(std::move(icon));
        }
    }
    if (!r.ok) return std::nullopt;
    return cfg;
}

bool buildTrainer(const std::string& stubPath, const std::string& outPath, const TrainerConfig& cfg,
                  std::string* error)
{
    std::ifstream in(fsPath(stubPath), std::ios::binary);
    if (!in) {
        if (error) *error = T("Stub de trainer introuvable : ") + stubPath;
        return false;
    }
    std::vector<uint8_t> stub((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    // Si le stub contient déjà une configuration (trainer existant), on la retire.
    if (stub.size() > 16 && std::memcmp(stub.data() + stub.size() - 8, kMagic, 8) == 0) {
        uint64_t sz = 0;
        std::memcpy(&sz, stub.data() + stub.size() - 16, 8);
        if (sz <= stub.size() - 16) stub.resize(stub.size() - 16 - sz); // sans débordement si sz est énorme
    }
    if (!cfg.icons.empty()) patchPeIcons(stub, cfg.icons); // sans effet sur un stub Linux (ELF)
    auto payload = serializeTrainer(cfg);
    uint64_t sz = payload.size();
    std::ofstream out(fsPath(outPath), std::ios::binary | std::ios::trunc);
    if (!out) {
        if (error) *error = T("Impossible d'écrire ") + outPath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(stub.data()), static_cast<std::streamsize>(stub.size()));
    out.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    out.write(reinterpret_cast<const char*>(&sz), 8);
    out.write(kMagic, 8);
    out.close();
    if (!out) {
        if (error) *error = T("Erreur d'écriture : ") + outPath;
        return false;
    }
#ifndef _WIN32
    std::error_code ec;
    std::filesystem::permissions(fsPath(outPath),
                                 std::filesystem::perms::owner_exec | std::filesystem::perms::group_exec |
                                     std::filesystem::perms::others_exec,
                                 std::filesystem::perm_options::add, ec);
#endif
    return true;
}

int patchPeIcons(std::vector<uint8_t>& exe, const std::vector<TrainerIcon>& icons)
{
    auto u16 = [&](size_t o) -> uint32_t { return o + 2 <= exe.size() ? exe[o] | (exe[o + 1] << 8) : 0u; };
    auto u32 = [&](size_t o) -> uint32_t {
        return o + 4 <= exe.size() ? u16(o) | (u16(o + 2) << 16) : 0u;
    };
    if (exe.size() < 0x40 || exe[0] != 'M' || exe[1] != 'Z') return 0;
    const size_t pe = u32(0x3C);
    if (pe + 24 > exe.size() || u32(pe) != 0x00004550) return 0;
    const size_t opt = pe + 24;
    const uint32_t magic = u16(opt);
    if (magic != 0x20B && magic != 0x10B) return 0;
    const size_t dirs = opt + (magic == 0x20B ? 112 : 96);
    const uint32_t rsrcRva = u32(dirs + 2 * 8);
    if (!rsrcRva) return 0;
    const size_t sections = opt + u16(pe + 20);
    const uint32_t nSections = u16(pe + 6);
    // Adresse virtuelle relative -> position dans le fichier.
    auto fileOffset = [&](uint32_t rva, uint32_t len) -> size_t {
        for (uint32_t i = 0; i < nSections; ++i) {
            const size_t sh = sections + size_t(i) * 40;
            const uint32_t va = u32(sh + 12), raw = u32(sh + 16), ptr = u32(sh + 20);
            if (rva >= va && uint64_t(rva) + len <= uint64_t(va) + raw && uint64_t(ptr) + (rva - va) + len <= exe.size())
                return ptr + (rva - va);
        }
        return 0;
    };
    const size_t base = fileOffset(rsrcRva, 16);
    if (!base) return 0;
    int patched = 0;
    // Arbre des ressources : type (3 = RT_ICON) -> identifiant -> langue -> données.
    auto walk = [&](auto&& self, size_t dir, int level, bool icon) -> void {
        if (dir + 16 > exe.size() || level > 2) return;
        const uint32_t n = u16(dir + 12) + u16(dir + 14);
        for (uint32_t i = 0; i < n; ++i) {
            const size_t e = dir + 16 + size_t(i) * 8;
            if (e + 8 > exe.size()) return;
            const uint32_t id = u32(e), off = u32(e + 4);
            const bool isIcon = level == 0 ? id == 3 : icon;
            if (off & 0x80000000u) {
                if (isIcon) self(self, base + (off & 0x7FFFFFFFu), level + 1, true);
                continue;
            }
            if (!isIcon) continue;
            const size_t de = base + off;
            const uint32_t size = u32(de + 4);
            const size_t d = fileOffset(u32(de), size);
            if (!d || size < 40 || u32(d) != 40) continue; // attend un BITMAPINFOHEADER (pas de PNG)
            const uint32_t w = u32(d + 4);
            if (u16(d + 14) != 32 || u32(d + 8) != w * 2 || w == 0 || w > 256) continue;
            const size_t maskRow = ((w + 31) / 32) * 4;
            if (size < 40 + size_t(w) * w * 4 + maskRow * w) continue;
            for (auto& ic : icons) {
                if (static_cast<uint32_t>(ic.size) != w || ic.bgra.size() != size_t(w) * w * 4) continue;
                for (uint32_t y = 0; y < w; ++y) // les DIB sont stockés de bas en haut
                    std::memcpy(&exe[d + 40 + size_t(w - 1 - y) * w * 4], &ic.bgra[size_t(y) * w * 4], size_t(w) * 4);
                // Masque AND : transparent là où l'alpha est nul.
                uint8_t* mask = &exe[d + 40 + size_t(w) * w * 4];
                std::memset(mask, 0, maskRow * w);
                for (uint32_t y = 0; y < w; ++y)
                    for (uint32_t x = 0; x < w; ++x)
                        if (ic.bgra[(size_t(y) * w + x) * 4 + 3] == 0) mask[size_t(w - 1 - y) * maskRow + x / 8] |= 0x80 >> (x % 8);
                ++patched;
                break;
            }
        }
    };
    walk(walk, base, 0, false);
    return patched;
}

std::optional<TrainerConfig> loadEmbeddedTrainer(const std::string& exePath)
{
    std::ifstream in(fsPath(exePath), std::ios::binary | std::ios::ate);
    if (!in) return std::nullopt;
    auto total = static_cast<uint64_t>(in.tellg());
    if (total < 16) return std::nullopt;
    char tail[16];
    in.seekg(static_cast<std::streamoff>(total - 16));
    in.read(tail, 16);
    if (std::memcmp(tail + 8, kMagic, 8) != 0) return std::nullopt;
    uint64_t sz = 0;
    std::memcpy(&sz, tail, 8);
    if (sz > total - 16) return std::nullopt; // « sz + 16 » déborderait pour une taille forgée
    std::vector<uint8_t> payload(sz);
    in.seekg(static_cast<std::streamoff>(total - 16 - sz));
    in.read(reinterpret_cast<char*>(payload.data()), static_cast<std::streamsize>(sz));
    return deserializeTrainer(payload);
}

} // namespace cm
