// Charge utile ajoutée à la fin d'un exécutable « stub » (trainer ou patcher autonome) :
//   [stub][charge utile][taille u64][magie de 8 octets]
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace cm {

constexpr char kTrainerMagic[] = "CMTRAIN1";
constexpr char kPatcherMagic[] = "DDPATCH1";
constexpr char kLoaderMagic[] = "DDLOADR1";

// Chemin UTF-8 <-> std::filesystem (Windows : pas la page de codes ANSI).
std::filesystem::path pathFromUtf8(const std::string& s);
std::string pathToUtf8(const std::filesystem::path& p);

struct PayloadWriter {
    std::vector<uint8_t> out;
    void u8(uint8_t v) { out.push_back(v); }
    void u32(uint32_t v)
    {
        for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64(uint64_t v)
    {
        u32(static_cast<uint32_t>(v));
        u32(static_cast<uint32_t>(v >> 32));
    }
    void str(const std::string& s)
    {
        u32(static_cast<uint32_t>(s.size()));
        out.insert(out.end(), s.begin(), s.end());
    }
    void blob(const std::vector<uint8_t>& b)
    {
        u32(static_cast<uint32_t>(b.size()));
        out.insert(out.end(), b.begin(), b.end());
    }
};

// Lecture bornée : après un dépassement, 'ok' reste faux et tout vaut zéro.
struct PayloadReader {
    const std::vector<uint8_t>& d;
    size_t p = 0;
    bool ok = true;
    uint8_t u8()
    {
        if (!ok || d.size() - p < 1) return ok = false, uint8_t(0);
        return d[p++];
    }
    uint32_t u32()
    {
        if (!ok || d.size() - p < 4) return ok = false, 0u;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(d[p++]) << (8 * i);
        return v;
    }
    uint64_t u64()
    {
        const uint64_t lo = u32();
        return lo | (static_cast<uint64_t>(u32()) << 32);
    }
    std::string str()
    {
        const uint32_t n = u32();
        if (!ok || d.size() - p < n) return ok = false, std::string();
        std::string s(reinterpret_cast<const char*>(d.data() + p), n);
        p += n;
        return s;
    }
    std::vector<uint8_t> blob()
    {
        const uint32_t n = u32();
        if (!ok || d.size() - p < n) return ok = false, std::vector<uint8_t>();
        std::vector<uint8_t> b(d.begin() + static_cast<std::ptrdiff_t>(p), d.begin() + static_cast<std::ptrdiff_t>(p + n));
        p += n;
        return b;
    }
};

struct TrainerIcon;
// Écrit stub + charge utile dans outPath (rendu exécutable sous Linux) ; une charge utile déjà présente
// dans le stub est retirée. Les icônes remplacent celles d'un stub Windows.
bool writeWithPayload(const std::string& stubPath, const std::string& outPath, const std::vector<uint8_t>& payload,
                      const char* magic, const std::vector<TrainerIcon>& icons, std::string* error);
// Charge utile à la fin d'un exécutable ; nullopt si elle est absente ou porte une autre magie.
std::optional<std::vector<uint8_t>> readPayload(const std::string& exePath, const char* magic);

} // namespace cm
