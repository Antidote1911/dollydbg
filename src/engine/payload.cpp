#include "payload.hpp"

#include "i18n.hpp"
#include "trainer.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iterator>

namespace cm {

std::filesystem::path pathFromUtf8(const std::string& s)
{
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(s.data()), s.size()));
}

std::string pathToUtf8(const std::filesystem::path& p)
{
    const std::u8string s = p.u8string();
    return std::string(reinterpret_cast<const char*>(s.data()), s.size());
}

bool writeWithPayload(const std::string& stubPath, const std::string& outPath, const std::vector<uint8_t>& payload,
                      const char* magic, const std::vector<TrainerIcon>& icons, std::string* error)
{
    std::ifstream in(pathFromUtf8(stubPath), std::ios::binary);
    if (!in) {
        if (error) *error = T("Stub de trainer introuvable : ") + stubPath;
        return false;
    }
    std::vector<uint8_t> stub((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    // Le stub contient la magie qu'il cherche : absente, il date d'avant ce format et ignorerait les données.
    // Un stub compressé par UPX (copie faite par DollyDbg du stub fourni) ne la montre plus : accepté.
    static const char upxMagic[] = "UPX!";
    const bool packed = std::search(stub.begin(), stub.begin() + std::min<size_t>(stub.size(), 4096), upxMagic, upxMagic + 4) !=
                        stub.begin() + std::min<size_t>(stub.size(), 4096);
    if (!packed && std::search(stub.begin(), stub.end(), magic, magic + 8) == stub.end()) {
        if (error) *error = T("Ce stub est trop ancien, recompilez la cible « trainer-stub » : ") + stubPath;
        return false;
    }
    if (stub.size() > 16 && (std::memcmp(stub.data() + stub.size() - 8, kTrainerMagic, 8) == 0 ||
                             std::memcmp(stub.data() + stub.size() - 8, kPatcherMagic, 8) == 0 ||
                             std::memcmp(stub.data() + stub.size() - 8, kLoaderMagic, 8) == 0)) {
        uint64_t sz = 0;
        std::memcpy(&sz, stub.data() + stub.size() - 16, 8);
        if (sz <= stub.size() - 16) stub.resize(stub.size() - 16 - sz); // sans débordement si sz est énorme
    }
    if (!icons.empty()) patchPeIcons(stub, icons); // sans effet sur un stub Linux (ELF)
    const uint64_t sz = payload.size();
    std::ofstream out(pathFromUtf8(outPath), std::ios::binary | std::ios::trunc);
    if (!out) {
        if (error) *error = T("Impossible d'écrire ") + outPath;
        return false;
    }
    out.write(reinterpret_cast<const char*>(stub.data()), static_cast<std::streamsize>(stub.size()));
    out.write(reinterpret_cast<const char*>(payload.data()), static_cast<std::streamsize>(payload.size()));
    out.write(reinterpret_cast<const char*>(&sz), 8);
    out.write(magic, 8);
    out.close();
    if (!out) {
        if (error) *error = T("Erreur d'écriture : ") + outPath;
        return false;
    }
#ifndef _WIN32
    std::error_code ec;
    std::filesystem::permissions(pathFromUtf8(outPath),
                                 std::filesystem::perms::owner_exec | std::filesystem::perms::group_exec |
                                     std::filesystem::perms::others_exec,
                                 std::filesystem::perm_options::add, ec);
#endif
    return true;
}

std::optional<std::vector<uint8_t>> readPayload(const std::string& exePath, const char* magic)
{
    std::ifstream in(pathFromUtf8(exePath), std::ios::binary | std::ios::ate);
    if (!in) return std::nullopt;
    const auto total = static_cast<uint64_t>(in.tellg());
    if (total < 16) return std::nullopt;
    char tail[16];
    in.seekg(static_cast<std::streamoff>(total - 16));
    if (!in.read(tail, 16) || std::memcmp(tail + 8, magic, 8) != 0) return std::nullopt;
    uint64_t sz = 0;
    std::memcpy(&sz, tail, 8);
    if (sz > total - 16) return std::nullopt; // « sz + 16 » déborderait pour une taille forgée
    std::vector<uint8_t> payload(sz);
    in.seekg(static_cast<std::streamoff>(total - 16 - sz));
    if (!in.read(reinterpret_cast<char*>(payload.data()), static_cast<std::streamsize>(sz))) return std::nullopt;
    return payload;
}

} // namespace cm
