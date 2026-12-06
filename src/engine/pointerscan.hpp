// CheatMagic - scanner de pointeurs (chemins statiques module+décalage -> adresse cible).
#pragma once

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace cm {

class Process;

struct PointerPath {
    std::string module;
    uint64_t moduleOffset = 0;
    std::vector<int64_t> offsets; // dans l'ordre d'application

    // Expression d'adresse : [["game.exe"+1234]+10]+8
    std::string toExpression() const;
    // Forme lisible : game.exe+1234 -> 10 -> 8
    std::string toString() const;
    static std::optional<PointerPath> fromString(const std::string& s);
};

struct PointerScanParams {
    uint64_t target = 0;
    int maxLevel = 5;
    int64_t maxOffset = 0x1000;
    size_t maxResults = 200000;
    bool alignedOffsets = true; // décalages multiples de 4
    std::vector<std::string> baseModules; // vide = tous les modules
};

class PointerScanner {
public:
    std::vector<PointerPath> scan(Process& proc, const PointerScanParams& params, std::string* error = nullptr);
    static std::optional<uint64_t> resolve(const Process& proc, const PointerPath& path);
    // Garde les chemins qui pointent toujours vers newTarget (après redémarrage du jeu par ex.).
    static std::vector<PointerPath> filter(const Process& proc, const std::vector<PointerPath>& paths,
                                           uint64_t newTarget);

    std::atomic<double> progress{0.0};
    std::atomic<bool> cancel{false};
    std::atomic<size_t> found{0};
    std::atomic<size_t> mapSize{0};
};

} // namespace cm
