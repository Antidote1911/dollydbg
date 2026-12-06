// CheatMagic - scanner de mémoire multithread (premier scan / scans suivants / annulation).
#pragma once

#include "snapbuf.hpp"
#include "types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace cm {

class Process;

enum class ScanType : uint8_t {
    Exact,
    Greater,
    Less,
    Between,
    Unknown,     // valeur initiale inconnue (premier scan seulement)
    Increased,
    IncreasedBy,
    Decreased,
    DecreasedBy,
    Changed,
    Unchanged,
};
const char* scanTypeLabel(ScanType t);
bool scanTypeNeedsValue(ScanType t);
bool scanTypeNeedsTwoValues(ScanType t);
bool scanTypeIsFirstScan(ScanType t); // utilisable au premier scan
bool scanTypeIsNextScan(ScanType t);  // utilisable aux scans suivants

enum class FloatRounding : uint8_t { Rounded, Truncated, Exact };

struct ScanParams {
    ValueType type = ValueType::Int32;
    ScanType scan = ScanType::Exact;
    std::string value1, value2;
    bool hex = false;
    // Entiers : comparaisons (plus grand, plus petit, entre, a augmenté…) signées ou non.
    Sign sign = Sign::Default;
    FloatRounding rounding = FloatRounding::Rounded;
    bool caseSensitive = true;
    // « Pas » : garde ce qui NE correspond PAS (tout sauf 100, hors de l'intervalle…).
    bool invert = false;
    uint64_t start = 0;
    uint64_t end = 0x7FFFFFFFFFFFULL;
    int writable = 1;   // 1 = oui, 0 = non, -1 = indifférent
    int executable = -1;
    bool fastScan = true;
    uint32_t alignment = 0; // 0 = taille du type
    bool pauseWhileScanning = false;
    std::string module;     // restreint le scan à un module (amélioration)
    // Au-delà de ce volume d'instantané (scan « valeur inconnue » et scans suivants tant que les
    // résultats restent denses), les données vont dans des fichiers temporaires mappés au lieu
    // de la RAM. ~0 = toujours en RAM.
    uint64_t diskThreshold = 512ull << 20;
};

struct ScanHit {
    uint64_t address = 0;
    std::vector<uint8_t> value; // valeur lors du dernier scan
};

struct ResultBlock {
    bool dense = false;
    // Mode dense : instantané d'une zone + bitmap des emplacements encore candidats.
    uint64_t base = 0;
    uint32_t step = 1;
    SnapBuf mem;
    std::vector<uint64_t> bits;
    // Mode clairsemé : adresses + valeurs compactées.
    std::vector<uint64_t> addrs;
    std::vector<uint8_t> vals;
    size_t count = 0;
};

class Scanner {
public:
    explicit Scanner(Process& proc);

    bool firstScan(const ScanParams& params, std::string* error = nullptr);
    bool nextScan(const ScanParams& params, std::string* error = nullptr);
    void reset();
    bool canUndo() const { return hasUndo_; }
    bool undo();

    bool hasResults() const { return scanned_; }
    size_t count() const { return count_; }
    ValueType valueType() const { return type_; }
    size_t valueSize() const { return valueSize_; }
    std::vector<ScanHit> results(size_t start, size_t max) const;

    // Suivi depuis un autre thread.
    double progress() const;
    void cancel() { cancel_ = true; }
    bool cancelled() const { return cancel_; }
    size_t bytesScanned() const { return doneBytes_; }

    // Volume des instantanés conservés (résultats + annulation), et part placée sur disque.
    uint64_t snapshotBytes() const;
    uint64_t snapshotBytesOnDisk() const;

private:
    Process& proc_;
    std::vector<ResultBlock> blocks_, undo_;
    size_t count_ = 0, undoCount_ = 0;
    bool hasUndo_ = false;
    bool scanned_ = false;
    ValueType type_ = ValueType::Int32;
    size_t valueSize_ = 4;
    std::atomic<uint64_t> doneBytes_{0}, totalBytes_{1};
    std::atomic<bool> cancel_{false};
    std::atomic<bool> outOfMemory_{false};
};

// Exécute fn(i) pour i dans [0, n) sur tous les cœurs.
void parallelFor(size_t n, const std::function<void(size_t index)>& fn, unsigned threads = 0);

} // namespace cm
