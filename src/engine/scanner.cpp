#include "i18n.hpp"
#include "scanner.hpp"

#include "process.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstring>
#include <thread>
#include <type_traits>

namespace cm {

const char* scanTypeLabel(ScanType t)
{
    switch (t) {
    case ScanType::Exact: return T("Valeur exacte");
    case ScanType::Greater: return T("Plus grande que…");
    case ScanType::Less: return T("Plus petite que…");
    case ScanType::Between: return T("Entre … et …");
    case ScanType::Unknown: return T("Valeur initiale inconnue");
    case ScanType::Increased: return T("A augmenté");
    case ScanType::IncreasedBy: return T("A augmenté de…");
    case ScanType::Decreased: return T("A diminué");
    case ScanType::DecreasedBy: return T("A diminué de…");
    case ScanType::Changed: return T("A changé");
    case ScanType::Unchanged: return T("N'a pas changé");
    }
    return "?";
}

bool scanTypeNeedsValue(ScanType t)
{
    switch (t) {
    case ScanType::Exact:
    case ScanType::Greater:
    case ScanType::Less:
    case ScanType::Between:
    case ScanType::IncreasedBy:
    case ScanType::DecreasedBy: return true;
    default: return false;
    }
}

bool scanTypeNeedsTwoValues(ScanType t) { return t == ScanType::Between; }
bool scanTypeIsFirstScan(ScanType t) { return t <= ScanType::Unknown; }
bool scanTypeIsNextScan(ScanType t) { return t != ScanType::Unknown; }

void parallelFor(size_t n, const std::function<void(size_t)>& fn, unsigned threads)
{
    if (!threads) threads = std::max(1u, std::thread::hardware_concurrency());
    if (threads > n) threads = static_cast<unsigned>(n);
    if (threads <= 1) {
        for (size_t i = 0; i < n; ++i) fn(i);
        return;
    }
    std::atomic<size_t> next{0};
    std::vector<std::thread> pool;
    pool.reserve(threads);
    for (unsigned t = 0; t < threads; ++t)
        pool.emplace_back([&] {
            for (;;) {
                size_t i = next++;
                if (i >= n) break;
                fn(i);
            }
        });
    for (auto& th : pool) th.join();
}

namespace {

constexpr uint64_t kChunkSize = 16ull << 20;

struct Matcher {
    ScanType scan = ScanType::Exact;
    ValueType type = ValueType::Int32;
    size_t size = 4;
    bool isSigned = true;
    int64_t i1 = 0, i2 = 0;
    double d1 = 0, d2 = 0, tol = 0;
    int decimals = -1;
    FloatRounding rounding = FloatRounding::Rounded;
    Pattern pat;
    bool caseSensitive = true;
    bool invert = false;
};

int decimalsOf(std::string_view s)
{
    std::string t = trim(s);
    if (t.find_first_of("eE") != std::string::npos) return -1;
    auto p = t.find_first_of(".,");
    if (p == std::string::npos) return 0;
    int n = 0;
    for (size_t i = p + 1; i < t.size() && std::isdigit(static_cast<unsigned char>(t[i])); ++i) ++n;
    return n;
}

uint8_t lowerAscii(uint8_t c) { return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32) : c; }

bool buildMatcher(const ScanParams& p, Matcher& m, std::string* err)
{
    auto fail = [&](const std::string& e) {
        if (err) *err = e;
        return false;
    };
    m.scan = p.scan;
    m.type = p.type;
    m.rounding = p.rounding;
    m.caseSensitive = p.caseSensitive;
    m.invert = p.invert && p.scan != ScanType::Unknown;
    m.isSigned = isSignedType(p.type, p.sign);
    if (isNumeric(p.type)) {
        m.size = fixedSize(p.type);
        auto parseOne = [&](const std::string& txt, int64_t& iv, double& dv) -> bool {
            if (isFloating(p.type)) {
                auto v = parseDouble(txt);
                if (!v) return false;
                dv = *v;
                iv = static_cast<int64_t>(*v);
            } else {
                auto v = parseInt(txt, p.hex);
                if (!v) return false;
                iv = *v;
                dv = static_cast<double>(*v);
            }
            return true;
        };
        if (scanTypeNeedsValue(p.scan) && !parseOne(p.value1, m.i1, m.d1))
            return fail(T("Valeur invalide : « ") + p.value1 + " »");
        if (scanTypeNeedsTwoValues(p.scan) && !parseOne(p.value2, m.i2, m.d2))
            return fail(T("Seconde valeur invalide : « ") + p.value2 + " »");
        // Une valeur hors des limites du type serait tronquée et chercherait autre chose.
        if (!isFloating(p.type)) {
            if (scanTypeNeedsValue(p.scan) && !intFitsType(p.type, m.i1))
                return fail(T("Valeur hors limites pour ce type : « ") + p.value1 + " »");
            if (scanTypeNeedsTwoValues(p.scan) && !intFitsType(p.type, m.i2))
                return fail(T("Seconde valeur hors limites pour ce type : « ") + p.value2 + " »");
            // Comparaisons d'ordre : la borne doit exister dans le type tel qu'il est lu (300 n'est
            // pas un octet signé). En hexa, la saisie est un motif de bits (FFFFFFFF = -1).
            const bool ordered = p.scan == ScanType::Greater || p.scan == ScanType::Less || p.scan == ScanType::Between;
            if (ordered && !p.hex) {
                if (!intInRange(p.type, m.i1, m.isSigned))
                    return fail(T("Valeur hors limites pour ce type : « ") + p.value1 + " »");
                if (scanTypeNeedsTwoValues(p.scan) && !intInRange(p.type, m.i2, m.isSigned))
                    return fail(T("Seconde valeur hors limites pour ce type : « ") + p.value2 + " »");
            }
        }
        m.decimals = decimalsOf(p.value1);
        m.tol = m.decimals < 0 ? 0.0 : 0.5 * std::pow(10.0, -m.decimals);
        return true;
    }
    // Types à motif : texte, texte unicode, tableau d'octets.
    if (p.scan != ScanType::Exact && p.scan != ScanType::Changed && p.scan != ScanType::Unchanged)
        return fail(T("Ce type de valeur n'accepte que la recherche exacte."));
    std::string v = p.value1;
    if (p.type == ValueType::ByteArray) {
        auto pat = parsePattern(v);
        if (!pat) return fail(T("Motif d'octets invalide (ex : 48 8B ?? 05)"));
        m.pat = *pat;
        m.caseSensitive = true;
    } else if (p.type == ValueType::String) {
        if (v.empty()) return fail("Texte vide");
        m.pat.bytes.assign(v.begin(), v.end());
        m.pat.mask.assign(v.size(), 0xFF);
    } else {
        if (v.empty()) return fail("Texte vide");
        auto u = utf8ToUtf16(v);
        m.pat.bytes.resize(u.size() * 2);
        std::memcpy(m.pat.bytes.data(), u.data(), m.pat.bytes.size());
        m.pat.mask.assign(m.pat.bytes.size(), 0xFF);
    }
    for (size_t i = 0; i < m.pat.bytes.size(); ++i) {
        m.pat.bytes[i] &= m.pat.mask[i];
        if (!m.caseSensitive) m.pat.bytes[i] = lowerAscii(m.pat.bytes[i]);
    }
    m.size = m.pat.bytes.size();
    return true;
}

template <class T> inline T ld(const uint8_t* p)
{
    T v;
    std::memcpy(&v, p, sizeof(T));
    return v;
}

template <class T> inline bool floatEq(const Matcher& m, double v, double target)
{
    if (std::isnan(v)) return false;
    if (m.rounding == FloatRounding::Exact || m.decimals < 0) return static_cast<T>(v) == static_cast<T>(target);
    if (m.rounding == FloatRounding::Rounded) return std::fabs(v - target) <= m.tol;
    double f = std::pow(10.0, m.decimals);
    return std::trunc(v * f) == std::trunc(target * f);
}

template <class T> inline bool testFirst(const Matcher& m, T v)
{
    if constexpr (std::is_floating_point_v<T>) {
        switch (m.scan) {
        case ScanType::Exact: return floatEq<T>(m, v, m.d1);
        case ScanType::Greater: return v > m.d1;
        case ScanType::Less: return v < m.d1;
        case ScanType::Between: return v >= m.d1 && v <= m.d2;
        case ScanType::Unknown: return true;
        default: return false;
        }
    } else {
        // Bornes ramenées dans T : la comparaison est signée ou non selon T.
        const T a = static_cast<T>(m.i1);
        switch (m.scan) {
        case ScanType::Exact: return v == a;
        case ScanType::Greater: return v > a;
        case ScanType::Less: return v < a;
        case ScanType::Between: return v >= a && v <= static_cast<T>(m.i2);
        case ScanType::Unknown: return true;
        default: return false;
        }
    }
}

template <class T> inline bool testNext(const Matcher& m, T v, T old)
{
    switch (m.scan) {
    case ScanType::Increased: return v > old;
    case ScanType::Decreased: return v < old;
    case ScanType::Changed: return std::memcmp(&v, &old, sizeof(T)) != 0;
    case ScanType::Unchanged: return std::memcmp(&v, &old, sizeof(T)) == 0;
    case ScanType::IncreasedBy:
        if constexpr (std::is_floating_point_v<T>)
            return floatEq<double>(m, static_cast<double>(v) - static_cast<double>(old), m.d1);
        else
            return v == static_cast<T>(old + static_cast<T>(m.i1));
    case ScanType::DecreasedBy:
        if constexpr (std::is_floating_point_v<T>)
            return floatEq<double>(m, static_cast<double>(old) - static_cast<double>(v), m.d1);
        else
            return v == static_cast<T>(old - static_cast<T>(m.i1));
    default: return testFirst<T>(m, v);
    }
}

inline bool testPattern(const Matcher& m, const uint8_t* p)
{
    const size_t n = m.pat.bytes.size();
    const uint8_t* b = m.pat.bytes.data();
    const uint8_t* k = m.pat.mask.data();
    if (m.caseSensitive) {
        for (size_t i = 0; i < n; ++i)
            if ((p[i] & k[i]) != b[i]) return false;
    } else {
        for (size_t i = 0; i < n; ++i)
            if (lowerAscii(p[i]) != b[i]) return false;
    }
    return true;
}

// Test générique "nouvelle valeur / ancienne valeur" ; T = void pour les motifs.
template <class T> inline bool testPair(const Matcher& m, const uint8_t* np, const uint8_t* op)
{
    if constexpr (std::is_void_v<T>) {
        if (m.scan == ScanType::Changed) return (std::memcmp(np, op, m.size) != 0) != m.invert;
        if (m.scan == ScanType::Unchanged) return (std::memcmp(np, op, m.size) == 0) != m.invert;
        return testPattern(m, np) != m.invert;
    } else {
        return testNext<T>(m, ld<T>(np), ld<T>(op)) != m.invert;
    }
}

template <class F> void dispatch(ValueType t, bool isSigned, F&& f)
{
    switch (t) {
    case ValueType::Byte: isSigned ? f.template operator()<int8_t>() : f.template operator()<uint8_t>(); break;
    case ValueType::Int16: isSigned ? f.template operator()<int16_t>() : f.template operator()<uint16_t>(); break;
    case ValueType::Int32: isSigned ? f.template operator()<int32_t>() : f.template operator()<uint32_t>(); break;
    case ValueType::Int64: isSigned ? f.template operator()<int64_t>() : f.template operator()<uint64_t>(); break;
    case ValueType::Float: f.template operator()<float>(); break;
    case ValueType::Double: f.template operator()<double>(); break;
    default: f.template operator()<void>(); break;
    }
}

struct Chunk {
    uint64_t base, size;
};

std::vector<Chunk> buildChunks(const Process& proc, const ScanParams& p, uint32_t step, std::string* err)
{
    std::vector<Chunk> out;
    uint64_t lo = p.start, hi = p.end;
    if (!p.module.empty()) {
        auto m = proc.findModule(p.module);
        if (!m) {
            if (err) *err = T("Module introuvable : ") + p.module;
            return out;
        }
        lo = std::max(lo, m->base);
        hi = std::min(hi, m->end());
    }
    for (auto& r : proc.regions()) {
        if (!r.readable) continue;
        if (p.writable == 1 && !r.writable) continue;
        if (p.writable == 0 && r.writable) continue;
        if (p.executable == 1 && !r.executable) continue;
        if (p.executable == 0 && r.executable) continue;
        if (r.file.rfind("/dev/", 0) == 0 && r.file.rfind("/dev/shm", 0) != 0 && r.file.rfind("/dev/zero", 0) != 0)
            continue; // périphériques (GPU...) : lecture risquée
        uint64_t b = std::max(r.base, lo), e = std::min(r.end(), hi);
        if (step > 1) b = (b + step - 1) / step * step;
        if (b >= e) continue;
        // Blocs multiples du pas : sinon un alignement qui ne divise pas 16 Mio se décale d'un bloc à l'autre.
        const uint64_t chunk = step > 1 ? std::max<uint64_t>(kChunkSize / step * step, step) : kChunkSize;
        for (uint64_t a = b; a < e; a += chunk) out.push_back({a, std::min(chunk, e - a)});
    }
    return out;
}

inline void pushHit(ResultBlock& out, uint64_t addr, const uint8_t* v, size_t vs)
{
    out.addrs.push_back(addr);
    out.vals.insert(out.vals.end(), v, v + vs);
    ++out.count;
}

template <class T>
bool firstChunk(const Process& proc, const Chunk& c, const Matcher& m, uint32_t step, ResultBlock& out,
                std::vector<uint8_t>& buf, bool onDisk)
{
    const size_t vs = m.size;
    buf.resize(c.size + vs - 1);
    size_t got = proc.read(c.base, buf.data(), buf.size());
    if (got < vs) return true;
    const size_t lastOff = std::min<size_t>(c.size, got - vs + 1);
    const uint8_t* data = buf.data();

    if (m.scan == ScanType::Unknown) {
        if (!out.mem.allocate(got, onDisk)) return false;
        std::memcpy(out.mem.data(), buf.data(), got);
        out.dense = true;
        out.base = c.base;
        out.step = step;
        size_t slots = (lastOff + step - 1) / step;
        out.bits.assign((slots + 63) / 64, ~0ull);
        if (slots % 64) out.bits.back() = (1ull << (slots % 64)) - 1;
        out.count = slots;
        return true;
    }
    if constexpr (std::is_void_v<T>) {
        // Accélération memchr sur le premier octet fixe.
        long fi = -1;
        for (size_t i = 0; i < m.pat.mask.size(); ++i)
            if (m.pat.mask[i] == 0xFF && (m.caseSensitive || !std::isalpha(m.pat.bytes[i]))) {
                fi = static_cast<long>(i);
                break;
            }
        if (fi >= 0 && step == 1 && !m.invert) {
            const uint8_t needle = m.pat.bytes[fi];
            size_t off = 0;
            while (off < lastOff) {
                const void* hit = std::memchr(data + off + fi, needle, lastOff - off);
                if (!hit) break;
                size_t cand = static_cast<size_t>(static_cast<const uint8_t*>(hit) - data) - fi;
                if (cand >= lastOff) break;
                if (testPattern(m, data + cand)) pushHit(out, c.base + cand, data + cand, vs);
                off = cand + 1;
            }
        } else {
            for (size_t off = 0; off < lastOff; off += step)
                if (testPattern(m, data + off) != m.invert) pushHit(out, c.base + off, data + off, vs);
        }
    } else {
        for (size_t off = 0; off < lastOff; off += step)
            if (testFirst<T>(m, ld<T>(data + off)) != m.invert) pushHit(out, c.base + off, data + off, vs);
    }
    return true;
}

template <class T>
bool nextDense(const Process& proc, const ResultBlock& b, const Matcher& m, ResultBlock& nb, bool onDisk)
{
    const size_t vs = m.size;
    if (!nb.mem.allocate(b.mem.size(), onDisk)) return false;
    nb.dense = true;
    nb.base = b.base;
    nb.step = b.step;
    size_t got = proc.read(b.base, nb.mem.data(), nb.mem.size());
    nb.mem.shrink(got);
    nb.bits = b.bits;
    size_t cnt = 0;
    for (size_t w = 0; w < nb.bits.size(); ++w) {
        uint64_t word = nb.bits[w], keep = word;
        while (word) {
            int bit = std::countr_zero(word);
            word &= word - 1;
            size_t off = (w * 64 + static_cast<size_t>(bit)) * b.step;
            if (off + vs > got || !testPair<T>(m, nb.mem.data() + off, b.mem.data() + off)) keep &= ~(1ull << bit);
        }
        nb.bits[w] = keep;
        cnt += static_cast<size_t>(std::popcount(keep));
    }
    nb.count = cnt;
    if (cnt == 0) {
        nb = ResultBlock{};
        return true;
    }
    // Peu de survivants : passage en mode clairsemé pour libérer l'instantané.
    if (cnt * (8 + vs) * 4 < nb.mem.size()) {
        ResultBlock sp;
        sp.addrs.reserve(cnt);
        sp.vals.reserve(cnt * vs);
        for (size_t w = 0; w < nb.bits.size(); ++w) {
            uint64_t word = nb.bits[w];
            while (word) {
                int bit = std::countr_zero(word);
                word &= word - 1;
                size_t off = (w * 64 + static_cast<size_t>(bit)) * b.step;
                pushHit(sp, b.base + off, nb.mem.data() + off, vs);
            }
        }
        nb = std::move(sp);
    }
    return true;
}

template <class T> void nextSparse(const Process& proc, const ResultBlock& b, const Matcher& m, ResultBlock& nb)
{
    const size_t vs = m.size;
    const size_t n = b.addrs.size();
    std::vector<uint8_t> win, tmp(vs);
    size_t i = 0;
    while (i < n) {
        const uint64_t ws = b.addrs[i];
        size_t j = i + 1;
        while (j < n && b.addrs[j] + vs - ws <= 65536) ++j;
        size_t wlen = static_cast<size_t>(b.addrs[j - 1] + vs - ws);
        win.resize(wlen);
        size_t got = proc.read(ws, win.data(), wlen);
        for (size_t k = i; k < j; ++k) {
            size_t off = static_cast<size_t>(b.addrs[k] - ws);
            const uint8_t* np;
            if (off + vs <= got) {
                np = win.data() + off;
            } else {
                if (proc.read(b.addrs[k], tmp.data(), vs) != vs) continue;
                np = tmp.data();
            }
            if (testPair<T>(m, np, b.vals.data() + k * vs)) pushHit(nb, b.addrs[k], np, vs);
        }
        i = j;
    }
}

} // namespace

Scanner::Scanner(Process& proc) : proc_(proc) {}

void Scanner::reset()
{
    blocks_.clear();
    blocks_.shrink_to_fit();
    undo_.clear();
    undo_.shrink_to_fit();
    count_ = undoCount_ = 0;
    hasUndo_ = false;
    scanned_ = false;
}

uint64_t Scanner::snapshotBytes() const
{
    uint64_t n = 0;
    for (auto* v : {&blocks_, &undo_})
        for (auto& b : *v) n += b.mem.size();
    return n;
}

uint64_t Scanner::snapshotBytesOnDisk() const
{
    uint64_t n = 0;
    for (auto* v : {&blocks_, &undo_})
        for (auto& b : *v)
            if (b.mem.onDisk()) n += b.mem.size();
    return n;
}

double Scanner::progress() const
{
    double t = static_cast<double>(totalBytes_.load());
    return t <= 0 ? 0.0 : std::min(1.0, static_cast<double>(doneBytes_.load()) / t);
}

bool Scanner::firstScan(const ScanParams& p, std::string* err)
{
    if (!proc_.isOpen()) {
        if (err) *err = T("Aucun processus ouvert.");
        return false;
    }
    if (!scanTypeIsFirstScan(p.scan)) {
        if (err) *err = T("Type de scan invalide pour un premier scan.");
        return false;
    }
    Matcher m;
    if (!buildMatcher(p, m, err)) return false;
    reset();
    uint32_t step = 1;
    if (isNumeric(p.type) && p.fastScan) step = p.alignment ? p.alignment : static_cast<uint32_t>(m.size);
    std::string cerr;
    auto chunks = buildChunks(proc_, p, step, &cerr);
    if (!cerr.empty()) {
        if (err) *err = cerr;
        return false;
    }
    uint64_t total = 0;
    for (auto& c : chunks) total += c.size;
    totalBytes_ = std::max<uint64_t>(total, 1);
    doneBytes_ = 0;
    cancel_ = false;

    // Ne reprend à la fin que si c'est ce scan qui a mis le jeu en pause.
    // Gros instantané (valeur inconnue) : sur disque plutôt qu'en RAM.
    const bool onDisk = m.scan == ScanType::Unknown && total > p.diskThreshold;
    outOfMemory_ = false;
    const bool paused = p.pauseWhileScanning && !proc_.isSuspended() && proc_.suspend();
    std::vector<ResultBlock> out(chunks.size());
    dispatch(p.type, m.isSigned, [&]<class T>() {
        parallelFor(chunks.size(), [&](size_t i) {
            if (cancel_) return;
            thread_local std::vector<uint8_t> buf;
            if (!firstChunk<T>(proc_, chunks[i], m, step, out[i], buf, onDisk)) {
                outOfMemory_ = true;
                cancel_ = true;
            }
            doneBytes_ += chunks[i].size;
        });
    });
    if (paused) proc_.resume();

    if (cancel_) {
        reset();
        if (err) *err = outOfMemory_ ? T("Mémoire insuffisante pour l'instantané : réduisez la plage ou visez un module.") : T("Scan annulé.");
        return false;
    }
    count_ = 0;
    for (auto& b : out)
        if (b.count) {
            count_ += b.count;
            blocks_.push_back(std::move(b));
        }
    type_ = p.type;
    valueSize_ = m.size;
    scanned_ = true;
    return true;
}

bool Scanner::nextScan(const ScanParams& p0, std::string* err)
{
    if (!scanned_) return firstScan(p0, err);
    ScanParams p = p0;
    p.type = type_;
    if (!scanTypeIsNextScan(p.scan)) {
        if (err) *err = T("Type de scan invalide pour un scan suivant.");
        return false;
    }
    Matcher m;
    if (!isNumeric(type_) && (p.scan == ScanType::Changed || p.scan == ScanType::Unchanged)) {
        m.scan = p.scan;
        m.type = type_;
        m.size = valueSize_;
    } else if (!buildMatcher(p, m, err)) {
        return false;
    }
    if (m.size != valueSize_) {
        if (err) *err = T("La nouvelle valeur doit avoir la même longueur que celle du premier scan.");
        return false;
    }
    uint64_t total = 0;
    for (auto& b : blocks_) total += b.dense ? b.mem.size() : b.count * valueSize_;
    totalBytes_ = std::max<uint64_t>(total, 1);
    doneBytes_ = 0;
    cancel_ = false;

    // Ne reprend à la fin que si c'est ce scan qui a mis le jeu en pause.
    uint64_t denseBytes = 0;
    for (auto& b : blocks_)
        if (b.dense) denseBytes += b.mem.size();
    const bool onDisk = denseBytes > p.diskThreshold;
    outOfMemory_ = false;
    const bool paused = p.pauseWhileScanning && !proc_.isSuspended() && proc_.suspend();
    std::vector<ResultBlock> out(blocks_.size());
    dispatch(type_, m.isSigned, [&]<class T>() {
        parallelFor(blocks_.size(), [&](size_t i) {
            if (cancel_) return;
            const auto& b = blocks_[i];
            if (b.dense) {
                if (!nextDense<T>(proc_, b, m, out[i], onDisk)) {
                    outOfMemory_ = true;
                    cancel_ = true;
                }
            } else
                nextSparse<T>(proc_, b, m, out[i]);
            doneBytes_ += b.dense ? b.mem.size() : b.count * valueSize_;
        });
    });
    if (paused) proc_.resume();
    if (cancel_) {
        if (err)
            *err = outOfMemory_ ? T("Mémoire insuffisante pour ce scan (résultats précédents conservés).")
                                : T("Scan annulé (résultats précédents conservés).");
        return false;
    }
    undo_ = std::move(blocks_);
    undoCount_ = count_;
    hasUndo_ = true;
    blocks_.clear();
    count_ = 0;
    for (auto& b : out)
        if (b.count) {
            count_ += b.count;
            blocks_.push_back(std::move(b));
        }
    return true;
}

bool Scanner::undo()
{
    if (!hasUndo_) return false;
    blocks_ = std::move(undo_);
    count_ = undoCount_;
    undo_.clear();
    hasUndo_ = false;
    return true;
}

std::vector<ScanHit> Scanner::results(size_t start, size_t max) const
{
    std::vector<ScanHit> out;
    const size_t vs = valueSize_;
    size_t skip = start;
    for (auto& b : blocks_) {
        if (out.size() >= max) break;
        if (skip >= b.count) {
            skip -= b.count;
            continue;
        }
        if (!b.dense) {
            for (size_t k = skip; k < b.count && out.size() < max; ++k)
                out.push_back({b.addrs[k], std::vector<uint8_t>(b.vals.begin() + static_cast<ptrdiff_t>(k * vs),
                                                                b.vals.begin() + static_cast<ptrdiff_t>((k + 1) * vs))});
            skip = 0;
            continue;
        }
        for (size_t w = 0; w < b.bits.size() && out.size() < max; ++w) {
            uint64_t word = b.bits[w];
            size_t pc = static_cast<size_t>(std::popcount(word));
            if (skip >= pc) {
                skip -= pc;
                continue;
            }
            while (word && out.size() < max) {
                int bit = std::countr_zero(word);
                word &= word - 1;
                if (skip) {
                    --skip;
                    continue;
                }
                size_t off = (w * 64 + static_cast<size_t>(bit)) * b.step;
                if (off + vs > b.mem.size()) continue;
                out.push_back({b.base + off, std::vector<uint8_t>(b.mem.data() + off, b.mem.data() + off + vs)});
            }
        }
    }
    return out;
}

} // namespace cm
