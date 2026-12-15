#include "hexcore.hpp"

#include "i18n.hpp"
#include "patcher.hpp"
#include "piecetree.hpp"
#include "process.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <utility>

#ifdef _WIN32
#include <atomic>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

using cm::T;

namespace hex {

struct Clip {
    PieceTree tree;
};

std::string hex2(uint8_t b)
{
    static const char* d = "0123456789ABCDEF";
    return {d[b >> 4], d[b & 15]};
}

namespace {

std::string baseName(const std::string& path)
{
    const size_t s = path.find_last_of("/\\");
    return s == std::string::npos ? path : path.substr(s + 1);
}

void setError(std::string* e, const std::string& m)
{
    if (e) *e = m;
}

} // namespace

// ====================================================================== FileSource

// Chemins en UTF-8 : sous Windows, l'API étroite ne lit que la page de code locale.
static std::filesystem::path fsPath(const std::string& utf8)
{
    return std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
}

std::unique_ptr<FileSource> FileSource::open(const std::string& path, std::string* error, bool readOnly, uint64_t threshold)
{
    const std::filesystem::path file = fsPath(path);
    std::ifstream f(file, std::ios::binary | std::ios::ate);
    if (!f) {
        setError(error, T("Impossible d'ouvrir le fichier."));
        return nullptr;
    }
    const std::streamoff len = f.tellg();
    if (len < 0) {
        setError(error, T("Impossible de lire le fichier."));
        return nullptr;
    }
    auto src = std::unique_ptr<FileSource>(new FileSource);
    src->path_ = path;
    src->name_ = baseName(path);
    src->readOnly_ = readOnly;
    if (static_cast<uint64_t>(len) > threshold) {
        src->disk_ = DiskStore::open(file);
        if (!src->disk_) {
            setError(error, T("Impossible de lire le fichier."));
            return nullptr;
        }
        src->streamed_ = true;
        src->tree_ = pieces::make(src->disk_, 0, src->disk_->size());
        // Périphérique (/dev/sda) : l'enregistrement remplacerait son nœud par un fichier.
        std::error_code ec;
        if (!std::filesystem::is_regular_file(file, ec)) src->readOnly_ = true;
        return src;
    }
    src->data_.resize(static_cast<size_t>(len));
    f.seekg(0);
    if (len && !f.read(reinterpret_cast<char*>(src->data_.data()), len)) {
        setError(error, T("Impossible de lire le fichier."));
        return nullptr;
    }
    return src;
}

std::unique_ptr<FileSource> FileSource::fromBytes(std::string name, std::vector<uint8_t> data)
{
    auto src = std::unique_ptr<FileSource>(new FileSource);
    src->name_ = std::move(name);
    src->data_ = std::move(data);
    return src;
}

uint64_t FileSource::size() const { return streamed_ ? pieces::length(tree_) : data_.size(); }

size_t FileSource::read(uint64_t offset, uint8_t* out, size_t n, std::vector<bool>* ok) const
{
    if (streamed_) return pieces::read(tree_, offset, out, n, ok);
    size_t got = 0;
    if (offset < data_.size()) got = static_cast<size_t>(std::min<uint64_t>(n, data_.size() - offset));
    if (got) std::memcpy(out, data_.data() + offset, got);
    if (got < n) std::memset(out + got, 0, n - got);
    if (ok) {
        ok->assign(n, false);
        std::fill(ok->begin(), ok->begin() + static_cast<std::ptrdiff_t>(got), true);
    }
    return got;
}

// Modification possible sur [offset, offset + n) ?
bool FileSource::check(uint64_t offset, uint64_t n, std::string* error) const
{
    if (readOnly_) setError(error, T("Fichier ouvert en lecture seule."));
    else if (offset > size() || n > size() - offset) setError(error, T("Décalage hors du fichier."));
    else return true;
    return false;
}

bool FileSource::write(uint64_t offset, const uint8_t* data, size_t n, std::string* error)
{
    if (!check(offset, 0, error)) return false;
    if (!n) return true;
    if (streamed_) { // écrire à la fin agrandit
        const auto [head, rest] = pieces::split(tree_, offset);
        auto piece = pieces::make(std::make_shared<MemoryStore>(std::vector<uint8_t>(data, data + n)), 0, n);
        tree_ = pieces::join(pieces::join(head, piece), pieces::split(rest, n).second);
        return true;
    }
    if (offset + n > data_.size()) data_.resize(static_cast<size_t>(offset + n));
    std::memcpy(data_.data() + offset, data, n);
    return true;
}

bool FileSource::insert(uint64_t offset, const uint8_t* data, size_t n, std::string* error)
{
    if (!check(offset, 0, error)) return false;
    if (streamed_) {
        const auto [head, rest] = pieces::split(tree_, offset);
        auto piece = pieces::make(std::make_shared<MemoryStore>(std::vector<uint8_t>(data, data + n)), 0, n);
        tree_ = pieces::join(pieces::join(head, piece), rest);
    } else data_.insert(data_.begin() + static_cast<std::ptrdiff_t>(offset), data, data + n);
    return true;
}

bool FileSource::erase(uint64_t offset, size_t n, std::string* error)
{
    if (!check(offset, n, error)) return false;
    if (streamed_) {
        const auto [head, rest] = pieces::split(tree_, offset);
        tree_ = pieces::join(head, pieces::split(rest, n).second);
    } else data_.erase(data_.begin() + static_cast<std::ptrdiff_t>(offset), data_.begin() + static_cast<std::ptrdiff_t>(offset + n));
    return true;
}

std::shared_ptr<const Clip> FileSource::clip(uint64_t offset, uint64_t n)
{
    if (!streamed_ || !check(offset, n, nullptr)) return nullptr;
    std::erase_if(clips_, [](const auto& c) { return c.expired(); });
    auto c = std::make_shared<const Clip>(Clip{pieces::slice(tree_, offset, n)});
    clips_.push_back(c);
    return c;
}

bool FileSource::insertClip(uint64_t offset, const std::shared_ptr<const Clip>& clip, std::string* error)
{
    if (!check(offset, 0, error)) return false;
    const auto [head, rest] = pieces::split(tree_, offset);
    tree_ = pieces::join(pieces::join(head, clip->tree), rest);
    return true;
}

namespace {

class Snapshot final : public ByteSource {
public:
    Snapshot(std::string name, PieceTree tree) : name_(std::move(name)), tree_(std::move(tree)) {}
    uint64_t base() const override { return 0; }
    uint64_t size() const override { return pieces::length(tree_); }
    size_t read(uint64_t offset, uint8_t* out, size_t n, std::vector<bool>* ok) const override { return pieces::read(tree_, offset, out, n, ok); }
    bool write(uint64_t, const uint8_t*, size_t, std::string* error) override
    {
        setError(error, T("Fichier ouvert en lecture seule."));
        return false;
    }
    bool readOnly() const override { return true; }
    std::string name() const override { return name_; }

private:
    std::string name_;
    PieceTree tree_;
};

} // namespace

std::shared_ptr<const ByteSource> FileSource::snapshot() const
{
    return std::make_shared<Snapshot>(name_, streamed_ ? tree_ : pieces::make(std::make_shared<MemoryStore>(data_), 0, data_.size()));
}

int FileSource::addressDigits() const
{
    int d = 8;
    while (d < 16 && (size() >> (d * 4))) ++d;
    return d;
}

std::string FileSource::name() const { return name_; }

bool FileSource::save(std::string* error, const Progress& progress)
{
    if (path_.empty()) {
        setError(error, T("Pas de fichier associé."));
        return false;
    }
    if (streamed_ && !readOnly_)
        if (const auto done = saveInPlace(error)) return *done;
    return saveAs(path_, error, progress);
}

// Octets modifiés écrits directement dans le fichier ; nullopt : il faut passer par une copie complète.
std::optional<bool> FileSource::saveInPlace(std::string* error)
{
    constexpr uint64_t kMaxPatch = 256ull << 20;
    // Un extrait gardé par l'historique renvoie peut-être aux octets qui seraient écrasés.
    if (size() != disk_->size() || std::any_of(clips_.begin(), clips_.end(), [](const auto& c) { return !c.expired(); })) return std::nullopt;
    std::vector<Patch> patches;
    uint64_t total = 0;
    const bool aligned = pieces::each(tree_, [&](uint64_t at, const PieceNode& n) {
        if (n.store == disk_) return n.offset == at;
        if ((total += n.length) > kMaxPatch) return false;
        patches.push_back({at, std::vector<uint8_t>(static_cast<size_t>(n.length))});
        return n.store->read(n.offset, patches.back().bytes.data(), patches.back().bytes.size()) == n.length;
    });
    if (!aligned || !disk_->isStill(fsPath(path_))) return std::nullopt;
    switch (patchFile(fsPath(path_), patches)) {
    case PatchResult::Refused: return std::nullopt;
    case PatchResult::Failed: setError(error, T("Écriture interrompue : le fichier est peut-être partiellement modifié.")); return false;
    case PatchResult::Done: break;
    }
    tree_ = pieces::make(disk_, 0, disk_->size());
    return true;
}

// Met 'from' à la place de 'to'.
static bool replaceFile(const std::filesystem::path& from, const std::filesystem::path& to)
{
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::rename(from, to, ec);
#ifdef _WIN32
    if (ec && fs::exists(to)) {
        // Windows ne remplace pas un fichier ouvert (par nous, pour un gros fichier), mais accepte de le
        // renommer ; supprimé ensuite, il disparaît quand son dernier descripteur se ferme.
        // D'ici là son nom reste pris : un nouveau à chaque fois.
        static std::atomic<unsigned> serial{0};
        fs::path old = to;
        old += ".dollydbg-old-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(++serial);
        std::error_code ignored;
        fs::rename(to, old, ec);
        if (ec) return false;
        fs::rename(from, to, ec);
        if (ec) {
            fs::rename(old, to, ignored);
            return false;
        }
        fs::remove(old, ignored);
    }
#endif
    return !ec;
}

bool FileSource::saveAs(const std::string& path, std::string* error, const Progress& progress)
{
    // Écrit à côté puis remplace : un enregistrement interrompu ne détruit pas le fichier.
    namespace fs = std::filesystem;
    const fs::path target = fsPath(path);
    fs::path tmp = target;
    tmp += ".dollydbg-tmp";
    std::error_code ec;
    auto fail = [&](const char* message) {
        fs::remove(tmp, ec);
        if (message) setError(error, message);
        else if (error) error->clear();
        return false;
    };
    if (streamed_) {
        const fs::space_info space = fs::space(target.has_parent_path() ? target.parent_path() : fs::path("."), ec);
        if (!ec && space.available < size()) {
            setError(error, T("Espace disque insuffisant pour enregistrer une copie du fichier."));
            return false;
        }
    }
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        bool ok = bool(f);
        if (streamed_) {
            std::vector<uint8_t> buffer(4 << 20);
            for (uint64_t at = 0, total = size(); ok && at < total;) {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(buffer.size(), total - at));
                if (read(at, buffer.data(), n) != n) {
                    f.close();
                    return fail(T("Le fichier d'origine n'est plus lisible en entier (modifié par un autre programme ?)."));
                }
                ok = bool(f.write(reinterpret_cast<const char*>(buffer.data()), static_cast<std::streamsize>(n)));
                at += n;
                if (progress && !progress(static_cast<double>(at) / static_cast<double>(total))) {
                    f.close();
                    return fail(nullptr);
                }
            }
        } else if (ok && !data_.empty()) {
            ok = bool(f.write(reinterpret_cast<const char*>(data_.data()), static_cast<std::streamsize>(data_.size())));
        }
        f.close(); // le tampon peut ne trouver le disque plein qu'ici
        if (!ok || !f) return fail(T("Impossible d'écrire le fichier."));
    }
    std::shared_ptr<DiskStore> disk;
    if (streamed_ && !(disk = DiskStore::open(tmp))) return fail(T("Impossible d'écrire le fichier."));
    // Garde les droits du fichier remplacé (un exécutable reste exécutable).
    const fs::file_status old = fs::status(target, ec);
    if (!ec && fs::exists(old)) fs::permissions(tmp, old.permissions(), fs::perm_options::replace, ec);
    if (!replaceFile(tmp, target)) return fail(T("Impossible d'écrire le fichier."));
    path_ = path;
    name_ = baseName(path);
    if (streamed_) {
        // Repart du nouveau fichier. L'ancien reste ouvert tant que l'historique en garde un extrait.
        tree_ = pieces::make(disk, 0, disk->size());
        disk_ = std::move(disk);
    }
    readOnly_ = false;
    return true;
}

// ====================================================================== ProcessSource

uint64_t ProcessSource::size() const { return proc_.addressDigits() > 8 ? (uint64_t(1) << 47) : (uint64_t(1) << 32); }

size_t ProcessSource::read(uint64_t offset, uint8_t* out, size_t n, std::vector<bool>* ok) const
{
    if (ok) ok->assign(n, false);
    size_t contiguous = 0;
    bool broken = false;
    size_t pos = 0;
    while (pos < n) {
        const uint64_t a = offset + pos;
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(n - pos, 0x1000 - (a & 0xFFF)));
        size_t got = proc_.isOpen() ? proc_.read(a, out + pos, chunk) : 0;
        if (got < chunk) std::memset(out + pos + got, 0, chunk - got);
        if (ok)
            for (size_t i = 0; i < got; ++i) (*ok)[pos + i] = true;
        if (!broken) {
            contiguous += got;
            if (got < chunk) broken = true;
        }
        pos += chunk;
    }
    return contiguous;
}

bool ProcessSource::write(uint64_t offset, const uint8_t* data, size_t n, std::string* error)
{
    if (!proc_.isOpen()) {
        setError(error, T("Aucun processus ouvert."));
        return false;
    }
    if (!proc_.write(offset, data, n)) {
        setError(error, proc_.lastError());
        return false;
    }
    return true;
}

std::vector<ByteSource::Range> ProcessSource::ranges() const
{
    std::vector<Range> out;
    if (!proc_.isOpen()) return out;
    for (const auto& r : proc_.regions())
        if (r.readable) {
            if (!out.empty() && out.back().end == r.base) out.back().end = r.end();
            else out.push_back({r.base, r.end()});
        }
    return out;
}

int ProcessSource::addressDigits() const { return proc_.addressDigits(); }

std::string ProcessSource::name() const { return proc_.isOpen() ? proc_.name() : std::string(); }

// ====================================================================== EditHistory

void EditHistory::beginGroup()
{
    if (group_++ == 0) {
        if (undo_.size() < savedDepth_) savedReachable_ = false;
        undo_.push_back({});
        redo_.clear();
    }
}

void EditHistory::endGroup()
{
    if (group_ == 0 || --group_ > 0) return;
    if (!undo_.empty() && undo_.back().steps.empty()) undo_.pop_back();
    if (std::exchange(groupChanged_, false)) notify();
}

void EditHistory::notify()
{
    if (group_ > 0) groupChanged_ = true;
    else if (changed) changed();
}

void EditHistory::push(Step s)
{
    if (group_ > 0 && !undo_.empty()) undo_.back().steps.push_back(std::move(s));
    else {
        if (undo_.size() < savedDepth_) savedReachable_ = false;
        undo_.push_back({{std::move(s)}});
        redo_.clear();
    }
}

void EditHistory::mark(const Step& s, bool forward)
{
    markRange(s.offset, s.offset + (s.kind == Kind::Erase ? 1 : s.after.size()), forward);
}

void EditHistory::markRange(uint64_t begin, uint64_t end, bool on)
{
    // Retire [begin, end) des plages connues, puis l'ajoute en la soudant à ses voisines.
    auto it = modified_.upper_bound(begin);
    if (it != modified_.begin() && std::prev(it)->second > begin) --it;
    while (it != modified_.end() && it->first < end) {
        const auto [b, e] = *it;
        it = modified_.erase(it);
        modifiedCount_ -= e - b;
        if (b < begin) {
            modified_.emplace(b, begin);
            modifiedCount_ += begin - b;
        }
        if (e > end) {
            it = modified_.emplace(end, e).first;
            modifiedCount_ += e - end;
            break;
        }
    }
    if (!on) return;
    modifiedCount_ += end - begin;
    if (it != modified_.end() && it->first == end) {
        end = it->second;
        it = modified_.erase(it);
    }
    if (it != modified_.begin() && std::prev(it)->second == begin) std::prev(it)->second = end;
    else modified_.emplace(begin, end);
}

bool EditHistory::apply(const Step& s, bool forward, std::string* error)
{
    bool ok = false;
    switch (s.kind) {
    case Kind::Overwrite: {
        const auto& b = forward ? s.after : s.before;
        ok = src_.write(s.offset, b.data(), b.size(), error);
        break;
    }
    case Kind::Insert:
        ok = forward ? src_.insert(s.offset, s.after.data(), s.after.size(), error) : src_.erase(s.offset, s.after.size(), error);
        break;
    case Kind::Erase:
        if (s.clip) ok = forward ? src_.erase(s.offset, static_cast<size_t>(s.clipLength), error) : src_.insertClip(s.offset, s.clip, error);
        else ok = forward ? src_.erase(s.offset, s.before.size(), error) : src_.insert(s.offset, s.before.data(), s.before.size(), error);
        break;
    }
    if (ok) {
        mark(s, forward);
        ++contentRevision_;
    }
    return ok;
}

bool EditHistory::overwrite(uint64_t offset, const std::vector<uint8_t>& bytes, std::string* error, bool merge)
{
    if (bytes.empty()) return true;
    if (merge && group_ == 0 && redo_.empty() && !undo_.empty() && dirty() && undo_.back().steps.size() == 1) {
        Step& last = undo_.back().steps.back();
        if (last.kind != Kind::Erase && last.offset == offset && last.after.size() == bytes.size()) {
            if (!src_.write(offset, bytes.data(), bytes.size(), error)) return false;
            last.after = bytes;
            ++contentRevision_;
            notify();
            return true;
        }
    }
    // Ce qui dépasse la fin d'un fichier l'agrandit : c'est une insertion, pour que l'annuler le raccourcisse.
    if (src_.resizable() && offset <= src_.end() && bytes.size() > src_.end() - offset) {
        const auto inside = static_cast<std::ptrdiff_t>(src_.end() - offset);
        if (!inside) return insert(offset, bytes, error);
        beginGroup();
        const bool done = overwrite(offset, {bytes.begin(), bytes.begin() + inside}, error) &&
                          insert(offset + static_cast<uint64_t>(inside), {bytes.begin() + inside, bytes.end()}, error);
        endGroup();
        return done;
    }
    Step s{Kind::Overwrite, offset, std::vector<uint8_t>(bytes.size()), bytes, nullptr, 0};
    std::vector<bool> ok;
    src_.read(offset, s.before.data(), s.before.size(), &ok);
    if (std::find(ok.begin(), ok.end(), false) != ok.end()) {
        setError(error, T("Mémoire illisible à cet endroit."));
        return false;
    }
    if (!apply(s, true, error)) return false;
    push(std::move(s));
    notify();
    return true;
}

bool EditHistory::insert(uint64_t offset, const std::vector<uint8_t>& bytes, std::string* error)
{
    if (bytes.empty()) return true;
    Step s{Kind::Insert, offset, {}, bytes, nullptr, 0};
    if (!apply(s, true, error)) return false;
    push(std::move(s));
    notify();
    return true;
}

bool EditHistory::erase(uint64_t offset, uint64_t length, std::string* error)
{
    if (!length) return true;
    if (offset > src_.end() || length > src_.end() - offset) {
        setError(error, T("Décalage hors du fichier."));
        return false;
    }
    Step s{Kind::Erase, offset, {}, {}, nullptr, 0};
    if (length > (1u << 20)) s.clip = src_.clip(offset, length);
    if (s.clip) s.clipLength = length;
    else {
        s.before.resize(static_cast<size_t>(length));
        if (src_.read(offset, s.before.data(), s.before.size()) != s.before.size()) {
            setError(error, T("Impossible de lire le fichier."));
            return false;
        }
    }
    if (!apply(s, true, error)) return false;
    push(std::move(s));
    notify();
    return true;
}

std::optional<uint64_t> EditHistory::undo(std::string* error)
{
    if (undo_.empty()) return std::nullopt;
    Entry e = std::move(undo_.back());
    undo_.pop_back();
    for (auto it = e.steps.rbegin(); it != e.steps.rend(); ++it)
        if (!apply(*it, false, error)) {
            undo_.push_back(std::move(e)); // état partiel : garder l'entrée pour réessayer
            if (changed) changed();
            return std::nullopt;
        }
    const uint64_t at = e.steps.empty() ? 0 : e.steps.front().offset;
    redo_.push_back(std::move(e));
    if (changed) changed();
    return at;
}

std::optional<uint64_t> EditHistory::redo(std::string* error)
{
    if (redo_.empty()) return std::nullopt;
    Entry e = std::move(redo_.back());
    redo_.pop_back();
    for (const auto& s : e.steps)
        if (!apply(s, true, error)) {
            redo_.push_back(std::move(e));
            if (changed) changed();
            return std::nullopt;
        }
    const uint64_t at = e.steps.empty() ? 0 : e.steps.front().offset;
    undo_.push_back(std::move(e));
    if (changed) changed();
    return at;
}

bool EditHistory::modified(uint64_t offset) const
{
    const auto it = modified_.upper_bound(offset);
    return it != modified_.begin() && offset < std::prev(it)->second;
}

void EditHistory::clear()
{
    undo_.clear();
    redo_.clear();
    modified_.clear();
    modifiedCount_ = 0;
    group_ = 0;
    savedDepth_ = 0;
    savedReachable_ = true;
    if (changed) changed();
}

void EditHistory::markSaved()
{
    savedDepth_ = undo_.size();
    savedReachable_ = true;
    modified_.clear();
    modifiedCount_ = 0;
    if (changed) changed();
}

// ====================================================================== recherche

namespace {

int hexDigit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// UTF-8 → points de code (séquences invalides : octet tel quel).
std::vector<uint32_t> decodeUtf8(std::string_view s)
{
    std::vector<uint32_t> out;
    for (size_t i = 0; i < s.size();) {
        const auto c = static_cast<uint8_t>(s[i]);
        int len = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 0;
        if (!len || i + static_cast<size_t>(len) > s.size()) {
            out.push_back(c);
            ++i;
            continue;
        }
        uint32_t cp = len == 1 ? c : c & (0xFF >> (len + 1));
        for (int k = 1; k < len; ++k) cp = (cp << 6) | (static_cast<uint8_t>(s[i + static_cast<size_t>(k)]) & 0x3F);
        out.push_back(cp);
        i += static_cast<size_t>(len);
    }
    return out;
}

template <class T> void putInt(std::vector<uint8_t>& out, T v, int size, bool big)
{
    for (int i = 0; i < size; ++i) {
        const int shift = 8 * (big ? size - 1 - i : i);
        out.push_back(static_cast<uint8_t>(static_cast<uint64_t>(v) >> shift));
    }
}

bool parseInteger(std::string text, int size, uint64_t& out, std::string* error)
{
    text.erase(std::remove_if(text.begin(), text.end(), [](char c) { return c == ' ' || c == '_' || c == '\''; }), text.end());
    bool neg = false;
    if (!text.empty() && (text[0] == '-' || text[0] == '+')) {
        neg = text[0] == '-';
        text.erase(0, 1);
    }
    int base = 10;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        text.erase(0, 2);
    } else if (text.size() > 2 && text[0] == '0' && (text[1] == 'b' || text[1] == 'B')) {
        base = 2;
        text.erase(0, 2);
    } else if (!text.empty() && (text.back() == 'h' || text.back() == 'H')) {
        base = 16;
        text.pop_back();
    }
    uint64_t v = 0;
    auto [p, ec] = std::from_chars(text.data(), text.data() + text.size(), v, base);
    if (text.empty() || ec != std::errc() || p != text.data() + text.size()) {
        setError(error, T("Nombre invalide."));
        return false;
    }
    const uint64_t maxU = size >= 8 ? ~uint64_t(0) : (uint64_t(1) << (8 * size)) - 1;
    if (neg) {
        const uint64_t maxNeg = size >= 8 ? (uint64_t(1) << 63) : (uint64_t(1) << (8 * size - 1));
        if (v > maxNeg) {
            setError(error, T("Valeur hors limites."));
            return false;
        }
        v = (~v + 1) & maxU;
    } else if (v > maxU) {
        setError(error, T("Valeur hors limites."));
        return false;
    }
    out = v;
    return true;
}

bool parseDouble(const std::string& text, double& out)
{
    // std::from_chars : indépendant de la locale (strtod attend une virgule quand Qt a mis la locale française).
    std::string t = text;
    std::replace(t.begin(), t.end(), ',', '.');
    const char* b = t.data();
    const char* e = t.data() + t.size();
    if (b != e && *b == '+') ++b;
    const auto [p, ec] = std::from_chars(b, e, out);
    return !t.empty() && ec == std::errc() && p == e;
}

uint16_t floatToHalf(float f)
{
    uint32_t x;
    std::memcpy(&x, &f, 4);
    const uint32_t sign = (x >> 16) & 0x8000;
    int exp = static_cast<int>((x >> 23) & 0xFF) - 127 + 15;
    uint32_t mant = x & 0x7FFFFF;
    if (((x >> 23) & 0xFF) == 0xFF) return static_cast<uint16_t>(sign | 0x7C00 | (mant ? 0x200 : 0)); // inf / NaN
    if (exp >= 31) return static_cast<uint16_t>(sign | 0x7C00);
    if (exp <= 0) {
        if (exp < -10) return static_cast<uint16_t>(sign);
        mant |= 0x800000;
        const int shift = 14 - exp;
        uint32_t h = mant >> shift;
        if ((mant >> (shift - 1)) & 1) ++h; // arrondi
        return static_cast<uint16_t>(sign | h);
    }
    uint32_t h = sign | (static_cast<uint32_t>(exp) << 10) | (mant >> 13);
    if (mant & 0x1000) ++h; // arrondi au plus proche
    return static_cast<uint16_t>(h);
}

float halfToFloat(uint16_t h)
{
    const uint32_t sign = (h & 0x8000u) << 16;
    const int exp = (h >> 10) & 0x1F;
    const uint32_t mant = h & 0x3FF;
    float f;
    if (exp == 0) f = std::ldexp(static_cast<float>(mant), -24);
    else if (exp == 31) f = mant ? std::numeric_limits<float>::quiet_NaN() : std::numeric_limits<float>::infinity();
    else f = std::ldexp(static_cast<float>(mant | 0x400), exp - 25);
    uint32_t x;
    std::memcpy(&x, &f, 4);
    x |= sign;
    std::memcpy(&f, &x, 4);
    return f;
}

} // namespace

std::optional<Pattern> compilePattern(const SearchQuery& q, std::string* error)
{
    Pattern p;
    switch (q.kind) {
    case SearchKind::Hex: {
        std::string tokens;
        for (char c : q.text)
            if (c != ' ' && c != '\t' && c != ',' && c != '\n') tokens.push_back(c);
            else tokens.push_back(' ');
        // Jeton « ? » seul : un octet quelconque ; sinon paires de quartets (chiffre ou ?).
        size_t i = 0;
        while (i < tokens.size()) {
            if (tokens[i] == ' ') {
                ++i;
                continue;
            }
            size_t j = tokens.find(' ', i);
            if (j == std::string::npos) j = tokens.size();
            std::string tok = tokens.substr(i, j - i);
            i = j;
            if (tok.size() > 1 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) tok.erase(0, 2);
            if (tok == "?" || tok == "*") {
                p.bytes.push_back(0);
                p.mask.push_back(0);
                continue;
            }
            if (tok.size() % 2) {
                setError(error, T("Motif hexa invalide : nombre de chiffres impair."));
                return std::nullopt;
            }
            for (size_t k = 0; k < tok.size(); k += 2) {
                uint8_t b = 0, m = 0;
                for (int n = 0; n < 2; ++n) {
                    const char c = tok[k + static_cast<size_t>(n)];
                    const int shift = n ? 0 : 4;
                    if (c == '?') continue;
                    const int d = hexDigit(c);
                    if (d < 0) {
                        setError(error, T("Motif hexa invalide."));
                        return std::nullopt;
                    }
                    b |= static_cast<uint8_t>(d << shift);
                    m |= static_cast<uint8_t>(0xF << shift);
                }
                p.bytes.push_back(b);
                p.mask.push_back(m);
            }
        }
        break;
    }
    case SearchKind::Text:
        p.bytes.assign(q.text.begin(), q.text.end());
        p.mask.assign(p.bytes.size(), 0xFF);
        p.caseInsensitive = !q.caseSensitive;
        break;
    case SearchKind::TextUtf16:
        for (uint32_t cp : decodeUtf8(q.text)) {
            auto unit = [&](uint16_t u) { putInt(p.bytes, u, 2, q.bigEndian); };
            if (cp >= 0x10000) {
                cp -= 0x10000;
                unit(static_cast<uint16_t>(0xD800 + (cp >> 10)));
                unit(static_cast<uint16_t>(0xDC00 + (cp & 0x3FF)));
            } else unit(static_cast<uint16_t>(cp));
        }
        p.mask.assign(p.bytes.size(), 0xFF);
        p.caseInsensitive = !q.caseSensitive;
        break;
    case SearchKind::Integer: {
        uint64_t v = 0;
        if (!parseInteger(q.text, q.intSize, v, error)) return std::nullopt;
        putInt(p.bytes, v, q.intSize, q.bigEndian);
        p.mask.assign(p.bytes.size(), 0xFF);
        break;
    }
    case SearchKind::Float:
    case SearchKind::Double: {
        double d = 0;
        if (!parseDouble(q.text, d)) {
            setError(error, T("Nombre invalide."));
            return std::nullopt;
        }
        if (q.kind == SearchKind::Float) {
            const float f = static_cast<float>(d);
            uint32_t u;
            std::memcpy(&u, &f, 4);
            putInt(p.bytes, u, 4, q.bigEndian);
        } else {
            uint64_t u;
            std::memcpy(&u, &d, 8);
            putInt(p.bytes, u, 8, q.bigEndian);
        }
        p.mask.assign(p.bytes.size(), 0xFF);
        break;
    }
    }
    if (p.bytes.empty()) {
        setError(error, T("Motif vide."));
        return std::nullopt;
    }
    bool anyFixed = false;
    for (uint8_t m : p.mask) anyFixed |= m != 0;
    if (!anyFixed) {
        setError(error, T("Le motif ne contient que des jokers."));
        return std::nullopt;
    }
    return p;
}

bool matchAt(const Pattern& p, const uint8_t* data)
{
    for (size_t i = 0; i < p.bytes.size(); ++i) {
        uint8_t d = data[i], b = p.bytes[i];
        if (p.caseInsensitive) {
            d = static_cast<uint8_t>(std::tolower(d));
            b = static_cast<uint8_t>(std::tolower(b));
        }
        if ((d & p.mask[i]) != (b & p.mask[i])) return false;
    }
    return true;
}

namespace {

constexpr size_t kChunk = 1 << 20;

// Positions de correspondance dans [begin, end) (lues par blocs avec recouvrement) ; 'visit' renvoie faux
// pour arrêter. Sens arrière : du haut vers le bas.
void scan(const ByteSource& src, const Pattern& p, uint64_t begin, uint64_t end, bool backward,
          const std::function<bool(uint64_t)>& visit, const std::function<bool()>& cancel)
{
    const size_t len = p.bytes.size();
    if (end <= begin || end - begin < len) return;
    // Premier octet fixe (ni joker ni insensible à la casse) : memchr pour avancer vite.
    size_t anchor = len;
    if (!p.caseInsensitive)
        for (size_t i = 0; i < len; ++i)
            if (p.mask[i] == 0xFF) {
                anchor = i;
                break;
            }
    // Ailleurs : valeurs possibles d'un octet du motif, pour ne comparer le motif entier que s'il a une chance.
    size_t probe = 0;
    while (probe + 1 < len && !p.mask[probe]) ++probe;
    std::array<bool, 256> possible{};
    for (int v = 0; v < 256; ++v) {
        const Pattern one{{p.bytes[probe]}, {p.mask[probe]}, p.caseInsensitive};
        const auto byte = static_cast<uint8_t>(v);
        possible[static_cast<size_t>(v)] = matchAt(one, &byte);
    }
    std::vector<uint8_t> buf;
    std::vector<bool> ok;
    auto scanBlock = [&](uint64_t blockStart, size_t blockLen) -> bool {
        buf.resize(blockLen);
        // Le détail octet par octet n'est demandé que s'il y a un trou.
        if (src.read(blockStart, buf.data(), blockLen) == blockLen) ok.assign(blockLen, true);
        else src.read(blockStart, buf.data(), blockLen, &ok);
        // Suites d'octets lisibles.
        size_t i = 0;
        std::vector<std::pair<size_t, size_t>> runs;
        while (i < blockLen) {
            while (i < blockLen && !ok[i]) ++i;
            size_t j = i;
            while (j < blockLen && ok[j]) ++j;
            if (j - i >= len) runs.push_back({i, j});
            i = j;
        }
        auto test = [&](size_t pos) { return possible[buf[pos + probe]] && matchAt(p, buf.data() + pos); };
        if (!backward) {
            for (auto [a, b] : runs) {
                const size_t last = b - len; // dernière position de départ
                size_t pos = a;
                while (pos <= last) {
                    if (anchor < len) {
                        const void* hit = std::memchr(buf.data() + pos + anchor, p.bytes[anchor], last - pos + 1);
                        if (!hit) break;
                        pos = static_cast<size_t>(static_cast<const uint8_t*>(hit) - buf.data()) - anchor;
                    }
                    if (test(pos) && !visit(blockStart + pos)) return false;
                    ++pos;
                }
            }
        } else {
            for (auto r = runs.rbegin(); r != runs.rend(); ++r)
                for (size_t pos = r->second - len + 1; pos-- > r->first;)
                    if (test(pos) && !visit(blockStart + pos)) return false;
        }
        return true;
    };
    if (!backward) {
        for (uint64_t at = begin; at + len <= end;) {
            if (cancel && cancel()) return;
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk + len - 1, end - at));
            // Bloc de kChunk + len - 1 octets : départs [at, at + kChunk), sans doublon avec le suivant.
            if (!scanBlock(at, n)) return;
            if (end - at <= kChunk + len - 1) break;
            at += kChunk;
        }
    } else {
        for (uint64_t top = end; top >= begin + len;) {
            if (cancel && cancel()) return;
            const uint64_t start = top - begin > kChunk + len - 1 ? top - (kChunk + len - 1) : begin;
            if (!scanBlock(start, static_cast<size_t>(top - start))) return;
            if (start == begin) break;
            top = start + len - 1;
        }
    }
}

} // namespace

std::optional<uint64_t> findNext(const ByteSource& src, const Pattern& p, uint64_t from, bool backward,
                                 const std::function<bool()>& cancel)
{
    std::optional<uint64_t> found;
    auto ranges = src.ranges();
    if (!backward) {
        for (const auto& r : ranges) {
            if (r.end <= from) continue;
            scan(src, p, std::max(r.begin, from), r.end, false,
                 [&](uint64_t a) {
                     if (a < from) return true;
                     found = a;
                     return false;
                 },
                 cancel);
            if (found) return found;
        }
    } else {
        for (auto r = ranges.rbegin(); r != ranges.rend(); ++r) {
            if (r->begin >= from) continue;
            const uint64_t top = std::min(r->end, from - 1 + p.bytes.size()); // départ < from
            scan(src, p, r->begin, top, true,
                 [&](uint64_t a) {
                     if (a >= from) return true;
                     found = a;
                     return false;
                 },
                 cancel);
            if (found) return found;
        }
    }
    return std::nullopt;
}

std::vector<uint64_t> findAll(const ByteSource& src, const Pattern& p, uint64_t begin, uint64_t end, size_t limit,
                              const std::function<bool()>& cancel)
{
    std::vector<uint64_t> out;
    for (const auto& r : src.ranges()) {
        const uint64_t b = std::max(r.begin, begin), e = std::min(r.end, end);
        if (b >= e) continue;
        scan(src, p, b, e, false,
             [&](uint64_t a) {
                 if (!out.empty() && a <= out.back()) return true; // recouvrement entre blocs
                 out.push_back(a);
                 return out.size() < limit;
             },
             cancel);
        if (out.size() >= limit || (cancel && cancel())) break;
    }
    return out;
}

// ====================================================================== inspecteur

namespace {

uint64_t readUnsigned(const uint8_t* b, int size, bool big)
{
    uint64_t v = 0;
    for (int i = 0; i < size; ++i) v |= uint64_t(b[big ? size - 1 - i : i]) << (8 * i);
    return v;
}

int64_t signExtend(uint64_t v, int size)
{
    if (size >= 8) return static_cast<int64_t>(v);
    const uint64_t sign = uint64_t(1) << (8 * size - 1);
    return static_cast<int64_t>((v ^ sign) - sign);
}

std::string fmtHex(uint64_t v, int size)
{
    char buf[32];
    std::snprintf(buf, sizeof buf, "0x%0*llX", size * 2, static_cast<unsigned long long>(v));
    return buf;
}

std::string fmtDouble(double d, int digits)
{
    if (std::isnan(d)) return "NaN";
    if (std::isinf(d)) return d < 0 ? "-inf" : "inf";
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.*g", digits, d);
    return buf;
}

// Jours depuis 1970-01-01 → date (algorithme de Howard Hinnant, domaine public).
void civil(int64_t days, int64_t& y, unsigned& m, unsigned& d)
{
    days += 719468;
    const int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(days - era * 146097);
    const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = static_cast<int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const unsigned mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y += m <= 2;
}

std::string fmtTime(int64_t secs)
{
    if (secs < -62135596800LL || secs > 253402300799LL) return {}; // hors de l'an 1 à 9999
    int64_t days = secs / 86400, rem = secs % 86400;
    if (rem < 0) {
        rem += 86400;
        --days;
    }
    int64_t y;
    unsigned m, d;
    civil(days, y, m, d);
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04lld-%02u-%02u %02lld:%02lld:%02lld UTC", static_cast<long long>(y), m, d,
                  static_cast<long long>(rem / 3600), static_cast<long long>(rem / 60 % 60), static_cast<long long>(rem % 60));
    return buf;
}

std::string utf8(uint32_t cp)
{
    std::string s;
    if (cp < 0x80) s += static_cast<char>(cp);
    else if (cp < 0x800) {
        s += static_cast<char>(0xC0 | (cp >> 6));
        s += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        s += static_cast<char>(0xE0 | (cp >> 12));
        s += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        s += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        s += static_cast<char>(0xF0 | (cp >> 18));
        s += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        s += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        s += static_cast<char>(0x80 | (cp & 0x3F));
    }
    return s;
}

std::string charText(uint32_t cp)
{
    if (cp < 0x20 || cp == 0x7F) {
        static const char* names[] = {"NUL", "SOH", "STX", "ETX", "EOT", "ENQ", "ACK", "BEL", "BS",  "TAB", "LF",
                                      "VT",  "FF",  "CR",  "SO",  "SI",  "DLE", "DC1", "DC2", "DC3", "DC4", "NAK",
                                      "SYN", "ETB", "CAN", "EM",  "SUB", "ESC", "FS",  "GS",  "RS",  "US"};
        return cp == 0x7F ? "DEL" : names[cp];
    }
    if (cp >= 0xD800 && cp < 0xE000) return {};
    if (cp > 0x10FFFF) return {};
    return "'" + utf8(cp) + "'";
}

} // namespace

std::vector<Inspected> inspect(const ByteSource& src, uint64_t offset, bool big, bool hexInts)
{
    uint8_t b[64] = {};
    const size_t n = src.read(offset, b, sizeof b);
    std::vector<Inspected> out;
    auto add = [&](const char* id, int size, std::string value, bool editable) {
        out.push_back({id, static_cast<size_t>(size) <= n ? std::move(value) : std::string(), size, editable});
    };
    // Binaire.
    {
        std::string bits;
        for (int i = 7; i >= 0; --i) bits += (b[0] >> i) & 1 ? '1' : '0';
        add("bin", 1, bits, true);
    }
    for (int size : {1, 2, 3, 4, 8}) {
        const uint64_t u = readUnsigned(b, size, big);
        static const char* uid[] = {"", "u8", "u16", "u24", "u32", "", "", "", "u64"};
        static const char* iid[] = {"", "i8", "i16", "i24", "i32", "", "", "", "i64"};
        add(uid[size], size, hexInts ? fmtHex(u, size) : std::to_string(u), true);
        add(iid[size], size, std::to_string(signExtend(u, size)), true);
    }
    {
        const float h = halfToFloat(static_cast<uint16_t>(readUnsigned(b, 2, big)));
        add("f16", 2, fmtDouble(h, 5), true);
        const uint32_t u = static_cast<uint32_t>(readUnsigned(b, 4, big));
        float f;
        std::memcpy(&f, &u, 4);
        add("f32", 4, fmtDouble(f, 9), true);
        const uint64_t u8 = readUnsigned(b, 8, big);
        double d;
        std::memcpy(&d, &u8, 8);
        add("f64", 8, fmtDouble(d, 17), true);
    }
    // Caractères.
    add("char", 1, b[0] < 0x80 ? charText(b[0]) : std::string("·"), true);
    {
        // UTF-8 : longueur selon le premier octet.
        const int len = b[0] < 0x80 ? 1 : (b[0] >> 5) == 6 ? 2 : (b[0] >> 4) == 14 ? 3 : (b[0] >> 3) == 30 ? 4 : 0;
        std::string v;
        if (len && static_cast<size_t>(len) <= n) {
            bool valid = true;
            uint32_t cp = len == 1 ? b[0] : b[0] & (0xFF >> (len + 1));
            for (int k = 1; k < len; ++k) {
                valid &= (b[k] & 0xC0) == 0x80;
                cp = (cp << 6) | (b[k] & 0x3F);
            }
            if (valid) v = charText(cp);
        }
        out.push_back({"utf8", len && static_cast<size_t>(len) <= n ? v : std::string(), len ? len : 1, false});
    }
    {
        uint32_t cp = static_cast<uint32_t>(readUnsigned(b, 2, big));
        int size = 2;
        if (cp >= 0xD800 && cp < 0xDC00) {
            const uint32_t lo = static_cast<uint32_t>(readUnsigned(b + 2, 2, big));
            if (lo >= 0xDC00 && lo < 0xE000) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                size = 4;
            }
        }
        add("utf16", size, charText(cp), false);
    }
    // Chaînes terminées par un zéro (64 octets lus au plus).
    {
        std::string s;
        size_t i = 0;
        for (; i < n && b[i]; ++i) s += static_cast<char>(b[i] >= 0x20 && b[i] != 0x7F ? b[i] : '.');
        out.push_back({"str8", n ? "\"" + s + (i == n ? "…" : "") + "\"" : std::string(), 0, false});
        std::string w;
        size_t k = 0;
        for (; k + 1 < n; k += 2) {
            const uint32_t u = static_cast<uint32_t>(readUnsigned(b + k, 2, big));
            if (!u) break;
            w += u >= 0x20 && !(u >= 0xD800 && u < 0xE000) ? utf8(u) : ".";
        }
        out.push_back({"str16", n >= 2 ? "\"" + w + (k + 1 >= n ? "…" : "") + "\"" : std::string(), 0, false});
    }
    // LEB128.
    {
        uint64_t v = 0;
        int shift = 0;
        size_t i = 0;
        bool done = false;
        for (; i < n && i < 10; ++i) {
            v |= uint64_t(b[i] & 0x7F) << shift;
            shift += 7;
            if (!(b[i] & 0x80)) {
                done = true;
                ++i;
                break;
            }
        }
        out.push_back({"uleb", done ? std::to_string(v) : std::string(), static_cast<int>(i), false});
        int64_t sv = static_cast<int64_t>(v);
        if (done && shift < 64 && (b[i - 1] & 0x40)) sv |= -(int64_t(1) << shift);
        out.push_back({"sleb", done ? std::to_string(sv) : std::string(), static_cast<int>(i), false});
    }
    // Dates.
    add("time32", 4, fmtTime(static_cast<int64_t>(static_cast<uint32_t>(readUnsigned(b, 4, big)))), false);
    add("time64", 8, fmtTime(static_cast<int64_t>(readUnsigned(b, 8, big))), false);
    {
        const uint64_t ft = readUnsigned(b, 8, big);
        add("filetime", 8, ft ? fmtTime(static_cast<int64_t>(ft / 10000000) - 11644473600LL) : std::string(), false);
        const uint16_t dd = static_cast<uint16_t>(readUnsigned(b, 2, big));
        char buf[64];
        std::snprintf(buf, sizeof buf, "%04u-%02u-%02u", 1980u + (dd >> 9), (dd >> 5) & 15u, dd & 31u);
        add("dosdate", 2, ((dd >> 5) & 15) >= 1 && ((dd >> 5) & 15) <= 12 && (dd & 31) ? buf : "", false);
        std::snprintf(buf, sizeof buf, "%02u:%02u:%02u", dd >> 11, (dd >> 5) & 63u, (dd & 31u) * 2);
        add("dostime", 2, (dd >> 11) < 24 && ((dd >> 5) & 63) < 60 ? buf : "", false);
    }
    // GUID (trois premiers champs petit-boutistes, comme Windows).
    {
        char buf[64];
        std::snprintf(buf, sizeof buf, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                      static_cast<unsigned>(readUnsigned(b, 4, false)), static_cast<unsigned>(readUnsigned(b + 4, 2, false)),
                      static_cast<unsigned>(readUnsigned(b + 6, 2, false)), b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
        add("guid", 16, buf, false);
    }
    // Couleurs.
    {
        char buf[32];
        std::snprintf(buf, sizeof buf, "#%02X%02X%02X%02X", b[0], b[1], b[2], b[3]);
        add("rgba", 4, buf, true);
        const uint16_t c = static_cast<uint16_t>(readUnsigned(b, 2, big));
        std::snprintf(buf, sizeof buf, "#%02X%02X%02X", ((c >> 11) & 31) * 255 / 31, ((c >> 5) & 63) * 255 / 63, (c & 31) * 255 / 31);
        add("rgb565", 2, buf, false);
    }
    return out;
}

std::optional<std::vector<uint8_t>> encodeValue(const std::string& id, const std::string& text, bool big, std::string* error)
{
    std::vector<uint8_t> out;
    auto intSize = [&]() -> int {
        if (id.size() >= 2 && (id[0] == 'u' || id[0] == 'i')) {
            const int bits = std::atoi(id.c_str() + 1);
            return bits / 8;
        }
        return 0;
    };
    if (const int size = intSize()) {
        uint64_t v = 0;
        std::string t = text;
        if (id[0] == 'u' && !t.empty() && t[0] == '-') {
            setError(error, T("Valeur hors limites."));
            return std::nullopt;
        }
        if (id[0] == 'i' && !t.empty() && t[0] != '-') {
            // Positif : doit tenir dans la moitié haute.
            uint64_t tmp = 0;
            if (!parseInteger(t, size, tmp, error)) return std::nullopt;
            if (size < 8 && tmp >= (uint64_t(1) << (8 * size - 1)) && t.rfind("0x", 0) != 0) {
                setError(error, T("Valeur hors limites."));
                return std::nullopt;
            }
        }
        if (!parseInteger(t, size, v, error)) return std::nullopt;
        putInt(out, v, size, big);
        return out;
    }
    if (id == "f16" || id == "f32" || id == "f64") {
        double d;
        if (!parseDouble(text, d)) {
            setError(error, T("Nombre invalide."));
            return std::nullopt;
        }
        if (id == "f16") putInt(out, floatToHalf(static_cast<float>(d)), 2, big);
        else if (id == "f32") {
            const float f = static_cast<float>(d);
            uint32_t u;
            std::memcpy(&u, &f, 4);
            putInt(out, u, 4, big);
        } else {
            uint64_t u;
            std::memcpy(&u, &d, 8);
            putInt(out, u, 8, big);
        }
        return out;
    }
    if (id == "bin") {
        std::string t;
        for (char c : text)
            if (c != ' ' && c != '_') t += c;
        if (t.empty() || t.size() > 8 || t.find_first_not_of("01") != std::string::npos) {
            setError(error, T("Valeur binaire invalide (8 chiffres 0 ou 1 au plus)."));
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>(std::stoul(t, nullptr, 2)));
        return out;
    }
    if (id == "char") {
        std::string t = text;
        if (t.size() >= 3 && t.front() == '\'' && t.back() == '\'') t = t.substr(1, t.size() - 2);
        if (t.size() != 1) {
            setError(error, T("Un seul caractère ASCII attendu."));
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>(t[0]));
        return out;
    }
    if (id == "rgba") {
        std::string t = text;
        if (!t.empty() && t[0] == '#') t.erase(0, 1);
        if (t.size() == 6) t += "FF";
        auto bytes = parseHexBytes(t);
        if (!bytes || bytes->size() != 4) {
            setError(error, T("Couleur attendue : #RRGGBB ou #RRGGBBAA."));
            return std::nullopt;
        }
        return bytes;
    }
    setError(error, T("Cette valeur ne se modifie pas ici."));
    return std::nullopt;
}

// ====================================================================== sommes et informations

uint32_t crc32(const uint8_t* data, size_t n, uint32_t crc) { return cm::crc32(data, n, crc); }

uint32_t adler32(const uint8_t* data, size_t n, uint32_t adler)
{
    uint32_t a = adler & 0xFFFF, b = adler >> 16;
    for (size_t i = 0; i < n; ++i) {
        a = (a + data[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

double entropy(const uint8_t* data, size_t n)
{
    if (!n) return 0;
    size_t count[256] = {};
    for (size_t i = 0; i < n; ++i) ++count[data[i]];
    double e = 0;
    for (size_t c : count)
        if (c) {
            const double p = static_cast<double>(c) / static_cast<double>(n);
            e -= p * std::log2(p);
        }
    return e;
}

std::optional<FileType> detectType(const uint8_t* d, size_t n)
{
    auto starts = [&](size_t at, std::initializer_list<int> bytes) {
        if (at + bytes.size() > n) return false;
        size_t i = at;
        for (int b : bytes) {
            if (b >= 0 && d[i] != b) return false;
            ++i;
        }
        return true;
    };
    struct Magic {
        size_t at;
        std::initializer_list<int> bytes;
        const char* name;
        const char* mime;
    };
    static const Magic table[] = {
        {0, {0x7F, 'E', 'L', 'F'}, "ELF", "application/x-elf"},
        {0, {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, "PNG", "image/png"},
        {0, {0xFF, 0xD8, 0xFF}, "JPEG", "image/jpeg"},
        {0, {'G', 'I', 'F', '8'}, "GIF", "image/gif"},
        {0, {'B', 'M'}, "BMP", "image/bmp"},
        {0, {'R', 'I', 'F', 'F', -1, -1, -1, -1, 'W', 'A', 'V', 'E'}, "WAV", "audio/wav"},
        {0, {'R', 'I', 'F', 'F', -1, -1, -1, -1, 'W', 'E', 'B', 'P'}, "WebP", "image/webp"},
        {0, {'R', 'I', 'F', 'F', -1, -1, -1, -1, 'A', 'V', 'I', ' '}, "AVI", "video/x-msvideo"},
        {0, {'O', 'g', 'g', 'S'}, "Ogg", "application/ogg"},
        {0, {'f', 'L', 'a', 'C'}, "FLAC", "audio/flac"},
        {0, {'I', 'D', '3'}, "MP3 (ID3)", "audio/mpeg"},
        {4, {'f', 't', 'y', 'p'}, "MP4 / ISO", "video/mp4"},
        {0, {'%', 'P', 'D', 'F', '-'}, "PDF", "application/pdf"},
        {0, {'P', 'K', 0x03, 0x04}, "ZIP", "application/zip"},
        {0, {0x1F, 0x8B}, "gzip", "application/gzip"},
        {0, {'B', 'Z', 'h'}, "bzip2", "application/x-bzip2"},
        {0, {0xFD, '7', 'z', 'X', 'Z', 0}, "xz", "application/x-xz"},
        {0, {0x28, 0xB5, 0x2F, 0xFD}, "Zstandard", "application/zstd"},
        {0, {'7', 'z', 0xBC, 0xAF, 0x27, 0x1C}, "7-Zip", "application/x-7z-compressed"},
        {0, {'R', 'a', 'r', '!', 0x1A, 0x07}, "RAR", "application/vnd.rar"},
        {0, {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f', 'o', 'r', 'm', 'a', 't', ' ', '3', 0}, "SQLite 3", "application/vnd.sqlite3"},
        {0, {0xCA, 0xFE, 0xBA, 0xBE}, "Java class / Mach-O universel", "application/java-vm"},
        {0, {0xCF, 0xFA, 0xED, 0xFE}, "Mach-O 64", "application/x-mach-binary"},
        {0, {0xCE, 0xFA, 0xED, 0xFE}, "Mach-O", "application/x-mach-binary"},
        {0, {0x00, 'a', 's', 'm'}, "WebAssembly", "application/wasm"},
        {0, {'d', 'e', 'x', '\n'}, "Dalvik DEX", "application/x-dex"},
        {0, {'M', 'Z'}, "PE / MZ", "application/x-dosexec"},
        {0, {'!', '<', 'a', 'r', 'c', 'h', '>', '\n'}, "ar (archive)", "application/x-archive"},
        {0, {'M', 'S', 'C', 'F'}, "CAB", "application/vnd.ms-cab-compressed"},
        {0, {0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, "OLE (Office 97)", "application/x-ole-storage"},
        {0, {'M', 'i', 'c', 'r', 'o', 's', 'o', 'f', 't', ' ', 'C', '/', 'C', '+', '+', ' ', 'M', 'S', 'F'}, "PDB", "application/x-ms-pdb"},
        {0, {'E', 'x', 't', 'e', 'n', 'd', 'e', 'd', ' ', 'M', 'o', 'd', 'u', 'l', 'e', ':'}, "FastTracker XM", "audio/x-xm"},
        {0, {'I', 'I', '*', 0}, "TIFF", "image/tiff"},
        {0, {'M', 'M', 0, '*'}, "TIFF", "image/tiff"},
        {0, {0, 0, 1, 0}, "ICO", "image/x-icon"},
        {0, {'w', 'O', 'F', 'F'}, "WOFF", "font/woff"},
        {0, {'w', 'O', 'F', '2'}, "WOFF2", "font/woff2"},
        {0, {0, 1, 0, 0, 0}, "TrueType", "font/ttf"},
        {0, {'O', 'T', 'T', 'O'}, "OpenType", "font/otf"},
        {0x8001, {'C', 'D', '0', '0', '1'}, "ISO 9660", "application/x-iso9660-image"},
        {257, {'u', 's', 't', 'a', 'r'}, "tar", "application/x-tar"},
    };
    for (const auto& m : table)
        if (starts(m.at, m.bytes)) {
            FileType t{m.name, m.mime};
            // MZ : PE si l'en-tête « PE\0\0 » est présent à e_lfanew.
            if (std::string_view(m.name) == "PE / MZ" && n >= 0x40) {
                uint32_t lfanew;
                std::memcpy(&lfanew, d + 0x3C, 4);
                if (lfanew + 6 <= n && std::memcmp(d + lfanew, "PE\0\0", 4) == 0) {
                    uint16_t machine;
                    std::memcpy(&machine, d + lfanew + 4, 2);
                    t.name = machine == 0x8664 ? "PE32+ (x64)" : machine == 0x14C ? "PE32 (x86)" : "PE";
                } else t.name = "MZ (DOS)";
            }
            if (std::string_view(m.name) == "ELF" && n >= 20) {
                t.name = d[4] == 2 ? "ELF 64" : "ELF 32";
                uint16_t type;
                std::memcpy(&type, d + 16, 2);
                if (type == 2) t.name += " (exec)";
                else if (type == 3) t.name += " (dyn)";
                else if (type == 1) t.name += " (rel)";
                else if (type == 4) t.name += " (core)";
            }
            return t;
        }
    // Texte : octets imprimables ou UTF-8 valide.
    if (n) {
        size_t printable = 0;
        for (size_t i = 0; i < n; ++i)
            if ((d[i] >= 0x20 && d[i] < 0x7F) || d[i] == '\n' || d[i] == '\r' || d[i] == '\t' || d[i] >= 0x80) ++printable;
        if (printable == n) return FileType{"Texte", "text/plain"};
    }
    return std::nullopt;
}

// ====================================================================== copie

std::string formatBytes(const std::vector<uint8_t>& bytes, CopyFormat f)
{
    std::string s;
    auto list = [&](const char* prefix, const char* sep, int perLine, const char* indent) {
        for (size_t i = 0; i < bytes.size(); ++i) {
            if (i % static_cast<size_t>(perLine) == 0) s += i ? std::string(",\n") + indent : std::string(indent);
            else s += sep;
            s += prefix + hex2(bytes[i]);
        }
    };
    switch (f) {
    case CopyFormat::Hex:
        for (uint8_t b : bytes) s += hex2(b);
        break;
    case CopyFormat::HexSpaced:
        for (size_t i = 0; i < bytes.size(); ++i) s += (i ? " " : "") + hex2(bytes[i]);
        break;
    case CopyFormat::CArray:
        s = "const unsigned char data[" + std::to_string(bytes.size()) + "] = {\n";
        list("0x", ", ", 12, "    ");
        s += "\n};\n";
        break;
    case CopyFormat::Rust:
        s = "let data: [u8; " + std::to_string(bytes.size()) + "] = [\n";
        list("0x", ", ", 12, "    ");
        s += "\n];\n";
        break;
    case CopyFormat::Java:
        s = "byte[] data = {\n";
        list("(byte) 0x", ", ", 8, "    ");
        s += "\n};\n";
        break;
    case CopyFormat::Python:
        s = "b\"";
        for (uint8_t b : bytes) {
            s += "\\x";
            std::string h = hex2(b);
            for (char& c : h) c = static_cast<char>(std::tolower(c));
            s += h;
        }
        s += "\"";
        break;
    case CopyFormat::Base64: {
        static const char* a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        size_t i = 0;
        for (; i + 2 < bytes.size(); i += 3) {
            const uint32_t v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
            for (int k = 3; k >= 0; --k) s += a[(v >> (6 * k)) & 63];
        }
        if (i + 1 == bytes.size()) {
            const uint32_t v = bytes[i] << 16;
            s += a[(v >> 18) & 63];
            s += a[(v >> 12) & 63];
            s += "==";
        } else if (i + 2 == bytes.size()) {
            const uint32_t v = (bytes[i] << 16) | (bytes[i + 1] << 8);
            s += a[(v >> 18) & 63];
            s += a[(v >> 12) & 63];
            s += a[(v >> 6) & 63];
            s += '=';
        }
        break;
    }
    case CopyFormat::Text:
        s.assign(bytes.begin(), bytes.end());
        break;
    }
    return s;
}

std::optional<std::vector<uint8_t>> parseHexBytes(std::string_view text)
{
    std::string digits;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (c == '0' && i + 1 < text.size() && (text[i + 1] == 'x' || text[i + 1] == 'X')) {
            ++i;
            continue;
        }
        if (c == '\\' && i + 1 < text.size() && text[i + 1] == 'x') {
            ++i;
            continue;
        }
        if (hexDigit(c) >= 0) digits += c;
        else if (!(c == ' ' || c == ',' || c == '\n' || c == '\r' || c == '\t' || c == '{' || c == '}' || c == ';' || c == '-' || c == ':'))
            return std::nullopt;
    }
    if (digits.empty() || digits.size() % 2) return std::nullopt;
    std::vector<uint8_t> out;
    for (size_t i = 0; i < digits.size(); i += 2) out.push_back(static_cast<uint8_t>(hexDigit(digits[i]) * 16 + hexDigit(digits[i + 1])));
    return out;
}

} // namespace hex
