#include "packer.h"

#include <QFile>
#include <QStringList>
#include <QtEndian>

#include <algorithm>

namespace {

constexpr qsizetype kHeadSize = 0x1000; // en-têtes d'un exécutable compressé par UPX

// Champs communs d'un en-tête UPX, après la signature : version, format, méthode, niveau.
bool plausibleHeader(const QByteArray& data, qsizetype at)
{
    const auto field = [&](qsizetype i) { return static_cast<unsigned char>(data[at + i]); };
    return field(4) >= 10 && field(4) <= 20 && field(5) != 0 && field(6) >= 2 && field(6) <= 15 && field(7) >= 1 && field(7) <= 10;
}

struct PeUpxHeader {
    qsizetype magic = -1;    // en-tête UPX (32 octets, commence par la signature)
    qsizetype sections = -1; // table des sections
};

// PE compressé par UPX, quels que soient sa signature et ses noms de sections : première section vide dans le
// fichier (elle reçoit le programme décompressé), et en-tête UPX entre la table des sections et les données, reconnu
// à sa somme de contrôle (octets 4 à 30, modulo 251).
PeUpxHeader findPeUpx(const QByteArray& head, qint64 fileSize)
{
    const auto u16 = [&](qsizetype i) { return qFromLittleEndian<quint16>(head.constData() + i); };
    const auto u32 = [&](qsizetype i) { return qFromLittleEndian<quint32>(head.constData() + i); };
    if (head.size() < 0x100 || !head.startsWith("MZ")) return {};
    const qsizetype nt = u32(0x3C);
    if (nt > head.size() - 24 || head.mid(nt, 4) != QByteArray("PE\0\0", 4)) return {};
    const int count = u16(nt + 6);
    const qsizetype sections = nt + 24 + u16(nt + 20), end = sections + 40 * count;
    if (count < 2 || count > 96 || end > head.size() || u32(sections + 16) != 0) return {};
    const qsizetype last = std::min<qsizetype>(head.size(), qsizetype(u32(sections + 40 + 20)) + 0x200) - 32;
    for (qsizetype at = end; at <= last; ++at) {
        const int format = static_cast<unsigned char>(head[at + 5]);
        if ((format != 9 && format != 36) || !plausibleHeader(head, at)) continue; // win32/pe, win64/pe
        unsigned sum = 0;
        for (int i = 4; i < 31; ++i) sum += static_cast<unsigned char>(head[at + i]);
        const quint32 unpacked = u32(at + 16), packed = u32(at + 20);
        if (sum % 251 != static_cast<unsigned char>(head[at + 31]) || !packed || packed >= unpacked || packed > fileSize) continue;
        return {at, sections};
    }
    return {};
}

// Signature telle qu'on l'affiche : texte, ou octets en hexadécimal.
QString shown(const QByteArray& bytes)
{
    const bool text = std::all_of(bytes.begin(), bytes.end(), [](char c) { return c > 0x20 && c < 0x7F; });
    return text ? QString::fromLatin1(bytes) : QString::fromLatin1(bytes.toHex(' ').toUpper());
}

} // namespace

QString detectPacker(const QString& path)
{
    QFile file(path);
    if (path.isEmpty() || !file.open(QIODevice::ReadOnly)) return {};
    const QByteArray head = file.read(kHeadSize);
    if (head.startsWith("MZ"))
        return (head.contains("UPX0") && head.contains("UPX1")) || findPeUpx(head, file.size()).magic >= 0 ? QStringLiteral("UPX") : QString();
    if (!head.startsWith("\x7f" "ELF") || file.size() < 0x200 || !file.seek(file.size() - 36)) return {};
    // En-tête de fin d'un ELF compressé : signature, version, format, méthode, niveau. La signature peut avoir été
    // remplacée (upx -d refuse alors le fichier) : elle figure aussi au début du fichier (l_info).
    const QByteArray tail = file.read(8);
    const QByteArray magic = tail.left(4);
    if (tail.size() != 8 || magic.contains('\0') || !head.contains(magic) || !plausibleHeader(tail, 0)) return {};
    return QStringLiteral("UPX");
}

QString repairUpxHeader(QByteArray& data)
{
    if (data.size() < 0x200) return {};
    if (data.startsWith("MZ")) {
        const PeUpxHeader pe = findPeUpx(data.left(kHeadSize), data.size());
        if (pe.magic < 0) return {};
        QStringList altered;
        if (const QByteArray magic = data.mid(pe.magic, 4); magic != "UPX!") {
            altered << shown(magic);
            data.replace(pe.magic, 4, "UPX!");
        }
        for (int i = 0; i < 2; ++i) {
            const qsizetype at = pe.sections + 40 * i;
            QByteArray name(8, '\0');
            name.replace(0, 4, i ? "UPX1" : "UPX0");
            const QByteArray old = data.mid(at, 8);
            if (old == name) continue;
            const QByteArray text = old.left(old.indexOf('\0') < 0 ? 8 : old.indexOf('\0'));
            altered << shown(text.isEmpty() ? old : text);
            data.replace(at, 8, name);
        }
        return altered.join(QStringLiteral(", "));
    }
    // ELF : l'en-tête de fin (32 octets, 36 octets avant la fin) commence par la signature ; elle figure aussi au
    // début du fichier (l_info). Toutes ses occurrences sont remises à « UPX! ».
    if (!data.startsWith("\x7f" "ELF")) return {};
    const qsizetype at = data.size() - 36;
    const QByteArray magic = data.mid(at, 4);
    if (magic == "UPX!" || magic.contains('\0') || !plausibleHeader(data, at)) return {};
    const qsizetype first = data.indexOf(magic);
    if (first < 0 || first > kHeadSize) return {};
    data.replace(magic, "UPX!");
    return shown(magic);
}
