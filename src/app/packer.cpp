#include "packer.h"

#include <QByteArray>
#include <QFile>

QString detectPacker(const QString& path)
{
    QFile file(path);
    if (path.isEmpty() || !file.open(QIODevice::ReadOnly)) return {};
    const QByteArray head = file.read(0x1000);
    if (head.startsWith("MZ")) return head.contains("UPX0") && head.contains("UPX1") ? QStringLiteral("UPX") : QString();
    if (!head.startsWith("\x7f" "ELF") || file.size() < 0x200 || !file.seek(file.size() - 36)) return {};
    // En-tête de fin d'un ELF compressé : signature, version, format, méthode, niveau. La signature peut avoir été
    // remplacée (upx -d refuse alors le fichier) : elle figure aussi au début du fichier (l_info).
    const QByteArray tail = file.read(8);
    const QByteArray magic = tail.left(4);
    const auto field = [&](int i) { return static_cast<unsigned char>(tail[i]); };
    if (tail.size() != 8 || magic.contains('\0') || !head.contains(magic)) return {};
    if (field(4) < 10 || field(4) > 20 || field(5) == 0 || field(6) < 2 || field(6) > 15 || field(7) < 1 || field(7) > 10) return {};
    return QStringLiteral("UPX");
}
