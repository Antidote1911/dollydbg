#pragma once

#include "script.hpp"
#include "types.hpp"

#include <QAbstractTableModel>
#include <QString>

#include <memory>
#include <optional>
#include <vector>

namespace cm {
class Process;
}

enum class FreezeMode { Normal, AllowIncrease, AllowDecrease };

// La table est une liste plate ; l'arborescence vient du niveau (depth) : les enfants d'une ligne
// sont les lignes suivantes de niveau supérieur. Un groupe est une ligne sans adresse dont la
// case « Actif » agit sur tout son contenu.
struct CheatEntry {
    enum Kind { Value, Script, Group };
    Kind kind = Value;
    QString description = QStringLiteral("Sans description");
    QString address;
    cm::ValueType type = cm::ValueType::Int32;
    int length = 0; // octets pour textes / AOB
    bool hex = false;
    cm::Sign sign = cm::Sign::Default; // entiers : lecture signée ou non
    int depth = 0;                     // niveau d'imbrication
    bool collapsed = false;            // enfants masqués
    bool active = false;
    FreezeMode freeze = FreezeMode::Normal;
    QString script;
    std::vector<uint8_t> frozen;
    std::shared_ptr<cm::ScriptState> state = std::make_shared<cm::ScriptState>();
    // État courant (rafraîchi périodiquement)
    std::optional<uint64_t> resolved;
    QString display;
    QString error;

    size_t byteSize() const
    {
        auto f = cm::fixedSize(type);
        return f ? f : static_cast<size_t>(std::max(1, length));
    }
};

class CheatTableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column { ColActive, ColDescription, ColAddress, ColType, ColValue, ColCount };

    explicit CheatTableModel(cm::Process& proc, QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    bool setData(const QModelIndex& index, const QVariant& value, int role) override;
    Qt::ItemFlags flags(const QModelIndex& index) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;

    void addEntry(const CheatEntry& e);
    // Supprime les lignes et tout leur contenu.
    void removeEntries(QList<int> rows);
    // Déplace la ligne et son contenu avant / après sa voisine de même niveau.
    void moveEntry(int row, int delta);

    // ---- arborescence
    int blockEnd(int row) const; // première ligne après la ligne et ses descendants
    bool hasChildren(int row) const { return blockEnd(row) > row + 1; }
    int parentOf(int row) const; // -1 à la racine
    // Lignes triées, sans celles dont un ancêtre est déjà dans la liste.
    QList<int> topRows(QList<int> rows) const;
    // Lignes masquées parce qu'un ancêtre est replié.
    std::vector<bool> hiddenRows() const;
    // Groupe : coché si tout son contenu est actif, partiel si une partie seulement.
    Qt::CheckState checkState(int row) const;
    void setCollapsed(int row, bool on);
    // Crée un groupe contenant ces lignes (vide et en fin de table s'il n'y en a aucune).
    // Retourne la ligne du groupe.
    int groupRows(const QList<int>& rows, const QString& name);
    // Supprime l'en-tête du groupe et remonte son contenu d'un niveau.
    void ungroup(int row);
    // Déplace ces lignes à la fin du groupe (groupRow = -1 : à la racine). Faux si le groupe
    // fait lui-même partie des lignes déplacées.
    bool moveToGroup(const QList<int>& rows, int groupRow);
    QString typeLabel(int row) const;
    // Script de la table qui enregistre (registersymbol) un symbole utilisé par cette adresse.
    const CheatEntry* symbolProvider(const QString& address) const;

    void clear();
    CheatEntry& entry(int row) { return entries_[static_cast<size_t>(row)]; }
    const std::vector<CheatEntry>& entries() const { return entries_; }
    void entryChanged(int row);

    // Lit les valeurs, applique les gels. Appelé par un minuteur.
    void refresh();
    bool setValue(int row, const QString& text, QString* error);
    bool setActive(int row, bool on, QString* error);
    // Après changement / fermeture du processus.
    void processChanged();

    bool save(const QString& path, QString* error) const;
    bool load(const QString& path, QString* error);
    bool importCheatEngine(const QString& path, QString* error);
    QString processName;

    // Commentaires et marque-pages du désassembleur, enregistrés avec la table. L'adresse est une
    // expression ("module"+décalage) pour rester valable d'une partie à l'autre.
    struct Note {
        QString address;
        QString text;
    };
    const QList<Note>& comments() const { return comments_; }
    const QList<Note>& bookmarks() const { return bookmarks_; }
    void setComment(const QString& address, const QString& text); // texte vide : supprime
    void addBookmark(const QString& address, const QString& name);
    void removeBookmark(const QString& address);

signals:
    void modified();
    void notesChanged();
    void errorOccurred(const QString& message);
    // Lignes ajoutées, déplacées, repliées… : la vue doit recalculer les lignes masquées.
    void structureChanged();

private:
    QList<Note> comments_, bookmarks_;
    bool setLeafActive(int row, bool on, QString* error);
    // Remplace des blocs entiers : retire les lignes de tops (et leur contenu), puis les réinsère
    // au niveau baseDepth à la position donnée (comptée dans la table sans ces lignes).
    void reinsertBlocks(const QList<int>& tops, int insertAt, int baseDepth, const CheatEntry* header);
    cm::Process& proc_;
    std::vector<CheatEntry> entries_;
};

QString freezeModeLabel(FreezeMode m);
// Valeur numérique lue dans des octets (types entiers et flottants, 0 sinon).
double numericValue(cm::ValueType t, cm::Sign sign, const uint8_t* d);
