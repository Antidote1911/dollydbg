// Éditeur hexadécimal (inspiré de 010 Editor et d'ImHex) : document (source, historique, signets, modèle,
// résultats de recherche) et vue (colonnes hexa et texte, sélection, insertion, couleurs).
#pragma once

#include "hexcore.hpp"
#include "hexpattern.hpp"
#include "types.hpp"
#include "watcher.hpp"

#include <QAbstractScrollArea>
#include <QColor>
#include <QList>
#include <QObject>
#include <QPointer>
#include <QString>

#include <functional>
#include <map>
#include <memory>
#include <vector>

// ====================================================================== document

class HexDocument : public QObject {
    Q_OBJECT
public:
    HexDocument(std::unique_ptr<hex::ByteSource> source, QObject* parent = nullptr);
    hex::ByteSource& source() { return *src_; }
    const hex::ByteSource& source() const { return *src_; }
    hex::EditHistory& history() { return history_; }
    hex::FileSource* file() { return dynamic_cast<hex::FileSource*>(src_.get()); }
    bool isMemory() const;
    QString name() const;
    QString title() const; // nom, avec « * » s'il y a des modifications non enregistrées
    QString path() const;
    bool dirty() const;
    // Gros fichier : 'progress' peut arrêter la copie (échec avec une erreur vide).
    bool save(QString* error, const hex::Progress& progress = {});
    bool saveAs(const QString& path, QString* error, const hex::Progress& progress = {});

    // Modifications (passent par l'historique ; erreur dans 'error').
    bool overwrite(uint64_t at, const std::vector<uint8_t>& bytes, QString* error, bool merge = false);
    bool insert(uint64_t at, const std::vector<uint8_t>& bytes, QString* error);
    bool erase(uint64_t at, uint64_t length, QString* error);
    std::vector<uint8_t> read(uint64_t at, size_t n) const;

    // Signets : plages nommées et colorées.
    struct Bookmark {
        uint64_t begin = 0, size = 1;
        QString name, comment;
        QColor color;
    };
    const QList<Bookmark>& bookmarks() const { return bookmarks_; }
    void addBookmark(const Bookmark& b);
    void updateBookmark(int index, const Bookmark& b);
    void removeBookmark(int index);
    const Bookmark* bookmarkAt(uint64_t offset) const;

    // Modèle de données appliqué (arbre et plages colorées).
    void setTemplate(std::shared_ptr<hex::tpl::Result> r);
    std::shared_ptr<hex::tpl::Result> templateResult() const { return template_; }
    const hex::tpl::Span* spanAt(uint64_t offset) const;

    // Résultats de recherche surlignés.
    void setHits(std::vector<uint64_t> hits, uint64_t length);
    bool isHit(uint64_t offset) const;
    const std::vector<uint64_t>& hits() const { return hits_; }
    uint64_t hitLength() const { return hitLen_; }

signals:
    void changed();          // octets modifiés (ou annulés)
    void dirtyChanged();
    void bookmarksChanged();
    void templateChanged();
    void hitsChanged();

private:
    void loadBookmarks();
    void saveBookmarks() const;
    std::unique_ptr<hex::ByteSource> src_;
    hex::EditHistory history_;
    QList<Bookmark> bookmarks_;
    std::shared_ptr<hex::tpl::Result> template_;
    std::vector<hex::tpl::Span> spans_;
    std::vector<uint64_t> hits_;
    uint64_t hitLen_ = 0;
    bool wasDirty_ = false;
};

// Fenêtre de progression annulable (affichée si l'opération dure) ; elle se ferme avec la fonction renvoyée.
hex::Progress modalProgress(QWidget* parent, const QString& label);

// ====================================================================== vue

class HexEditor : public QAbstractScrollArea {
    Q_OBJECT
public:
    explicit HexEditor(HexDocument* doc, QWidget* parent = nullptr);
    HexDocument* document() const { return doc_; }

    uint64_t cursor() const { return cursor_; }
    bool hasSelection() const { return anchor_ != cursor_ || selecting_; }
    // Sélection [début, fin) ; sans sélection : l'octet du curseur.
    uint64_t selectionBegin() const;
    uint64_t selectionEnd() const;
    std::vector<uint8_t> selectedBytes() const;
    void gotoOffset(uint64_t offset, bool select = true);
    void selectRange(uint64_t begin, uint64_t end); // [begin, end)
    uint64_t topOffset() const { return top_; }
    void setTopOffset(uint64_t top);

    // Affichage.
    int bytesPerRow() const { return bpr_; }
    void setBytesPerRow(int n);
    // Nombre demandé ; moins d'octets sont affichés si la largeur ne suffit pas (setFitWidth).
    int wantedBytesPerRow() const { return wanted_; }
    void setFitWidth(bool on);
    int groupSize() const { return group_; }
    void setGroupSize(int n);
    bool insertMode() const { return insert_; }
    void setInsertMode(bool on);
    bool byteColors() const { return byteColors_; }
    void setByteColors(bool on);
    bool readOnly() const { return readOnly_; }
    void setReadOnly(bool on);
    // Comparaison : octets différents de ceux de 'other' (au même décalage relatif au début) surlignés. Avec un
    // troisième document, seuls les octets minoritaires le sont : celui qui diffère des deux autres.
    void setCompareWith(HexEditor* other, HexEditor* third = nullptr);
    // Mémoire : le programme vient de s'arrêter. Les octets montrés à un arrêt précédent et changés depuis restent
    // colorés jusqu'à ce qu'il reparte ('running').
    void programStopped();
    void programRunning();
    void forgetStops(); // autre processus
    bool changedSinceStop(uint64_t offset) const { return stopChanged_.contains(offset); }
    // Infobulle propre à la source (ce que vise un pointeur en mémoire), texte riche.
    void setPreviewProvider(std::function<QString(uint64_t)> provider) { preview_ = std::move(provider); }

    // Actions (menus, raccourcis).
    void undo();
    void redo();
    void copy(hex::CopyFormat format);
    void paste();
    void selectAll();
    void deleteSelection();
    void fillSelection();
    void transformSelection();
    void previewXor();
    void insertBytesDialog();
    void addBookmarkForSelection();
    void exportSelection();
    bool exportRange(const QString& path, uint64_t begin, uint64_t end, QString* error);

signals:
    void cursorChanged(uint64_t offset);
    void selectionChanged();
    void topChanged(uint64_t top);
    void activated(HexEditor* self); // a reçu le focus
    void gotoRequested();
    void findRequested(const QString& hexOfSelection);
    void findNextRequested(bool backward);
    void openAsDocument(const QString& name, const QByteArray& bytes);
    void status(const QString& message);
    // Mémoire d'un processus (débogueur, table de triche).
    void addToTable(uint64_t address, cm::ValueType type);
    void watch(uint64_t address, int size, cm::WatchKind kind);
    void dataBreakpoint(uint64_t address, cm::WatchKind kind);
    void dissect(uint64_t address);
    void showCode(uint64_t address);
    void labBytes(uint64_t address, int size); // étudier la sélection dans le Labo

protected:
    void paintEvent(QPaintEvent*) override;
    void keyPressEvent(QKeyEvent*) override;
    void mousePressEvent(QMouseEvent*) override;
    void mouseMoveEvent(QMouseEvent*) override;
    void mouseReleaseEvent(QMouseEvent*) override;
    void mouseDoubleClickEvent(QMouseEvent*) override;
    void wheelEvent(QWheelEvent*) override;
    void contextMenuEvent(QContextMenuEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    void focusInEvent(QFocusEvent*) override;
    bool event(QEvent*) override;

private:
    struct Hit {
        bool valid = false;
        uint64_t offset = 0;
        bool text = false;
        bool lowNibble = false;
    };
    Hit hitTest(QPoint p) const;
    int byteX(int col) const; // abscisse d'un octet dans la colonne hexa
    int hexWidth() const;
    int visibleRows() const;
    bool fileMode() const { return !doc_->isMemory(); }
    uint64_t rowOf(uint64_t offset) const;
    void scrollRows(int64_t rows);
    void updateScrollBar();
    uint64_t lastTop() const; // première ligne affichée quand la vue est tout en bas
    bool tooLarge();          // sélection impossible à traiter en mémoire (message affiché)
    void ensureCursorVisible();
    void moveCursor(uint64_t to, bool extend);
    void setCursorInternal(uint64_t to);
    void typeHex(int digit);
    void typeChar(uint8_t c);
    bool write(uint64_t at, const std::vector<uint8_t>& bytes, bool insert, bool merge = false);
    void showError(const QString& e);
    QString tooltipAt(uint64_t offset) const;
    QColor byteColor(uint8_t b) const;

    HexDocument* doc_;
    QPointer<HexEditor> compare_, compareThird_;
    uint64_t top_ = 0, cursor_ = 0, anchor_ = 0;
    bool selecting_ = false, dragging_ = false;
    bool textColumn_ = false, lowNibble_ = false;
    bool insert_ = false, byteColors_ = true, readOnly_ = false;
    void fitWidth();
    int textX() const; // début de la colonne de texte
    int bpr_ = 16, group_ = 1;
    int wanted_ = 16;
    bool fitWidth_ = false;
    int charW_ = 8, lineH_ = 16;
    uint64_t rowsPerStep_ = 1;   // très gros fichier : la barre (32 bits) avance de plusieurs lignes par cran
    bool scrollVirtual_ = false; // mémoire : barre centrée (espace d'adressage trop grand)
    std::map<uint64_t, uint8_t> last_;
    std::map<uint64_t, qint64> changedAt_;
    std::map<uint64_t, uint8_t> stopBytes_;   // octets montrés pendant les arrêts
    std::map<uint64_t, uint8_t> stopChanged_; // changés depuis l'arrêt précédent : leur ancienne valeur
    bool stopped_ = false;
    std::function<QString(uint64_t)> preview_;
};
