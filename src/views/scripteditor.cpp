// Repris de CheatMagic (licence MIT).
#include "scripteditor.h"

#include "process.hpp"
#include "script.hpp"
#include "style.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSyntaxHighlighter>
#include <QVBoxLayout>

namespace {

class ScriptHighlighter : public QSyntaxHighlighter {
public:
    explicit ScriptHighlighter(QTextDocument* doc) : QSyntaxHighlighter(doc)
    {
        QTextCharFormat kw;
        kw.setForeground(Colors::Call);
        kw.setFontWeight(QFont::Bold);
        rules_.push_back({QRegularExpression(
                              QStringLiteral("\\b(aobscan|aobscanmodule|aobscanregion|define|registersymbol|"
                                             "unregistersymbol|readmem|label|alloc|globalalloc|dealloc|fullaccess)\\b"),
                              QRegularExpression::CaseInsensitiveOption),
                          kw});
        QTextCharFormat data;
        data.setForeground(Colors::Jump);
        rules_.push_back({QRegularExpression(QStringLiteral("^\\s*(db|dw|dd|dq|nop)\\b"),
                                             QRegularExpression::CaseInsensitiveOption),
                          data});
        QTextCharFormat label;
        label.setForeground(Colors::Static);
        rules_.push_back({QRegularExpression(QStringLiteral("^\\s*[^\\s/]+:\\s*$")), label});
        QTextCharFormat section;
        section.setForeground(Colors::Accent);
        section.setFontWeight(QFont::Bold);
        rules_.push_back({QRegularExpression(QStringLiteral("^\\s*\\[(ENABLE|DISABLE)\\]"),
                                             QRegularExpression::CaseInsensitiveOption),
                          section});
        QTextCharFormat comment;
        comment.setForeground(Colors::Dim);
        comment.setFontItalic(true);
        rules_.push_back({QRegularExpression(QStringLiteral("//.*$|\\{[^}]*\\}")), comment});
    }

protected:
    void highlightBlock(const QString& text) override
    {
        for (auto& [re, fmt] : rules_) {
            auto it = re.globalMatch(text);
            while (it.hasNext()) {
                auto m = it.next();
                setFormat(static_cast<int>(m.capturedStart()), static_cast<int>(m.capturedLength()), fmt);
            }
        }
    }

private:
    std::vector<std::pair<QRegularExpression, QTextCharFormat>> rules_;
};

} // namespace

ScriptEditor::ScriptEditor(cm::Process& proc, const QString& description, const QString& script, QWidget* parent)
    : QDialog(parent), proc_(proc)
{
    setWindowTitle(tr("Éditeur de script — DollyDbg"));
    resize(760, 560);
    auto* lay = new QVBoxLayout(this);
    auto* form = new QFormLayout;
    desc_ = new QLineEdit(description);
    form->addRow(tr("Description :"), desc_);
    lay->addLayout(form);
    edit_ = new QPlainTextEdit;
    edit_->setAccessibleName(tr("Code du script"));
    edit_->setFont(monospaceFont());
    edit_->setPlainText(script.isEmpty() ? QString::fromStdString(cm::PatchScript::templateScript()) : script);
    edit_->setTabStopDistance(4 * QFontMetrics(monospaceFont()).horizontalAdvance(' '));
    new ScriptHighlighter(edit_->document());
    lay->addWidget(edit_, 1);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* check = box->addButton(tr("Vérifier"), QDialogButtonBox::ActionRole);
    auto* help = box->addButton(tr("Aide"), QDialogButtonBox::HelpRole);
    lay->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(check, &QPushButton::clicked, this, [this] {
        if (!proc_.isOpen()) {
            QMessageBox::information(this, tr("Vérifier"), tr("Ouvrez d'abord le processus du jeu."));
            return;
        }
        std::string err;
        if (cm::PatchScript::check(proc_, edit_->toPlainText().toStdString(), &err))
            QMessageBox::information(this, tr("Vérifier"), tr("Section [ENABLE] valide : toutes les adresses sont résolues."));
        else
            QMessageBox::warning(this, tr("Vérifier"), QString::fromStdString(err));
    });
    connect(help, &QPushButton::clicked, this, [this] {
        QMessageBox::information(
            this, tr("Syntaxe des scripts"),
            tr("<b>Sections</b> : [ENABLE] et [DISABLE]. Si [DISABLE] est vide, les octets d'origine sont restaurés "
               "automatiquement.<br><br>"
               "<b>Adresses</b> : <tt>game.exe+1234:</tt>, <tt>[[base]+10]+8:</tt>, <tt>monSymbole:</tt><br>"
               "<b>Données</b> : <tt>db 90 90</tt>, <tt>dw 1</tt>, <tt>dd #100</tt> (décimal), <tt>dd (float)1.5</tt>, "
               "<tt>dq 0</tt>, <tt>nop 6</tt>, <tt>readmem(adresse, taille)</tt><br>"
               "<b>Recherche</b> : <tt>aobscan(nom, 48 8B ?? 05)</tt>, <tt>aobscanmodule(nom, game.exe, motif)</tt>, "
               "<tt>aobscanregion(nom, début, fin, motif)</tt><br>"
               "<b>Symboles</b> : <tt>define(nom, expr)</tt>, <tt>registersymbol(nom)</tt>, "
               "<tt>unregistersymbol(nom)</tt><br>"
               "<b>Injection de code</b> : <tt>alloc(newmem, 1000, game.exe)</tt> réserve de la mémoire "
               "exécutable près du module, <tt>label(retour)</tt> déclare une étiquette, <tt>dealloc(newmem)</tt> "
               "la libère à la désactivation.<br>"
               "<b>Assembleur</b> : toute autre ligne est une instruction x86 (<tt>mov [rax+10], #99</tt>, "
               "<tt>jmp retour</tt>, <tt>call \"game.exe\"+1234</tt>).<br><br>"
               "Les nombres sont en hexadécimal par défaut (comme Cheat Engine). Commentaires : // ou { }."));
    });
}

QString ScriptEditor::description() const { return desc_->text(); }
QString ScriptEditor::script() const { return edit_->toPlainText(); }
