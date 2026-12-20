#include "accessibility.h"

#include <QAccessible>
#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAbstractSlider>
#include <QAbstractSpinBox>
#include <QApplication>
#include <QBoxLayout>
#include <QComboBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QRegularExpression>
#include <QScrollBar>
#include <QTabBar>
#include <QTextEdit>
#include <QTimer>

#include <cstdio>
#include <utility>

namespace accessibility {
namespace {

// Contrôle qu'un lecteur d'écran annonce et qui a besoin d'un nom. Les pièces internes de Qt (champ d'une
// liste déroulante, flèches d'un onglet, viewport) en sont exclues.
bool isControl(const QWidget* w)
{
    if (w->objectName().startsWith(QLatin1String("qt_"))) return false;
    const QWidget* parent = w->parentWidget();
    // En-têtes et éditeurs d'une vue en liste : nommés par la vue.
    if (parent && parent->parentWidget() && qobject_cast<const QAbstractItemView*>(parent->parentWidget())) return false;
    if (parent && (qobject_cast<const QAbstractItemView*>(parent) || qobject_cast<const QTabBar*>(parent) || qobject_cast<const QScrollBar*>(parent) ||
                   qobject_cast<const QAbstractSpinBox*>(parent) || qobject_cast<const QComboBox*>(parent)))
        return false;
    if (qobject_cast<const QScrollBar*>(w)) return false;
    // Bouton d'effacement d'un champ (setClearButtonEnabled) : pièce interne de Qt, hors de l'ordre du focus,
    // visible dès que le champ a du texte.
    if (w->inherits("QLineEditIconButton")) return false;
    return qobject_cast<const QAbstractButton*>(w) || qobject_cast<const QLineEdit*>(w) || qobject_cast<const QAbstractSpinBox*>(w) ||
           qobject_cast<const QComboBox*>(w) || qobject_cast<const QAbstractItemView*>(w) || qobject_cast<const QPlainTextEdit*>(w) ||
           qobject_cast<const QTextEdit*>(w) || qobject_cast<const QAbstractSlider*>(w);
}

// Texte d'un libellé ou d'une infobulle ramené à un nom : sans balises, sans « & » de raccourci, sans « : »
// final, première ligne seulement, 80 caractères au plus.
QString clean(QString text)
{
    static const QRegularExpression tags(QStringLiteral("<[^>]*>"));
    text.remove(tags);
    text.replace(QLatin1String("&&"), QStringLiteral("\x01"));
    text.remove(QLatin1Char('&'));
    text.replace(QStringLiteral("\x01"), QStringLiteral("&"));
    text = text.section(QLatin1Char('\n'), 0, 0).simplified();
    while (text.endsWith(QLatin1Char(':')) || text.endsWith(QLatin1Char(' '))) text.chop(1);
    if (text.size() > 80) text = text.left(79) + QChar(0x2026);
    return text;
}

QString labelText(const QWidget* w)
{
    if (auto* label = qobject_cast<const QLabel*>(w); label && !label->text().isEmpty() && label->pixmap().isNull()) return clean(label->text());
    return {};
}

// Disposition qui contient directement 'w' (dans celle de son parent, sous-dispositions comprises).
QLayout* layoutHolding(const QWidget* w, QLayout* layout)
{
    if (!layout) return nullptr;
    if (layout->indexOf(const_cast<QWidget*>(w)) >= 0) return layout;
    for (int i = 0; i < layout->count(); ++i)
        if (QLayout* inner = layout->itemAt(i)->layout())
            if (QLayout* found = layoutHolding(w, inner)) return found;
    return nullptr;
}

// Libellé placé à côté de 'w' : rangée d'un formulaire, case de gauche d'une grille, élément précédent d'une
// rangée ou d'une colonne.
QString neighbourLabel(const QWidget* w)
{
    if (!w->parentWidget()) return {};
    QLayout* layout = layoutHolding(w, w->parentWidget()->layout());
    if (!layout) return {};
    if (auto* form = qobject_cast<QFormLayout*>(layout)) {
        if (QWidget* label = form->labelForField(const_cast<QWidget*>(w))) return labelText(label);
        return {};
    }
    const int index = layout->indexOf(const_cast<QWidget*>(w));
    if (auto* grid = qobject_cast<QGridLayout*>(layout)) {
        int row = 0, column = 0, rowSpan = 0, columnSpan = 0;
        grid->getItemPosition(index, &row, &column, &rowSpan, &columnSpan);
        if (column > 0)
            if (QLayoutItem* left = grid->itemAtPosition(row, column - 1); left && left->widget()) return labelText(left->widget());
        return {};
    }
    if (index > 0)
        if (QWidget* before = layout->itemAt(index - 1)->widget()) return labelText(before);
    return {};
}

QString placeholder(const QWidget* w)
{
    if (auto* e = qobject_cast<const QLineEdit*>(w)) return clean(e->placeholderText());
    if (auto* e = qobject_cast<const QPlainTextEdit*>(w)) return clean(e->placeholderText());
    if (auto* e = qobject_cast<const QTextEdit*>(w)) return clean(e->placeholderText());
    if (auto* c = qobject_cast<const QComboBox*>(w)) return clean(c->placeholderText());
    return {};
}

// Nom tiré de l'entourage, dans l'ordre : libellé voisin (du contrôle, ou de la rangée qui le contient pour un
// champ suivi d'un bouton « Parcourir… ») ; texte indicatif d'un champ ; infobulle courte ; titre du groupe ;
// pour une liste ou une zone de texte, titre du panneau ou du dialogue ; enfin l'infobulle, même longue (une
// infobulle de liste est souvent un mode d'emploi, « Double-clic : … », plutôt qu'un nom).
QString derivedName(const QWidget* w, const QWidget* window)
{
    QString name = neighbourLabel(w);
    if (name.isEmpty() && !qobject_cast<const QAbstractButton*>(w))
        for (const QWidget* row = w->parentWidget(); name.isEmpty() && row && row != window && row->parentWidget() != window; row = row->parentWidget()) {
            if (qobject_cast<const QGroupBox*>(row)) break;
            name = neighbourLabel(row);
        }
    // Libellé voisin long : une consigne (« Un dossier par ligne… ») plutôt qu'un nom, gardée en dernier recours.
    QString instruction;
    if (name.size() > 60) instruction = std::exchange(name, QString());
    if (name.isEmpty()) name = placeholder(w);
    const QString tip = clean(w->toolTip());
    if (name.isEmpty() && tip.size() <= 50) name = tip;
    for (const QWidget* p = w->parentWidget(); name.isEmpty() && p && p != window; p = p->parentWidget())
        if (auto* box = qobject_cast<const QGroupBox*>(p)) name = clean(box->title());
    const bool area = qobject_cast<const QAbstractItemView*>(w) || qobject_cast<const QPlainTextEdit*>(w) || qobject_cast<const QTextEdit*>(w);
    if (name.isEmpty() && area) {
        for (const QWidget* p = w->parentWidget(); name.isEmpty() && p && p != window; p = p->parentWidget())
            if (QByteArray(p->metaObject()->className()).endsWith("DockWidget")) {
                name = clean(p->windowTitle());
                if (name == name.toUpper()) name = name.left(1) + name.mid(1).toLower(); // titres d'onglet en capitales
            }
        if (name.isEmpty() && window != QApplication::activeWindow() && !window->inherits("QMainWindow")) name = clean(window->windowTitle());
    }
    if (name.isEmpty()) name = instruction;
    if (name.isEmpty()) name = tip;
    return name;
}

template <typename F> void forEachControl(QWidget* window, F&& f)
{
    if (!window || qobject_cast<QFileDialog*>(window)) return;
    for (QWidget* w : window->findChildren<QWidget*>())
        if (isControl(w) && w->isVisibleTo(window) && w->window() == window) f(w);
}

class Namer : public QObject {
public:
    using QObject::QObject;
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() == QEvent::Show && watched->isWidgetType()) {
            auto* w = static_cast<QWidget*>(watched);
            // Fenêtres et dialogues ; panneaux (CDockWidget) montrés plus tard dans la fenêtre principale.
            if (w->isWindow() || QByteArray(w->metaObject()->className()).endsWith("DockWidget")) {
                QPointer<QWidget> target = w->window();
                QTimer::singleShot(0, this, [target] {
                    if (target) nameControls(target);
                });
            }
        }
        return false;
    }
};

} // namespace

void install(QApplication& app) { app.installEventFilter(new Namer(&app)); }

QString effectiveName(const QWidget* control)
{
    if (!control->accessibleName().isEmpty()) return control->accessibleName();
    if (auto* button = qobject_cast<const QAbstractButton*>(control); button && !clean(button->text()).isEmpty()) return clean(button->text());
    for (const QLabel* label : control->window()->findChildren<QLabel*>())
        if (label->buddy() == control && !labelText(label).isEmpty()) return labelText(label);
    return {};
}

void describeSelection(QWidget* widget, const QString& text)
{
    if (widget->accessibleDescription() == text) return;
    widget->setAccessibleDescription(text);
    // AT-SPI annonce déjà le changement de description. Un second événement ferait parler Orca deux fois.
#if !defined(Q_OS_LINUX) && QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
    if (widget->hasFocus() && !text.isEmpty() && QAccessible::isActive()) {
        QAccessibleAnnouncementEvent event(widget, text);
        QAccessible::updateAccessibility(&event);
    }
#endif
}

int nameControls(QWidget* window)
{
    int named = 0;
    forEachControl(window, [&](QWidget* w) {
        if (!effectiveName(w).isEmpty()) return;
        const QString name = derivedName(w, window);
        if (name.isEmpty()) return;
        w->setAccessibleName(name);
        ++named;
        // Diagnostic : DOLLYDBG_A11Y_DUMP=1 écrit chaque nom déduit.
        static const bool dump = qEnvironmentVariableIsSet("DOLLYDBG_A11Y_DUMP");
        if (dump) std::fprintf(stderr, "a11y  %s › %s = %s\n", qPrintable(window->windowTitle()), w->metaObject()->className(), qPrintable(name));
    });
    return named;
}

QStringList unnamedControls(QWidget* window)
{
    QStringList out;
    forEachControl(window, [&](QWidget* w) {
        if (effectiveName(w).isEmpty())
            out << QStringLiteral("%1%2").arg(QString::fromLatin1(w->metaObject()->className()),
                                               w->objectName().isEmpty() ? QString() : QLatin1Char(' ') + w->objectName());
    });
    return out;
}

} // namespace accessibility
