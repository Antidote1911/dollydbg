#include "theme.h"

#include <QApplication>
#include <QFontDatabase>
#include <QHash>
#include <QPainter>
#include <QPalette>
#include <QPixmap>
#include <QSettings>
#include <QStyleFactory>
#include <QSvgRenderer>
#include <QToolButton>

namespace theme {

namespace {

SurfaceColors currentSurfaces;
int currentPoints = DefaultFontPoints;

QString hex(const QColor& c)
{
    if (c.alpha() == 255) return c.name(QColor::HexRgb);
    return QStringLiteral("rgba(%1,%2,%3,%4)").arg(c.red()).arg(c.green()).arg(c.blue()).arg(c.alpha());
}

const char* kStyle = R"QSS(
QWidget { font-size: @fontSize; color: @text; background: transparent; selection-background-color: @accentSoft; selection-color: @text; }
QMainWindow, QDialog { background: @window; }
QMainWindow::separator { background: @border; width: 3px; height: 3px; }
QMainWindow::separator:hover { background: @accent; }

/* ---- Barre de menus ---- */
QMenuBar { background: @window; border-bottom: 1px solid @border; padding: 2px 6px; }
QMenuBar::item { padding: 4px 10px; border-radius: 4px; color: @textDim; }
QMenuBar::item:selected { background: @raised; color: @text; }

/* ---- Barre de titre de DollyDbg (fenêtre sans cadre du système) ---- */
#TitleBar { background: @window; border-bottom: 1px solid @border; }
#TitleBar QMenuBar { background: transparent; border: none; padding: 0; }
#TitleBarText { color: @textDim; }
QMenu { background: @panelAlt; border: 1px solid @border; border-radius: 6px; padding: 5px; }
QMenu::item { padding: 6px 28px 6px 14px; border-radius: 4px; }
QMenu::item:selected { background: transparent; color: @accent; }
QMenu::item:disabled { color: @textFaint; }
QMenu::separator { height: 1px; background: @borderSoft; margin: 5px 8px; }
QMenu::icon { padding-left: 6px; }

/* ---- Barre d'outils du débogueur ---- */
QToolBar { background: @window; border: none; border-bottom: 1px solid @border; spacing: 2px; padding: 3px 6px; }
QToolBar::separator { background: @borderSoft; width: 1px; margin: 4px 6px; }
#DebugState { color: @textDim; padding: 0 10px; }

/* ---- Barre des pages (bas de l'écran, façon Resolve) ---- */
#PageBar { background: @window; border-top: 1px solid @border; }
#PageBar QToolButton { color: @textFaint; background: transparent; border: none; padding: 4px 18px; font-size: @pageFont; }
#PageBar QToolButton:hover { color: @text; }
#PageBar QToolButton:checked { color: @accent; }
#Brand { color: @textDim; font-size: @brandFont; font-weight: 600; letter-spacing: 2px; }
#BrandAccent { color: @accent; font-size: @brandFont; font-weight: 600; letter-spacing: 2px; }

/* ---- Boutons ---- */
QToolButton { background: transparent; border: 1px solid transparent; border-radius: 4px; padding: 3px; }
QToolButton:focus, QPushButton:focus { border: 1px solid @accent; }
QToolButton:hover { background: @raised; }
QToolButton:pressed { background: @border; }
QToolButton:disabled { color: @textFaint; }
QToolButton#cpuPlaces::menu-indicator { image: none; }
QToolButton:checked { background: @accentSoft; border-color: @accent; }
QToolButton[choice="true"] { background: @raised; border: 1px solid @border; text-align: left; padding: 3px 8px; }
QToolButton[choice="true"]:hover { border-color: @textDim; }
QToolButton[choice="true"]:checked { background: @accentSoft; border-color: @accent; }
QToolButton[choice="true"]:focus { border-color: @accent; }
QPushButton { background: @raised; border: 1px solid @border; border-radius: 4px; padding: 5px 14px; }
QPushButton:hover { background: #3d3d43; }
QPushButton:pressed { background: @header; }
QPushButton:default { border-color: @accent; }
QPushButton:disabled { color: @textFaint; }
#Primary { background: @accent; color: #141416; border-color: @accent; font-weight: 600; }
#Primary:hover { background: #f09a48; }
#Primary:disabled { background: @raised; color: @textFaint; border-color: @border; font-weight: 400; }

/* ---- Cases à cocher ---- */
QCheckBox { spacing: 8px; }
QCheckBox::indicator, QGroupBox::indicator, QAbstractItemView::indicator { width: 14px; height: 14px; border-radius: 3px; border: 1px solid @borderSoft; background: @window; }
QCheckBox::indicator:checked, QGroupBox::indicator:checked, QAbstractItemView::indicator:checked { image: url(:/style/check.svg); }
QCheckBox::indicator:checked:disabled, QGroupBox::indicator:checked:disabled, QAbstractItemView::indicator:checked:disabled { image: url(:/style/check-disabled.svg); }
QCheckBox::indicator:indeterminate { image: url(:/style/partial.svg); }
QCheckBox::indicator:hover { border-color: @accent; }
QCheckBox:disabled { color: @textFaint; }
QMenu::indicator { width: 14px; height: 14px; margin-left: 6px; }
QMenu::indicator:checked { image: url(:/style/check.svg); }

/* ---- Champs ---- */
QLineEdit, QSpinBox, QComboBox { background: @window; border: 1px solid @border; border-radius: 4px; padding: 4px 6px; selection-background-color: @accent; selection-color: #141416; }
QLineEdit:focus, QSpinBox:focus, QComboBox:focus { border-color: @accent; }
QSpinBox::up-button, QSpinBox::down-button { width: 0; border: none; }
QComboBox { padding-right: 22px; }
QComboBox::drop-down { subcontrol-origin: padding; subcontrol-position: center right; border: none; width: 20px; }
QComboBox::down-arrow { image: url(:/style/chevron-down.svg); width: 12px; height: 12px; }
QComboBox::down-arrow:hover, QComboBox::down-arrow:on { image: url(:/style/chevron-down-hover.svg); }
QComboBox::down-arrow:disabled { image: url(:/style/chevron-down-disabled.svg); }
QComboBox QAbstractItemView { background: @panelAlt; border: 1px solid @border; selection-background-color: transparent; selection-color: @accent; }
QGroupBox { border: 1px solid @borderSoft; border-radius: 6px; margin-top: 10px; padding-top: 6px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: @textDim; }
QProgressBar { border: 1px solid @border; border-radius: 4px; text-align: center; background: @window; }
QProgressBar::chunk { background: @accent; border-radius: 3px; }

/* ---- Tables et listes ---- */
QTableView, QTreeView, QListView { background: @panel; alternate-background-color: @panelAlt; border: none; gridline-color: transparent; }
QTableView::item { padding: 0 8px; border: none; }
QAbstractItemView { selection-background-color: transparent; selection-color: @accent; }
QTableView::item:selected, QTreeView::item:selected, QListView::item:selected { background: transparent; color: @accent; }
QHeaderView { background: @header; qproperty-defaultAlignment: "AlignLeft|AlignVCenter"; }
QHeaderView::section { background: @header; color: @textDim; border: none; border-right: 1px solid @border; border-bottom: 1px solid @border; padding: 5px 8px; font-weight: 600; }
QHeaderView::section:hover { color: @text; }
QTabBar::close-button { image: url(:/style/tab-close.svg); border-radius: 3px; padding: 1px; }
QTabBar::close-button:hover { image: url(:/style/tab-close-hover.svg); background: @border; }
QTableCornerButton::section { background: @header; border: none; }

QTextBrowser, QPlainTextEdit, QTextEdit { background: @panel; border: none; }

/* ---- Barres de défilement fines ---- */
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle { background: #3a3a40; border-radius: 3px; min-height: 30px; min-width: 30px; }
QScrollBar::handle:hover { background: #4a4a52; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

QSplitter::handle { background: @border; }
QStatusBar { background: @window; color: @textFaint; border-top: 1px solid @border; }
QStatusBar QLabel { color: @textFaint; padding: 0 8px; }
QStatusBar::item { border: none; }
QToolTip { background: @panelAlt; color: @text; border: 1px solid @border; padding: 4px 8px; border-radius: 4px; }
QLabel#Dim { color: @textDim; }
QLabel#Faint { color: @textFaint; }

/* ---- Barre « Aller à » en tête des vues de code ---- */
#ToolBarStrip { background: @header; border-bottom: 1px solid @border; }
#ToolBarStrip QLineEdit { padding: 2px 6px; }
)QSS";

const char* kDockStyle = R"QSS(
ads--CDockContainerWidget { background: @border; }
ads--CDockContainerWidget > QSplitter { padding: 0; }
ads--CDockContainerWidget ads--CDockSplitter::handle { background: @border; }
ads--CDockContainerWidget ads--CDockSplitter::handle:hover { background: @accent; }
ads--CDockAreaWidget { background: @panel; border: none; }
ads--CDockAreaTitleBar { background: @header; border: none; border-bottom: 1px solid @border; min-height: @titleHeight; }
ads--CDockWidgetTab { background: @header; border: none; border-right: 1px solid @border; padding: 0 10px 0 8px; }
ads--CDockWidgetTab[compact="true"] { padding: 0 3px 0 1px; }
ads--CDockWidgetTab[activeTab="true"] { background: @panel; }
ads--CDockWidgetTab QLabel { color: @textFaint; font-size: @tabFont; font-weight: 600; }
ads--CDockWidgetTab[activeTab="true"] QLabel { color: @textDim; }
ads--CDockWidgetTab:hover QLabel { color: @text; }
ads--CDockWidget { background: @panel; border: none; }
QScrollArea#dockWidgetScrollArea { background: @panel; border: none; padding: 0; }
ads--CTitleBarButton { background: transparent; border: none; border-radius: 3px; padding: 3px; margin: 0 1px; }
ads--CTitleBarButton:hover { background: @raised; }
#tabCloseButton:hover { background: @raised; border: none; }
ads--CFloatingWidgetTitleBar { background: @header; }
ads--CAutoHideSideBar { background: @window; border: none; }
ads--CAutoHideTab { color: @textDim; background: none; }
ads--CAutoHideTab:hover, ads--CAutoHideTab[activeTab="true"] { color: @text; }
ads--CAutoHideDockContainer { background: @panel; }
ads--CAutoHideDockContainer ads--CDockAreaTitleBar,
ads--CAutoHideDockContainer ads--CDockAreaWidget[focused="true"] ads--CDockAreaTitleBar { background: @header; border-bottom: 1px solid @border; }
ads--CAutoHideDockContainer #autoHideTitleLabel { color: @textDim; font-size: @tabFont; font-weight: 600; }
ads--CResizeHandle { background: @border; }
)QSS";

QString withTokens(const char* css)
{
    QString s = QString::fromUtf8(css);
    const std::pair<const char*, QColor> tokens[] = {
        {"@accentSoft", AccentSoft}, {"@borderSoft", currentSurfaces.BorderSoft}, {"@panelAlt", currentSurfaces.PanelAlt},
        {"@textFaint", currentSurfaces.TextFaint},   {"@textDim", currentSurfaces.TextDim},       {"@window", currentSurfaces.Window},
        {"@panel", currentSurfaces.Panel},           {"@header", currentSurfaces.Header},         {"@raised", currentSurfaces.Raised},
        {"@border", currentSurfaces.Border},         {"@text", currentSurfaces.Text},             {"@accent", Accent},
        {"@bad", Bad},
    };
    for (const auto& [tok, color] : tokens) s.replace(QLatin1String(tok), hex(color));
    auto scaled = [](int pixels) {
        return QString::number(qRound(double(pixels * currentPoints) / DefaultFontPoints)) + QStringLiteral("px");
    };
    s.replace("@fontSize", scaled(12));
    s.replace("@pageFont", scaled(11));
    s.replace("@brandFont", scaled(15));
    s.replace("@tabFont", scaled(10));
    s.replace("@titleHeight", scaled(28));
    return s;
}

// Icônes au trait, 24×24, couleur « currentColor ».
const QHash<QString, QString>& iconPaths()
{
    static const QHash<QString, QString> paths = {
        // Éditeur hexadécimal
        {"undo", R"(<path d="M9 14L4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>)"},
        {"redo", R"(<path d="M15 14l5-5-5-5"/><path d="M20 9H9.5a5.5 5.5 0 0 0 0 11H13"/>)"},
        {"copy", R"(<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5v-2a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2"/>)"},
        {"bookmark", R"(<path d="M6.5 4.5h11v15.5l-5.5-4-5.5 4z"/>)"},
        {"inspect", R"(<path d="M4 6h9M4 10h6M4 14h5"/><circle cx="15.5" cy="14.5" r="3.5"/><path d="M18 17l3 3"/>)"},
        {"template", R"(<path d="M8 4.5c-2 0-2.5 1-2.5 2.5v2.5c0 1.2-.8 2.5-2 2.5 1.2 0 2 1.3 2 2.5V17c0 1.5.5 2.5 2.5 2.5M16 4.5c2 0 2.5 1 2.5 2.5v2.5c0 1.2.8 2.5 2 2.5-1.2 0-2 1.3-2 2.5V17c0 1.5-.5 2.5-2.5 2.5"/>)"},
        {"info", R"(<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5.5M12 7.5v.5"/>)"},
        {"compare", R"(<rect x="3.5" y="4.5" width="7" height="15" rx="1.5"/><rect x="13.5" y="4.5" width="7" height="15" rx="1.5"/><path d="M6 9h2M6 12h2M16 9h2M16 14h2"/>)"},
        {"file", R"(<path d="M6.5 3.5h7l4 4v13h-11z"/><path d="M13.5 3.5v4h4M9 12h6M9 15.5h6"/>)"},
        // Fichier et processus
        {"open", R"(<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>)"},
        {"process", R"(<rect x="3.5" y="4.5" width="17" height="13" rx="2"/><path d="M8 20.5h8M12 17.5v3M7 9l3 2.5L7 14M12 14h4"/>)"},
        {"launch", R"(<path d="M5 19l3-1 9.5-9.5a2.1 2.1 0 0 0-3-3L5 15z"/><path d="M13 7l3 3M15 3.5c2.5-.5 5 2 4.5 4.5"/>)"},
        {"refresh", R"(<path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3M19.5 4.5v4h-4"/>)"},
        {"close", R"(<path d="M7 7l10 10M17 7L7 17"/>)"},
        {"stop", R"(<rect x="6" y="6" width="12" height="12" rx="1.5" fill="currentColor"/>)"},
        {"restart", R"(<path d="M4.5 12a7.5 7.5 0 1 0 2.2-5.3M4.5 4.5v4h4"/>)"},
        {"trash", R"(<path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 12.5h9l1-12.5M10 10.5v6M14 10.5v6"/>)"},
        // Débogueur
        {"bug", R"(<path d="M8.5 8.5a3.5 3.5 0 0 1 7 0"/><rect x="7" y="8.5" width="10" height="11" rx="5"/><path d="M12 11v8.5M3.5 13h3.5M17 13h3.5M4.5 8l2.8 2M19.5 8l-2.8 2M4.5 19l2.8-2M19.5 19l-2.8-2"/>)"},
        {"detach", R"(<path d="M9 7l-4.5 5L9 17M4.5 12h9M15 5h3.5a1.5 1.5 0 0 1 1.5 1.5v11a1.5 1.5 0 0 1-1.5 1.5H15"/>)"},
        {"pause", R"(<rect x="6.5" y="5.5" width="3.5" height="13" rx="1" fill="currentColor"/><rect x="14" y="5.5" width="3.5" height="13" rx="1" fill="currentColor"/>)"},
        {"run", R"(<path d="M8 5.5l10 6.5-10 6.5z" fill="currentColor"/>)"},
        {"stepInto", R"(<path d="M4 6h10M12 6v11M8 13l4 4 4-4"/><circle cx="12" cy="20.5" r="1" fill="currentColor"/>)"},
        {"stepOver", R"(<path d="M4 13a8 8 0 0 1 15-3.5M19.5 4.5v5h-5"/><circle cx="12" cy="18.5" r="1.6" fill="currentColor"/>)"},
        {"stepOut", R"(<path d="M12 18V6M8 10l4-4 4 4M5 20.5h14"/>)"},
        {"runToCursor", R"(<path d="M4 12h11M11 8l4 4-4 4M19 5v14"/>)"},
        {"breakpoint", R"(<circle cx="12" cy="12" r="6.5" fill="currentColor"/>)"},
        {"setIp", R"(<path d="M5 6.5l7 5.5-7 5.5z" fill="currentColor"/><path d="M15 6v12M19 6v12"/>)"},
        {"trace", R"(<path d="M4 18c3 0 3-12 6-12s3 12 6 12 3-6 4-6"/>)"},
        // Outils
        {"cpu", R"(<rect x="6.5" y="6.5" width="11" height="11" rx="2"/><path d="M10 3v3.5M14 3v3.5M10 17.5V21M14 17.5V21M3 10h3.5M3 14h3.5M17.5 10H21M17.5 14H21"/><rect x="10" y="10" width="4" height="4" rx=".5"/>)"},
        {"registers", R"(<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M4 9.5h16M4 14.5h16M10 4v16"/>)"},
        {"stack", R"(<path d="M12 4l8 4-8 4-8-4z"/><path d="M4 12l8 4 8-4M4 16l8 4 8-4"/>)"},
        {"hex", R"(<path d="M12 3l7.8 4.5v9L12 21l-7.8-4.5v-9z"/><path d="M9.5 10v4M14.5 10v4M9.5 12h5"/>)"},
        {"memory", R"(<rect x="3.5" y="7" width="17" height="10" rx="1.5"/><path d="M7 7v10M11 7v10M15 7v10M6 20h12M6 4h12"/>)"},
        {"modules", R"(<rect x="4" y="4" width="6.5" height="6.5" rx="1.2"/><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.2"/><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.2"/><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.2"/>)"},
        {"threads", R"(<path d="M5 4c4 4 4 12 0 16M12 4c4 4 4 12 0 16M19 4c-3 4-3 12 0 16"/>)"},
        {"log", R"(<path d="M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>)"},
        {"breakpoints", R"(<circle cx="7" cy="7" r="2.5" fill="currentColor"/><circle cx="7" cy="17" r="2.5" fill="currentColor"/><path d="M12 7h8M12 17h8"/>)"},
        {"search", R"(<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>)"},
        {"struct", R"(<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M4 9h16M4 14h16M9 9v11"/>)"},
        {"table", R"(<rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M3.5 9.5h17M3.5 14.5h17M8.5 9.5v10"/>)"},
        {"speed", R"(<path d="M4.5 17a8 8 0 1 1 15 0"/><path d="M12 14l4-5"/><circle cx="12" cy="14" r="1.3"/>)"},
        {"new", R"(<path d="M14 3.5H7a1.5 1.5 0 0 0-1.5 1.5v14A1.5 1.5 0 0 0 7 20.5h10a1.5 1.5 0 0 0 1.5-1.5V8z"/><path d="M14 3.5V8h4.5M12 11v6M9 14h6"/>)"},
        {"save", R"(<path d="M5 4h11l3 3v12a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1z"/><path d="M8 4v5h7V4M8 20v-6h8v6"/>)"},
        {"add", R"(<circle cx="12" cy="12" r="8"/><path d="M12 8v8M8 12h8"/>)"},
        {"script", R"(<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>)"},
        {"group", R"(<path d="M3.5 7a1.5 1.5 0 0 1 1.5-1.5h4l2 2h8a1.5 1.5 0 0 1 1.5 1.5v8a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 17z"/>)"},
        {"pointer", R"(<circle cx="6" cy="6" r="2"/><circle cx="18" cy="18" r="2"/><path d="M7.5 7.5l9 9M12 18h4.5v-4.5"/>)"},
        {"trainer", R"(<rect x="3.5" y="7" width="17" height="10" rx="5"/><path d="M8 10v4M6 12h4"/><circle cx="15.5" cy="11" r=".8" fill="currentColor"/><circle cx="17" cy="13.5" r=".8" fill="currentColor"/>)"},
        {"locals", R"(<path d="M8.5 4H7a2 2 0 0 0-2 2v3.5L3 12l2 2.5V18a2 2 0 0 0 2 2h1.5M15.5 4H17a2 2 0 0 1 2 2v3.5l2 2.5-2 2.5V18a2 2 0 0 1-2 2h-1.5M9.5 9.5l5 5M14.5 9.5l-5 5"/>)"},
        {"output", R"(<path d="M12 4H5.5a1.5 1.5 0 0 0-1.5 1.5v13A1.5 1.5 0 0 0 5.5 20H12"/><path d="M9 12h11M16.5 8.5L20 12l-3.5 3.5"/>)"},
        {"assistant", R"(<path d="M11 4l1.9 5.1L18 11l-5.1 1.9L11 18l-1.9-5.1L4 11l5.1-1.9z"/><path d="M18.5 15.5v5M16 18h5"/>)"},
        {"callstack", R"(<rect x="4" y="4" width="16" height="4.5" rx="1"/><rect x="4" y="10" width="16" height="4.5" rx="1"/><path d="M8 18.5h8M10 21h4"/>)"},
        {"patch", R"(<path d="M7 17l10-10M9.5 4.5l10 10-5 5-10-10z"/><path d="M12 9.5h.01M14.5 12h.01M9.5 12h.01M12 14.5h.01"/>)"},
        {"note", R"(<path d="M5 4.5h14v11l-4.5 4H5z"/><path d="M14.5 19.5v-4H19M8.5 9h7M8.5 12.5h5"/>)"},
        {"signal", R"(<path d="M12 3.5l9 16H3z"/><path d="M12 10v4.5M12 17h.01"/>)"},
        {"layout", R"(<rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M14 4.5v15M14 12h6.5"/>)"},
        {"analysis", R"(<circle cx="6" cy="6" r="2"/><circle cx="18" cy="6" r="2"/><circle cx="12" cy="18" r="2"/><path d="M7.5 7.5l3.5 8.5M16.5 7.5L13 16M8 6h8"/>)"},
        {"function", R"(<path d="M15.5 4.5c-2.5 0-3.5 1.5-4 4l-2 8c-.5 2.5-1.5 3.5-4 3.5M7.5 10h8"/>)"},
        {"library", R"(<path d="M4.5 4.5H8v15H4.500zM8 7h4v12.500H8zM12.500 7.200l3.500-1 3.700 12.800-3.500 1zM8 10h4"/>)"},
        {"string", R"(<path d="M5 9.5c0-2 1-3.5 3-4M5 9.5h3v4H5zM13 9.5c0-2 1-3.5 3-4M13 9.5h3v4h-3z"/><path d="M4 18.5h16"/>)"},
        {"results", R"(<path d="M8 6.5h12M8 12h12M8 17.5h12"/><circle cx="4.5" cy="6.5" r="1"/><circle cx="4.5" cy="12" r="1"/><circle cx="4.5" cy="17.5" r="1"/>)"},
        {"analyze", R"(<circle cx="10.5" cy="10.5" r="6"/><path d="M20 20l-5-5M8 10.5h5M10.5 8v5"/>)"},
        {"history", R"(<path d="M4 4v16h16"/><path d="M7 15l4-5 3 3 5-7"/>)"},
        {"graph", R"(<rect x="8.5" y="3" width="7" height="4.5" rx="1"/><rect x="3" y="16.5" width="7" height="4.5" rx="1"/><rect x="14" y="16.5" width="7" height="4.5" rx="1"/><path d="M12 7.5v4.5M6.5 16.5V12h11v4.5"/>)"},
        {"decompiler", R"(<path d="M9 4.5c-2.5 0-3 1-3 3v2c0 1.600-.8 2.500-2.500 2.500 1.700 0 2.500.9 2.500 2.500v2c0 2 .5 3 3 3M15 4.500c2.500 0 3 1 3 3v2c0 1.600.8 2.500 2.500 2.500-1.700 0-2.500.9-2.500 2.500v2c0 2-.5 3-3 3M12 9.500v.01M12 14.500v.01"/>)"},
        {"lab", R"(<path d="M9.5 3.5h5M10.5 3.5v6L5 18.2a1.6 1.6 0 0 0 1.4 2.3h11.2a1.6 1.6 0 0 0 1.4-2.3L13.5 9.5v-6"/><path d="M7.6 14.5h8.8M11 17.5h.01M13.5 16.5h.01"/>)"},
        {"key", R"(<circle cx="7.5" cy="15.5" r="4"/><path d="M10.5 12.5l9-9M16.5 6.5l2.5 2.5M14 9l2 2"/>)"},
        {"console", R"(<rect x="3" y="4.5" width="18" height="15" rx="1.5"/><path d="M7 9.5l3 2.5-3 2.5M12 15h5"/>)"},
    };
    return paths;
}

QPixmap renderIcon(const QString& body, const QColor& color, int size, qreal dpr)
{
    QString svg = QStringLiteral("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' "
                                 "stroke='currentColor' stroke-width='1.7' stroke-linecap='round' "
                                 "stroke-linejoin='round'>%1</svg>")
                      .arg(body);
    svg.replace(QLatin1String("currentColor"), color.name());
    QSvgRenderer renderer(svg.toUtf8());
    QPixmap pm(QSize(size, size) * dpr);
    pm.fill(Qt::transparent);
    pm.setDevicePixelRatio(dpr);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    renderer.render(&p, QRectF(0, 0, size, size));
    return pm;
}

} // namespace

const SurfaceColors& surfaces() { return currentSurfaces; }

QString dockStyleSheet() { return withTokens(kDockStyle); }

QFont monospaceFont()
{
    QFont f;
    f.setFamilies({QStringLiteral("JetBrains Mono"), QStringLiteral("DejaVu Sans Mono"), QFontDatabase::systemFont(QFontDatabase::FixedFont).family()});
    f.setStyleHint(QFont::Monospace);
    return f;
}

QIcon icon(const QString& name)
{
    static QHash<QString, QIcon> cache;
    static const SurfaceColors iconColors;
    if (auto it = cache.find(name); it != cache.end()) return *it;
    const QString body = iconPaths().value(name);
    QIcon ic;
    if (!body.isEmpty())
        for (int size : {16, 18, 20, 24, 32})
            for (qreal dpr : {1.0, 2.0}) {
                ic.addPixmap(renderIcon(body, iconColors.TextDim, size, dpr), QIcon::Normal, QIcon::Off);
                ic.addPixmap(renderIcon(body, iconColors.Text, size, dpr), QIcon::Active, QIcon::Off);
                ic.addPixmap(renderIcon(body, iconColors.TextFaint, size, dpr), QIcon::Disabled, QIcon::Off);
                ic.addPixmap(renderIcon(body, Accent, size, dpr), QIcon::Normal, QIcon::On);
                ic.addPixmap(renderIcon(body, Accent, size, dpr), QIcon::Active, QIcon::On);
            }
    cache.insert(name, ic);
    return ic;
}

QToolButton* iconButton(const QString& iconName, const QString& label)
{
    auto* button = new QToolButton;
    button->setIcon(icon(iconName));
    button->setAccessibleName(label);
    button->setToolTip(label);
    button->setFocusPolicy(Qt::StrongFocus);
    return button;
}

// Logo de DollyDbg (resources/icons/dollydbg.svg, celui du dépôt GitHub), rendu à chaque taille sans dépendre
// du greffon d'icônes SVG de Qt.
QIcon appIcon()
{
    QSvgRenderer svg(QStringLiteral(":/icons/dollydbg.svg"));
    QIcon ic;
    for (int size : {16, 24, 32, 48, 64, 128, 256}) {
        QPixmap pm(size, size);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing);
        svg.render(&p);
        p.end();
        ic.addPixmap(pm);
    }
    return ic;
}

void apply(QApplication& app)
{
    app.setStyle(QStyleFactory::create(QStringLiteral("Fusion")));
    applyAppearance(app);
}

void applyAppearance(QApplication& app)
{
    QSettings settings;
    currentPoints = qBound(8, settings.value("ui/fontSize", DefaultFontPoints).toInt(), 24);
    const bool highContrast = settings.value("ui/highContrast", false).toBool();
    currentSurfaces = SurfaceColors{};
    if (highContrast) {
        currentSurfaces.Window = Qt::black;
        currentSurfaces.Panel = Qt::black;
        currentSurfaces.PanelAlt = QColor("#101010");
        currentSurfaces.Header = QColor("#181818");
        currentSurfaces.Raised = QColor("#252525");
        currentSurfaces.Border = QColor("#737373");
        currentSurfaces.BorderSoft = QColor("#888888");
        currentSurfaces.Text = Qt::white;
        currentSurfaces.TextDim = QColor("#ededed");
        currentSurfaces.TextFaint = QColor("#bdbdbd");
    }

    QPalette pal;
    pal.setColor(QPalette::Window, currentSurfaces.Window);
    pal.setColor(QPalette::WindowText, currentSurfaces.Text);
    pal.setColor(QPalette::Base, currentSurfaces.Panel);
    pal.setColor(QPalette::AlternateBase, currentSurfaces.PanelAlt);
    pal.setColor(QPalette::Text, currentSurfaces.Text);
    pal.setColor(QPalette::Button, currentSurfaces.Raised);
    pal.setColor(QPalette::ButtonText, currentSurfaces.Text);
    pal.setColor(QPalette::Highlight, code::Selection);
    pal.setColor(QPalette::HighlightedText, currentSurfaces.Text);
    pal.setColor(QPalette::ToolTipBase, currentSurfaces.PanelAlt);
    pal.setColor(QPalette::ToolTipText, currentSurfaces.Text);
    pal.setColor(QPalette::PlaceholderText, currentSurfaces.TextFaint);
    pal.setColor(QPalette::Link, Accent);
    pal.setColor(QPalette::Mid, currentSurfaces.Border);
    pal.setColor(QPalette::Dark, currentSurfaces.Border);
    pal.setColor(QPalette::Shadow, currentSurfaces.Border);
    for (auto role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText})
        pal.setColor(QPalette::Disabled, role, currentSurfaces.TextFaint);
    app.setPalette(pal);

    QFont font;
    font.setFamilies({QStringLiteral("Inter"), QStringLiteral("Noto Sans"), QStringLiteral("DejaVu Sans")});
    font.setPixelSize(qRound(12.0 * currentPoints / DefaultFontPoints));
    font.setHintingPreference(QFont::PreferNoHinting);
    app.setFont(font);
    QString sheet = withTokens(kStyle);
    if (highContrast)
        sheet += QStringLiteral("QTableView::item:selected, QTreeView::item:selected, QListView::item:selected, "
                                "QMenu::item:selected { background: #ffcf65; color: black; }");
    app.setStyleSheet(sheet);
}

} // namespace theme
