// Historique des valeurs : relevé horodaté de valeurs de la table de triche, tracé et liste des changements.
// Sert à observer une valeur dans le temps (« changer un octet, regarder l'état évoluer ») sans outil externe.
#pragma once

#include "types.hpp"

#include <QColor>
#include <QElapsedTimer>
#include <QList>
#include <QTimer>
#include <QVector>
#include <QWidget>

class QComboBox;
class QListWidget;
class QPushButton;
class QTableWidget;
class Workspace;
class HistoryChart;

struct HistorySeries {
    QString description;
    QString address; // expression, réévaluée à chaque relevé (pointeurs)
    cm::ValueType type = cm::ValueType::Int32;
    cm::Sign sign = cm::Sign::Default;
    QColor color;
    bool visible = true;
    struct Sample {
        qint64 ms; // depuis le début du relevé
        double value;
    };
    QVector<Sample> samples; // un point par changement de valeur
    bool readable = false;   // dernier relevé lisible
};

class HistoryTool : public QWidget {
public:
    explicit HistoryTool(Workspace& ws, QWidget* parent = nullptr);

    void addSeries(const QString& description, const QString& address, cm::ValueType type, cm::Sign sign);

private:
    void sample();
    void refreshList();
    void refreshChanges();
    void clear();
    void removeCurrent();

    Workspace& ws_;
    QList<HistorySeries> series_;
    QElapsedTimer clock_;
    qint64 pausedAt_ = -1; // relevé suspendu : temps figé
    QTimer timer_;
    QListWidget* list_;
    HistoryChart* chart_;
    QTableWidget* changes_;
    QComboBox* interval_;
    QComboBox* window_;
    QPushButton* pause_;
    int changesShown_ = -1; // série affichée dans la liste des changements
    int changesCount_ = -1;
};

QWidget* createHistoryTool(Workspace& ws);
