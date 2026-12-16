// Onglets des panneaux : quand la place manque, l'onglet courant garde son titre et les autres se réduisent à leur
// icône (nom complet en infobulle), au lieu de titres coupés après deux lettres.
#pragma once

#include <QObject>
#include <QPointer>

namespace ads {
class CDockAreaWidget;
}

class TabFit : public QObject {
public:
    explicit TabFit(ads::CDockAreaWidget* area); // détruit avec la zone

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void schedule();
    void fit();
    QPointer<ads::CDockAreaWidget> area_;
    bool scheduled_ = false;
};
