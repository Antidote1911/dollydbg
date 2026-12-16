// Message au centre d'une liste vide : ce qu'elle contiendra, et comment la remplir.
#pragma once

#include "theme.h"

#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QEvent>
#include <QLabel>

#include <functional>

class EmptyHint : public QLabel {
public:
    // 'text' est relu à chaque changement du contenu : il peut dépendre de l'état (vide : rien d'affiché).
    EmptyHint(QAbstractItemView* view, std::function<QString()> text) : QLabel(view->viewport()), view_(view), text_(std::move(text))
    {
        setObjectName("Dim");
        setAlignment(Qt::AlignCenter);
        setWordWrap(true);
        setMargin(16);
        setAttribute(Qt::WA_TransparentForMouseEvents);
        auto* m = view->model();
        connect(m, &QAbstractItemModel::rowsInserted, this, [this] { refresh(); });
        connect(m, &QAbstractItemModel::rowsRemoved, this, [this] { refresh(); });
        connect(m, &QAbstractItemModel::modelReset, this, [this] { refresh(); });
        connect(m, &QAbstractItemModel::layoutChanged, this, [this] { refresh(); });
        view->viewport()->installEventFilter(this);
        refresh();
    }
    void refresh()
    {
        const QString t = view_->model()->rowCount() ? QString() : text_();
        if (t != QLabel::text()) setText(t);
        setGeometry(view_->viewport()->rect());
        setVisible(!t.isEmpty());
    }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (event->type() == QEvent::Resize || event->type() == QEvent::Show) refresh();
        return QLabel::eventFilter(watched, event);
    }

private:
    QAbstractItemView* view_;
    std::function<QString()> text_;
};
