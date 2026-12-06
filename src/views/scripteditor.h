#pragma once

#include <QDialog>

namespace cm {
class Process;
}
class QLineEdit;
class QPlainTextEdit;

class ScriptEditor : public QDialog {
    Q_OBJECT
public:
    ScriptEditor(cm::Process& proc, const QString& description, const QString& script, QWidget* parent = nullptr);
    QString description() const;
    QString script() const;

private:
    cm::Process& proc_;
    QLineEdit* desc_;
    QPlainTextEdit* edit_;
};
