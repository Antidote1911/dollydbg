#pragma once

#include "scanner.hpp"

#include <QAbstractTableModel>

namespace cm {
class Process;
}

class ScanResultsModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column { ColAddress, ColValue, ColPrevious, ColCount };
    explicit ScanResultsModel(cm::Process& proc, QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& index, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;

    void setResults(std::vector<cm::ScanHit> hits, cm::ValueType type, bool hex, cm::Sign sign);
    void clear();
    void refreshValues(int firstRow, int lastRow);
    uint64_t address(int row) const { return hits_[static_cast<size_t>(row)].address; }
    size_t valueSize(int row) const { return hits_[static_cast<size_t>(row)].value.size(); }
    cm::ValueType type() const { return type_; }
    void setHex(bool hex) { setFormat(hex, sign_); }
    void setSign(cm::Sign sign) { setFormat(hex_, sign); }

private:
    cm::Process& proc_;
    std::vector<cm::ScanHit> hits_;
    std::vector<QString> addrText_, current_, previous_;
    std::vector<bool> isStatic_;
    cm::ValueType type_ = cm::ValueType::Int32;
    bool hex_ = false;
    cm::Sign sign_ = cm::Sign::Default;
    void setFormat(bool hex, cm::Sign sign);
};
