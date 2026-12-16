#include "scanresultsmodel.h"

#include "process.hpp"
#include "style.h"

#include <algorithm>

using namespace cm;

ScanResultsModel::ScanResultsModel(Process& proc, QObject* parent) : QAbstractTableModel(parent), proc_(proc) {}

int ScanResultsModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(hits_.size());
}
int ScanResultsModel::columnCount(const QModelIndex& parent) const { return parent.isValid() ? 0 : ColCount; }

QVariant ScanResultsModel::headerData(int section, Qt::Orientation o, int role) const
{
    if (o != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
    case ColAddress: return tr("Adresse");
    case ColValue: return tr("Valeur");
    case ColPrevious: return tr("Précédente");
    }
    return {};
}

QVariant ScanResultsModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid()) return {};
    size_t r = static_cast<size_t>(index.row());
    if (role == Qt::DisplayRole) {
        switch (index.column()) {
        case ColAddress: return addrText_[r];
        case ColValue: return current_[r];
        case ColPrevious: return previous_[r];
        }
    }
    if (role == Qt::ForegroundRole) {
        if (index.column() == ColAddress && isStatic_[r]) return Colors::Static;
        if (index.column() == ColValue && current_[r] != previous_[r]) return Colors::Changed;
    }
    if (role == Qt::FontRole) return monospaceFont();
    if (role == Qt::ToolTipRole && index.column() == ColAddress)
        return isStatic_[r] ? addrText_[r] + QLatin1Char('\n') + tr("Adresse statique (dans un module) : idéale pour une table")
                            : QString::fromStdString(hexAddress(hits_[r].address));
    if (role == Qt::ToolTipRole && index.column() == ColValue) return tr("Précédente : %1").arg(previous_[r]);
    return {};
}

void ScanResultsModel::setResults(std::vector<ScanHit> hits, ValueType type, bool hex, Sign sign)
{
    sign_ = sign;
    beginResetModel();
    hits_ = std::move(hits);
    type_ = type;
    hex_ = hex;
    auto mods = proc_.modules();
    addrText_.clear();
    previous_.clear();
    isStatic_.clear();
    for (auto& h : hits_) {
        auto it = std::upper_bound(mods.begin(), mods.end(), h.address,
                                   [](uint64_t a, const ModuleInfo& m) { return a < m.base; });
        bool st = false;
        QString text = QString::fromStdString(hexAddress(h.address));
        if (it != mods.begin()) {
            --it;
            if (h.address < it->end()) {
                st = true;
                QString off = QString::number(h.address - it->base, 16).toUpper();
                text = QString::fromStdString(it->name) + "+" + off;
            }
        }
        addrText_.push_back(text);
        isStatic_.push_back(st);
        previous_.push_back(QString::fromStdString(formatValue(type, h.value.data(), h.value.size(), hex, sign)));
    }
    current_ = previous_;
    endResetModel();
}

void ScanResultsModel::setFormat(bool hex, Sign sign)
{
    if (hex == hex_ && sign == sign_) return;
    hex_ = hex;
    sign_ = sign;
    for (size_t i = 0; i < hits_.size(); ++i)
        previous_[i] = QString::fromStdString(formatValue(type_, hits_[i].value.data(), hits_[i].value.size(), hex, sign));
    refreshValues(0, rowCount() - 1);
}

void ScanResultsModel::clear()
{
    beginResetModel();
    hits_.clear();
    addrText_.clear();
    current_.clear();
    previous_.clear();
    isStatic_.clear();
    endResetModel();
}

void ScanResultsModel::refreshValues(int firstRow, int lastRow)
{
    if (hits_.empty() || !proc_.isOpen()) return;
    firstRow = std::max(0, firstRow);
    lastRow = std::min(lastRow, rowCount() - 1);
    if (firstRow > lastRow) return;
    std::vector<uint8_t> buf;
    for (int r = firstRow; r <= lastRow; ++r) {
        auto& h = hits_[static_cast<size_t>(r)];
        buf.resize(h.value.size());
        if (proc_.readExact(h.address, buf.data(), buf.size()))
            current_[static_cast<size_t>(r)] = QString::fromStdString(formatValue(type_, buf.data(), buf.size(), hex_, sign_));
        else
            current_[static_cast<size_t>(r)] = QStringLiteral("??");
    }
    emit dataChanged(index(firstRow, ColValue), index(lastRow, ColValue));
}
