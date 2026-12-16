// Jeux d'instructions de Ghidra rangés dans l'exécutable. Processus du moteur seulement (decompilerprocess.h).
#pragma once

#undef emit // mot-clé de Qt, nom courant chez Ghidra

#include "globalcontext.hh"
#include "slaformat.hh"
#include "sleigh.hh"

#include <QByteArray>

QByteArray engineResource(const char* name); // lève une LowlevelError s'il manque

class TableSleigh : public ghidra::Sleigh {
public:
    explicit TableSleigh(int bits) : Sleigh(nullptr, nullptr), bits_(bits) {}
    void initialize(ghidra::DocumentStorage& store) override;
    void setDefaults(ghidra::ContextDatabase& context) const; // mode du processeur au départ

private:
    int bits_;
};
