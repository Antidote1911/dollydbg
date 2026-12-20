// Décompilation par Ghidra : le fichier est analysé une seule fois (projet gardé sur le disque), puis Ghidra reste
// ouvert et rend le C d'une fonction en quelques millisecondes.
#pragma once

#include <QList>
#include <QObject>
#include <QString>

#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

class QJsonObject;
class QLocalServer;
class QLocalSocket;
class QLockFile;
class QProcess;
class QTemporaryDir;

// Les adresses sont des décalages depuis la base du module.
struct DecompiledToken {
    enum Kind { Keyword, Comment, Type, Function, Variable, Constant, Parameter, Global, Default }; // numéros de Ghidra
    QString text;
    int kind = Default;
    std::optional<uint64_t> address; // instruction traduite
    std::optional<uint64_t> target;  // fonction appelée ou variable globale
    bool function = false;           // nom de fonction
    bool local = false;              // variable locale ou paramètre
    QString type;
    QString place;                   // variable locale : stockage, qui la désigne d'une décompilation à l'autre (moteur intégré)
    int argument = -1;               // rang d'un paramètre
    uint32_t byteSize = 0;           // taille de la variable entière, si connue
    QString entryRegister = {};      // registre du paramètre à l'entrée uniquement
};

struct DecompiledLine {
    int indent = 0;
    QList<DecompiledToken> tokens;
};

struct DecompiledFunction {
    uint64_t start = 0;
    QString name, error;
    QString prototype; // « int f(char *s) »
    QList<std::pair<uint64_t, uint64_t>> ranges; // [premier, dernier] octet
    QList<DecompiledLine> lines;
    bool contains(uint64_t offset) const;
    QString text() const;
};

// Fonction rendue par un moteur, adresses comptées depuis 'base'.
DecompiledFunction decompiledFunction(const QJsonObject& answer, uint64_t base = 0);

class Decompiler : public QObject {
    Q_OBJECT
public:
    enum State { Closed, Analyzing, Starting, Ready, Failed };
    explicit Decompiler(const QString& binary, QObject* parent = nullptr);
    ~Decompiler() override;

    static bool supported(); // système où Ghidra peut être piloté
    static bool analyzed(const QString& binary);

    void start();
    void stop();
    State state() const { return state_; }
    QString error() const { return error_; }
    // Seule la dernière demande en attente est gardée : en pas à pas, les précédentes n'intéressent plus personne.
    void request(uint64_t offset);

signals:
    void stateChanged();
    void answered(uint64_t request, const DecompiledFunction& function);

private:
    static QString cacheKey(const QString& binary);
    void run(const QStringList& arguments);
    void import();
    void serve();
    void setState(State state, const QString& error = {});
    void finished(QProcess* process);
    void readAnswers();
    void send();
    void trimCache() const;

    QString binary_, program_, error_;
    QString project_; // dossier du projet Ghidra
    State state_ = Closed;
    bool reused_ = false; // projet d'un lancement précédent : refait s'il est inutilisable
    std::unique_ptr<QLockFile> lock_;
    std::unique_ptr<QTemporaryDir> run_; // script, prise et journal de ce lancement
    std::unique_ptr<QLocalServer> server_;
    QLocalSocket* socket_ = nullptr;
    QProcess* process_ = nullptr;
    std::optional<uint64_t> wanted_, asked_;
};
