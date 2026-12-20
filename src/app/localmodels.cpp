#include "localmodels.h"

#include "assistant.h"
#include "assistantsettings.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QLockFile>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QProcess>
#include <QRandomGenerator>
#include <QSettings>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QTcpServer>
#include <QtConcurrentRun>
#include <filesystem>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <csignal>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

namespace {

// Release officielle github.com/ggml-org/llama.cpp : archives et empreintes SHA-256 publiées par GitHub.
const QString kEngineVersion = QStringLiteral("b13338");
constexpr int kIdleMinutes = 15;
constexpr int kRetries = 5;

LocalModels::File engineFile(const char* name, qint64 size, const char* sha256)
{
    const QString file = QLatin1String(name);
    return {file, QStringLiteral("https://github.com/ggml-org/llama.cpp/releases/download/%1/%2").arg(kEngineVersion, file),
            QLatin1String(sha256), size};
}

// Le processeur seul utilise le moteur Vulkan, sans carte : pas d'autre archive.
QList<LocalModels::File> engineFiles(LocalModels::Engine engine)
{
#ifdef _WIN32
    if (engine == LocalModels::Engine::Cuda)
        return {engineFile("llama-b13338-bin-win-cuda-13.5-x64.zip", 228882108, "0d3e2a91de941b4fe27b80b928d084c83e81a7685cc7d7e7469da0a7c44323eb"),
                engineFile("cudart-llama-bin-win-cuda-13.5-x64.zip", 426314199, "c2bf4cc202bfbaaa7a0b75f5082457c3811326947bb216059b72839d844e9cba")};
    return {engineFile("llama-b13338-bin-win-vulkan-x64.zip", 30547333, "70f3a99e1c76271c148816660564bc439cc7f47bc1d547155d140abeb04203d3")};
#else
    if (engine == LocalModels::Engine::Cuda)
        return {engineFile("llama-b13338-bin-ubuntu-cuda-13.5-x64.tar.gz", 226745714, "6cb5e34649c90a2e8249fda7339dedb2c03cb8db498a02e260a0b1838b156216"),
                engineFile("cudart-llama-b13338-bin-ubuntu-cuda-13.5-x64.tar.gz", 444078821, "cba6f06e47c141491060b8a9f26141e783c5d34c082f5f94f57ec24addd20f9f")};
    return {engineFile("llama-b13338-bin-ubuntu-vulkan-x64.tar.gz", 28838148, "bfef31a2cbed53eaa0e81d7521355e2bb67838282ee8fb87cb1230bec62af6e4")};
#endif
}

QString engineDirectory(LocalModels::Engine engine)
{
    return LocalModels::directory() + QStringLiteral("/engine/%1-%2").arg(kEngineVersion, engine == LocalModels::Engine::Cuda ? "cuda" : "vulkan");
}

QString engineExe(LocalModels::Engine engine)
{
#ifdef _WIN32
    return engineDirectory(engine) + QStringLiteral("/llama-server.exe");
#else
    return engineDirectory(engine) + QStringLiteral("/llama-server");
#endif
}

// Révision fixée du dépôt Hugging Face : le fichier téléchargé est toujours celui dont l'empreinte est ici.
LocalModels::File modelFile(const char* repo, const char* revision, const QString& path, qint64 size, const char* sha256)
{
    return {path.section(QLatin1Char('/'), -1),
            QStringLiteral("https://huggingface.co/%1/resolve/%2/%3").arg(QLatin1String(repo), QLatin1String(revision), path),
            QLatin1String(sha256), size};
}

QString modelDirectory(const QString& id) { return LocalModels::directory() + QLatin1Char('/') + id; }

bool complete(const QString& path, qint64 size)
{
    const QFileInfo info(path);
    return info.isFile() && info.size() == size;
}

QString partName(const QString& target) { return target + QStringLiteral(".part"); }

// Même fichier (même empreinte) déjà installé pour un autre modèle : les deux versions de Qwen4 partagent 11,5 Go.
QString twin(const LocalModels::File& file, const QString& target)
{
    for (const auto& model : LocalModels::catalog())
        for (const auto& other : model.files) {
            const QString path = modelDirectory(model.id) + QLatin1Char('/') + other.name;
            if (other.sha256 == file.sha256 && path != target && complete(path, file.size)) return path;
        }
    return {};
}

QByteArray sha256Of(const QString& path)
{
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!file.open(QIODevice::ReadOnly) || !hash.addData(&file)) return {};
    return hash.result().toHex();
}

// Le serveur ne survit pas à DollyDbg, même s'il plante.
void bindToParent(QProcess* process)
{
#ifdef _WIN32
    static const HANDLE job = [] {
        const HANDLE handle = CreateJobObjectW(nullptr, nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (handle) SetInformationJobObject(handle, JobObjectExtendedLimitInformation, &limits, sizeof limits);
        return handle;
    }();
    QObject::connect(process, &QProcess::started, process, [process] {
        if (const HANDLE child = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, DWORD(process->processId()))) {
            if (job) AssignProcessToJobObject(job, child);
            CloseHandle(child);
        }
    });
    process->setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments* args) { args->flags |= CREATE_NO_WINDOW; });
#elif defined(__linux__)
    const pid_t parent = getpid();
    process->setChildProcessModifier([parent, sudoProfile = assistantSettings::usingSudoProfile()] {
        // Le moteur et ses bibliothèques appartiennent à l'utilisateur. setuid efface PDEATHSIG.
        if (sudoProfile && !assistantSettings::dropPrivileges()) _exit(126);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != parent) _exit(1);
    });
#else
    Q_UNUSED(process);
#endif
}

QString gigabytes(qint64 bytes) { return QLocale().toString(double(bytes) / 1e9, 'f', 1); }

} // namespace

// ---------------------------------------------------------------- catalogue

qint64 LocalModels::Model::size() const
{
    qint64 total = 0;
    for (const auto& f : files) total += f.size;
    return total;
}

const QList<LocalModels::Model>& LocalModels::catalog()
{
    static const QList<Model> models = [] {
        const char* qwen = "unsloth/Qwen4-35B-A3B-GGUF";
        const char* qwenRev = "3260a77d6f04ad2a5b227b1915b6a1d148140fad";
        const char* engram = "419b93856e79a6f2338160d98d3b6b75042c57786af92c3010405b7b808dc4b4";
        QList<Model> list;
        // Deuxième fichier de Qwen4 : table de n-grammes lue depuis le disque, elle ne compte pas dans la mémoire.
        list << Model{QStringLiteral("qwen4-35b"), QStringLiteral("Qwen4 35B"), QStringLiteral("Apache 2.0"),
                      QStringLiteral("https://huggingface.co/Qwen/Qwen4-35B-A3B"),
                      QT_TR_NOOP("Le plus capable. Pour un ordinateur avec une bonne carte graphique et 32 Go de mémoire."),
                      {modelFile(qwen, qwenRev, QStringLiteral("UD-Q4_K_M/Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf"), 23664328800,
                                 "d37d19099ff3c2eebc58c0bea9e0919fb4a1a4697d61e6081660762489b5f433"),
                       modelFile(qwen, qwenRev, QStringLiteral("UD-Q4_K_M/Qwen4-35B-A3B-UD-Q4_K_M-00002-of-00002.gguf"), 11520258240, engram)},
                      26, true, 65536,
                      {QStringLiteral("--spec-type"), QStringLiteral("draft-mtp"), QStringLiteral("--spec-draft-n-max"), QStringLiteral("2")}};
        list << Model{QStringLiteral("qwen4-35b-compact"), QStringLiteral("Qwen4 35B compact"), QStringLiteral("Apache 2.0"),
                      QStringLiteral("https://huggingface.co/Qwen/Qwen4-35B-A3B"),
                      QT_TR_NOOP("Le même, plus compressé : un peu moins précis, plus rapide, pour une mémoire plus petite."),
                      {modelFile(qwen, qwenRev, QStringLiteral("UD-IQ2_M/Qwen4-35B-A3B-UD-IQ2_M-00001-of-00002.gguf"), 15092736096,
                                 "8d1e8959bfc6d8311ddb67caf71b3334fccff0d74550abccf89b92babd1327cd"),
                       modelFile(qwen, qwenRev, QStringLiteral("UD-IQ2_M/Qwen4-35B-A3B-UD-IQ2_M-00002-of-00002.gguf"), 11520258240, engram)},
                      17, true, 32768, {}};
        list << Model{QStringLiteral("minicpm5-15b"), QStringLiteral("MiniCPM5 15B"), QStringLiteral("Apache 2.0"),
                      QStringLiteral("https://huggingface.co/openbmb/MiniCPM5-15B-A2.5B-GGUF"),
                      QT_TR_NOOP("Très rapide, un peu moins fiable. Pour une carte graphique de 12 Go, ou sans carte graphique."),
                      {modelFile("openbmb/MiniCPM5-15B-A2.5B-GGUF", "b88a7997e986940c7c55bb6f584ff73d2322ae66",
                                 QStringLiteral("MiniCPM5-15B-A2.5B-Q4_K_M.gguf"), 9115883936,
                                 "658e7b698a9ad0a7bd061b9a676a48c5c6acc0cf8bb98e327d6b3c8b306cf523")},
                      11, true, 32768, {}};
        list << Model{QStringLiteral("ornith-1.5-9b"), QStringLiteral("Ornith 1.5 9B"), QStringLiteral("MIT"),
                      QStringLiteral("https://huggingface.co/ornith-ai/Ornith-1.5-9B-GGUF"),
                      QT_TR_NOOP("Léger, pour une carte graphique de 8 Go ou un téléchargement court."),
                      {modelFile("ornith-ai/Ornith-1.5-9B-GGUF", "abdd624b12ebf020b767fff532ff44fe552b28c3",
                                 QStringLiteral("Ornith-1.5-9B-Q4_K_M.gguf"), 5780090816,
                                 "70c112196e0b7023803c9762752e46d29e612a92c83f995bc3ba1ceb07e8fab6")},
                      7, false, 32768, {}};
        return list;
    }();
    return models;
}

const LocalModels::Model* LocalModels::find(const QString& id)
{
    for (const auto& model : catalog())
        if (model.id == id) return &model;
    return nullptr;
}

QString LocalModels::description(const Model& model) { return tr(model.description); }

bool LocalModels::selected() { return Assistant::serverUrl() == address(); }

QString LocalModels::directory()
{
    if (const QString forced = qEnvironmentVariable("DOLLYDBG_MODELS_DIR"); !forced.isEmpty()) return QDir::cleanPath(forced);
    if (const QString chosen = assistantSettings::value("modelsDir").toString(); !chosen.isEmpty()) return chosen;
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/DollyDbg/models");
}

void LocalModels::setDirectory(const QString& path)
{
    instance().stopServer();
    assistantSettings::setValue("modelsDir", path.isEmpty() ? QString() : QDir::cleanPath(path));
    emit instance().changed();
}

bool LocalModels::installed(const Model& model)
{
    for (const auto& file : model.files)
        if (!complete(modelDirectory(model.id) + QLatin1Char('/') + file.name, file.size)) return false;
    return true;
}

QStringList LocalModels::installedIds()
{
    QStringList ids;
    for (const auto& model : catalog())
        if (installed(model)) ids << model.id;
    return ids;
}

LocalModels::Engine LocalModels::engine()
{
    const QString name = assistantSettings::value("engine").toString();
    return name == QLatin1String("cuda") ? Engine::Cuda : name == QLatin1String("cpu") ? Engine::Cpu : Engine::Vulkan;
}

void LocalModels::setEngine(Engine engine)
{
    if (engine == LocalModels::engine()) return;
    instance().stopServer();
    assistantSettings::setValue("engine", engine == Engine::Cuda ? "cuda" : engine == Engine::Cpu ? "cpu" : "vulkan");
    emit instance().changed();
}

bool LocalModels::engineInstalled(Engine engine) { return QFileInfo(engineExe(engine)).isFile(); }

qint64 LocalModels::engineBytes(Engine engine)
{
    qint64 total = 0;
    for (const auto& file : engineFiles(engine)) total += file.size;
    return total;
}

qint64 LocalModels::missingBytes(const Model& model)
{
    qint64 total = engineInstalled() ? 0 : engineBytes(engine());
    for (const auto& file : model.files) {
        const QString target = modelDirectory(model.id) + QLatin1Char('/') + file.name;
        if (!complete(target, file.size) && twin(file, target).isEmpty())
            total += file.size - std::min(file.size, QFileInfo(partName(target)).size());
    }
    return total;
}

// ---------------------------------------------------------------- machine

const LocalModels::Hardware& LocalModels::hardware()
{
    static const Hardware found = [] {
        Hardware h;
        auto card = [&](const QString& name, double gb, bool nvidia) {
            if (gb <= h.gpuGb) return; // la plus grosse carte
            h.gpuGb = gb;
            h.gpu = name;
            h.nvidia = nvidia;
        };
#ifdef _WIN32
        MEMORYSTATUSEX memory{};
        memory.dwLength = sizeof memory;
        if (GlobalMemoryStatusEx(&memory)) h.ramGb = double(memory.ullTotalPhys) / 1e9;
        const QString adapters = QStringLiteral("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}");
        for (int i = 0; i < 16; ++i) {
            const QSettings adapter(adapters + QStringLiteral("\\%1").arg(i, 4, 10, QLatin1Char('0')), QSettings::NativeFormat);
            const QString name = adapter.value(QStringLiteral("DriverDesc")).toString();
            const double gb = adapter.value(QStringLiteral("HardwareInformation.qwMemorySize")).toULongLong() / 1e9;
            if (!name.isEmpty()) card(name, gb, name.contains(QLatin1String("NVIDIA"), Qt::CaseInsensitive));
        }
#else
        h.ramGb = double(sysconf(_SC_PHYS_PAGES)) * double(sysconf(_SC_PAGE_SIZE)) / 1e9;
        QProcess smi;
        smi.start(QStringLiteral("nvidia-smi"), {QStringLiteral("--query-gpu=name,memory.total"), QStringLiteral("--format=csv,noheader,nounits")});
        if (smi.waitForFinished(4000) && smi.exitCode() == 0)
            for (const QString& line : QString::fromUtf8(smi.readAllStandardOutput()).split(QLatin1Char('\n'), Qt::SkipEmptyParts))
                card(line.section(QLatin1Char(','), 0, 0).trimmed(), line.section(QLatin1Char(','), 1).trimmed().toDouble() * 1048576 / 1e9, true);
        // Cartes AMD et Intel dédiées : le pilote du noyau publie leur mémoire. Une puce intégrée n'en a presque pas.
        for (const QFileInfo& entry : QDir(QStringLiteral("/sys/class/drm")).entryInfoList({QStringLiteral("card?")}, QDir::Dirs)) {
            QFile vram(entry.filePath() + QStringLiteral("/device/mem_info_vram_total"));
            if (!vram.open(QIODevice::ReadOnly)) continue;
            const double gb = QString::fromLatin1(vram.readAll()).trimmed().toDouble() / 1e9;
            if (gb > 3) card(QStringLiteral("AMD"), gb, false);
        }
#endif
        return h;
    }();
    return found;
}

LocalModels::Fit LocalModels::fit(const Model& model, const Hardware& hardware, Engine engine)
{
    const double gpu = engine == Engine::Cpu ? 0 : hardware.gpuGb;
    const double ram = std::max(0.0, hardware.ramGb - 6); // le système, DollyDbg et le programme débogué
    if (gpu >= model.needGb) return Fit::Good;
    if (gpu + ram < model.needGb) return Fit::TooBig;
    // À cheval sur la carte et la mémoire vive : les mélanges d'experts le supportent bien, si la carte en tient une part.
    if (model.splits && gpu >= 7) return Fit::Shared;
    return Fit::Slow;
}

const LocalModels::Model* LocalModels::recommended(const Hardware& hardware, Engine engine)
{
    const Model* slow = nullptr;
    for (const auto& model : catalog()) {
        const Fit f = fit(model, hardware, engine);
        if (f == Fit::Good || f == Fit::Shared) return &model;
        // Sans carte : le plus léger des mélanges d'experts (deux fois plus rapides sur un processeur), sinon le plus léger.
        if (f == Fit::Slow && (!slow || model.splits)) slow = &model;
    }
    return slow;
}

// ---------------------------------------------------------------- installation

LocalModels& LocalModels::instance()
{
    static LocalModels* models = new LocalModels(qApp);
    return *models;
}

LocalModels::LocalModels(QObject* parent) : QObject(parent), net_(new QNetworkAccessManager(this))
{
    poll_.setInterval(250);
    connect(&poll_, &QTimer::timeout, this, &LocalModels::poll);
    idle_.setSingleShot(true);
    idle_.setInterval(kIdleMinutes * 60 * 1000);
    connect(&idle_, &QTimer::timeout, this, &LocalModels::stopServer);
    connect(qApp, &QCoreApplication::aboutToQuit, this, [this] {
        cancelInstall();
        stopServer();
    });
}

LocalModels::~LocalModels()
{
    blockSignals(true);
    cancelInstall();
    stopServer();
}

void LocalModels::install(const QString& id)
{
    if (assistantSettings::usingSudoProfile()) {
        emit installFailed(tr("Lancez DollyDbg sans sudo pour installer ou supprimer un modèle."));
        return;
    }
    const Model* model = find(id);
    if (!model || !installing_.isEmpty()) return;
    installing_ = id;
    retries_ = 0;
    const QString folder = modelDirectory(id);
    if (!QDir().mkpath(folder)) return fail(tr("Impossible de créer %1.").arg(QDir::toNativeSeparators(folder)));
    // Deux DollyDbg ouverts n'écrivent pas le même fichier.
    lock_ = std::make_unique<QLockFile>(directory() + QStringLiteral("/install.lock"));
    lock_->setStaleLockTime(0);
    if (!lock_->tryLock()) return fail(tr("Un autre DollyDbg installe déjà un modèle."));
    const qint64 needed = missingBytes(*model) + 1'000'000'000;
    const QStorageInfo disk(folder);
    if (disk.isValid() && disk.bytesAvailable() < needed)
        return fail(tr("Pas assez de place dans %1 : il faut %2 Go, il en reste %3.")
                        .arg(QDir::toNativeSeparators(directory()), gigabytes(needed), gigabytes(disk.bytesAvailable())));
    pendingEngine_ = engine();
    jobs_.clear();
    if (!engineInstalled(pendingEngine_)) {
        const QString staging = directory() + QStringLiteral("/engine/download");
        QDir().mkpath(staging);
        for (const auto& file : engineFiles(pendingEngine_)) jobs_ << Job{file, staging + QLatin1Char('/') + file.name, tr("Moteur")};
    }
    for (const auto& file : model->files) jobs_ << Job{file, folder + QLatin1Char('/') + file.name, model->title};
    next();
}

void LocalModels::next()
{
    while (!jobs_.isEmpty() && complete(jobs_.first().target, jobs_.first().file.size)) jobs_.removeFirst();
    // Archives du moteur toutes là (elles passent en premier) : les ouvrir avant de télécharger le modèle.
    const bool engineWaiting = !jobs_.isEmpty() && jobs_.first().target.startsWith(directory() + QStringLiteral("/engine/"));
    if (!engineWaiting && !engineInstalled(pendingEngine_)) return unpackEngine();
    if (jobs_.isEmpty()) {
        const QString id = installing_;
        endInstall();
        emit changed();
        emit installFinished(id);
        return;
    }
    const Job& job = jobs_.first();
    if (const QString same = twin(job.file, job.target); !same.isEmpty()) {
        std::error_code error;
        std::filesystem::create_hard_link(QFileInfo(same).filesystemAbsoluteFilePath(), QFileInfo(job.target).filesystemAbsoluteFilePath(), error);
        if (!error) {
            QFile::remove(partName(job.target));
            return next();
        }
    }
    download();
}

void LocalModels::download()
{
    const Job& job = jobs_.first();
    part_ = std::make_unique<QFile>(partName(job.target));
    if (part_->size() > job.file.size) part_->remove();
    if (!part_->open(QIODevice::WriteOnly | QIODevice::Append))
        return fail(tr("Impossible d'écrire %1 : %2").arg(QDir::toNativeSeparators(part_->fileName()), part_->errorString()));
    const qint64 have = part_->size();
    if (have == job.file.size) return verify();
    QNetworkRequest request{QUrl(job.file.url)};
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    request.setAttribute(QNetworkRequest::Http2AllowedAttribute, false); // bien plus lent pour un seul gros fichier
    request.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("DollyDbg/%1").arg(QCoreApplication::applicationVersion()));
    request.setRawHeader("Accept-Encoding", "identity");
    request.setTransferTimeout(60000); // sans aucune donnée
    if (have > 0) request.setRawHeader("Range", "bytes=" + QByteArray::number(have) + "-");
    auto* reply = net_->get(request);
    download_ = reply;
    reply->setReadBufferSize(16 << 20);
    const qint64 size = job.file.size;
    const QString label = job.label;
    // Vrai si les données reçues ont pu être écrites (ou étaient à ignorer).
    auto store = [this, reply, size] {
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (status == 200 && reply->property("restarted").isNull()) { // reprise refusée : le fichier entier arrive
            reply->setProperty("restarted", true);
            if (part_->size() > 0) part_->resize(0);
        }
        if (status != 200 && status != 206) return true; // page d'erreur
        const QByteArray data = reply->readAll();
        if (part_->size() + data.size() > size) return false;
        return part_->write(data) == data.size();
    };
    auto writeError = [this] {
        const QString name = QDir::toNativeSeparators(part_->fileName()), why = part_->errorString();
        fail(tr("Impossible d'écrire %1 : %2").arg(name, why));
    };
    connect(reply, &QNetworkReply::readyRead, this, [this, reply, store, writeError, size, label] {
        if (download_ != reply) return;
        const qint64 before = part_->size();
        if (!store()) return writeError();
        if (part_->size() > before) retries_ = 0;
        emit progressed(tr("Téléchargement : %1").arg(label), part_->size(), size);
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, store, writeError, size] {
        reply->deleteLater();
        if (download_ != reply) return;
        if (reply->bytesAvailable() > 0 && !store()) return writeError();
        download_ = nullptr;
        part_->flush();
        if (part_->size() == size) return verify();
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QString why = reply->error() == QNetworkReply::NoError ? tr("fichier incomplet") : reply->errorString();
        // Coupure : reprise là où le fichier en est. Une réponse 4xx ne changera pas.
        if ((status >= 400 && status < 500) || ++retries_ > kRetries)
            return fail(tr("Téléchargement interrompu : %1. Relancez l'installation pour le reprendre.").arg(why));
        const quint64 generation = generation_;
        emit progressed(tr("Connexion perdue, nouvelle tentative…"), part_->size(), size);
        QTimer::singleShot(2000 * retries_, this, [this, generation] {
            if (generation == generation_) download();
        });
    });
}

void LocalModels::verify()
{
    part_.reset();
    const Job job = jobs_.first();
    const quint64 generation = generation_;
    emit progressed(tr("Vérification : %1").arg(job.label), 0, 0);
    auto* watcher = new QFutureWatcher<QByteArray>(this);
    connect(watcher, &QFutureWatcher<QByteArray>::finished, this, [this, watcher, job, generation] {
        watcher->deleteLater();
        if (generation != generation_) return; // annulé entre-temps
        const QString part = partName(job.target);
        if (QString::fromLatin1(watcher->result()) != job.file.sha256) {
            QFile::remove(part);
            return fail(tr("Le fichier %1 n'a pas l'empreinte attendue : il a été supprimé.").arg(job.file.name));
        }
        QFile::remove(job.target);
        if (!QFile::rename(part, job.target))
            return fail(tr("Impossible d'écrire %1 : %2").arg(QDir::toNativeSeparators(job.target), tr("fichier occupé ou protégé")));
        next();
    });
    watcher->setFuture(QtConcurrent::run(sha256Of, partName(job.target)));
}

// Archives du moteur : ouvertes dans un dossier d'attente, mis en place en une fois à la fin.
void LocalModels::unpackEngine()
{
    const QString folder = engineDirectory(pendingEngine_), staging = folder + QStringLiteral(".new");
    QDir(staging).removeRecursively();
    if (!QDir().mkpath(staging)) return fail(tr("Impossible de créer %1.").arg(QDir::toNativeSeparators(staging)));
    emit progressed(tr("Installation du moteur…"), 0, 0);
    auto archives = std::make_shared<QList<File>>(engineFiles(pendingEngine_));
    auto step = std::make_shared<std::function<void()>>();
    const std::weak_ptr<std::function<void()>> again = step;
    *step = [this, archives, again, folder, staging] {
        const QString downloads = directory() + QStringLiteral("/engine/download");
        if (archives->isEmpty()) {
            QDir(folder).removeRecursively();
            if (!QDir().rename(staging, folder) || !engineInstalled(pendingEngine_))
                return fail(tr("Le moteur n'a pas été trouvé dans l'archive téléchargée."));
            QDir(downloads).removeRecursively();
            return next();
        }
        const QString archive = downloads + QLatin1Char('/') + archives->takeFirst().name;
        unpack_ = new QProcess(this);
        auto* tar = unpack_;
        tar->setProcessChannelMode(QProcess::MergedChannels);
        auto ended = [this, tar, keep = again.lock()](bool good) {
            if (unpack_ != tar) return;
            unpack_ = nullptr;
            tar->deleteLater();
            if (good) return (*keep)();
            fail(tr("Extraction de l'archive impossible (tar) : %1")
                     .arg((QString::fromLocal8Bit(tar->readAll()).trimmed() + QLatin1Char(' ') + tar->errorString()).trimmed()));
        };
        connect(tar, &QProcess::finished, this, [ended](int code, QProcess::ExitStatus status) { ended(code == 0 && status == QProcess::NormalExit); });
        connect(tar, &QProcess::errorOccurred, this, [ended](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) ended(false);
        });
#ifdef _WIN32
        // bsdtar de Windows 10 et plus, qui lit les zip ; un tar GNU du PATH ne les lit pas.
        tar->start(qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows")) + QStringLiteral("\\System32\\tar.exe"),
                   {QStringLiteral("-xf"), archive, QStringLiteral("-C"), staging});
#else
        tar->start(QStringLiteral("tar"), {QStringLiteral("-xzf"), archive, QStringLiteral("-C"), staging, QStringLiteral("--strip-components=1")});
#endif
    };
    (*step)();
}

void LocalModels::endInstall()
{
    ++generation_;
    installing_.clear();
    jobs_.clear();
    part_.reset();
    if (auto* reply = download_) {
        download_ = nullptr;
        reply->disconnect(this);
        reply->abort();
        reply->deleteLater();
    }
    if (auto* tar = unpack_) {
        unpack_ = nullptr;
        tar->disconnect(this);
        tar->kill();
        tar->waitForFinished(2000);
        tar->deleteLater();
    }
    lock_.reset();
}

void LocalModels::fail(const QString& error)
{
    endInstall();
    emit installFailed(error);
}

void LocalModels::cancelInstall()
{
    if (!installing_.isEmpty()) fail({});
}

bool LocalModels::remove(const QString& id, QString* error)
{
    if (assistantSettings::usingSudoProfile()) {
        if (error) *error = tr("Lancez DollyDbg sans sudo pour installer ou supprimer un modèle.");
        return false;
    }
    if (!find(id) || installing_ == id) return false;
    if (serverModel_ == id) stopServer();
    if (QDir folder(modelDirectory(id)); folder.exists() && !folder.removeRecursively()) {
        if (error) *error = tr("Impossible de supprimer %1.").arg(QDir::toNativeSeparators(folder.path()));
        emit changed();
        return false;
    }
    emit changed();
    return true;
}

// ---------------------------------------------------------------- serveur

QString LocalModels::url() const { return QStringLiteral("http://127.0.0.1:%1").arg(port_); }

bool LocalModels::ready(const QString& id, int contextTokens) const
{
    const Model* model = find(id);
    return model && ready_ && server_ && serverModel_ == id && serverContext_ == std::max(contextTokens, model->context);
}

void LocalModels::prepare(const QString& id, int contextTokens)
{
    const Model* model = find(id);
    if (ready(id, contextTokens)) {
        emit serverReady();
        return;
    }
    if (!model || !installed(*model)) return failServer(tr("Ce modèle n'est pas installé. Ouvrez « Modèles gratuits… » pour l'installer."));
    if (!engineInstalled()) return failServer(tr("Le moteur choisi n'est pas installé. Ouvrez « Modèles gratuits… » pour l'installer."));
    const int context = std::max(contextTokens, model->context);
    if (server_ && serverModel_ == id && serverContext_ == context) return; // déjà en cours de chargement
    stopServer();
    // Port libre choisi par le système ; la clé écarte un autre programme de la machine.
    QTcpServer probe;
    if (!probe.listen(QHostAddress::LocalHost)) return failServer(probe.errorString());
    port_ = probe.serverPort();
    probe.close();
    key_.clear();
    for (int i = 0; i < 4; ++i) key_ += QStringLiteral("%1").arg(QRandomGenerator::system()->generate64(), 16, 16, QLatin1Char('0'));
    serverModel_ = id;
    serverContext_ = context;
    QStringList args{QStringLiteral("--model"), modelDirectory(id) + QLatin1Char('/') + model->files.first().name,
                     QStringLiteral("--alias"), id,
                     QStringLiteral("--host"), QStringLiteral("127.0.0.1"),
                     QStringLiteral("--port"), QString::number(port_),
                     QStringLiteral("--ctx-size"), QString::number(context),
                     QStringLiteral("--parallel"), QStringLiteral("1"),
                     QStringLiteral("--jinja"), QStringLiteral("--no-ui"), QStringLiteral("--offline")};
    args += model->options;
    if (engine() == Engine::Cpu) args << QStringLiteral("--device") << QStringLiteral("none");
    server_ = new QProcess(this);
    bindToParent(server_);
    const bool sudoProfile = assistantSettings::usingSudoProfile();
    QProcessEnvironment environment;
    if (sudoProfile) {
        environment.insert("HOME", assistantSettings::value("home").toString());
        environment.insert("USER", qEnvironmentVariable("SUDO_USER"));
        environment.insert("PATH", "/usr/bin:/bin");
        environment.insert("XDG_RUNTIME_DIR", "/run/user/" + qEnvironmentVariable("SUDO_UID"));
    } else {
        environment = QProcessEnvironment::systemEnvironment();
    }
    // Des réglages de l'utilisateur pour son propre llama.cpp ne doivent pas changer celui-ci.
    for (const QString& name : environment.keys())
        if (name.startsWith(QLatin1String("LLAMA_"))) environment.remove(name);
    environment.insert(QStringLiteral("LLAMA_API_KEY"), key_); // pas en argument : la liste des processus le montrerait
    server_->setProcessEnvironment(environment);
    server_->setWorkingDirectory(engineDirectory(engine()));
    server_->setProcessChannelMode(QProcess::MergedChannels);
    auto* process = server_;
    // QProcess ouvre les redirections avant de perdre les privilèges. Ne jamais ouvrir un journal de
    // l'utilisateur en écriture en tant que root, même si server.log est un lien symbolique.
    if (sudoProfile) {
        connect(process, &QProcess::readyReadStandardOutput, this, [process] {
            process->setProperty("logTail", (process->property("logTail").toByteArray() + process->readAllStandardOutput()).right(600));
        });
    } else {
        process->setStandardOutputFile(directory() + QStringLiteral("/server.log"));
    }
    auto ended = [this, process, sudoProfile] {
        if (server_ != process) return;
        const bool loading = !ready_;
        QString why = process->error() == QProcess::FailedToStart ? process->errorString() : QString();
        if (why.isEmpty() && sudoProfile)
            why = QString::fromUtf8(process->property("logTail").toByteArray()).trimmed().section(QLatin1Char('\n'), -3);
        if (why.isEmpty() && !sudoProfile)
            if (QFile log(directory() + QStringLiteral("/server.log")); log.open(QIODevice::ReadOnly)) {
                log.seek(std::max<qint64>(0, log.size() - 600));
                why = QString::fromUtf8(log.readAll()).trimmed().section(QLatin1Char('\n'), -3);
            }
        stopServer();
        // Arrêt après le chargement : la requête en cours échoue d'elle-même, la question suivante relance le serveur.
        if (loading) failServer(tr("Le modèle n'a pas pu démarrer :\n%1").arg(why));
    };
    connect(server_, &QProcess::finished, this, ended);
    connect(server_, &QProcess::errorOccurred, this, [ended](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) ended();
    });
    server_->start(engineExe(engine()), args);
    poll_.start();
}

void LocalModels::poll()
{
    if (!server_ || ready_) return poll_.stop();
    QNetworkRequest request{QUrl(url() + QStringLiteral("/health"))};
    request.setTransferTimeout(2000);
    auto* reply = net_->get(request);
    connect(reply, &QNetworkReply::finished, this, [this, reply, process = server_] {
        reply->deleteLater();
        if (server_ != process || ready_ || reply->error() != QNetworkReply::NoError) return;
        ready_ = true;
        poll_.stop();
        idle_.start();
        emit serverReady();
    });
}

void LocalModels::failServer(const QString& error) { emit serverFailed(error); }

void LocalModels::stopServer()
{
    poll_.stop();
    idle_.stop();
    ready_ = false;
    serverModel_.clear();
    serverContext_ = 0;
    auto* process = server_;
    server_ = nullptr;
    if (!process) return;
    process->disconnect(this);
    if (process->state() != QProcess::NotRunning) {
        // Rien à enregistrer : arrêt immédiat, la mémoire de la carte est rendue tout de suite.
        process->kill();
        process->waitForFinished(3000);
    }
    process->deleteLater();
}

void LocalModels::track(QNetworkReply* reply)
{
    ++active_;
    idle_.stop();
    connect(reply, &QObject::destroyed, this, [this] {
        if (--active_ == 0 && ready_) idle_.start();
    });
}
