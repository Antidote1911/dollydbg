#include "patchengine.hpp"

#include "i18n.hpp"
#include "payload.hpp"

#include <cstdio>
#include <filesystem>

using namespace cm;
namespace fs = std::filesystem;

namespace {

enum Row { RowApply, RowRestore, RowChoose };

TrainerConfig withRows(TrainerConfig look)
{
    look.cheats.clear();
    for (const char* name : {T("Appliquer le patch"), T("Rétablir le fichier d'origine"), T("Choisir le fichier…")}) {
        TrainerCheat c;
        c.name = name;
        c.action = TrainerAction::SetValue; // bouton, pas interrupteur
        look.cheats.push_back(std::move(c));
    }
    return look;
}

std::string fileName(const std::string& path) { return pathToUtf8(pathFromUtf8(path).filename()); }

} // namespace

PatchEngine::PatchEngine(PatcherConfig c, const std::string& target, const std::string& selfPath)
    : Engine(withRows(c.look)), patch_(std::move(c)), self_(selfPath)
{
    if (!target.empty()) {
        setTarget(target);
        return;
    }
    std::error_code ec;
    for (const fs::path& dir : {pathFromUtf8(selfPath).parent_path(), fs::current_path(ec)}) {
        const fs::path p = dir / pathFromUtf8(patch_.targetName);
        // Le patcher peut porter le nom de sa cible : ne pas se prendre lui-même.
        if (!fs::is_regular_file(p, ec) || fs::equivalent(p, pathFromUtf8(selfPath), ec)) continue;
        setTarget(pathToUtf8(p));
        return;
    }
    say(T("Placez le patcher à côté de « ") + patch_.targetName + T(" », ou choisissez le fichier."));
}

PatchEngine::~PatchEngine() { PatchEngine::shutdown(); }

void PatchEngine::setTarget(const std::string& path)
{
    target_ = path;
    state_ = patchState(patch_, target_);
    say(state_ == PatchState::Unknown ? std::string(T("Ce n'est pas la version attendue du fichier."))
                                      : fileName(target_) + T(" : ") + stateText());
}

std::string PatchEngine::stateText() const
{
    switch (state_) {
    case PatchState::Missing: return T("introuvable");
    case PatchState::Unreadable: return T("illisible");
    case PatchState::Original: return T("prêt à modifier");
    case PatchState::Patched: return T("patch appliqué");
    case PatchState::Unknown: return T("version différente");
    }
    return {};
}

Engine::Labels PatchEngine::labels() const
{
    Labels l;
    l.subtitle = "· patch ·";
    l.target = T("Fichier : ");
    l.targetName = target_.empty() ? patch_.targetName : fileName(target_);
    l.status = stateText();
    l.ready = state_ == PatchState::Original || state_ == PatchState::Patched;
    l.hint = T("Cliquez sur « Appliquer le patch »");
    l.credit = T("Patcher généré avec DollyDbg");
    l.footer = patch_.backup ? T("Une copie .bak est gardée avant la modification") : T("Sans copie de sauvegarde");
    l.keys = false;
    return l;
}

bool PatchEngine::run(bool restore)
{
    if (target_.empty()) {
        say(T("Fichier introuvable : ") + patch_.targetName);
        return false;
    }
    std::string backup, err;
    const bool ok = applyPatch(patch_, target_, restore, &backup, &err);
    state_ = patchState(patch_, target_);
    if (!ok) say(err);
    else if (restore) say(T("Fichier d'origine rétabli."));
    else say(backup.empty() ? std::string(T("Patch appliqué.")) : T("Patch appliqué. Sauvegarde : ") + fileName(backup));
    return ok;
}

void PatchEngine::perform(size_t i)
{
    if (i == RowChoose) return choose();
    if (target_.empty()) return choose();
    run(i == RowRestore);
}

void PatchEngine::choose()
{
    chooser_.open(pathToUtf8((target_.empty() ? pathFromUtf8(self_) : pathFromUtf8(target_)).parent_path()));
}

void PatchEngine::tick()
{
    bool missing = false;
    if (auto path = chooser_.poll(&missing)) setTarget(*path);
    else if (missing) say(T("Installez kdialog ou zenity, ou donnez le fichier en argument du patcher."));
}

void PatchEngine::shutdown() { chooser_.cancel(); }

#ifndef _WIN32

int runPatchConsole(PatchEngine& e)
{
    const auto& cfg = e.config();
    std::printf("%s\n", cfg.title.c_str());
    if (!cfg.about.empty()) std::printf("%s\n", cfg.about.c_str());
    std::printf("\n%s%s (%s)\n", T("Fichier : "), e.target().empty() ? e.labels().targetName.c_str() : e.target().c_str(),
                e.stateText().c_str());
    const bool restore = e.state() == PatchState::Patched;
    if (!restore && e.state() != PatchState::Original) {
        std::printf("%s\n", e.message().c_str());
        return 1;
    }
    std::printf("%s", restore ? T("Rétablir le fichier d'origine ? [o/N] ") : T("Appliquer le patch ? [o/N] "));
    std::fflush(stdout);
    const int c = std::getchar();
    if (c != 'o' && c != 'O' && c != 'y' && c != 'Y') return 1;
    const bool ok = e.run(restore);
    std::printf("%s\n", e.message().c_str());
    return ok ? 0 : 1;
}

#endif
