-- Captures du tutoriel 02 : une table de triche complète pour Chenille Néon.
--   scripts/tutorial-captures.sh docs/tutoriels/captures/02-table-de-triche.lua
--
-- Le scanner de valeurs, les menus contextuels et les dialogues ne se pilotent pas depuis Lua. Ce script lance donc
-- une seconde instance de DollyDbg, avec sa fenêtre, dans le même serveur X virtuel (réglages, sessions et record du
-- jeu dans un dossier temporaire), et la conduit comme un joueur : souris et clavier par xdotool, captures par
-- import (ImageMagick). L'instance pilotée exécute un petit script Lua qui répond aux questions de celui-ci (valeur
-- des vies, page à montrer, adresse à afficher dans le CPU) par deux fichiers d'échange.
--   Phase A : la démarche (scan, « qu'est-ce qui écrit ? », accès au champ, F2, script de pointeur, références).
--   Phase B : la table terminée (fichier .cmt), rechargée au lancement suivant malgré l'ASLR, scripts cochés.
-- Les coordonnées sont celles de la disposition par défaut, fenêtre de 1600 × 1000.

local SHOTS, BUILD, CHENILLE = os.getenv("SHOTS"), os.getenv("BUILD"), os.getenv("CHENILLE")
local EN = os.getenv("TUTO_LANG") == "en"

-- Noms des lignes de la table et commentaires des scripts, en anglais (TUTO_LANG=en) ; les mêmes dans les tutoriels 02 et 08.
local ENGLISH = {
    ["Pointeur vers la partie"] = "Pointer to the game",
    ["Valeurs de la partie"] = "Game values",
    ["Vies"] = "Lives",
    ["Prochaine vie bonus"] = "Next bonus life",
    ["Record"] = "High score",
    ["Niveau"] = "Level",
    ["État de la partie"] = "Game state",
    ["Minuteur d'invincibilité"] = "Invincibility timer",
    ["Chenille assommée"] = "Stunned caterpillar",
    ["Combo de spores"] = "Spore combo",
    ["Triches"] = "Cheats",
    ["Vies infinies"] = "Infinite lives",
    ["Invulnérable : la tête"] = "Invulnerable: the head",
    ["Invulnérable : les spores"] = "Invulnerable: the spores",
}
local function L(fr) return EN and ENGLISH[fr] or fr end
-- Traduit une table .cmt : descriptions, puis commentaires que DollyDbg écrit dans les scripts générés.
local function translateTable(text)
    if not EN then return text end
    text = text:gsub('("description": ")([^"]+)', function(head, name) return head .. L(name) end)
    for fr, en in pairs({["Injection de code à "] = "Code injection at ",
                         ["Les valeurs de la structure s'écrivent "] = "Structure values are written ",
                         ["%+décalage"] = "+offset", ["Saut jamais pris"] = "Jump never taken",
                         ["Saut redirigé"] = "Jump redirected"}) do
        text = text:gsub(fr, en)
    end
    return text
end
local T = io.popen("mktemp -d"):read("l")
local deadline = os.time() + 900
every(900000, function() print("captures 02 : délai dépassé"); quit(1) end) -- sécurité

-- ------------------------------------------------------------------ outils

local function sh(cmd) return os.execute(cmd) end
local function out(cmd)
    local p = io.popen(cmd)
    local s = p:read("a")
    p:close()
    return (s:gsub("%s+$", ""))
end
-- Attente sans bloquer DollyDbg : le pilotage tourne dans une coroutine reprise toutes les 100 ms (un appel Lua est
-- limité à 10 s, et la boucle d'événements doit continuer à tourner).
local function sleep(s) for _ = 1, math.max(1, math.floor(s * 10 + 0.5)) do coroutine.yield() end end
local function check()
    if os.time() > deadline then error("délai dépassé") end
end
local function xdo(args) sh("xdotool " .. args .. " >/dev/null 2>&1") end
local function key(...) for _, k in ipairs({...}) do xdo("key " .. k) end end
local function keys(k, n) for _ = 1, n do xdo("key " .. k) end end
-- Texte tapé au clavier, accents compris (clavier américain du serveur X virtuel).
local accents = {["é"] = "eacute", ["è"] = "egrave", ["à"] = "agrave", ["É"] = "shift+Eacute", ["ç"] = "ccedilla",
                 ["×"] = "multiply"}
local function type_(s)
    local buf = ""
    local function flush()
        if buf ~= "" then sh("xdotool type --delay 15 '" .. buf:gsub("'", "'\\''") .. "'") end
        buf = ""
    end
    for ch in s:gmatch("[%z\1-\127\194-\244][\128-\191]*") do
        if accents[ch] then flush(); key(accents[ch]) else buf = buf .. ch end
    end
    flush()
end
local function click(x, y, button) xdo(string.format("mousemove %d %d click %d", x, y, button or 1)); sleep(0.4) end
local function clickIn(w, x, y) xdo(string.format("mousemove --window %s %d %d click 1", w, x, y)); sleep(0.4) end
local function window(pattern) return out("xdotool search --onlyvisible --name '" .. pattern .. "' 2>/dev/null | tail -1") end
local function waitWindow(pattern, seconds)
    for _ = 1, (seconds or 15) * 4 do
        local w = window(pattern)
        if w ~= "" then return w end
        sleep(0.25)
    end
    error("fenêtre introuvable : " .. pattern)
end
local function shotWindow(w, name, crop)
    sleep(0.6)
    sh(string.format("import -window %s %s '%s/%s.png'", w, crop and ("-crop " .. crop) or "", SHOTS, name))
    print("capture " .. name)
end
local function clipboard()
    return out("python3 -c 'import tkinter; r = tkinter.Tk(); r.withdraw(); print(r.clipboard_get())' 2>/dev/null")
end
local function shotScreen(name, crop) shotWindow("root", name, crop) end

-- Échange avec l'instance pilotée : un bout de Lua à exécuter, sa valeur de retour en texte.
local function inner(code)
    os.remove(T .. "/res.txt")
    local f = io.open(T .. "/cmd.tmp", "w")
    f:write(code)
    f:close()
    os.rename(T .. "/cmd.tmp", T .. "/cmd.lua")
    for _ = 1, 100 do
        local r = io.open(T .. "/res.txt")
        if r then
            local ok, value = r:read("l"), r:read("a")
            r:close()
            if ok ~= "true" then error("instance pilotée : " .. tostring(value)) end
            return value
        end
        sleep(0.1)
    end
    error("instance pilotée muette")
end
local function waitFor(code, seconds)
    local stop = os.time() + seconds
    while os.time() < stop do
        check()
        if inner(code) == "true" then return end
        sleep(0.5)
    end
    error("attente trop longue : " .. code)
end

local main, game, pid
local function raiseMain() xdo("windowraise " .. main); xdo("windowfocus --sync " .. main); sleep(0.3) end
local function gameKey(k) xdo("windowfocus --sync " .. game); key(k); sleep(0.2) end

-- Script de l'instance pilotée : reprend le jeu au point d'entrée, garde l'adresse de la partie (r13 au début de la
-- boucle de Game::update, point d'arrêt dont la condition renvoie faux : aucun arrêt), répond aux commandes.
local innerScript = [[
local T = os.getenv("T02")
jeu = nil
local state = "start"
every(100, function()
  if state == "start" and dbg.stopped() and pcall(address, "Game::update+94D") then
    state = "run"
    dbg.breakpoint("Game::update+94D", false, function(r) jeu = r.r13; return false end)
    dbg.continue()
  elseif state == "run" and jeu then
    state = "done"
    dbg.removeBreakpoint("Game::update+94D")
  end
  local f = io.open(T .. "/cmd.lua")
  if not f then return end
  local code = f:read("a")
  f:close()
  os.remove(T .. "/cmd.lua")
  local fn, err = load(code)
  local ok, res = false, err
  if fn then ok, res = pcall(fn) end
  local o = io.open(T .. "/res.tmp", "w")
  o:write(tostring(ok) .. "\n" .. tostring(res))
  o:close()
  os.rename(T .. "/res.tmp", T .. "/res.txt")
end)
]]

local function startInner(extra)
    local f = io.open(T .. "/inner.lua", "w")
    f:write(innerScript)
    f:close()
    sh("mkdir -p " .. T .. "/home")
    -- Thème de plateforme imposé : police et ordre des boutons (coordonnées ci-dessous) indépendants du bureau.
    local env = string.format("env -u WAYLAND_DISPLAY HOME=%s/home XDG_CONFIG_HOME=%s/home/.config XDG_DATA_HOME=%s/home/.local/share "
                              .. "XDG_CACHE_HOME=%s/home/.cache QT_QPA_PLATFORM=xcb QT_QPA_PLATFORMTHEME=gtk3 T02=%s", T, T, T, T, T)
    -- Commande simple en arrière-plan, sorties redirigées : io.popen rend la main tout de suite.
    pid = out(string.format("cd %s; %s %s/dollydbg --lang %s --no-plugins --run %s %s --script %s/inner.lua "
                            .. "</dev/null >%s/inner.log 2>&1 & echo $!", T, env, BUILD, EN and "en" or "fr", CHENILLE, extra or "", T, T))
    main = waitWindow("^DollyDbg", 30)
    xdo("windowsize " .. main .. " 1600 1000")
    xdo("windowmove " .. main .. " 0 0")
    waitFor("return jeu ~= nil", 40)
    game = waitWindow("^Chenille", 20)
end
local function stopInner()
    pcall(inner, "dbg.kill(); return 1")
    sleep(1)
    sh("kill -9 " .. pid .. " 2>/dev/null")
    sleep(1)
end
local function lives() return tonumber(inner("return readInteger(jeu + 0x190)")) end
local function waitLives(n)
    gameKey("p") -- reprendre
    local stop = os.time() + 120
    while lives() > n do
        check()
        if os.time() > stop then error("le joueur ne meurt pas") end
        sleep(0.3)
    end
    gameKey("p") -- pause
end
local function code(page, where) inner(string.format('ui.page("%s"); ui.code(address("%s")); return 1', page, where)); sleep(0.5) end

-- ------------------------------------------------------------------ phase A : la démarche

local function phaseA()
    startInner()
    gameKey("Return") -- nouvelle partie : 3 vies
    gameKey("p")
    inner('ui.page("cheat"); return 1')
    raiseMain()
    -- Premier scan : 3, 4 octets.
    click(684, 181); type_("3"); click(535, 121); sleep(3)
    -- Une vie de moins, scan suivant : 2.
    waitLives(2)
    raiseMain()
    click(684, 181); key("ctrl+a"); type_("2"); click(684, 121); sleep(3)
    -- Encore une vie de moins, scan suivant : 1.
    waitLives(1)
    raiseMain()
    click(684, 181); key("ctrl+a"); type_("1"); click(684, 121); sleep(3)
    shotWindow(main, "02-scan", "925x465+0+77")
    -- La ligne des vies (vérifiée par Copier l'adresse : dernier article du menu) › Qu'est-ce qui écrit à cette adresse ?
    local target = inner('return string.format("%X", jeu + 0x190)')
    local row
    for i = 0, 5 do
        click(54, 139 + 21 * i, 3); key("Up"); key("Return"); sleep(0.3)
        if clipboard():upper():find(target, 1, true) then row = i; break end
    end
    if not row then error("adresse des vies absente des résultats") end
    click(54, 139 + 21 * row, 3); keys("Down", 2); key("Return")
    local watch = waitWindow(EN and "^What writes to" or "^Qu.est-ce qui écrit")
    waitLives(0)
    xdo("windowraise " .. watch)
    shotWindow(watch, "02-qui-ecrit")
    clickIn(watch, 45, 494) -- Arrêter
    xdo("windowfocus --sync " .. watch); key("Escape")
    -- Accès au même champ (+0x190), depuis l'écriture des vies.
    code("debug", "Game::update+3817")
    raiseMain()
    click(600, 184, 3); keys("Up", 10); key("Return"); sleep(1.5)
    shotWindow(main, "02-champ", "760x185+357+637")
    -- F2 sur sub eax, 1 : sub eax, 0, puis Créer un script.
    code("debug", "Game::update+3811")
    raiseMain()
    click(600, 184); key("F2")
    local dlg = waitWindow(EN and "^Edit instruction" or "^Modifier l.instruction")
    xdo("windowfocus --sync " .. dlg); key("ctrl+a"); type_("sub eax, 0"); sleep(0.8)
    shotWindow(dlg, "02-modifier")
    clickIn(dlg, 349, 173); sleep(1) -- Créer un script : nouvelle ligne de la table (page Triche)
    raiseMain()
    click(200, 647); xdo("click --repeat 2 1") -- double-clic sur la description : l'éditeur du script
    local ed = waitWindow(EN and "^Script editor" or "^Éditeur de script")
    clickIn(ed, 400, 23); key("ctrl+a"); type_(L("Vies infinies")); clickIn(ed, 715, 534)
    inner('setActive(1); return 1')
    code("debug", "Game::update+3808")
    shotWindow(main, "02-vies", "1180x300+0+80")
    -- Pointeur vers la partie : clic droit sur movzx eax, byte ptr [r13+0x201] › Script pour la table › Capturer r13.
    code("debug", "Game::update+94D")
    raiseMain()
    click(600, 184, 3); keys("Down", 4); key("Right"); keys("Down", 2); sleep(0.6)
    shotScreen("02-menu-script")
    key("Return")
    ed = waitWindow(EN and "^Script editor" or "^Éditeur de script")
    clickIn(ed, 400, 23); key("ctrl+a"); type_(L("Pointeur vers la partie")); sleep(0.4)
    shotWindow(ed, "02-pointeur")
    clickIn(ed, 715, 534)
    -- Les chemins vers la mort : références au bloc qui passe l'état à 3.
    code("analysis", "Game::update+7D55")
    raiseMain()
    click(1300, 213); key("x"); sleep(1.5)
    shotWindow(main, "02-refs", "760x128+357+637")
    stopInner()
end

-- ------------------------------------------------------------------ phase B : la table terminée

local tableFile = [==[
{
    "format": "dollydbg-table",
    "version": 2,
    "process": "chenille-neon",
    "entries": [
        {"kind": "script", "description": "Pointeur vers la partie",
         "script": "[ENABLE]\n// Injection de code à chenille-neon+13BFBD\naobscanmodule(cm_inject_13BFBD, chenille-neon, 41 0F B6 85 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? 48 63 04 81 48 01 C8 0F 28 9C 24 ?? ?? ?? ?? FF E0 4D 8D BD ?? ?? ?? ??)\nalloc(newmem, 1000, cm_inject_13BFBD)\nlabel(code)\nlabel(return)\nlabel(p_13BFBD)\nregistersymbol(p_13BFBD)\n// Les valeurs de la structure s'écrivent [p_13BFBD]+décalage\n\nnewmem:\n  mov [p_13BFBD], r13\n\ncode:\n  movzx eax, byte ptr [r13 + 0x201]\n  jmp return\np_13BFBD:\n  dq 0\n\ncm_inject_13BFBD:\n  jmp newmem\n  nop 3\nreturn:\nregistersymbol(cm_inject_13BFBD)\n\n[DISABLE]\ncm_inject_13BFBD:\n  db 41 0F B6 85 01 02 00 00\nunregistersymbol(cm_inject_13BFBD)\nunregistersymbol(p_13BFBD)\ndealloc(newmem)\n"},
        {"kind": "group", "description": "Valeurs de la partie"},
        {"kind": "value", "depth": 1, "description": "Score", "address": "[p_13BFBD]+18C", "type": "int32"},
        {"kind": "value", "depth": 1, "description": "Vies", "address": "[p_13BFBD]+190", "type": "int32"},
        {"kind": "value", "depth": 1, "description": "Prochaine vie bonus", "address": "[p_13BFBD]+194", "type": "int32"},
        {"kind": "value", "depth": 1, "description": "Record", "address": "[p_13BFBD]+198", "type": "int32"},
        {"kind": "value", "depth": 1, "description": "Niveau", "address": "[p_13BFBD]+188", "type": "int32"},
        {"kind": "value", "depth": 1, "description": "État de la partie", "address": "[p_13BFBD]+201", "type": "byte"},
        {"kind": "value", "depth": 1, "description": "Minuteur d'invincibilité", "address": "[p_13BFBD]+1CC", "type": "float"},
        {"kind": "value", "depth": 1, "description": "Chenille assommée", "address": "[p_13BFBD]+B4", "type": "float"},
        {"kind": "value", "depth": 1, "description": "Combo de spores", "address": "[p_13BFBD]+1D4", "type": "int32"},
        {"kind": "group", "description": "Triches"},
        {"kind": "script", "depth": 1, "description": "Vies infinies",
         "script": "[ENABLE]\n// sub eax, 1  ->  sub eax, 0\naobscanmodule(cm_222e81, chenille-neon, 83 E8 01 0F 42 C1)\nregistersymbol(cm_222e81)\ncm_222e81:\n  db 83 E8 00\n\n[DISABLE]\ncm_222e81:\n  db 83 E8 01\nunregistersymbol(cm_222e81)\n"},
        {"kind": "script", "depth": 1, "description": "Invulnérable : la tête",
         "script": "// Saut jamais pris\n[ENABLE]\naobscanmodule(cm_patch_142EB4, chenille-neon, 0F 86 ?? ?? ?? ?? 4C 8B 74 24 08)\nregistersymbol(cm_patch_142EB4)\ncm_patch_142EB4:\n  db 90 90 90 90 90 90\n[DISABLE]\ncm_patch_142EB4:\n  db 0F 86 0B 05 00 00\nunregistersymbol(cm_patch_142EB4)\n"},
        {"kind": "script", "depth": 1, "description": "Invulnérable : les spores",
         "script": "// Saut redirigé → Game::update+7A50\n[ENABLE]\naobscanmodule(cm_patch_1431E3, chenille-neon, 0F 85 ?? ?? ?? ?? 48 8B 54 24 08)\nregistersymbol(cm_patch_1431E3)\ncm_patch_1431E3:\n  db 0F 85 D7 FE FF FF\n[DISABLE]\ncm_patch_1431E3:\n  db 0F 85 DC 01 00 00\nunregistersymbol(cm_patch_1431E3)\n"},
        {"kind": "script", "depth": 1, "description": "Score ×10",
         "script": "[ENABLE]\n// Injection de code à chenille-neon+145491\naobscanmodule(cm_inject_145491, chenille-neon, 49 89 FE 03 B7 ?? ?? ?? ??)\nalloc(newmem, 1000, cm_inject_145491)\nlabel(code)\nlabel(return)\n\nnewmem:\n  lea esi, [rsi+rsi*4]   // points × 5\n  add esi, esi           // × 2\n\ncode:\n  mov r14, rdi\n  add esi, dword ptr [rdi + 0x18c]\n  jmp return\n\ncm_inject_145491:\n  jmp newmem\n  nop 4\nreturn:\nregistersymbol(cm_inject_145491)\n\n[DISABLE]\ncm_inject_145491:\n  db 49 89 FE 03 B7 8C 01 00 00\nunregistersymbol(cm_inject_145491)\ndealloc(newmem)\n"}
    ]
}
]==]

local function phaseB()
    local f = io.open(T .. "/chenille-neon.cmt", "w")
    f:write(translateTable(tableFile))
    f:close()
    startInner("--table " .. T .. "/chenille-neon.cmt")
    for _, name in ipairs({"Pointeur vers la partie", "Vies infinies", "Invulnérable : la tête",
                           "Invulnérable : les spores", "Score ×10"}) do
        inner(string.format('setActive("%s"); return 1', L(name)))
    end
    gameKey("Return")
    sleep(3)
    -- Quelques déplacements : le chat croque des anneaux, la tête de la chenille le touche sans le tuer.
    -- (recommencés tant qu'aucun point n'est marqué : la partie n'est jamais deux fois la même).
    local stop = os.time() + 180
    repeat
        check()
        if os.time() > stop then error("aucun point marqué") end
        for _, k in ipairs({"Right", "Up", "Right", "Up", "Left", "Up", "Right", "Down", "Left", "Up"}) do
            gameKey(k)
            sleep(1.2)
        end
    until inner("return readInteger(jeu + 0x18C) > 0") == "true"
    gameKey("p")
    inner('ui.page("cheat"); return 1')
    raiseMain()
    -- Table agrandie : le séparateur sous la recherche de valeurs, tiré vers le haut.
    xdo("mousemove 460 541 mousedown 1"); sleep(0.2); xdo("mousemove 460 400"); sleep(0.2)
    xdo("mousemove 460 250"); sleep(0.2); xdo("mouseup 1"); sleep(0.5)
    click(470, 900) -- clic dans un coin vide : aucune ligne sélectionnée
    shotWindow(main, "02-table", "925x460+0+280")
    code("debug", "Game::update+7835")
    shotWindow(main, "02-invuln", "1180x300+0+80")
    stopInner()
end

local driver = coroutine.create(function()
    phaseA()
    phaseB()
end)
every(100, function()
    if coroutine.status(driver) == "dead" then return end
    local ok, err = coroutine.resume(driver)
    if ok and coroutine.status(driver) ~= "dead" then return end
    if not ok then
        print("captures 02 : " .. tostring(err))
        if pid then sh("kill -9 " .. pid .. " 2>/dev/null") end
    end
    sh("rm -rf " .. T)
    quit(ok and 0 or 1)
end)
