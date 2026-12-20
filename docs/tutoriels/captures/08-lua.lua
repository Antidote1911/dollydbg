-- Captures du tutoriel 08 : automatiser avec Lua (Chenille Néon).
--   scripts/tutorial-captures.sh docs/tutoriels/captures/08-lua.lua
--
-- On tape du Lua dans la console d'une seconde instance de DollyDbg, avec fenêtre, lancée dans le même serveur X
-- virtuel (réglages, sessions et record du jeu dans un dossier temporaire) et pilotée au clavier par xdotool ; les
-- captures sont prises avec import (ImageMagick). Même mécanique que 02-table-de-triche.lua.
--   Phase A : la console (help, Tab), lecture et écriture, every(), point d'arrêt qui compte, logpoint, onStop, ai.tool.
--   Phase B : le script de démarrage de la page, passé par --script avec la table du tutoriel 02.
-- Coordonnées : disposition par défaut, fenêtre de 1600 × 1000, page Triche.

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
every(900000, function() print("captures 08 : délai dépassé"); quit(1) end) -- sécurité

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
  if state == "start" and os.getenv("NOCONT") then
    state = "done" -- un script de démarrage s'occupe du jeu
  elseif state == "start" and dbg.stopped() and pcall(address, "Game::update+94D") then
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

local function startInner(extra, envExtra, waitCode)
    local f = io.open(T .. "/inner.lua", "w")
    f:write(innerScript)
    f:close()
    sh("mkdir -p " .. T .. "/home")
    -- Thème de plateforme imposé : police et ordre des boutons (coordonnées ci-dessous) indépendants du bureau.
    local env = string.format("env -u WAYLAND_DISPLAY HOME=%s/home XDG_CONFIG_HOME=%s/home/.config XDG_DATA_HOME=%s/home/.local/share "
                              .. "XDG_CACHE_HOME=%s/home/.cache QT_QPA_PLATFORM=xcb QT_QPA_PLATFORMTHEME=gtk3 T02=%s %s", T, T, T, T, T, envExtra or "")
    -- Commande simple en arrière-plan, sorties redirigées : io.popen rend la main tout de suite.
    local runOpt = "--run " .. CHENILLE
    pid = out(string.format("cd %s; %s %s/dollydbg --lang %s --no-plugins %s %s --script %s/inner.lua "
                            .. "</dev/null >%s/inner.log 2>&1 & echo $!", T, env, BUILD, EN and "en" or "fr", runOpt, extra or "", T, T))
    main = waitWindow("^DollyDbg", 30)
    xdo("windowsize " .. main .. " 1600 1000")
    xdo("windowmove " .. main .. " 0 0")
    waitFor(waitCode or "return jeu ~= nil", 40)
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

-- La table du tutoriel 02 (pointeur, valeurs, scripts).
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


-- Le script de démarrage montré dans le tutoriel (étape 7), tel quel, dans la langue de la page.
local startupScript = EN and [==[
-- chenille.lua: get Chenille Néon ready at launch
--   dollydbg --run ./chenille-neon --table chenille-neon.cmt --script chenille.lua
deaths = 0
local ready = false
every(200, function()
  if ready or not dbg.stopped() then return end
  if not pcall(address, "Game::update+3808") then return end -- analysis not finished yet
  ready = true
  setActive("Pointer to the game")
  dbg.breakpoint("Game::update+3808", false, function(regs)
    deaths = deaths + 1
    log("Death no. " .. deaths)
    return false
  end)
  dbg.logpoint("Game::add_score", "+{esi:d} points")
  log("Chenille Néon ready: pointer active, deaths counted")
  dbg.continue()
end)
]==] or [==[
-- chenille.lua : préparer Chenille Néon au lancement
--   dollydbg --run ./chenille-neon --table chenille-neon.cmt --script chenille.lua
morts = 0
local pret = false
every(200, function()
  if pret or not dbg.stopped() then return end
  if not pcall(address, "Game::update+3808") then return end -- analyse pas encore finie
  pret = true
  setActive("Pointeur vers la partie")
  dbg.breakpoint("Game::update+3808", false, function(regs)
    morts = morts + 1
    log("Mort n° " .. morts)
    return false
  end)
  dbg.logpoint("Game::add_score", "+{esi:d} points")
  log("Chenille Néon prêt : pointeur actif, morts comptées")
  dbg.continue()
end)
]==]

-- Page Triche, panneau de droite agrandi (séparateur tiré vers le haut) : console, journal.
local function bigDock()
    inner('ui.page("cheat"); return 1')
    raiseMain()
    xdo("mousemove 1260 502 mousedown 1"); sleep(0.2); xdo("mousemove 1260 300"); sleep(0.2)
    xdo("mousemove 1260 150"); sleep(0.2); xdo("mouseup 1"); sleep(0.5)
end
local function console() inner('ui.show("console"); return 1'); raiseMain(); click(1260, 350) end
local function journal() inner('ui.show("log"); return 1'); raiseMain() end
local function journalEnd()
    journal(); click(1260, 500)
    xdo("click --repeat 60 --delay 15 5"); sleep(0.6) -- molette : Ctrl+Fin est sans effet dans le Journal
end
local function clearConsole() click(EN and 1520 or 1478, 598); click(1260, 350) end -- Effacer / Clear
-- Une ligne de code : tapée puis Entrée. Plusieurs lignes : Maj+Entrée entre elles, Ctrl+Entrée pour exécuter.
local function run(lines)
    key("ctrl+a") -- le script précédent reste dans l'éditeur après exécution
    for i, line in ipairs(lines) do
        type_(line)
        if i < #lines then key("shift+Return") end
    end
    key(#lines > 1 and "ctrl+Return" or "Return")
    sleep(0.6)
end
local function play(seconds)
    local moves = {"Right", "Up", "Right", "Up", "Left", "Up", "Right", "Down", "Left", "Up", "Left", "Down"}
    for i = 1, math.floor(seconds / 1.2) do
        gameKey(moves[(i - 1) % #moves + 1])
        sleep(1.2)
    end
end
local DOCK = "680x790+920+195" -- panneau de droite agrandi de la page Triche (console, journal)

-- Le code tapé, dans la langue de la page : textes d'abord, puis noms de variables.
local CODE = {
    {"Pointeur vers la partie", "Pointer to the game"}, {'getValue%("Vies"%)', 'getValue("Lives")'}, {'"Score : "', '"Score: "'},
    {'"Mort " .. morts .. " : il restait "', '"Death " .. deaths .. ": there were "'}, {'" vies"', '" lives left"'},
    {"score avant : ", "score before: "}, {'" en "', '" at "'}, {'", morts : "', '", deaths: "'},
    {"%f[%w]vies%f[%W]", "lives"}, {"%f[%w]dernier%f[%W]", "last"}, {"%f[%w]suivi%f[%W]", "tracker"},
    {"%f[%w]gel%f[%W]", "freeze"}, {"%f[%w]morts%f[%W]", "deaths"},
}
local function P(code)
    if not EN then return code end
    for _, c in ipairs(CODE) do code = code:gsub(c[1], c[2]) end
    return code
end

local function phaseA()
    startInner("--table " .. T .. "/chenille-neon.cmt")
    gameKey("Return")
    bigDock()
    console()
    -- help() et la complétion.
    run({"help()"})
    key("ctrl+a"); type_("dbg.r"); key("Tab"); sleep(0.6)
    shotScreen("08-console", DOCK)
    key("Escape"); key("ctrl+a"); key("BackSpace")
    -- Lire et écrire : le pointeur de la table du tutoriel 02.
    clearConsole()
    run({P'setActive("Pointeur vers la partie")'})
    run({P'vies = address("[p_13BFBD]+190")'})
    run({P'print(hex(vies), readInteger(vies))'})
    run({P'writeInteger(vies, 9)'})
    run({P'print(getValue("Vies"))'})
    sleep(1)
    shotScreen("08-memoire", DOCK)
    -- every() : le score au journal, les vies gelées.
    clearConsole()
    run({'score = address("[p_13BFBD]+18C")', P'dernier = -1', P'suivi = every(500, function()',
         '  local s = readInteger(score)', P'  if s ~= dernier then log("Score : " .. s); dernier = s end', 'end)'})
    run({P'gel = every(100, function()', P'  if readInteger(vies) < 3 then writeInteger(vies, 3) end', 'end)'})
    -- Compter les morts sans s'arrêter, journaliser les points.
    run({P'morts = 0', 'dbg.breakpoint("Game::update+3808", false, function(regs)', P'  morts = morts + 1',
         P'  log("Mort " .. morts .. " : il restait " .. readInteger(regs.r13 + 0x190) .. " vies")', '  return false', 'end)'})
    run({P'dbg.logpoint("Game::add_score", "+{esi:d} points, score avant : {[rdi+0x18c]:4d}")'})
    run({'dbg.onStop(function(ev)', P'  print(ev.reason .. " en " .. describe(ev.address) .. ", morts : " .. morts)', 'end)'})
    -- Le chat ne bouge pas : la chenille l'attrape (deux morts, les vies restent gelées).
    waitFor(P"return morts >= 2", 90)
    -- Puis, invulnérable (scripts de la table), il se déplace et marque des points.
    inner(string.format('setActive("%s"); setActive("%s"); return 1', L("Invulnérable : la tête"), L("Invulnérable : les spores")))
    -- Les gains varient d'une partie à l'autre : vérifier que la légende (+150, puis +500) correspond à l'image.
    local stop = os.time() + 120
    repeat
        check()
        play(6)
    until inner("return readInteger(score) >= 500") == "true" or os.time() > stop
    -- Pause (F12) puis reprise (F9) : dbg.onStop répond dans la console.
    raiseMain(); key("F12"); sleep(1.5); key("F9"); sleep(1)
    gameKey("p")
    console()
    sleep(0.5)
    shotScreen("08-onstop", DOCK)
    journalEnd()
    shotScreen("08-journal", DOCK)
    inner('ui.page("debug"); ui.show("breakpoints"); return 1'); sleep(0.6)
    raiseMain(); sleep(0.6)
    shotScreen("08-points-arret", "585x280+590+648")
    -- ai.tool : les outils de l'assistant, sans modèle.
    inner('ui.page("cheat"); return 1')
    console(); clearConsole()
    run({'print(ai.tool("list_functions", {filter = "Game::"}))'})
    sleep(1)
    shotScreen("08-ai", DOCK)
    stopInner()
end

local function phaseB()
    local f = io.open(T .. "/chenille.lua", "w")
    f:write(startupScript)
    f:close()
    startInner("--table " .. T .. "/chenille-neon.cmt --script " .. T .. "/chenille.lua", "NOCONT=1",
               P'return morts ~= nil and not dbg.stopped()')
    gameKey("Return")
    local stop = os.time() + 150
    repeat
        check()
        play(6)
    until inner(P"return morts >= 1 and #tableEntries() > 0") == "true" or os.time() > stop
    gameKey("p")
    bigDock()
    journalEnd()
    shotScreen("08-demarrage", DOCK)
    stopInner()
end

local driver = coroutine.create(function()
    -- Le jeu copié dans le dossier temporaire : le Journal n'affiche aucun chemin personnel.
    sh(string.format("cp '%s' %s/chenille-neon", CHENILLE, T))
    CHENILLE = T .. "/chenille-neon"
    local f = io.open(T .. "/chenille-neon.cmt", "w")
    f:write(translateTable(tableFile))
    f:close()
    phaseA()
    phaseB()
end)
every(100, function()
    if coroutine.status(driver) == "dead" then return end
    local ok, err = coroutine.resume(driver)
    if ok and coroutine.status(driver) ~= "dead" then return end
    if not ok then
        print("captures 08 : " .. tostring(err))
        if pid then sh("kill -9 " .. pid .. " 2>/dev/null") end
    end
    sh("rm -rf " .. T)
    quit(ok and 0 or 1)
end)
