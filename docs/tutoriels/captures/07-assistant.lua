-- Captures du tutoriel 07 « L'assistant d'analyse » : une vraie séance avec un modèle local, sur le crackme.
-- scripts/tutorial-captures.sh docs/tutoriels/captures/07-assistant.lua
--
-- Les captures montrent les dialogues de confirmation tels que l'utilisateur les voit : ce script lance donc un second
-- DollyDbg, AVEC fenêtre, sur l'écran virtuel (Xvfb) de tutorial-captures.sh, et le pilote au clavier et à la souris
-- avec xdotool : question tapée, dialogues capturés puis acceptés (Entrée). (Sans ces dialogues, ai.ask(q, f,
-- {panel = true, onAction = …}) pose la question dans le panneau directement depuis Lua.)
-- Ce second DollyDbg a ses propres réglages (dossier temporaire), avec le serveur et le modèle donnés par :
--   TUTO_AI_URL    adresse du serveur de modèles, obligatoire (serveur local : Ollama ou llama.cpp)
--   TUTO_AI_MODEL  modèle
-- Exemple (llama.cpp sur un socket local) :
--   TUTO_AI_URL=unix:/chemin/du/socket (ou http://localhost:11434) TUTO_AI_MODEL=<modèle> \
--     scripts/tutorial-captures.sh docs/tutoriels/captures/07-assistant.lua
-- Une séance dure quelques minutes : délai de sécurité de 30 minutes.
-- TUTO_LANG=en : interface et questions en anglais (docs/tutorials) ; le second DollyDbg lit la même variable.
local LANG = os.getenv("TUTO_LANG") == "en" and "en" or "fr"
local SHOTS, BUILD = os.getenv("SHOTS"), os.getenv("BUILD")
local URL, MODEL = os.getenv("TUTO_AI_URL"), os.getenv("TUTO_AI_MODEL") or ""
if not URL or URL == "" then
  print("07-assistant.lua : définissez TUTO_AI_URL (serveur de modèles local) et TUTO_AI_MODEL")
  quit(1)
  return
end
local T = os.tmpname()
os.remove(T)
os.execute("mkdir -p " .. T .. "/cfg/DollyDbg " .. T .. "/data")

-- Les polices de l'utilisateur (Inter) restent visibles malgré le XDG_DATA_HOME temporaire : les clics en dépendent.
os.execute('fonts="${XDG_DATA_HOME:-$HOME/.local/share}/fonts"; [ ! -d "$fonts" ] || ln -s "$fonts" ' .. T .. "/data/fonts")

local function write(path, text) local f = assert(io.open(path, "w")); f:write(text); f:close() end
write(T .. "/cfg/DollyDbg/DollyDbg.conf", ([[
[assistant]
url=%s
servers=%s
model=%s
context=65536
observationLog=true
]]):format(URL, URL, MODEL))
write(T .. "/stdin.txt", "ABCDEFGHIJ\n")   -- mauvais mot de passe, au cas où le programme tournerait

-- Script du DollyDbg avec fenêtre.
write(T .. "/inner.lua", [==[
local S, T = os.getenv("SHOTS"), os.getenv("SEANCE")
local EN = os.getenv("TUTO_LANG") == "en"
-- Titre du dialogue « Serveur… » et questions posées (sans apostrophe : elles passent entre '…' dans le shell).
local SERVER_TITLE = EN and "Model server" or "Serveur de modèles"
local QUESTION = EN and "Find the password of this program." or "Trouve le mot de passe de ce programme."
local PATCH = EN and "Patch it so that any password is accepted." or "Patch-le pour que tout mot de passe soit accepté."
-- Positions qui dépendent de la longueur des textes.
local TAB = 940                          -- onglet Assistant, dans la fenêtre principale
local SERVER = EN and 934 or 896         -- bouton Serveur…
local REPORT = EN and 319 or 344         -- case Relevé automatique
local COPY = EN and 1078 or 1067         -- bouton Copier
local FIRST = EN and 190 or 207          -- première ligne « réflexion du modèle » (accueil sur 2 ou 3 lignes)
local LOG = T .. "/data/DollyDbg/assistant-session.log"     -- Journal d'observation (case cochée dans les réglages)
local OUT = T .. "/inner.out"
local function note(...)
  local t = {}
  for i = 1, select("#", ...) do t[#t + 1] = tostring(select(i, ...)) end
  local f = io.open(OUT, "a"); f:write(table.concat(t, "\t"), "\n"); f:close()
end
-- Panneau Assistant détaché (flottant), placé et dimensionné ici.
local X0, Y0, W, H = 225, 10, 1150, 980
local FLOAT
local function at(dx, dy) return ("xdotool mousemove %d %d click 1"):format(X0 + dx, Y0 + dy) end
-- Commandes en arrière-plan : DollyDbg doit traiter les événements pendant que xdotool les envoie.
local function bg(cmd) note("bg", cmd); os.execute("(" .. cmd .. ") >/dev/null 2>&1 &") end
local function grab(name) return "import -window root -crop " .. ("%dx%d+%d+%d"):format(W, H, X0, Y0) .. " +repage " .. S .. "/" .. name .. ".png" end
local function sh(cmd) local h = io.popen(cmd .. " 2>/dev/null"); local o = h:read("a"); h:close(); return o end
local function logText() local f = io.open(LOG); if not f then return "" end; local t = f:read("a"); f:close(); return t end
local function count(s, pat) local n = 0; for _ in s:gmatch(pat) do n = n + 1 end; return n end
-- Question : clic dans le champ, texte, Entrée ; puis la réponse est descendue en bas de la conversation.
local function ask(q)
  bg(at(475, 830) .. "; sleep 0.5; xdotool type --delay 15 '" .. q .. "'; sleep 0.5; xdotool key Return")
  note("question", q)
end
-- Molette : en bas, ou en haut, de la conversation.
local function toEnd() return at(475, 300) .. "; xdotool click --repeat 80 --delay 10 5; sleep 0.5" end
local function toTop() return at(475, 300) .. "; xdotool click --repeat 80 --delay 10 4; sleep 0.5" end

every(1800000, function() note("délai dépassé"); quit(1) end)
ui.resize(1600, 1000)
ui.page("debug")

local state, wait, mark, seen, t0 = "analyse", 0, 0, {}, os.time()
local function since() return logText():sub(mark + 1) end
local function pause(n, nextState) state, wait = "pause", n; seen.after = nextState end
local steps = {}
function steps.pause() wait = wait - 1; if wait <= 0 then state = seen.after end end
function steps.analyse()
  if not ai.tool("list_functions", {filter = "checkPassword"}):match("^%x") then return end
  ui.show("assistant")
  bg("xdotool mousemove " .. TAB .. " 634 click --repeat 2 --delay 80 1")  -- double-clic sur l'onglet : le panneau flotte
  state = "detache"
end
function steps.detache()
  FLOAT = sh("xdotool search --name '^ASSISTANT$'"):match("%d+")
  if not FLOAT then return end
  bg(("xdotool windowsize %s %d %d windowmove %s %d %d; sleep 0.5; %s"):format(FLOAT, W, H, FLOAT, X0, Y0, at(475, 400)))
  pause(2, "serveur")
end
function steps.serveur()
  -- Bouton Serveur… : dialogue modal, capturé puis la liste des adresses ouverte, capturée, et fermé (Échap).
  bg(at(SERVER, 46) .. "; sleep 1.5; D=$(xdotool search --name '^" .. SERVER_TITLE .. "$' | head -1); import -window $D " .. S ..
     "/07-serveur.png; eval $(xdotool getwindowgeometry --shell $D); xdotool mousemove $((X+WIDTH-22)) $((Y+24)) click 1; sleep 1; " ..
     "import -window root -crop $((WIDTH+40))x$((HEIGHT+20))+$((X-20))+$((Y-10)) +repage " .. S .. "/07-serveur-liste.png; " ..
     "xdotool key Escape; sleep 0.5; xdotool key Escape")
  pause(6, "q1go")
end
function steps.q1go()
  mark = #logText()
  ask(QUESTION)
  state, t0 = "q1", os.time()
end
-- Suit la séance dans le Journal d'observation : capture en cours de route, confirmations capturées puis acceptées.
local function follow(tag, nextState)
  local s = since()
  local tools = count(s, "\n=== %d+:%d+:%d+ outil ")
  if tag == "q1" and tools >= 4 and not seen.mid then seen.mid = true; bg(toEnd() .. "; " .. grab("07-" .. tag .. "-en-cours")) end
  local asks = count(s, "\n=== %d+:%d+:%d+ demande d'accord")
  if asks > (seen.asks or 0) then
    seen.asks = asks
    local name = S .. "/07-accord" .. (asks > 1 and asks or "") .. ".png"
    bg("sleep 1.5; for D in $(xdotool search --name '^Assistant$'); do [ $D != " .. FLOAT .. " ] && import -window $D " .. name ..
       "; done; xdotool key Return")
  end
  if s:match("\n=== %d+:%d+:%d+ fin") or s:match("\n=== %d+:%d+:%d+ échec") then
    note("fin", tag, os.time() - t0, "s", tools, "outils")
    seen = {}
    pause(2, nextState)
  end
end
function steps.q1() follow("q1", "r1") end
function steps.r1()
  bg(toEnd() .. "; " .. grab("07-reponse"))
  pause(3, "r1b")
end
function steps.r1b()
  -- La deuxième puce « réflexion du modèle », dépliée d'un clic. En haut de la conversation, une ligne fait 16 pixels :
  -- la première puce est à FIRST, la deuxième après les outils appelés entre les deux.
  local tools, thoughts = 0, 0
  for line in since():gmatch("\n=== %d+:%d+:%d+ ([^\n]+)") do
    if line:match("^réflexion") then thoughts = thoughts + 1; if thoughts == 2 then break end
    elseif line:match("^outil") and thoughts == 1 then tools = tools + 1 end
  end
  bg(toTop() .. "; xdotool mousemove " .. (X0 + 80) .. " " .. (Y0 + FIRST + 16 * (tools + 1)) .. " click 1; sleep 1; " .. grab("07-reflexion"))
  pause(4, "q2go")
end
function steps.q2go()
  mark = #logText()
  ask(PATCH)
  state, t0 = "q2", os.time()
end
function steps.q2() follow("q2", "r2") end
function steps.r2()
  bg(toEnd() .. "; " .. grab("07-reponse-patch"))
  pause(3, "r2b")
end
function steps.r2b()
  ui.show("patches")
  ui.screenshot(S .. "/07-patchs.png", "patches")
  -- Vérification : le crackme lit ABCDEFGHIJ ; au retour du contrôle, al vaut-il 1 ?
  -- L'instruction qui suit « call checkPassword » (5 octets) dans main.
  local after = address("0x" .. ai.tool("xrefs", {address = "checkPassword"}):match("(%x+)%s+call")) + 5
  dbg.breakpoint(after)
  note("arrêt sur", describe(after), (disassemble(after)))
  dbg.onStop(function(ev)
    if ev.reason ~= "breakpoint" then return end
    dbg.onStop(nil)
    local r = dbg.registers()
    note("retour du contrôle", describe(r.rip), "rax", hex(r.rax))
    state = "verif"
  end)
  dbg.continue()
  state = "attente"
end
function steps.verif()
  ui.code(dbg.registers().rip)
  ui.screenshot(S .. "/07-verification.png", "registers")
  -- Bouton Copier, puis Relevé automatique coché et un pas à pas.
  -- Le panneau flottant repasse devant la fenêtre principale (ui.show l'a recouvert).
  bg("xdotool windowraise " .. FLOAT .. "; sleep 0.5; " .. at(COPY, 46) .. "; sleep 0.5; " .. at(REPORT, 80))
  pause(2, "releve")
end
function steps.releve()
  dbg.step()
  pause(2, "fin")
end
function steps.fin()
  bg("xdotool windowraise " .. FLOAT .. "; sleep 0.5; " .. toTop() .. "; " .. grab("07-releve"))
  pause(3, "quitter")
end
function steps.quitter()
  note("journal", #logText(), "octets")
  dbg.kill()
  quit(0)
end
every(1000, function()
  local f = steps[state]
  if not f then return end
  local ok, err = pcall(f)
  if not ok then note("erreur", state, err) end
end)
launch(os.getenv("BUILD") .. "/crackme", {stdin = T .. "/stdin.txt"})
]==])

-- Le DollyDbg avec fenêtre, sur le même écran virtuel (xcb : celui-ci, sans fenêtre, a imposé « offscreen ») ;
-- « done » contient son code de sortie.
os.execute(("(QT_QPA_PLATFORM=xcb XDG_CONFIG_HOME=%s/cfg XDG_DATA_HOME=%s/data SEANCE=%s SHOTS=%s BUILD=%s %s/dollydbg --no-plugins --lang " .. LANG .. " " ..
            "--script %s/inner.lua >%s/fenetre.out 2>&1; echo $? >%s/done) &"):format(T, T, T, SHOTS, BUILD, BUILD, T, T, T))
print("séance : " .. T)
every(3000, function()
  local f = io.open(T .. "/done")
  if not f then return end
  local code = tonumber(f:read("l")) or 1
  f:close()
  local o = io.open(T .. "/inner.out")
  if o then print(o:read("a")); o:close() end
  -- Le Journal d'observation de la séance : à relire pour vérifier ce que le modèle a répondu cette fois.
  local j = io.open(T .. "/data/DollyDbg/assistant-session.log")
  if j then print(j:read("a")); j:close() end
  os.execute("rm -rf " .. T)
  quit(code)
end)
every(1900000, function() print("délai dépassé"); quit(1) end)
