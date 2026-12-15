-- Captures du tutoriel 04 « Analyse statique d'un binaire Rust » (Chenille Néon).
--   scripts/tutorial-captures.sh docs/tutoriels/captures/04-analyse-statique.lua
-- Le jeu reste arrêté à son point d'entrée : rien de son code ne s'exécute. Le script vérifie ce que le texte
-- annonce (noms Rust décodés, switch de Game::update, chaîne « PARTIE TERMINÉE », accès au champ +0x190,
-- étiquette et commentaire visibles partout) puis capture des panneaux un par un. Le Journal, la Pile et
-- l'Assistant, qui peuvent montrer des chemins ou des réglages personnels, ne sont jamais capturés.
-- Commentaire et étiquette sont posés par les outils de l'assistant (set_comment, set_label) : ce sont les mêmes
-- fonctions que les touches ; et N du CPU, qu'un script ne peut pas presser.

local SHOTS = os.getenv("SHOTS")
local EN = os.getenv("TUTO_LANG") == "en"
local TMP = SHOTS .. "/morceaux"
os.execute("mkdir -p '" .. TMP .. "'")
-- Étiquette et commentaires posés pendant le tutoriel, dans la langue des captures.
local LABEL = EN and "dead_cat" or "chat_mort"
local ONE_LESS = EN and "one life fewer" or "une vie de moins"
local BONUS = EN and "bonus life" or "vie bonus"
every(120000, function() print("ERREUR : délai dépassé"); pcall(dbg.kill); quit(1) end)

-- Déroulement linéaire dans une coroutine, réveillée par les minuteries et les arrêts du débogueur.
local co, waiting, pending
local function resume(...)
  local ok, err = coroutine.resume(co, ...)
  if not ok then print("ERREUR : " .. tostring(err)); pcall(dbg.kill); quit(1) end
end
local function sleep(ms)
  local id
  id = every(ms, function() stopTimer(id); resume() end)
  return coroutine.yield()
end
dbg.onStop(function(ev)
  if not waiting then return end
  if coroutine.status(co) == "running" then pending = ev; return end
  waiting = false
  resume(ev)
end)
local function run(cmd, ...)
  waiting, pending = true, nil
  cmd(...)
  if pending then waiting = false; local ev = pending; pending = nil; return ev end
  return coroutine.yield()
end
local function check(cond, msg) if not cond then error("vérification : " .. msg, 2) end end
local function sh(cmd) check(os.execute(cmd), cmd) end
local function hexa(a) return ("0x%X"):format(a) end

local function shot(name, panel)
  ui.show(panel)
  sleep(700)
  local path = TMP .. "/" .. name .. ".png"
  local ok, why = ui.screenshot(path, panel)
  check(ok, "capture " .. name .. " : " .. tostring(why))
  sh(("magick '%s' -background '#212124' -flatten '%s'"):format(path, path)) -- fond transparent des barres : couleur des panneaux
  return path
end
-- Recadre (largeur, hauteur, x, y) et range l'image sous son nom définitif.
local function final(name, src, w, h, x, y)
  local dst = SHOTS .. "/" .. name .. ".png"
  if w then sh(("magick '%s' -crop %dx%d+%d+%d +repage '%s'"):format(src, w, h, x or 0, y or 0, dst))
  else sh(("cp '%s' '%s'"):format(src, dst)) end
end

-- Fonctions de l'analyse, par nom exact.
local byName = {}
local function fn(name)
  local a = byName[name]
  check(a, "fonction " .. name)
  return a
end
-- Instructions d'une fonction, désassemblées à la suite : {address, size, text}.
local function instructions(start, size)
  local list, a = {}, start
  while a < start + size do
    local text, n = disassemble(a)
    if not n or n == 0 then break end
    list[#list + 1] = {address = a, size = n, text = text}
    a = a + n
  end
  return list
end

co = coroutine.create(function()
  ui.resize(1600, 1000)

  ------------------------------------------------------------------ 1. Lancer, rester au point d'entrée
  local ev = run(launch, os.getenv("CHENILLE"))
  check(describe(ev.address):match("^_start"), "arrêt au point d'entrée")
  local ok, all = pcall(functions)
  while not ok do sleep(200); ok, all = pcall(functions) end
  local sizes = {}
  for _, f in ipairs(all) do byName[f.name] = f.address; sizes[f.address] = f.size end
  print(("%d fonctions"):format(#all))
  local update, addScore, saveRecord = fn("Game::update"), fn("Game::add_score"), fn("Game::save_record")
  check(byName["Gfx::draw"] and byName["game::record_path"], "noms Rust décodés (Gfx::draw, game::record_path)")
  local nGame = 0
  for _, f in ipairs(all) do if f.name:match("^Game::") then nGame = nGame + 1 end end
  print(("%d fonctions Game::…, Game::update : %d octets"):format(nGame, sizes[update]))

  ------------------------------------------------------------------ 2. Repères dans Game::update
  local code = instructions(update, sizes[update])
  local livesRead, livesSub, dying, index = nil, nil, nil, {}
  for i, ins in ipairs(code) do
    index[ins.address] = i
    if not livesRead and ins.text == "mov eax, dword ptr [r13 + 0x190]" then
      livesRead = ins.address
      for k = i - 1, math.max(1, i - 8), -1 do
        if code[k].text:match("^movss xmm0, dword ptr %[r13 %+ 0x184%]") then dying = code[k].address; break end
      end
      for k = i + 1, i + 3 do if code[k].text == "sub eax, 1" then livesSub = code[k].address end end
    end
  end
  check(livesRead and livesSub and dying, "perte d'une vie (mov eax, [r13+0x190] ; sub eax, 1)")
  -- Le cas « mort » est une destination de switch : le jmp rax le plus proche avant lui, précédé de la lecture
  -- de l'état (movzx eax, byte ptr [r13 + 0x201]).
  local cases = xrefs(dying)
  check(#cases >= 1 and cases[1].kind == (EN and "switch case" or "cas de switch"), "le cas « mort » est un cas de switch")
  local switchJmp = 0
  for _, r in ipairs(cases) do if r.from < dying and r.from > switchJmp then switchJmp = r.from end end
  local stateRead
  for k = index[switchJmp] - 1, index[switchJmp] - 6, -1 do
    if code[k].text:match("^movzx eax, byte ptr %[r13 %+ 0x201%]") then stateRead = code[k].address end
  end
  check(code[index[switchJmp]].text == "jmp rax" and stateRead, "switch sur l'état ([r13+0x201], jmp rax)")
  print(("%d switchs mènent au cas « mort » ; celui de %s lit l'état en %s"):format(#cases, describe(switchJmp), describe(stateRead)))
  print("vies : " .. describe(livesRead) .. ", sub eax, 1 en " .. describe(livesSub) .. ", cas « mort » en " .. describe(dying))

  ------------------------------------------------------------------ 3. Accès au champ +0x190 (4 octets)
  local bonus
  local uses = {}
  for _, u in ipairs(fieldUses(0x190, update)) do
    if u.size == 4 then
      uses[#uses + 1] = u
      local text = disassemble(u.address)
      if text:match("^inc dword ptr") then bonus = u.address end
      print(("  champ +0x190 : %-34s %-9s %s"):format(describe(u.address), u.write and "écriture" or "lecture", text))
    end
  end
  check(#uses == 5, "5 accès de 4 octets au champ +0x190")
  check(bonus and describe(bonus):match("^Game::add_score"), "inc [..+0x190] dans Game::add_score (vie bonus)")

  ------------------------------------------------------------------ 4. Une chaîne et son code
  local s = ai.tool("list_strings", {filter = "PARTIE"})
  local strAt = s:match('(%x+)%s+"PARTIE TERMIN')
  check(strAt, "chaîne « PARTIE TERMINÉE »")
  local refs = xrefs(address("0x" .. strAt))
  check(#refs == 1, "une référence à « PARTIE TERMINÉE »")
  local strUse = refs[1].from
  print("« PARTIE TERMINÉE » lue par " .. describe(strUse) .. " : " .. disassemble(strUse))
  check(describe(strUse):match("^Gfx::draw"), "chaîne affichée par Gfx::draw")

  ------------------------------------------------------------------ 5. Qui appelle Game::add_score (X)
  local callers = {}
  for _, r in ipairs(xrefs(addScore)) do
    callers[#callers + 1] = describe(r.from):match("^([^+ ]+)") .. " (" .. r.kind .. ")"
  end
  print(("Game::add_score : %d référence(s) : %s"):format(#callers, table.concat(callers, ", ")))
  check(#callers == 6, "6 appels de Game::add_score")

  ------------------------------------------------------------------ 6. Captures : page Analyse
  ui.page("analysis")
  ui.code(addScore)
  ui.graph(addScore)
  sleep(1500)
  local page = TMP .. "/analyse.png"
  check(ui.screenshot(page), "capture de la page Analyse")
  final("04-analyse", page)
  -- Fenêtre plus grande pour les panneaux seuls : CPU plus haut, colonnes entières.
  ui.resize(2400, 2450)
  -- Graphe d'une petite fonction, en entier.
  ui.graph(fn("Game::primary_action"))
  final("04-graphe", shot("graphe", "graph"))

  ------------------------------------------------------------------ 7. Le CPU : switch, chaîne
  ui.page("debug")
  ui.code(stateRead)
  final("04-switch", shot("switch", "cpu"), 1160, 440)
  ui.code(strUse)
  final("04-chaine", shot("chaine", "cpu"), 1160, 440)

  ------------------------------------------------------------------ 8. Commentaires et étiquettes
  check(ai.tool("set_label", {address = hexa(dying), name = LABEL}):match("^done"), "étiquette " .. LABEL)
  check(ai.tool("set_comment", {address = hexa(livesSub), text = ONE_LESS}):match("^done"), "commentaire")
  check(ai.tool("set_comment", {address = hexa(bonus), text = BONUS}):match("^done"), "commentaire vie bonus")
  sleep(500)
  check(describe(livesSub):match("^" .. LABEL .. "%+"), "l'étiquette renomme les adresses qui suivent")
  check(address(LABEL) == dying, "l'étiquette s'utilise comme adresse")
  ui.code(dying)
  final("04-etiquette", shot("etiquette", "cpu"), 1160, 440)
  ui.code(bonus)
  final("04-vie-bonus", shot("vie-bonus", "cpu"), 1160, 440)
  ui.page("analysis")
  final("04-notes", shot("notes", "notes"), 860, 110)

  dbg.kill()
  sleep(500)
  quit(0)
end)
resume()
