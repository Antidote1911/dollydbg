-- Captures du tutoriel 05 « Un crackme pas à pas » (build/crackme).
--   scripts/tutorial-captures.sh docs/tutoriels/captures/05-crackme.lua
-- Le script refait le tutoriel et vérifie ce que le texte annonce : chaînes, saut qui décide dans main, table
-- expected, mot de passe calculé, patch « Toujours sauter » qui fait accepter un mauvais mot de passe, vrai mot de
-- passe accepté sans patch. Les images sont des panneaux capturés un par un, recadrés et assemblés avec
-- ImageMagick (le Journal et l'Assistant, qui peuvent montrer des réglages personnels, ne sont jamais capturés).
--
-- Le patch se fait dans l'interface (clic droit › Patch du saut › Toujours sauter), ce qu'un script ne peut pas
-- faire : pour la capture de l'onglet Patchs, le script lance une copie de crackme où le saut est déjà patché sur
-- le disque, avec une session qui déclare ce patch. DollyDbg le reconnaît alors comme appliqué : l'onglet et le
-- CPU montrent exactement l'état obtenu après le clic.

local SHOTS = os.getenv("SHOTS")
local EN = os.getenv("TUTO_LANG") == "en"
local TMP = SHOTS .. "/morceaux"
local BUILD = os.getenv("BUILD")
os.execute("mkdir -p '" .. TMP .. "'")
every(120000, function() print("ERREUR : délai dépassé"); quit(1) end)

-- Déroulement linéaire : une coroutine qui attend les arrêts du débogueur et les minuteries.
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
local function where(ev) return describe(ev.address) end
local function sh(cmd) check(os.execute(cmd), cmd) end
local function out(cmd) local p = io.popen(cmd); local s = p:read("a"); p:close(); return (s:gsub("%s+$", "")) end
local function writeFile(path, text) local f = assert(io.open(path, "wb")); f:write(text); f:close() end

local function shot(name, panel)
  if panel then ui.show(panel) end
  sleep(600)
  local ok, why = ui.screenshot(TMP .. "/" .. name .. ".png", panel or "cpu")
  check(ok, "capture " .. name .. " : " .. tostring(why))
  local path = TMP .. "/" .. name .. ".png"
  sh(("magick '%s' -background '#212124' -flatten '%s'"):format(path, path)) -- fond transparent des barres : couleur des panneaux
  return path
end
local function crop(src, w, h, x, y)
  local dst = src:gsub("%.png$", "-c.png")
  sh(("magick '%s' -crop %dx%d+%d+%d +repage '%s'"):format(src, w, h, x or 0, y or 0, dst))
  return dst
end
local function compose(name, left, right)
  local r = {}
  for _, p in ipairs(right) do r[#r + 1] = "'" .. p .. "'" end
  sh(("magick \\( '%s' -bordercolor '#0e0e10' -border 4 \\) \\( %s -bordercolor '#0e0e10' -border 4 -append \\) "
      .. "-background '#0e0e10' -gravity northwest +append +repage '%s'"):format(left, table.concat(r, " "), SHOTS .. "/" .. name .. ".png"))
end
local function final(name, src) sh(("cp '%s' '%s'"):format(src, SHOTS .. "/" .. name .. ".png")) end
local function hexa(a) return ("0x%X"):format(a) end

-- Entrées du programme : fichiers lus comme entrée standard (champ « Entrée standard » de Lancer avec des arguments).
local INPUT = SHOTS .. "/entrees"
os.execute("mkdir -p '" .. INPUT .. "'")
writeFile(INPUT .. "/mauvais.txt", "0123456789\n")
writeFile(INPUT .. "/bon.txt", "DOLLY-2026\n")

-- Les symboles arrivent avant la fin de l'analyse : on attend aussi ses chaînes.
local function waitAnalysis()
  while not ai.tool("list_functions", {filter = "checkPassword"}):match("^%x%x%x%x%x+%s")
        or not ai.tool("list_strings", {}):match("Bravo") do sleep(200) end
end
-- Lignes « adresse  instruction  ; commentaire » de la fonction désassemblée par l'outil de l'assistant.
local function listing(a, count)
  local lines = {}
  for line in ai.tool("disassemble", {address = hexa(a), count = count or 60}):gmatch("[^\n]+") do
    local at, text = line:match("^(%x+)%s+(.+)$")
    if at then lines[#lines + 1] = {address = address("0x" .. at), text = text} end
  end
  return lines
end

co = coroutine.create(function()
  ui.resize(2400, 2500)
  ui.page("debug")

  ------------------------------------------------------------------ 1. Lancer avec un mauvais mot de passe
  local ev = run(launch, BUILD .. "/crackme", {stdin = INPUT .. "/mauvais.txt"})
  check(where(ev):match("^_start"), "arrêt au point d'entrée")
  waitAnalysis()
  local main = address("main")
  local base = address('"crackme"')
  local check_ = address("0x" .. ai.tool("list_functions", {filter = "checkPassword"}):match("^(%x%x%x%x%x+)%s"))

  ------------------------------------------------------------------ 2. Les chaînes
  local strings = ai.tool("list_strings", {})
  check(strings:match('"Mot de passe incorrect%."'), "chaîne « Mot de passe incorrect. »")
  check(strings:match('"Bravo, accès accordé !"'), "chaîne « Bravo »")
  ui.page("analysis") -- sur sa page : ajouté à la page Débogage, le panneau y écraserait les autres
  final("05-chaines", crop(shot("chaines", "strings"), 536, 600))

  ------------------------------------------------------------------ 3. main : call checkPassword, test al, al, jne
  local callAt, jne, target, incorrect, bravo
  for _, l in ipairs(listing(main, 60)) do
    if not callAt and l.text:match("^call .*checkPassword") then callAt = l.address end
    if callAt and not jne and l.text:match("^jne ") then jne = l.address; target = address(l.text:match("^jne (0x%x+)")) end
    if l.text:match("Mot de passe incorrect") then incorrect = l.address end
    if l.text:match("Bravo") then bravo = l.address end
  end
  check(callAt and jne and target == bravo and incorrect == jne + 2, "jne après checkPassword vers « Bravo »")
  check(readBytes(jne, 1)[1] == 0x75, "jne court (75 xx)")
  local offset = readBytes(jne + 1, 1)[1]
  -- X sur la ligne « Bravo » : la seule référence est ce jne.
  local refs = xrefs(bravo)
  check(#refs == 1 and refs[1].from == jne, "une référence vers « Bravo » : le jne")
  ui.page("debug")
  ui.code(callAt)
  final("05-main", crop(shot("main-cpu", "cpu"), 1150, 330))

  ------------------------------------------------------------------ 4. checkPassword et la table expected
  local expectedAt
  for _, l in ipairs(listing(check_, 25)) do
    if l.text:match("^lea rcx") then expectedAt = address(l.text:match("%[(%x+)%]")) end
  end
  check(expectedAt, "lea rcx, [expected]")
  local text = ""
  for _, l in ipairs(listing(check_, 25)) do text = text .. l.text .. "\n" end
  check(text:match("xor edx, 0x5a") and text:match("add edx, eax") and text:match("cmp rax, 0xa"), "boucle (input[i] + i) ^ 0x5A")
  ui.code(check_)
  final("05-checkpassword", crop(shot("check-cpu", "cpu"), 1150, 330))
  ui.graph(check_)
  local graph = shot("graphe", "graph")
  -- Le graphe est centré dans un grand panneau : on enlève la barre d'outils et le fond autour.
  sh(("magick '%s' -crop +0+40 +repage -shave 10x10 +repage -fuzz 4%% -trim +repage -bordercolor '#18181a' -border 24 '%s'")
      :format(graph, SHOTS .. "/05-graphe.png"))
  ui.page("memory")
  sleep(500)
  ui.data(expectedAt)
  final("05-expected", crop(shot("expected-hexa", "hex"), 760, 150))

  ------------------------------------------------------------------ 5. Inverser à la main, puis en Lua
  local expected = readBytes(expectedAt, 10)
  local want = {0x1E, 0x0A, 0x14, 0x15, 0x07, 0x68, 0x62, 0x6D, 0x60, 0x65}
  for i = 1, 10 do check(expected[i] == want[i], "expected[" .. (i - 1) .. "]") end
  -- Le même calcul que celui donné dans le tutoriel (console Lua).
  local mdp = ""
  for i = 0, 9 do
    local c = (readByte(expectedAt + i) ~ 0x5A) - i
    print(("%d  %02X ^ 5A = %02X  - %d = %02X  '%s'"):format(i, readByte(expectedAt + i), readByte(expectedAt + i) ~ 0x5A, i, c, string.char(c)))
    mdp = mdp .. string.char(c)
  end
  print((EN and "password: " or "mot de passe : ") .. mdp)
  check(mdp == "DOLLY-2026", "mot de passe calculé : " .. mdp)
  -- Le petit script du tutoriel, tel quel (avec le décalage de la table de ce binaire).
  local snippet = ([[
t = address("crackme+%X")
s = ""
for i = 0, 9 do s = s .. string.char((readByte(t + i) ~ 0x5A) - i) end
return s]]):format(expectedAt - base)
  check(load(snippet)() == "DOLLY-2026", "script du tutoriel")
  ui.page("debug")
  final("05-lua", crop(shot("console", "console"), 862, 330))

  ------------------------------------------------------------------ 6. checkPassword renvoie 0 (Ctrl+F9)
  dbg.breakpoint(check_)
  ev = run(dbg.continue); check(ev.address == check_, "arrêt sur checkPassword")
  ev = run(dbg.runToRet); check(disassemble(ev.address):match("^ret"), "Ctrl+F9 → ret")
  check(dbg.registers().rax & 0xFF == 0, "mauvais mot de passe : al = 0")
  run(dbg.kill)
  sleep(500)

  ------------------------------------------------------------------ 7. Le saut patché (Toujours sauter : 75 → EB)
  local rva = jne - base
  local copyDir = SHOTS .. "/copie"
  sh(("mkdir -p '%s' && cp '%s/crackme' '%s/crackme'"):format(copyDir, BUILD, copyDir))
  local f = assert(io.open(copyDir .. "/crackme", "r+b"))
  f:seek("set", rva)
  check(f:read(1) == "\x75", "octet 75 à crackme+" .. ("%X"):format(rva) .. " dans le fichier")
  f:seek("set", rva)
  f:write("\xEB")
  f:close()
  local exe = out(("realpath '%s/crackme'"):format(copyDir))
  local hash = out(("printf '%%s' '%s' | sha1sum"):format(exe)):sub(1, 10)
  local sessions = os.getenv("XDG_CONFIG_HOME"):gsub("/config$", "") .. "/sessions"
  sh(("mkdir -p '%s'"):format(sessions))
  writeFile(("%s/crackme-%s.json"):format(sessions, hash), ([[{"format": "dollydbg-session", "version": 1, "program": "crackme",
 "comments": [], "bookmarks": [], "labels": [], "breakpoints": [],
 "patches": [{"address": "\"crackme\"+%X", "original": "75 %02X", "patched": "EB %02X"}]}]]):format(rva, offset, offset))

  ev = run(launch, copyDir .. "/crackme", {stdin = INPUT .. "/mauvais.txt"})
  waitAnalysis()
  local jne2 = address('"crackme"') + rva
  check(disassemble(jne2):match("^jmp"), "jmp à la place du jne")
  ui.page("debug")
  local patches = crop(shot("patchs", "patches"), 860, 70)
  ui.show("cpu")
  sleep(800)
  ui.code(jne2 - 7)
  local cpu = crop(shot("patch-cpu"), 1150, 330)
  compose("05-patch", cpu, {patches})
  -- Avec le saut patché, le mauvais mot de passe mène au « Bravo ».
  local bravo2 = address('"crackme"') + (bravo - base)
  dbg.breakpoint(bravo2)
  ev = run(dbg.continue)
  check(ev.address == bravo2, "mauvais mot de passe accepté (arrêt sur « Bravo »)")
  run(dbg.kill)
  sleep(500)

  ------------------------------------------------------------------ 8. Le vrai mot de passe, sans patch
  ev = run(launch, BUILD .. "/crackme", {stdin = INPUT .. "/bon.txt"})
  waitAnalysis()
  local chk = address("0x" .. ai.tool("list_functions", {filter = "checkPassword"}):match("^(%x%x%x%x%x+)%s"))
  dbg.breakpoint(chk)
  ev = run(dbg.continue)
  check(ev.address == chk, ("arrêt sur checkPassword (%X attendu, arrêt en %s)"):format(chk, where(ev)))
  ev = run(dbg.runToRet); check(disassemble(ev.address):match("^ret"), "Ctrl+F9 → ret")
  check(dbg.registers().rax == 1, "DOLLY-2026 : rax = 1")
  ui.page("debug")
  ui.code(ev.address)
  cpu = crop(shot("vrai-cpu", "cpu"), 1150, 250)
  local reg = crop(shot("vrai-reg", "registers"), 536, 120)
  compose("05-vrai", cpu, {reg})
  dbg.removeBreakpoint(chk)
  ev = run(dbg.continue)
  check(ev.reason == "exited", "fin du programme")
  sleep(300)
  quit(0)
end)
resume()
