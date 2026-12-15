-- Captures du tutoriel 01 « Premiers pas » (testgame --fast).
--   scripts/tutorial-captures.sh docs/tutoriels/captures/01-premiers-pas.lua
-- Le script refait chaque étape du tutoriel avec les fonctions Lua qui correspondent aux commandes du menu
-- (dbg.step = F7, dbg.stepOver = F8, dbg.runToRet = Ctrl+F9, dbg.runToBranch = Ctrl+F8, dbg.runToUser = Alt+F9,
-- dbg.runUntil = Maj+F4…) et vérifie ce que le texte annonce. Les images sont des panneaux capturés un par un,
-- recadrés et assemblés avec ImageMagick (le Journal et l'Assistant, qui peuvent montrer des réglages
-- personnels, ne sont jamais capturés).

local SHOTS = os.getenv("SHOTS")
local EN = os.getenv("TUTO_LANG") == "en"
local TMP = SHOTS .. "/morceaux"
os.execute("mkdir -p '" .. TMP .. "'")
every(120000, function() print("ERREUR : délai dépassé"); quit(1) end)

local LABEL = EN and "lose_health" or "perdre_vie"

-- Déroulement linéaire : une coroutine qui attend les arrêts du débogueur et les minuteries.
local co, waiting, pending
local function resume(...)
  local ok, err = coroutine.resume(co, ...)
  if not ok then print("ERREUR : " .. tostring(err)); dbg.kill(); quit(1) end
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
-- Lance une commande du débogueur et attend l'arrêt qui suit.
local function run(cmd, ...)
  waiting, pending = true, nil
  cmd(...)
  if pending then waiting = false; local ev = pending; pending = nil; return ev end
  return coroutine.yield()
end
local function check(cond, msg) if not cond then error("vérification : " .. msg, 2) end end
local function where(ev) return describe(ev.address) end
local function sh(cmd) check(os.execute(cmd), cmd) end

-- Captures : panneau → PNG intermédiaire ; assemblage → PNG final (converti en WebP par le script appelant).
local function shot(name, panel)
  if panel then ui.show(panel) end
  sleep(500)
  local ok, why = ui.screenshot(TMP .. "/" .. name .. ".png", panel or "cpu")
  check(ok, "capture " .. name .. " : " .. tostring(why))
  return TMP .. "/" .. name .. ".png"
end
local function crop(src, w, h)
  local dst = src:gsub("%.png$", "-c.png")
  sh(("magick '%s' -crop %dx%d+0+0 +repage '%s'"):format(src, w, h, dst))
  return dst
end
-- Colonne de gauche à côté d'une colonne de droite (images empilées), fond de la fenêtre.
local function compose(out, left, right)
  local r = {}
  for _, p in ipairs(right) do r[#r + 1] = "'" .. p .. "'" end
  sh(("magick \\( '%s' -bordercolor '#0e0e10' -border 4 \\) \\( %s -bordercolor '#0e0e10' -border 4 -append \\) "
      .. "-background '#0e0e10' -gravity northwest +append +repage '%s'"):format(left, table.concat(r, " "), SHOTS .. "/" .. out .. ".png"))
end
local function final(out, src) sh(("cp '%s' '%s'"):format(src, SHOTS .. "/" .. out .. ".png")) end

-- Fonctions du module (analyse en arrière-plan) : « adresse  size=…  callers=…  nom ».
local function functionsNamed(pattern)
  local found = {}
  for line in ai.tool("list_functions", {filter = pattern}):gmatch("[^\n]+") do
    local a, callers, name = line:match("^(%x+)%s+size=%d+%s+callers=(%d+)%s+(.+)$")
    if a and name:match(pattern) then found[#found + 1] = {address = address("0x" .. a), callers = tonumber(callers), name = name} end
  end
  return found
end

co = coroutine.create(function()
  ui.resize(2400, 2500)
  ui.page("debug")

  -- 1. Lancer : arrêt au point d'entrée.
  local ev = run(launch, os.getenv("BUILD") .. "/testgame", {"--fast"})
  check(where(ev):match("^_start"), "arrêt au point d'entrée, pas en " .. where(ev))
  while not ai.tool("list_functions", {filter = "main"}):match("^%x%x%x%x%x+%s") do sleep(200) end
  ui.code(ev.address)
  local cpu = crop(shot("entree-cpu", "cpu"), 1150, 560)
  local reg = crop(shot("entree-reg", "registers"), 536, 360)
  compose("01-point-entree", cpu, {reg})

  -- 2. Les deux takeDamage : seul le clone .constprop.0 est appelé.
  local clone, plain
  for _, f in ipairs(functionsNamed("takeDamage")) do
    if f.name:match("constprop") then clone = f else plain = f end
  end
  check(clone and plain, "deux fonctions takeDamage")
  check(clone.callers == 1 and plain.callers == 0, "appelants : clone 1, takeDamage 0")
  ui.page("analysis") -- sur sa page : ajouté à la page Débogage, le panneau y écraserait les registres
  final("01-fonctions", crop(shot("fonctions", "functions"), 620, 400))
  ui.page("debug")

  -- 3. Point d'arrêt sur le clone (F5), Continuer (F9).
  check(dbg.breakpoint(clone.address), "point d'arrêt")
  ev = run(dbg.continue)
  check(ev.reason == "breakpoint" and ev.address == clone.address, "arrêt sur takeDamage, pas en " .. where(ev))
  local r = dbg.registers()
  check(readString(r.rdi) == "Heros", "rdi pointe sur le joueur")
  check(readInteger(r.rdi + 0x10) == 100, "vie à 100 au premier arrêt")
  ui.code(ev.address)
  cpu = crop(shot("arret-cpu", "cpu"), 1150, 560)
  reg = crop(shot("arret-reg", "registers"), 536, 360)
  local cs = crop(shot("arret-pile-appels", "callstack"), 536, 200)
  compose("01-point-arret", cpu, {reg, cs})
  final("01-pile", crop(shot("arret-pile", "stack"), 536, 200))

  -- 4. Pas à pas : F7, F7, F8, puis Ctrl+F9 (jusqu'au ret).
  ev = run(dbg.step);     check(ev.address == clone.address + 3, "F7 → +3")
  ev = run(dbg.step);     check(ev.address == clone.address + 6, "F7 → +6")
  check(dbg.registers().rax == 93, "eax = 93 après sub eax, 7")
  ev = run(dbg.stepOver); check(ev.address == clone.address + 9, "F8 → +9")
  ev = run(dbg.runToRet)
  check(disassemble(ev.address):match("^ret"), "Ctrl+F9 → sur le ret, pas sur " .. disassemble(ev.address))
  ui.code(ev.address)
  cpu = crop(shot("ret-cpu", "cpu"), 1150, 560)
  reg = crop(shot("ret-reg", "registers"), 536, 360)
  compose("01-jusquau-ret", cpu, {reg})

  -- 5. Retour dans main (F7 sur le ret), puis Ctrl+F8 : arrêt sur le prochain saut.
  ev = run(dbg.step);        check(where(ev):match("^main%+"), "retour dans main")
  ev = run(dbg.runToBranch); check(disassemble(ev.address):match("^j"), "Ctrl+F8 → sur un saut")
  print("Ctrl+F8 : " .. where(ev) .. "  " .. disassemble(ev.address))

  -- 6. Maj+F4 : au deuxième passage (vie 93), « rax < #90 » devient vrai juste après sub eax, 7.
  ev = run(dbg.continue); check(ev.address == clone.address, "deuxième arrêt sur takeDamage")
  ev = run(dbg.runUntil, "rax < #90")
  check(ev.address == clone.address + 6 and dbg.registers().rax == 86, "Maj+F4 → après sub, rax = 86")
  ui.code(ev.address)
  final("01-condition", crop(shot("condition-cpu", "cpu"), 1150, 330))
  -- Maj+F8 : sortie de la fonction, retour dans main juste après le call.
  ev = run(dbg.stepOut); check(where(ev):match("^main%+"), "Maj+F8 → retour dans main, pas en " .. where(ev))

  -- 7. Alt+F9 : depuis fflush (libc), retour au code du programme.
  dbg.removeBreakpoint(clone.address)
  local call
  for line in ai.tool("disassemble", {address = ("0x%X"):format(address("main")), count = 200}):gmatch("[^\n]+") do
    local a = line:match("^(%x+)%s+call .*fflush")
    if a then call = address("0x" .. a) end -- le dernier : celui de la boucle
  end
  check(call, "call fflush dans main")
  dbg.breakpoint(call)
  ev = run(dbg.continue); check(ev.address == call, "arrêt sur le call fflush")
  dbg.removeBreakpoint(call)
  ev = run(dbg.step)
  ev = run(dbg.step); check(where(ev):match("^fflush %(libc"), "F7 F7 → dans fflush de la libc, pas en " .. where(ev))
  final("01-libc", crop(shot("libc-pile-appels", "callstack"), 536, 135))
  local ok = dbg.runToUser()
  check(ok, "Alt+F9 accepté")
  waiting = true
  ev = coroutine.yield()
  check(where(ev):match("^main%+") and ev.address > call, "Alt+F9 → dans main après le call, pas en " .. where(ev))
  print("Alt+F9 : " .. where(ev))
  ui.code(ev.address)
  final("01-code-programme", crop(shot("programme-cpu", "cpu"), 1150, 240))

  -- 8. Session : commentaire (;) et étiquette (N), retrouvés au lancement suivant.
  check(ai.tool("set_comment", {address = ("0x%X"):format(clone.address + 3), text = EN and "health drops by 7" or "la vie baisse de 7"}):match("^done"), "commentaire")
  check(ai.tool("set_label", {address = ("0x%X"):format(clone.address), name = LABEL}):match("^done"), "étiquette")
  sleep(500)
  -- Le programme se termine (Alt+F2 dans l'interface) ; la session est enregistrée.
  ev = run(dbg.kill)
  sleep(500)
  ev = run(launch, os.getenv("BUILD") .. "/testgame", {"--fast"})
  while not ai.tool("list_functions", {filter = "main"}):match("^%x%x%x%x%x+%s") do sleep(200) end
  local again = describe(address(LABEL))
  check(again:match("^" .. LABEL), "étiquette retrouvée : " .. again)
  local notes = crop(shot("session-notes", "notes"), 690, 120)
  ui.show("cpu")
  sleep(1000)
  ui.code(address(LABEL))
  cpu = crop(shot("session-cpu"), 1150, 330)
  compose("01-session", cpu, {notes})

  dbg.kill()
  sleep(500)
  quit(0)
end)
resume()
