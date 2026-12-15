-- Captures du tutoriel 03 « Du bug au patcher autonome » (Chenille Néon).
--   scripts/tutorial-captures.sh docs/tutoriels/captures/03-patch-et-patcher.lua
-- Le script refait le tutoriel et vérifie ce que le texte annonce : point d'arrêt à l'écriture sur les vies (arrêt
-- juste après mov [r13+0x190], eax dans Game::update), vies qui baissent sans patch et ne baissent plus avec
-- « sub eax, 0 », patch gardé par la session (désactivé au lancement suivant), fichier patché qui contient le code
-- modifié. Les images sont des panneaux capturés un par un (jamais le Journal, la Pile ni l'Assistant, qui peuvent
-- montrer des chemins ou des réglages personnels) et la fenêtre du jeu dans le serveur X virtuel.
--
-- Une partie se fait dans l'interface, ce qu'un script ne peut pas faire : la modification de l'instruction (F2)
-- et la génération du patcher (dialogues). Pour l'onglet Patchs, le script lance une copie du jeu patchée sur le
-- disque avec une session qui déclare ce patch : DollyDbg le reconnaît comme appliqué, exactement comme après le
-- clic sur « Appliquer ». La perte d'une vie est provoquée en écrivant l'état « mort » (3) de la partie.

local SHOTS = os.getenv("SHOTS")
local TMP = SHOTS .. "/morceaux"
local CHENILLE = os.getenv("CHENILLE")
os.execute("mkdir -p '" .. TMP .. "'")
every(180000, function() print("ERREUR : délai dépassé"); pcall(dbg.kill); quit(1) end)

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
local function out(cmd) local p = io.popen(cmd); local s = p:read("a"); p:close(); return (s:gsub("%s+$", "")) end
local function readFile(path) local f = assert(io.open(path, "rb")); local s = f:read("a"); f:close(); return s end
local function writeFile(path, text) local f = assert(io.open(path, "wb")); f:write(text); f:close() end
local function hexBytes(s) return (s:gsub(".", function(c) return ("%02X "):format(c:byte()) end):gsub(" $", "")) end

local function shot(name, panel)
  ui.show(panel)
  sleep(700)
  local path = TMP .. "/" .. name .. ".png"
  local ok, why = ui.screenshot(path, panel)
  check(ok, "capture " .. name .. " : " .. tostring(why))
  return path
end
local function crop(src, w, h, x, y)
  local dst = src:gsub("%.png$", "-c.png")
  sh(("magick '%s' -crop %dx%d+%d+%d +repage '%s'"):format(src, w, h, x or 0, y or 0, dst))
  return dst
end
local function final(name, src) sh(("cp '%s' '%s'"):format(src, SHOTS .. "/" .. name .. ".png")) end
-- Panneaux empilés, séparés par un filet sombre.
local function stack(name, parts)
  local q = {}
  for _, p in ipairs(parts) do q[#q + 1] = "'" .. p .. "'" end
  sh(("magick %s -bordercolor '#0e0e10' -border 4 -background '#0e0e10' -append +repage '%s'")
     :format(table.concat(q, " "), SHOTS .. "/" .. name .. ".png"))
end

-- Fenêtre du jeu dans le serveur X virtuel (xdotool) : capture, touche.
local function gameWindow()
  return out("xdotool search --name 'Chenille N' 2>/dev/null | head -1")
end
local function gameKey(key)
  local w = gameWindow()
  check(w ~= "", "fenêtre du jeu")
  sh(("xdotool windowfocus --sync %s key %s"):format(w, key))
end

-- Fenêtre du jeu, sans le record (coin en haut à droite) : il vient du fichier de record de l'utilisateur.
local function gameShot(name)
  local raw = TMP .. "/" .. name .. ".png"
  sh(("import -window %s '%s'"):format(gameWindow(), raw))
  sh(("magick '%s' -crop 1080x800+0+0 +repage '%s'"):format(raw, SHOTS .. "/" .. name .. ".png"))
end

-- Session d'un programme (dossier des sessions de ce lancement --headless) : fichier nom-sha1(chemin).json.
local SESSIONS = os.getenv("XDG_CONFIG_HOME"):gsub("/config$", "") .. "/sessions"
local function sessionFile(path)
  local real = out(("realpath '%s'"):format(path))
  local hash = out(("printf '%%s' '%s' | sha1sum"):format(real)):sub(1, 10)
  return ("%s/%s-%s.json"):format(SESSIONS, real:match("[^/]+$"), hash)
end
local function writeSession(path, rva, original, patched)
  sh(("mkdir -p '%s'"):format(SESSIONS))
  writeFile(sessionFile(path), ([[{"format": "dollydbg-session", "version": 1, "program": "chenille-neon",
 "patches": [{"address": "\"chenille-neon\"+%X", "original": "%s", "patched": "%s"}]}]]):format(rva, original, patched))
end

-- Repères du code des vies dans Game::update : lecture [r13+0x190], sub eax, 1 (ou 0, patché), écriture.
local function livesCode()
  local ok, all = pcall(functions)
  while not ok do sleep(200); ok, all = pcall(functions) end
  local update, size
  for _, f in ipairs(all) do if f.name == "Game::update" then update, size = f.address, f.size end end
  check(update, "Game::update")
  local a, prev = update, {}
  while a < update + size do
    local text, n = disassemble(a)
    if not n or n == 0 then break end
    prev[#prev + 1] = {address = a, text = text, size = n}
    local k = #prev
    if k >= 5 and prev[k].text == "mov dword ptr [r13 + 0x190], eax" and prev[k - 2].text:match("^sub eax, [01]$")
       and prev[k - 4].text == "mov eax, dword ptr [r13 + 0x190]" then
      return {update = update, read = prev[k - 4].address, sub = prev[k - 2].address, write = a, after = a + n}
    end
    a = a + n
  end
  error("code des vies introuvable dans Game::update")
end
local function moduleBase()
  for _, m in ipairs(modules()) do if m.name == "chenille-neon" then return m.base end end
  error("module chenille-neon")
end
-- Lance le jeu jusqu'à Game::update et rend l'adresse de la partie (rdi = self).
local function gamePointer(update)
  dbg.breakpoint(update)
  local ev = run(dbg.continue)
  check(ev.address == update, "arrêt dans Game::update")
  dbg.removeBreakpoint(update)
  return dbg.registers().rdi
end

co = coroutine.create(function()
  ui.resize(2400, 2200)
  ui.page("debug")

  ------------------------------------------------------------------ 1. Point d'arrêt à l'écriture sur les vies
  local ev = run(launch, CHENILLE)
  check(describe(ev.address):match("^_start"), "arrêt au point d'entrée")
  local L = livesCode()
  local base = moduleBase()
  local rva = L.sub - base
  print(("code des vies : %s ; sub eax, 1 en %s (module+%X)"):format(describe(L.read), describe(L.sub), rva))
  local game = gamePointer(L.update)
  check(readInteger(game + 0x190) == 3, "3 vies au départ")
  dbg.continue()
  sleep(1500)
  gameKey("Return")                                  -- une partie commence
  sleep(1000)
  run(dbg.pause)
  check(readInteger(game + 0x190) == 3, "3 vies en début de partie")
  check(dbg.watch(game + 0x190, 4, "w"), "point d'arrêt à l'écriture")
  writeByte(game + 0x201, 3)                         -- la chenille attrape le chat : état « mort »
  ev = run(dbg.continue)
  print(("arrêt : %s en %s (%s)"):format(ev.reason, describe(ev.address), tostring(ev.message)))
  check(ev.address == L.after, "arrêt juste après mov dword ptr [r13 + 0x190], eax")
  check(readInteger(game + 0x190) == 2, "une vie de moins")
  sleep(500)
  ui.code(L.read)
  local cpu = crop(shot("ecriture-cpu", "cpu"), 1160, 440)
  local bps = crop(shot("ecriture-bp", "breakpoints"), 690, 90)
  stack("03-ecriture", {cpu, bps})
  local original = readBytes(L.read, L.after - L.read)
  -- Sans patch : la partie reprend avec 2 vies.
  dbg.unwatch(game + 0x190)
  dbg.continue()
  sleep(1000)
  check(readInteger(game + 0x190) == 2, "2 vies après la mort, sans patch")
  gameShot("03-jeu-avant")
  dbg.kill()
  sleep(800)

  ------------------------------------------------------------------ 2. Copie du jeu patchée : sub eax, 1 → sub eax, 0
  -- Ce que fait « Appliquer » dans le dialogue Modifier l'instruction, mais écrit dans une copie du fichier.
  local DIR = SHOTS .. "/copie"
  sh(("mkdir -p '%s'"):format(DIR))
  local copy = DIR .. "/chenille-neon"
  local bytes = readFile(CHENILLE)
  local orig = string.char(table.unpack(original))
  local at = bytes:find(orig, 1, true)
  check(at and not bytes:find(orig, at + 1, true), "code des vies unique dans le fichier")
  local imm = at + (L.sub - L.read) + 2            -- octet de l'immédiat : 83 E8 01
  check(bytes:byte(imm) == 1, "immédiat de sub eax, 1")
  writeFile(copy, bytes:sub(1, imm - 1) .. "\0" .. bytes:sub(imm + 1))
  sh(("chmod +x '%s'"):format(copy))
  writeSession(copy, rva, "83 E8 01", "83 E8 00")
  ev = run(launch, copy)
  L = livesCode()
  check(hexBytes(string.char(table.unpack(readBytes(L.sub, 3)))) == "83 E8 00", "sub eax, 0 dans la copie")
  ui.code(L.read)
  local patched = crop(shot("patch-cpu", "cpu"), 1160, 440)
  local list = crop(shot("patch-liste", "patches"), 1160, 90)
  stack("03-patch-applique", {patched, list})

  -- Une mort avec le patch : les vies restent à 3.
  game = gamePointer(L.update)
  dbg.continue()
  sleep(1500)
  gameKey("Return")
  sleep(1000)
  run(dbg.pause)
  writeByte(game + 0x201, 3)
  dbg.continue()
  sleep(2800)                                        -- 1,8 s « mort », puis « PRÊT ? »
  check(readInteger(game + 0x190) == 3, "toujours 3 vies après la mort")
  gameShot("03-jeu")
  dbg.kill()
  sleep(800)

  ------------------------------------------------------------------ 3. Lancement suivant : le patch est gardé, désactivé
  writeSession(CHENILLE, rva, "83 E8 01", "83 E8 00")
  ev = run(launch, CHENILLE)
  livesCode()
  final("03-relance", crop(shot("relance", "patches"), 1160, 90))
  dbg.kill()
  sleep(800)

  ------------------------------------------------------------------ 4. Le fichier patché, ouvert sans session
  os.remove(sessionFile(copy))
  ev = run(launch, copy)
  L = livesCode()
  ui.code(L.read)
  final("03-copie", crop(shot("copie", "cpu"), 1160, 440))
  dbg.kill()
  sleep(500)
  quit(0)
end)
resume()
