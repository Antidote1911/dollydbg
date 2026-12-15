-- Captures du tutoriel 09 : l'éditeur hexadécimal sur une copie de build/crackme.
--
-- La recherche, les signets, la comparaison et l'écriture d'un modèle demandent des clics et du texte tapé : ce
-- script relance DollyDbg AVEC sa fenêtre (dans le serveur X virtuel de scripts/tutorial-captures.sh) et la pilote
-- avec xdotool. Les positions des clics supposent la disposition par défaut d'une fenêtre de 1600 × 1000 : réglages
-- vierges (HOME et XDG_* dans un dossier temporaire, supprimé à la fin).
-- Fichiers ouverts : une copie de crackme et une copie « patchée » (31 C0 → B0 01 : checkPassword renvoie toujours
-- vrai), dans le même dossier temporaire.

local EN = os.getenv("TUTO_LANG") == "en" -- docs/tutorials : interface, noms et modèles en anglais
local PATCHED = EN and "crackme-patched" or "crackme-patche"

if not os.getenv("DD_TUTO09") then
  local tmp = io.popen("mktemp -d"):read("l")
  local src = io.open(os.getenv("BUILD") .. "/crackme", "rb")
  local bytes = src:read("a")
  src:close()
  local function write(path, data)
    local f = io.open(path, "wb")
    f:write(data)
    f:close()
  end
  write(tmp .. "/crackme", bytes)
  local at = bytes:find("\x31\xC0\x5B\xC3", 1, true) -- xor eax, eax ; pop rbx ; ret (échec de checkPassword)
  write(tmp .. "/" .. PATCHED, bytes:sub(1, at - 1) .. "\xB0\x01" .. bytes:sub(at + 2))
  write(tmp .. "/entree.txt", "essai\n")
  os.execute(string.format("chmod 755 '%s/crackme' '%s/%s'", tmp, tmp, PATCHED))
  os.execute(string.format("mkdir -p '%s/home' '%s/config' '%s/data' '%s/cache'", tmp, tmp, tmp, tmp))
  -- Les polices de l'utilisateur (Inter, si elle y est installée) restent visibles malgré le XDG_DATA_HOME temporaire :
  -- les positions des clics en dépendent.
  os.execute(string.format("fonts=\"${XDG_DATA_HOME:-$HOME/.local/share}/fonts\"; [ ! -d \"$fonts\" ] || ln -s \"$fonts\" '%s/data/fonts'", tmp))
  -- En arrière-plan : ce script attend le code de sortie sans bloquer DollyDbg.
  os.execute(string.format(
    "(cd '%s' && env -u QT_QPA_PLATFORM DD_TUTO09=1 TUTO_DIR='%s' HOME='%s/home' XDG_CONFIG_HOME='%s/config' " ..
    "XDG_DATA_HOME='%s/data' XDG_CACHE_HOME='%s/cache' '%s/dollydbg' --no-plugins --lang %s " ..
    "--script '%s/docs/tutoriels/captures/09-editeur-hexa.lua' --hex crackme --hex %s; echo $? > rc) &",
    tmp, tmp, tmp, tmp, tmp, tmp, os.getenv("BUILD"), EN and "en" or "fr", os.getenv("SRC"), PATCHED))
  every(300, function()
    local f = io.open(tmp .. "/rc")
    if not f then return end
    local rc = f:read("n")
    f:close()
    if not rc then return end
    local log = io.open(tmp .. "/journal.txt")
    if log then io.write(log:read("a")); log:close() end
    os.execute(string.format("rm -rf '%s'", tmp))
    quit(rc)
  end)
  return
end

-- ---------------------------------------------------------------- DollyDbg avec fenêtre, piloté par xdotool
local SHOTS, DIR = os.getenv("SHOTS"), os.getenv("TUTO_DIR")
-- Avec fenêtre, print() va dans la console Lua : on recopie aussi dans un journal, affiché par le premier DollyDbg.
local journal = io.open(DIR .. "/journal.txt", "w")
local luaPrint = print
print = function(...)
  local parts = {}
  for i = 1, select("#", ...) do parts[#parts + 1] = tostring((select(i, ...))) end
  journal:write(table.concat(parts, "\t"), "\n")
  journal:flush()
  luaPrint(...)
end
every(120000, function() print("délai dépassé"); dbg.kill(); quit(1) end)

local function q(s) return "'" .. s:gsub("'", "'\\''") .. "'" end
local function x(args) os.execute("xdotool " .. args) end
local function click(px, py) x(string.format("mousemove %d %d click 1", px, py)) end
local function drag(x1, y1, x2, y2)
  x(string.format("mousemove %d %d mousedown 1 mousemove %d %d mousemove %d %d mouseup 1",
                  x1, y1, (x1 + x2) // 2, (y1 + y2) // 2, x2, y2))
end
local function typeText(text) x("type --delay 4 -- " .. q(text)) end
local function key(k) x("key " .. k) end
local function typeLines(text)
  for line in (text .. "\n"):gmatch("(.-)\n") do
    if line ~= "" then typeText(line) end
    key("Return")
  end
end
local function shot(name)
  local ok, err = ui.screenshot(SHOTS .. "/" .. name .. ".png")
  print(name, ok, err or "")
end

-- File d'actions : chacune attend son délai (ms) puis s'exécute ; la boucle d'événements tourne entre deux.
local steps = {}
local function step(ms, f) steps[#steps + 1] = {ms, f} end
local function run(i)
  if i > #steps then return end
  local id
  id = every(steps[i][1], function()
    stopTimer(id)
    steps[i][2]()
    run(i + 1)
  end)
end

local FILE_TEMPLATE = EN and [==[
// The crackme's expected table: expected[i] = (password[i] + i) ^ 0x5A
struct Cell {
    u8 code [[color("E68A35")]];
    let i = addressof(code) - 0x2048;
    let char letter = (code ^ 0x5A) - i;
};

Cell expected[10] @ 0x2048;]==] or [==[
// Table expected du crackme : attendu[i] = (motDePasse[i] + i) ^ 0x5A
struct Case {
    u8 code [[color("E68A35")]];
    let i = addressof(code) - 0x2048;
    let char lettre = (code ^ 0x5A) - i;
};

Case attendu[10] @ 0x2048;]==]

local MEMORY_TEMPLATE = EN and [==[
struct Cell {
    u8 code [[color("E68A35")]];
    let char letter = (code ^ 0x5A) - addressof(code);
};
Cell expected[10] @ 0;
]==] or [==[
struct Case {
    u8 code [[color("E68A35")]];
    let char lettre = (code ^ 0x5A) - addressof(code);
};
Case attendu[10] @ 0;
]==]

ui.resize(1600, 1000)
ui.page("hex")

-- 1. La page Hexa, curseur sur le point d'entrée de l'en-tête ELF (décalage 0x18) : l'inspecteur le lit.
step(3000, function() click(55, 128) end)              -- onglet « crackme »
step(400, function() click(300, 161); typeText("18"); key("Return") end)
step(600, function() shot("09-page-hexa") end)

-- 2. Comparaison avec la copie patchée (onglet Comparer agrandi).
step(200, function() click(EN and 165 or 230, 680) end)  -- onglet Comparer / Compare
step(400, function() drag(600, 664, 600, 300) end)
step(500, function() click(1005, 349) end)            -- Différence suivante ▶
step(600, function() shot("09-comparer") end)
step(200, function() drag(600, 299, 600, 664) end)
step(400, function() click(90, 680) end)              -- retour à l'onglet Rechercher

-- 3. Explorer ELF : checkPassword, puis une instruction (ses octets sont sélectionnés dans l'éditeur).
step(400, function() click(1030, 161) end)
step(800, function() click(400, 195); typeText("check") end)
step(500, function() click(100, 224) end)
step(600, function() click(640, 313) end)
step(700, function() shot("09-explorer-elf") end)
step(200, function() click(1030, 161) end)            -- refermer l'explorateur

-- 4. Modèle ELF intégré : éditeur rétréci, panneau Modèles agrandi, champ « entry » sélectionné.
step(500, function() drag(1246, 400, 900, 400) end)
step(400, function() drag(1200, 458, 1200, 200) end)
step(400, function() click(1000, 250) end)            -- liste « Exemples… »
step(500, function() key("Down"); key("Return") end)  -- ELF 64 bits (en-têtes)
step(800, function() click(913, 654) end)             -- déplier header
step(400, function() click(960, 739) end)             -- header.entry
step(700, function() shot("09-modele-elf") end)

-- 5. Recherche d'octets : le début de la table expected.
step(200, function() click(420, 715); typeText("1E 0A 14 15 07 68") end)
step(400, function() click(830, 782) end)             -- Tout trouver
step(400, function() click(100, 862) end)             -- le résultat
step(700, function() shot("09-recherche") end)

-- 6. Signet sur les 10 octets de la table.
step(200, function() click(300, 161); key("ctrl+a"); typeText("2048"); key("Return") end)
step(400, function() for _ = 1, 9 do key("shift+Right") end end)
step(400, function() key("ctrl+b") end)
step(800, function() key("ctrl+a"); typeText("expected"); key("Return") end)
step(500, function() click(1140, 91) end)             -- onglet Signets
step(700, function() shot("09-signets") end)

-- 7. Un modèle écrit à la main : il décode le mot de passe.
step(200, function() click(1200, 420); key("ctrl+a"); key("BackSpace"); typeLines(FILE_TEMPLATE) end)
step(400, function() key("F5") end)
step(800, function() click(965, 654) end)             -- attendu
step(400, function() click(1030, 602) end)            -- Tableau de structures
step(800, function() shot("09-mon-modele") end)

-- 8. Le même modèle sur la mémoire du programme lancé (hexTemplate, comme « Appliquer à : crackme+2048 »).
local launched = false
step(300, function()
  print("lancement de crackme")
  dbg.onStop(function(ev)
    if launched then return end
    launched = true
    print("arrêt", ev.reason, describe(ev.address))
    -- hexTemplate montre la mémoire et y applique le modèle (même avec un fichier ouvert) ; pour la capture, la base
    -- est réécrite sous la forme « Appliquer à : crackme+2048 » (clic dans la vue mémoire, texte et Entrée).
    hexTemplate(address("crackme+2048"), MEMORY_TEMPLATE)
    local actions = {
      {1500, function() click(200, 700) end},
      {400, function() click(1250, 281); key("ctrl+a"); typeText("crackme+2048"); key("Return") end},
      {800, function() click(965, 654) end},
      {400, function() click(1030, 602) end},
      {800, function() shot("09-memoire"); dbg.kill(); quit(0) end},
    }
    local function go(i)
      if not actions[i] then return end
      local t
      t = every(actions[i][1], function() stopTimer(t); actions[i][2](); go(i + 1) end)
    end
    go(1)
  end)
  local ok, err = pcall(launch, DIR .. "/crackme", {stdin = DIR .. "/entree.txt"})
  print("launch", ok, err)
end)

run(1)
