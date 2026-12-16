-- DollyDbg - API Lua des scripts (dollydbg --headless --clean-settings --ai-url … --ai-model … --script) : réglages
-- vierges, ai.ask sans serveur, noms complets dans les adresses, patchs de l'onglet Patchs, table de triche, recherche
-- de valeurs, panneau Résultats et filtres, Relancer et Terminer. $TESTGAME : chemin de testgame. Code 0 si tout passe.
local function check(ok, code, what)
  if not ok then
    print("ÉCHEC " .. code .. " : " .. tostring(what))
    dbg.kill()
    quit(code)
    error("arrêt du scénario")
  end
end
local G_WORLD = "g_world"
local stage, firstPid = 0, nil

local function patches()
  local list = {}
  for _, p in ipairs(_G.patches()) do list[#list + 1] = p end
  return list
end

local function analysed()
  local ok, list = pcall(functions)
  return ok and #list > 0
end

local function entryChecks()
  -- Noms complets (C++ démanglé) : sans ou avec guillemets, avec décalage.
  local takeDamage = address("takeDamage")
  check(address("takeDamage(Player*, int)") == takeDamage, 30, "nom complet")
  check(address('"takeDamage(Player*, int)"+4') == takeDamage + 4, 31, "nom complet entre guillemets")
  -- Décompilateur : C, nom et début de la fonction ; une raison quand l'adresse n'est pas lisible.
  local c, name, start = decompile(takeDamage + 4)
  check(c and c:find("Player *p", 1, true) and c:find("p->health", 1, true), 93, c or name)
  check(start == takeDamage and name:find("takeDamage", 1, true), 94, name)
  local none, why = decompile(16)
  check(none == nil and type(why) == "string" and #why > 0, 95, "raison du refus : " .. tostring(why))
  check(not pcall(address, "takeDamage(Player*"), 32, "parenthèse non fermée acceptée")

  -- Patchs : appliqué (onglet Patchs), désactivé, réappliqué, oublié.
  local at = address("tally")
  local before = readBytes(at, 2)
  check(patch(at, "nop; nop"), 40, "patch assembleur")
  check(readByte(at) == 0x90 and readByte(at + 1) == 0x90, 41, "octets du patch")
  local list = patches()
  check(#list == 1 and list[1].active and list[1].address == at and list[1].patched == "90 90", 42, "liste des patchs")
  check(unpatch(at), 43, "désactivation")
  check(readByte(at) == before[1] and readByte(at + 1) == before[2], 44, "octets d'origine")
  list = patches()
  check(#list == 1 and not list[1].active, 45, "patch désactivé gardé")
  check(repatch(at), 46, "réapplication")
  check(readByte(at) == 0x90, 47, "octets réappliqués")
  check(unpatch(at, true) and #patches() == 0, 48, "patch oublié")
  check(patch(at, {0xCC}) and readByte(at) == 0xCC and unpatch(at, true), 49, "patch en octets")
  check(patch(at, {bytes = "90"}) and readByte(at) == 0x90 and unpatch(at, true), 50, "patch en hexadécimal")
  local ok, why = patch(at, "pas_une_instruction")
  check(not ok and why and #why > 0, 51, "instruction invalide acceptée")
  check(not repatch(at), 52, "réapplication sans patch")

  -- Table de triche : ligne de script, enregistrement, rechargement, activation.
  local row = addScript("Script du test", "[ENABLE]\n[DISABLE]\n")
  local entries = tableEntries()
  check(row == #entries and entries[row].kind == "script" and not entries[row].active, 60, "ligne de script")
  local file = os.tmpname() .. ".cmt"
  saveTable(file)
  check(loadTable(file) == row, 61, "rechargement de la table")
  os.remove(file)
  check(setActive("Script du test") and tableEntries()[row].active, 62, "activation du script")
  setActive(row, false)

  -- Recherche de valeurs (panneau) : première recherche, recherche suivante, résultats.
  local world = address(G_WORLD)
  local function found()
    for _, r in ipairs(scan.results(1000)) do
      if r.address == world then return r end
    end
  end
  writeInteger(G_WORLD, 0x5EED1234)
  local n = scan.first({value = "5EED1234", hex = true, type = "int32"})
  check(n and n >= 1 and found(), 70, "première recherche : " .. tostring(n))
  writeInteger(G_WORLD, 0x5EED1233)
  n = scan.next({compare = "decreased"})
  check(n and n >= 1 and scan.count() == n and found(), 71, "recherche suivante")
  check(tonumber(found().value) == 0x5EED1233 or found().value:upper() == "5EED1233", 72, "valeur lue : " .. found().value)
  local none, err = scan.next({compare = "pas_une_comparaison"})
  check(none == nil and err:find("pas_une_comparaison", 1, true), 73, "comparaison inconnue")
  scan.reset()
  check(scan.count() == 0, 74, "nouvelle recherche")
  writeQword(G_WORLD, 0)

  -- Panneau Résultats et filtres.
  ui.results("Adresses du test", {address("main"), {address = "tally", kind = "appel"}})
  check(ui.references("takeDamage"), 80, "références")
  check(ui.fieldAccesses(8, "main"), 81, "accès au champ")
  check(ui.filter("functions", "tally") and ui.filter("results", "main"), 82, "filtre")
  check(not ui.filter("cpu", "x"), 83, "filtre d'un panneau sans filtre")
end

dbg.onStop(function(ev)
  stage = stage + 1
  print("arrêt " .. stage .. " : " .. ev.reason)
  if stage == 1 then
    firstPid = process().pid
    -- L'analyse du module principal se termine en arrière-plan.
    local timer
    timer = every(100, function()
      if not analysed() then return end
      stopTimer(timer)
      entryChecks()
      print("API : ok")
      check(dbg.restart(), 90, "Relancer")
    end)
  elseif stage == 2 then
    check(process().pid ~= firstPid, 91, "même processus après Relancer")
    check(dbg.terminate(), 92, "Terminer")
  else
    quit(stage == 3 and ev.reason == "exited" and 0 or 93)
  end
end)

-- Réglages vierges, serveur et modèle donnés par la ligne de commande.
check(ai.model() == "modele-du-test", 10, "modèle : " .. ai.model())
check(ai.server() == "http://127.0.0.1:9", 11, "serveur : " .. ai.server())
check(#tableEntries() == 0, 12, "table non vierge")
-- Serveur injoignable : la réponse est une erreur, pas une attente sans fin.
ai.ask("Que fait ce programme ?", function(answer, err)
  check(answer == nil and err and #err > 0, 13, "ai.ask sans serveur")
  print("ai.ask sans serveur : " .. err)
  launch(os.getenv("TESTGAME"))
end, {timeout = 20})
