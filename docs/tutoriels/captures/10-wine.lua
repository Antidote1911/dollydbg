-- Captures du tutoriel 10 : testgame.exe (build/pdbtest, avec son PDB) sous Wine.
--
-- Ce script se relance lui-même dans un second DollyDbg (DD_TUTO10 défini) avec :
--   WINEPREFIX               : $WINEPREFIX s'il est défini, sinon un préfixe jetable (créé puis supprimé) ;
--   WINEDLLOVERRIDES         : winemenubuilder.exe=d, pour qu'aucun raccourci ne soit créé sur le bureau ;
--   XDG_CONFIG_HOME          : dossier vide, pour la disposition des panneaux par défaut (pas celle de l'utilisateur).
-- Un préfixe neuf demande une dizaine de secondes de préparation à Wine.

local LANG = os.getenv("TUTO_LANG") or "fr" -- langue de l'interface (« en » : docs/tutorials)

if not os.getenv("DD_TUTO10") then
  -- Le second DollyDbg tourne en arrière-plan et ce script attend son code de sortie sans bloquer : un script
  -- resté bloqué plusieurs secondes (os.execute) fait parfois planter DollyDbg à quit().
  local tmp = io.popen("mktemp -d"):read("l")
  local prefix = os.getenv("WINEPREFIX") or (tmp .. "/wine")
  local cleanup = os.getenv("WINEPREFIX") and "" or string.format("WINEPREFIX='%s' wineserver -k 2>/dev/null; ", prefix)
  os.execute(string.format("mkdir -p '%s/config' '%s'", tmp, prefix))
  os.execute(string.format(
    "(DD_TUTO10=1 WINEPREFIX='%s' WINEDLLOVERRIDES=winemenubuilder.exe=d XDG_CONFIG_HOME='%s/config' " ..
    "'%s/dollydbg' --headless --no-plugins --lang %s --script '%s/docs/tutoriels/captures/10-wine.lua'; " ..
    "echo $? > '%s/rc'; %s) &",
    prefix, tmp, os.getenv("BUILD"), LANG, os.getenv("SRC"), tmp, cleanup))
  every(300, function()
    local f = io.open(tmp .. "/rc")
    if not f then return end
    local rc = f:read("n")
    f:close()
    if not rc then return end
    os.execute(string.format("sleep 1; rm -rf '%s'", tmp))
    quit(rc)
  end)
  return
end

local SHOTS = os.getenv("SHOTS")
local function shot(name, panel)
  local ok, err = ui.screenshot(SHOTS .. "/" .. name .. ".png", panel)
  print(name, ok, err or "")
  return ok
end
local function later(ms, f)
  local id
  id = every(ms, function() stopTimer(id); f() end)
end
every(90000, function() print("délai dépassé"); dbg.kill(); quit(1) end)

ui.resize(1600, 1000)
ui.page("debug")

local phase = "entree"
local steps = 0
dbg.onStop(function(ev)
  local where = describe(ev.address)
  print("arrêt", phase, ev.reason, where)
  if ev.reason == "exited" then print("le programme s'est terminé trop tôt"); quit(1); return end

  if phase == "entree" then
    -- 1. Point d'entrée du .exe (mainCRTStartup), une fois l'analyse du module finie.
    phase = "analyse"
    local timer
    timer = every(300, function()
      if not ai.tool("list_functions", {filter = "takeDamage"}):match("^%x%x%x%x%x+%s") then return end
      stopTimer(timer)
      ui.code(ev.address)
      later(600, function()
        shot("10-point-entree")
        -- 2. Les modules (page Mémoire) : on rogne la colonne Chemin (chemins de la machine).
        ui.page("memory")
        ui.show("modules")
        later(600, function()
          local png = SHOTS .. "/10-modules.png"
          if shot("10-modules", "modules") then
            os.execute(string.format("magick '%s' -crop 500x+0+0 +repage '%s'", png, png))
          end
          -- 3. Les fonctions nommées par le PDB, page Analyse (fenêtre élargie : noms entiers).
          ui.resize(2000, 1000)
          ui.page("analysis")
          ui.show("functions")
          ui.graph(address("takeDamage"))
          ui.code(address("takeDamage"))
          later(1200, function()
            shot("10-fonctions")
            ui.resize(1600, 1000)
            ui.page("debug")
            phase = "bp"
            dbg.breakpoint(address("takeDamage"))
            dbg.continue()
          end)
        end)
      end)
    end)
  elseif phase == "bp" then
    -- 4. Point d'arrêt sur takeDamage, la pile d'appels montre main.
    ui.code(ev.address)
    ui.show("callstack")
    later(600, function()
      shot("10-point-arret")
      dbg.removeBreakpoint(address("takeDamage"))
      phase = "pas"
      dbg.stepOver()
    end)
  elseif phase == "pas" then
    -- 5. Trois pas principaux (F8) : la vie vient d'être retirée (sub dword ptr [rcx+0x10], edx).
    steps = steps + 1
    if steps < 3 then dbg.stepOver(); return end
    ui.code(ev.address)
    later(600, function()
      shot("10-pas-a-pas")
      phase = "dll"
      dbg.breakpoint(address("WaitForSingleObject"))
      dbg.continue()
    end)
  elseif phase == "dll" then
    -- 6. Arrêt dans une DLL de Wine (kernelbase.dll) : l'attente de sleep_for.
    ui.code(ev.address)
    ui.show("callstack")
    later(600, function()
      shot("10-dll")
      dbg.removeBreakpoint(address("WaitForSingleObject"))
      phase = "retour"
      dbg.runToUser()
    end)
  elseif phase == "retour" then
    -- 7. Exécuter jusqu'au code du programme (Alt+F9) : retour dans testgame.exe.
    ui.code(ev.address)
    ui.show("callstack")
    later(600, function()
      shot("10-code-du-programme")
      dbg.kill()
      quit(0)
    end)
  end
end)
launch(os.getenv("BUILD") .. "/pdbtest/testgame.exe")
