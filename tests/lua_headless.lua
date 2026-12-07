-- DollyDbg - scénario de test sans interface (dollydbg --headless --script) : lancement, point d'arrêt, surveillance
-- de données, fin du programme. $TESTGAME : chemin de testgame. Code de retour 0 si les quatre arrêts attendus ont lieu.
local stage = 0
local G_WORLD = "testgame+" .. os.getenv("G_WORLD") -- adresse de la variable g_world dans le module
dbg.onStop(function(ev)
  stage = stage + 1
  print("arrêt " .. stage .. " : " .. ev.reason .. " en " .. describe(ev.address))
  if stage == 1 then
    local rs, exec = regions(), 0
    for _, r in ipairs(rs) do if r.exec then exec = exec + 1 end end
    print(#rs .. " régions, dont " .. exec .. " exécutables")
    print("breakpoint main : " .. tostring(dbg.breakpoint("main")))
    dbg.continue()
  elseif stage == 2 then
    dbg.removeBreakpoint("main")
    print("g_world avant : " .. hex(readQword(G_WORLD)))
    print("watch g_world : " .. tostring(dbg.watch(G_WORLD, 8, "w")))
    dbg.continue()
  elseif stage == 3 then
    if readQword(G_WORLD) == 0 then quit(2) end
    print("g_world après : non nul")
    print("unwatch : " .. tostring(dbg.unwatch(G_WORLD)))
    print("kill : " .. tostring(dbg.kill()))
    dbg.continue()
  else
    quit(stage == 4 and ev.reason == "exited" and 0 or 3)
  end
end)
launch(os.getenv("TESTGAME"))
