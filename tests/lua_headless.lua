-- DollyDbg - scénario de test sans interface (dollydbg --headless --script) : lancement, point d'arrêt, surveillance
-- de données, fin du programme. $TESTGAME : chemin de testgame. Code de retour 0 si les cinq arrêts attendus ont lieu.
local stage = 0
local G_WORLD = "g_world" -- variable globale de testgame, désignée par son nom
dbg.onStop(function(ev)
  stage = stage + 1
  local location = ev.reason == "exited" and "" or (" en " .. describe(ev.address))
  print("arrêt " .. stage .. " : " .. ev.reason .. location)
  if stage == 1 then
    local rs, exec = regions(), 0
    for _, r in ipairs(rs) do if r.exec then exec = exec + 1 end end
    print(#rs .. " régions, dont " .. exec .. " exécutables")
    print("breakpoint main : " .. tostring(dbg.breakpoint("main")))
    dbg.continue()
  elseif stage == 2 then
    local stop = ai.tool("debug_state")
    if not stop:find('"kind":"execute"', 1, true) or not stop:find('"id":' .. ev.breakpoint, 1, true) then
      print(stop); quit(23); return
    end
    dbg.removeBreakpoint("main")
    -- Outils de l'assistant (sans modèle) : désassemblage de main et état du débogueur.
    if not ai.tool("disassemble", {address = "main", count = 3}):find("push") then quit(5) end
    if not ai.tool("debug_state"):find("main") then quit(6) end
    local stacks = ai.tool("thread_stacks", {thread_id = ev.thread})
    if not stacks:find("thread " .. ev.thread .. " %(selected%)") or not stacks:find("#0 0x%x+ main") then print(stacks); quit(19) end
    local vars = ai.tool("frame_variables", {thread_id = ev.thread, frame = 0})
    if not vars:find("argument argc %(int%) = 2") or vars:find("#1 ") then print(vars); quit(20) end
    for _, args in ipairs({{tid = ev.thread}, {frame = 1}, {thread_id = "bad"}, {thread_id = 0}, {thread_id = 4294967296}}) do
      if not ai.tool("thread_stacks", args):find("^error:") then quit(21) end
    end
    for _, frame in ipairs({-1, 24, 0.5}) do
      if not ai.tool("frame_variables", {frame = frame}):find("^error:") then quit(22) end
    end
    -- Arguments lus dans DWARF (testgame est compilé avec -g).
    if not ai.tool("debug_state"):find("argument argc %(int%) = 2") then quit(15) end -- lancé avec --fast
    if not ai.tool("disassemble", {address = "nulle_part"}):find("^error") then quit(7) end
    -- Pas de note de secret chiffré dans main de testgame (initialisations de structure, sans clé XOR).
    if ai.tool("disassemble", {address = "main"}):find("constant bytes") then quit(14) end
    -- decode_bytes : XOR glissant (clé 0x5a, pas 7) sur les immédiats de dollytest02 → « x0r_1s_w34k_42 ».
    if not ai.tool("decode_bytes", {bytes = "q:fcdb0e47301a5122 d:f8cbada1 w:879a", key = "5a", key_step = 7}):find('"x0r_1s_w34k_42"') then quit(13) end
    if not ai.tool("trace_summary"):find("^error") then quit(8) end -- pas encore de trace
    print("outils de l'assistant : ok")
    dbg.trace(12, true) -- courte : main écrit g_world (surveillée ensuite) vers sa 27e instruction
  elseif stage == 3 then
    -- Outils de trace de l'assistant : résumé, lecture filtrée et suivi de données.
    local summary = ai.tool("trace_summary")
    if not summary:find("12 instructions recorded") or not summary:find("main") then print(summary); quit(9) end
    -- endbr64 : main compilé avec -fcf-protection (par défaut sous Ubuntu).
    local first = ai.tool("trace_read", {first = 1, count = 3})
    if not first:find("#1 %x+  push") and not first:find("#1 %x+  endbr64") then print(first); quit(10); return end
    if not ai.tool("trace_read", {address = "main", count = 5}):find("^#1 ") then quit(11) end
    if not ai.tool("trace_slice", {index = 2}):find("line%(s%)") then quit(12) end
    print("outils de trace de l'assistant : ok")
    print("g_world avant : " .. hex(readQword(G_WORLD)))
    print("watch g_world : " .. tostring(dbg.watch(G_WORLD, 8, "w")))
    dbg.continue()
  elseif stage == 4 then
    local stop = ai.tool("debug_state")
    if not stop:find('"kind":"write"', 1, true) or not stop:find('"length":8', 1, true) then
      print(stop); quit(24); return
    end
    if readQword(G_WORLD) == 0 then quit(2) end
    print("g_world après : non nul")
    print("unwatch : " .. tostring(dbg.unwatch(G_WORLD)))
    print("kill : " .. tostring(dbg.kill()))
  else
    quit(stage == 5 and ev.reason == "exited" and 0 or 3)
  end
end)
-- Politique des signaux (réglages isolés en --headless) : nom court, réglage relu.
if dbg.signal("segv").name ~= "SIGSEGV" then quit(16) end
local usr1 = dbg.signal("usr1", {stop = true, pass = false})
if not usr1.stop or usr1.pass or dbg.signal(usr1.code).pass then quit(17) end
if pcall(dbg.signal, "pas_un_signal") then quit(18) end
launch(os.getenv("TESTGAME"), {"--fast"})
