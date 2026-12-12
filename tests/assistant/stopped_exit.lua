-- Le thread secondaire de core_worker reçoit SIGABRT pendant que le principal attend.
-- Les deux threads restent en pause jusqu'à la terminaison demandée par le test.
local pid
local stops = 0
dbg.onStop(function(event)
    stops = stops + 1
    if stops == 1 and event.reason == "step" then
        dbg.continue()
    elseif stops == 2 and event.reason == "signal" and event.signal == 6 and event.thread ~= pid then
        local state = ai.tool("debug_state")
        if not dbg.stopped() or not state:find("threads: 2,") or not dbg.kill() then quit(2) end
    elseif stops == 3 and event.reason == "exited" and not dbg.stopped() then
        print("PASS Fin détectée alors que les deux threads étaient arrêtés.")
        quit(0)
    else
        print("Arrêt inattendu : " .. event.reason)
        dbg.kill()
        quit(1)
    end
end)
pid = launch(assert(os.getenv("TARGET")))
