-- Alterne la fermeture immédiate, la notification de fin et la sortie depuis un minuteur.
local mode = assert(os.getenv("EXIT_MODE"))
local killed = false
local function finish()
    print("PASS lifecycle " .. mode)
    quit(23)
    quit(42) -- le premier code doit être conservé
end
assert(not dbg.kill(), "aucun programme n'est ouvert")
dbg.onStop(function(ev)
    if not killed then
        assert(ev.reason == "step", ev.reason)
        killed = true
        assert(dbg.kill())
        assert(dbg.kill(), "fin déjà demandée")
        if mode == "immediate" then finish() end
        return
    end
    assert(ev.reason == "exited" and ev.signal == 9, ev.message)
    if mode == "timer" then every(10, finish) else finish() end
end)
every(7000, function() quit(1) end)
launch("/bin/sleep", {"15"})
