-- Trois appels successifs. Chaque adresse de retour a aussi un point d'arrêt utilisateur.
local base, stage, predicates, handlers = 0, 0, 0, 0
local done = false
local function finish(ok, message)
    if done then return end
    done = true
    print((ok and "PASS " or "FAIL ") .. message)
    dbg.kill()
    quit(ok and 0 or 1)
end
dbg.onBreak(function(regs)
    handlers = handlers + 1
    if stage ~= 2 or regs.rip ~= base + 10 then finish(false, "Rappel inattendu du point d’arrêt.") end
    return true
end)
dbg.onStop(function(event)
    if done then return end
    if stage == 0 then
        base = address("call_sequence")
        if event.address ~= base or not dbg.breakpoint(base + 5, false, function()
            predicates = predicates + 1
            return false
        end) or not dbg.breakpoint(base + 10) or not dbg.breakpoint(base + 15) or
            not dbg.condition(base + 15, "rax == 0") then finish(false, "Préparation des points."); return end
    else
        local expected = base + stage * 5
        if event.address ~= expected or dbg.registers().rip ~= expected or not dbg.stopped() or event.reason ~= "step" or
           event.breakpoint ~= 0 or not event.reachedRunTarget or predicates ~= 1 or handlers ~= (stage >= 2 and 1 or 0) then
            finish(false, "Cible du pas ou rappel incorrect à l’appel " .. stage .. "."); return
        end
        if stage == 3 then
            local report = ai.tool("list_breakpoints")
            local _, hits = report:gsub('"hit_count":1[,}]', "")
            finish(hits == 3 and report:find('"stop_reason":"step"', 1, true) and not report:find('"stop_breakpoint_id"', 1, true),
                   "Les trois points ont été comptés et chaque pas s’est arrêté à l’adresse de retour.")
            return
        end
    end
    stage = stage + 1
    dbg.stepOver()
end)
launch(assert(os.getenv("TARGET")))
