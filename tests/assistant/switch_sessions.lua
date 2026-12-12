-- Un rappel de fin peut ouvrir un nouveau programme avant le retour dans la boucle Qt.
-- Un détachement explicite peut également laisser une notification dans cette boucle.
local first = assert(os.getenv("FIRST"))
local next_program = assert(os.getenv("NEXT_PROGRAM"))
local stage = "first entry"
local model = os.getenv("DOLLYDBG_TEST_SESSION_MODEL")
if model then ai.model(model) end
local pid, entry, following
local condition_calls = 0
local conditions = setmetatable({}, {__mode = "v"})

local function fail(message)
    print("FAIL " .. stage .. " : " .. message)
    dbg.kill()
    quit(1)
end

local function verify_stop(event)
    if event.reason ~= "step" or event.thread ~= pid or not dbg.stopped() then return false end
    local state = ai.tool("debug_state")
    return state:find("pid " .. pid .. ",", 1, true) and dbg.registers().rip == event.address
end

local function stop_on_comparison()
    stage = "fourth breakpoint"
    local function condition()
        condition_calls = condition_calls + 1
        return true
    end
    conditions[1] = condition
    if not dbg.breakpoint(address("compare_equal"), false, condition) then fail("point d’arrêt absent"); return end
    dbg.continue()
end

dbg.onBreak(function(regs)
    if not regs or regs.rip ~= address("compare_equal") then fail("point d’arrêt inattendu"); return false end
    if stage == "fifth breakpoint" then return false end
    if stage ~= "fourth breakpoint" or condition_calls ~= 1 then fail("condition du point absente"); return false end
    stage = "fifth entry"
    pid = launch(next_program)
    return true  -- cette demande de reprise appartenait à la session précédente
end)

dbg.onStop(function(event)
    if stage == "first entry" then
        if not verify_stop(event) then fail(event.reason); return end
        stage = "first exit"
        dbg.kill()
    elseif stage == "first exit" then
        if event.reason ~= "exited" then fail(event.reason); return end
        stage = "second entry"
        pid = launch(next_program)
    elseif stage == "second entry" then
        if not verify_stop(event) or event.address ~= address("prepare_flags") then fail(event.reason); return end
        entry = event.address
        stage = "third entry"
        dbg.detach()
        pid = launch(next_program)
    elseif stage == "third entry" then
        if not verify_stop(event) or event.address ~= entry then fail(event.reason); return end
        local _, size = disassemble(entry)
        following = entry + size
        stage = "third step"
        dbg.step()
    elseif stage == "third step" then
        if not verify_stop(event) or event.address ~= following then fail(event.reason); return end
        if not dbg.kill() then fail("terminaison refusée"); return end
        -- Le moteur travaille dans son propre fil. Garder l'événement de fin dans la
        -- file Qt et changer de cible avant toute livraison dans le fil du script.
        local deadline = os.clock() + 2
        while dbg.stopped() and os.clock() < deadline do end
        if dbg.stopped() then fail("la cible ne s’est pas terminée"); return end
        stage = "fourth entry"
        pid = launch(next_program)
    elseif stage == "fourth entry" then
        if not verify_stop(event) or event.address ~= entry then fail(event.reason); return end
        if model then
            stage = "model reply"
            ai.ask("Lis l’état du débogueur. Indique uniquement le PID en décimal et l’adresse d’arrêt actuelle en hexadécimal " ..
                   "sur deux lignes « PID = ... » et « PC = ... ».", function(reply, err)
                if not reply then fail(tostring(err)); return end
                print(reply)
                local plain = reply:gsub("[*`]", "")
                local reported_pid, pc = plain:match("^%s*PID%s*=%s*(%d+)%s*\n%s*PC%s*=%s*0[xX](%x+)%s*$")
                if tonumber(reported_pid) ~= pid or tonumber(pc, 16) ~= entry or not dbg.stopped() then
                    fail("le PID ou le registre d’instruction annoncé appartient à un autre arrêt"); return
                end
                stop_on_comparison()
            end)
        else
            stop_on_comparison()
        end
    elseif stage == "fifth entry" then
        if not verify_stop(event) or event.address ~= entry then fail(event.reason); return end
        collectgarbage("collect")
        if conditions[1] then fail("le débogueur conserve l’ancien rappel de condition"); return end
        if not dbg.condition(address("compare_equal"), "") then fail("point de session non restauré"); return end
        stage = "fifth breakpoint"
        dbg.continue()
    elseif stage == "fifth breakpoint" then
        if event.reason ~= "breakpoint" or event.address ~= address("compare_equal") or condition_calls ~= 1 then
            fail("le point restauré a hérité du rappel Lua de la session précédente"); return
        end
        local _, size = disassemble(event.address)
        if not dbg.breakpoint(event.address + size, false, function()
            stage = "sixth entry"
            pid = launch(next_program)
            return true
        end) then fail("point suivant absent"); return end
        stage = "fifth condition"
        dbg.continue()
    elseif stage == "sixth entry" then
        if not verify_stop(event) or event.address ~= entry then fail(event.reason); return end
        stage = "sixth detach"
        dbg.detach()
    elseif stage == "sixth detach" and event.reason == "detached" and not dbg.stopped() then
        print("PASS Six sessions successives, dernier programme arrêté au point d’entrée et aucun ancien rappel exécuté.")
        quit(0)
    else
        fail(event.reason)
    end
end)
every(model and 120000 or 5000, function() fail("notification attendue absente") end)
pid = launch(first)
