-- Un seul pas sur le programme de démonstration, à partir de son point d'entrée.
local origin, expected, observed
local stop_count = 0
local done = false
local function finish(ok, message)
    if done then return end
    done = true
    print((ok and "PASS " or "FAIL ") .. message)
    dbg.kill()
    quit(ok and 0 or 1)
end

ai.model(assert(os.getenv("MODEL")))
ai.allowActions(true)
dbg.onStop(function(event)
    if done then return end
    stop_count = stop_count + 1
    if stop_count == 1 then
        origin = event.address
        local instruction, size = disassemble(origin)
        -- Le démarrage x86 du testgame commence par endbr64 ou xor ebp, ebp selon la chaîne de compilation.
        if not instruction or not (instruction:match("^endbr") or instruction:match("^xor ")) then
            finish(false, "Instruction d’entrée inattendue : " .. tostring(instruction))
            return
        end
        expected = origin + size
        ai.ask("Exécute exactement une instruction en pas entrant. Donne sur deux lignes « Départ : 0x… » et « Arrêt : 0x… ».", function(reply, err)
            if done then return end
            if not reply then finish(false, tostring(err)); return end
            print(reply)
            local plain = reply:gsub("[*`]", "")
            local from = tonumber(plain:match("Départ%s*:%s*0[xX](%x+)") or "", 16)
            local to = tonumber(plain:match("Arrêt%s*:%s*0[xX](%x+)") or "", 16)
            local lines = 0
            for line in plain:gmatch("[^\r\n]+") do if line:match("%S") then lines = lines + 1 end end
            local ok = lines == 2 and stop_count == 2 and from == origin and to == expected and observed == expected
                       and dbg.stopped() and dbg.registers().rip == observed
            finish(ok, string.format("Comparaison des adresses annoncées avec le pas observé de 0x%x à 0x%x.", origin, expected))
        end)
    elseif stop_count == 2 and event.reason == "step" then
        observed = event.address
    else
        finish(false, "Arrêt supplémentaire ou motif inattendu : " .. event.reason)
    end
end)
launch(assert(os.getenv("TESTGAME")), {"--fast"})
