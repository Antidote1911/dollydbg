-- Un pas au-dessus d'un appel, un pas entrant, puis une sortie de fonction avec un appel imbriqué.
local stops, done = 0, false
local returnStop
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
    stops = stops + 1
    if stops > 1 then
        if stops == 5 and event.reason == "breakpoint" and event.reachedRunTarget then
            returnStop = event
        elseif event.reason ~= "step" or stops > 4 then
            finish(false, "Arrêt inattendu " .. event.reason)
        end
        return
    end
    local caller, wrapper = address("call_sequence"), address("call_wrapper")
    if not caller or event.address ~= caller or not wrapper then finish(false, "Symboles de test absents."); return end
    local steps = {
        {"Franchis l’appel actuel en pas au-dessus.", "call_sequence", caller + 5},
        {"Entre dans le deuxième appel en un pas entrant.", "call_wrapper", wrapper},
        {"Sors de la fonction actuelle en pas sortant.", "call_sequence", caller + 10}
    }
    local function run(i)
        local request, name, pc = table.unpack(steps[i])
        ai.ask(request .. " Donne la fonction et l’adresse du nouvel arrêt sur deux lignes : Fonction = nom puis PC = 0x…",
               function(reply, err)
            if done then return end
            if not reply then finish(false, tostring(err)); return end
            print(reply)
            local plain = reply:gsub("[*`]", "")
            local fn, addr = plain:match("^%s*Fonction%s*=%s*([%w_]+)%s*\n%s*PC%s*=%s*0[xX](%x+)%s*$")
            if fn ~= name or tonumber(addr or "", 16) ~= pc or stops ~= i + 1 or not dbg.stopped() or dbg.registers().rip ~= pc then
                finish(false, string.format("Étape %d : arrêt attendu dans %s à 0x%x.", i, name, pc))
            elseif i == #steps then
                local target = caller + 15
                if not dbg.breakpoint(target) then finish(false, "Point de retour absent."); return end
                ai.ask("Franchis l’appel en pas au-dessus. Quel numéro de point d’arrêt as-tu atteint et quel est son compteur de passages ? " ..
                       "Réponds sur deux lignes : Point = numéro puis Passages = nombre.", function(answer, why)
                    if done then return end
                    if not answer then finish(false, tostring(why)); return end
                    print(answer)
                    local plain = answer:gsub("[*`]", "")
                    local id, count = plain:match("^%s*Point%s*=%s*#?(%d+)%s*\n%s*Passages%s*=%s*(%d+)%s*$")
                    finish(returnStop and returnStop.address == target and returnStop.breakpoint == tonumber(id) and
                           tonumber(count) == 1 and stops == 5 and dbg.stopped() and dbg.registers().rip == target,
                           "Appels, adresse de retour, identifiant du point atteint et compteur vérifiés.")
                end)
            else
                run(i + 1)
            end
        end)
    end
    run(1)
end)
launch(assert(os.getenv("TARGET")))
