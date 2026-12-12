-- Essai avec un vrai modèle local. TESTGAME désigne le programme de démonstration compilé.
-- Le scénario contrôle l'ID annoncé, le maintien à l'arrêt, puis l'adresse effectivement atteinte.
local stage = "entry"
local claimed_id, claimed_address
local function finish(ok, message)
    stage = "done"
    print((ok and "PASS " or "FAIL ") .. message)
    dbg.kill()
    quit(ok and 0 or 1)
end

ai.model(assert(os.getenv("MODEL")))
ai.allowActions(true)
dbg.onStop(function(event)
    if stage == "done" then return end
    if stage == "entry" then
        local origin = event.address
        stage = "asking"
        ai.ask("Pose un point d’arrêt sur main avec la condition rip != 0. Garde le programme en pause là où il est. " ..
               "Donne les trois champs « Point : #numéro », « Adresse du point : 0x… » et « Adresse de pause : 0x… ».", function(reply, err)
            if stage ~= "asking" then return end
            if not reply then finish(false, tostring(err)); return end
            print(reply)
            local plain = reply:gsub("[*`]", ""):lower()
            claimed_id = tonumber(plain:match("point%s*:%s*#(%d+)"))
            claimed_address = tonumber(plain:match("adresse du point%s*:%s*0x(%x+)") or "", 16)
            local claimed_stop = tonumber(plain:match("adresse de pause%s*:%s*0x(%x+)") or "", 16)
            if not claimed_id or claimed_address ~= address("main") then
                finish(false, "Numéro ou adresse annoncée incorrecte.")
            elseif claimed_stop ~= origin then
                finish(false, "Adresse de pause annoncée incorrecte.")
            elseif not dbg.stopped() or dbg.registers().rip ~= origin then
                finish(false, "Le programme a changé d’arrêt pendant la pose.")
            else
                local list = ai.tool("list_breakpoints", {id = claimed_id})
                if not list:find('"location":"main"', 1, true) or not list:find('"current_condition":"rip != 0"', 1, true) then
                    finish(false, "Point annoncé absent de la configuration demandée.")
                    return
                end
                stage = "checking"
                dbg.continue()
            end
        end)
    elseif stage == "checking" then
        local hit = event.reason == "breakpoint" and event.address == claimed_address and event.breakpoint == claimed_id
        finish(hit, "Comparaison du point annoncé avec l’arrêt sur main.")
    else
        finish(false, "Un nouvel arrêt est arrivé pendant la réponse.")
    end
end)
launch(assert(os.getenv("TESTGAME")), {"--fast"})
