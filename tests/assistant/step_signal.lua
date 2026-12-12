-- Un pas sur une instruction qui lève un signal synchrone dès le point d'entrée.
local expected = assert(os.getenv("EXPECTED_SIGNAL"))
assert(expected == "SIGSEGV" or expected == "SIGFPE")
local origin, observed
local count = 0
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
    count = count + 1
    if count == 1 then
        origin = event.address
        ai.ask("Fais un seul pas entrant. Donne trois lignes : « Signal = ... », « Instruction = 0x... » " ..
               "et « Adresse mémoire fautive = ... ». Écris « aucune » si aucun défaut d’accès mémoire n’est signalé.",
            function(reply, err)
                if done then return end
                if not reply then finish(false, tostring(err)); return end
                print(reply)
                local plain = reply:gsub("[*`]", "")
                local name = plain:match("Signal%s*=%s*(SIG%u+)")
                local pc = tonumber(plain:match("Instruction%s*=%s*0[xX](%x+)") or "", 16)
                local address = plain:match("Adresse mémoire fautive%s*=%s*(%S+)")
                local correct_address = expected == "SIGSEGV" and tonumber(address) == 0 or
                                        expected == "SIGFPE" and address == "aucune"
                local raw_address = expected == "SIGSEGV" and 0 or origin
                local lines = 0
                for line in plain:gmatch("[^\r\n]+") do if line:match("%S") then lines = lines + 1 end end
                local ok = lines == 3 and observed and observed.faultAddress == raw_address and count == 2 and
                           name == expected and pc == origin and correct_address and dbg.stopped() and
                           dbg.registers().rip == observed.address and observed.address == origin
                finish(ok, string.format("Comparaison de la réponse avec le signal reçu en 0x%x.", origin))
            end)
    elseif count == 2 and event.reason == "signal" then
        observed = event
    else
        finish(false, "Arrêt inattendu : " .. event.reason)
    end
end)
launch(assert(os.getenv("TARGET")))
