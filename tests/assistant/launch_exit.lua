-- Lancement et fin d'un programme : raison d'un échec de lancement, code de sortie et signal fatal (journal,
-- ev.message, ev.code, ev.signal), environnement transmis sans le QT_QPA_PLATFORM posé par --headless.
-- Lancé sans QT_QPA_PLATFORM dans l'environnement (DollyDbg le pose pour lui-même).
local function fail(message)
    print("FAIL " .. message)
    dbg.kill()
    quit(1)
end

-- Fichier sans droit d'exécution, puis fichier absent : la raison est donnée.
local path = os.tmpname()
local f = assert(io.open(path, "w"))
f:write("#!/bin/sh\nexit 0\n")
f:close()
local ok, err = pcall(launch, path)
os.remove(path)
if ok or not tostring(err):find("chmod +x", 1, true) then return fail("fichier non exécutable : " .. tostring(err)) end
ok, err = pcall(launch, path)
if ok or not (tostring(err):find("introuvable", 1, true) or tostring(err):find("not found", 1, true)) then return fail("fichier absent : " .. tostring(err)) end

local phase, stops = "code", 0
dbg.onStop(function(ev)
    stops = stops + 1
    if ev.reason == "step" and stops == 1 then
        if phase == "kill" then
            if not dbg.kill() then fail("dbg.kill") end
        else
            dbg.continue()
        end
        return
    end
    if ev.reason ~= "exited" then return fail("arrêt inattendu : " .. ev.reason) end
    if phase == "code" then
        -- 7 : QT_QPA_PLATFORM absent pour le programme lancé.
        if ev.code ~= 7 or not ev.message:find("7", 1, true) then
            return fail("code de sortie : " .. tostring(ev.code) .. " « " .. ev.message .. " »")
        end
        -- Sorties standard et d'erreur reçues (panneau Sortie du programme), séquences de terminal retirées.
        local out = dbg.output()
        if not out:find("sortie standard", 1, true) or not out:find("sortie d'erreur", 1, true) or out:find("\27", 1, true) then
            return fail("sortie du programme : « " .. out .. " »")
        end
        phase, stops = "kill", 0
        launch("/bin/sh", {"-c", "sleep 30"})
    else
        if ev.code ~= nil or ev.signal ~= 9 or not ev.message:find("SIGKILL", 1, true) then
            return fail("fin par dbg.kill : " .. tostring(ev.code) .. " " .. tostring(ev.signal) .. " « " .. ev.message .. " »")
        end
        print("PASS raison du lancement refusé, code de sortie, sorties du programme et signal fatal")
        quit(0)
    end
end)
every(15000, function() fail("délai dépassé (" .. phase .. ")") end)
launch("/bin/sh", {"-c", [[printf 'sortie standard\n\033[1msortie\033[0m '; echo "sortie d'erreur" >&2; test -z "$QT_QPA_PLATFORM" && exit 7 || exit 8]]})
