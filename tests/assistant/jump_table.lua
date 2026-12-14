-- jump_table : cas d'un switch (testgame, tally) retrouvés depuis la fonction, puis depuis la table donnée à la main.
-- Variable : TARGET (testgame).
local done = false
local function finish(ok, message)
    if done then return end
    done = true
    print((ok and "PASS " or "FAIL ") .. message)
    dbg.kill()
    quit(ok and 0 or 1)
end
dbg.onStop(function()
    every(200, function()
        if done then return end
        local f = ai.tool("list_functions", {filter = "tally"})
        if f:find("^error:") then return end -- analyse en cours
        local at = f:match("^(%x+)")
        if not at then return finish(false, "tally introuvable : " .. f) end
        local found = ai.tool("jump_table", {address = at})
        local table = found:match("^jump table at (%x+)")
        if not table or not found:find("7 case%(s%)") or not found:find("case 2 → %x+ %(tally%+%x+%): xor dword ptr") then
            return finish(false, "depuis la fonction : " .. found)
        end
        local given = ai.tool("jump_table", {address = at, table = table, entry = "rel32", count = 7})
        if not given:find("7 case%(s%)") or not given:find("case 0 → ") then return finish(false, "table donnée : " .. given) end
        if not ai.tool("jump_table", {address = "0"}):find("^error:") then return finish(false, "adresse sans table acceptée") end
        finish(true, "cas du switch de tally lus")
    end)
end)
every(20000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
