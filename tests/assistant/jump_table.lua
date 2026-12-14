-- jump_table et memory_uses : cas d'un switch (testgame, tally) retrouvés depuis la fonction, puis depuis la table donnée à la main.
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
        -- memory_uses : g_stats[0] (global lu par l'adresse rip du cas 0) est modifié dans tally.
        local code = ai.tool("disassemble", {address = at})
        local global = code:match("add dword ptr %[rip %+ 0x%x+%], 1%s+; %[(%x+)%] g_stats")
        if not global then return finish(false, "accès global introuvable : " .. code) end
        local uses = ai.tool("memory_uses", {address = at, location = global, size = 4})
        if not uses:find("^%d+ access") or not uses:find("write  add dword ptr") then return finish(false, "memory_uses global : " .. uses) end
        if not ai.tool("memory_uses", {address = at, location = "rsp+0x4000"}):find("^no instruction") then
            return finish(false, "emplacement absent signalé à tort")
        end
        finish(true, "cas du switch de tally lus, accès à g_stats trouvés")
    end)
end)
every(20000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
