-- Noms des adresses (crackme) : souches PLT, symboles sans taille bornés à leur section, variables de données,
-- étiquette bornée à sa fonction, taille des fonctions, chaînes sans doublon. Variable : TARGET (crackme).
local done = false
local function finish(ok, message)
    if done then return end
    done = true
    print((ok and "PASS " or "FAIL ") .. message)
    dbg.kill()
    quit(ok and 0 or 1)
end
local function expect(cond, message)
    if not cond then finish(false, message) end
    return cond
end
dbg.onStop(function()
    every(200, function()
        if done then return end
        local fns = ai.tool("list_functions", {})
        if fns:find("^error:") then return end -- analyse en cours
        -- Appel PLT : nommé comme dans le CPU, pas « _init+70 ».
        local plt = address("fflush@plt")
        local d = describe(plt)
        if not expect(d:find("^fflush@plt %(") , "describe(fflush@plt) : " .. d) then return end
        d = describe(plt + 4)
        if not expect(d:find("^fflush@plt%+4 %("), "describe(fflush@plt+4) : " .. d) then return end
        -- _fini (taille 0 dans .symtab) ne nomme rien au-delà de .fini.
        d = describe(address("_fini") + 0x20)
        if not expect(not d:find("_fini"), "après _fini : " .. d) then return end
        -- Variable de données (tableau expected de .rodata).
        d = describe(address("expected") + 2)
        if not expect(d:find("^expected%+2 %("), "describe(expected+2) : " .. d) then return end
        -- Tailles : checkPassword (0x44), _fini (0xD), et le tableau expected (10 octets).
        -- 0x44 ici, 0x43 avec un autre compilateur : la taille suit le code, pas le segment.
        local cp = tonumber(fns:match("size=(%d+) [^\n]* checkPassword") or "0")
        if not expect(cp >= 0x38 and cp <= 0x50, "taille de checkPassword : " .. fns) then return end
        if not expect(fns:find("size=13 [^\n]* _fini"), "taille de _fini : " .. fns) then return end
        local tables = dataTables()
        local count
        for _, t in ipairs(tables) do
            if t.address == address("expected") then count = t.count end
        end
        if not expect(count == 10, "tableau expected : " .. tostring(count)) then return end
        -- Chaque chaîne une seule fois (pas de copie dans la page du segment de données).
        local strs = ai.tool("list_strings", {filter = "incorrect"})
        local _, n = strs:gsub("Mot de passe incorrect", "")
        if not expect(n == 1, "chaînes : " .. strs) then return end
        -- Étiquette dans main : elle ne déborde pas sur le remplissage qui suit la fin de main.
        -- Décalages tirés de la taille de main (elle change avec le compilateur).
        local main = address("main")
        local size = tonumber(fns:match("size=(%d+) [^\n]* main\n") or "0")
        if not expect(size > 0x20, "taille de main : " .. fns) then return end
        ai.tool("set_label", {address = string.format("%X", main + size - 0x10), name = "lab"})
        d = describe(main + size - 8)
        if not expect(d:find("^lab%+8 %("), "dans l'étiquette : " .. d) then return end
        d = describe(main + size + 2)
        if not expect(not d:find("^lab"), "après la fin de main : " .. d) then return end
        finish(true, "noms des souches PLT, de _fini, des données et des étiquettes")
    end)
end)
every(20000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
