-- Programme compressé par UPX 4+ : le code décompressé est dans un memfd projeté en partage, sans droit
-- d'écriture (r-xs). Points d'arrêt logiciels, patchs, pas par-dessus un appel et retour de fonction doivent y
-- marcher, sans laisser le programme filer jusqu'au bout. Variable : TARGET (crackme.upx).
-- Aussi : ld.so.cache, projeté par le chargeur, n'est pas un module.
local step, main, call, after = 0
local function finish(ok, message)
    print((ok and "PASS " or "FAIL ") .. message)
    if not ok then dbg.kill() end
    quit(ok and 0 or 1)
end
local function expect(cond, message) if not cond then finish(false, message) end return cond end

-- Première instruction « call » à partir de 'a' (dans les 64 suivantes), et sa longueur.
local function nextCall(a)
    for _ = 1, 64 do
        local text, len = disassemble(a)
        if not text then return nil end
        if text:find("^call") then return a, len end
        a = a + len
    end
end

dbg.onStop(function(ev)
    step = step + 1
    if step == 1 then
        if not expect(ev.reason == "step", "arrêt initial : " .. ev.reason) then return end
        dbg.runToUnpacked()
    elseif step == 2 then
        -- _start : « lea rdi, [main] » puis l'appel de __libc_start_main.
        local a = ev.address
        for _ = 1, 32 do
            local text, len = disassemble(a)
            if not text then break end
            local sign, disp = text:match("^lea rdi, %[rip ([+-]) (0x%x+)%]")
            if sign then
                main = a + len + (sign == "+" and 1 or -1) * tonumber(disp)
                break
            end
            a = a + len
        end
        if not expect(main, "main introuvable depuis " .. string.format("%X", ev.address)) then return end
        local shared = false
        for _, r in ipairs(regions()) do
            if main >= r.base and main < r.base + r.size and (r.file or ""):find("memfd") then shared = true end
        end
        if not shared then print("(UPX sans memfd : code décompressé en mémoire privée)") end
        -- Fichier de données projeté par le chargeur (encore là à ce moment) : pas un module.
        for _, m in ipairs(modules()) do
            if not expect(not m.name:find("ld.so.cache", 1, true), "ld.so.cache donné pour un module") then return end
        end
        if not expect(writeByte(main, readByte(main)), "écriture refusée dans le memfd") then return end
        if not expect(dbg.breakpoint(main, false), "point d'arrêt logiciel refusé sur main") then return end
        dbg.continue()
    elseif step == 3 then
        if not expect(ev.reason == "breakpoint" and ev.address == main, "main non atteint : " .. ev.reason) then return end
        dbg.removeBreakpoint(main)
        local len
        call, len = nextCall(main)
        if not expect(call, "aucun appel dans main") then return end
        after = call + len
        expect(dbg.breakpoint(call, false), "point d'arrêt logiciel refusé sur l'appel")
        dbg.continue()
    elseif step == 4 then
        if not expect(ev.address == call, "appel non atteint : " .. ev.reason) then return end
        dbg.removeBreakpoint(call)
        dbg.stepOver()
    elseif step == 5 then
        if not expect(ev.reason ~= "exited" and ev.address == after,
                      "pas par-dessus l'appel : " .. ev.reason .. string.format(" en %X au lieu de %X", ev.address, after)) then return end
        dbg.runToRet()
    elseif step == 6 then
        local text = ev.reason ~= "exited" and disassemble(ev.address) or ""
        if not expect(text == "ret", "retour de main non atteint : " .. ev.reason .. " " .. tostring(text)) then return end
        dbg.continue()
    elseif step == 7 then
        -- fgets sur /dev/null : main rend 2.
        if not expect(ev.reason == "exited" and ev.code == 2, "fin : " .. ev.reason .. " code " .. tostring(ev.code)) then return end
        finish(true, "points d'arrêt, pas et retour dans le code décompressé (" .. ev.message .. ")")
    end
end)
every(20000, function() finish(false, "délai dépassé à l'étape " .. step) end)
launch(assert(os.getenv("TARGET")), {stdin = "/dev/null"})
