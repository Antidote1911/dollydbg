-- Programme compressé par UPX : les outils de l'assistant signalent l'amorce, puis lisent l'image décompressée.
-- Variables : TARGET (programme compressé), EXPECT (texte présent seulement dans le programme d'origine).
local stops, done = 0, false
local function finish(ok, message)
    if done then return end
    done = true
    print((ok and "PASS " or "FAIL ") .. message)
    dbg.kill()
    quit(ok and 0 or 1)
end
local expect = assert(os.getenv("EXPECT"))

dbg.onStop(function(event)
    stops = stops + 1
    if event.reason ~= "step" then return finish(false, "arrêt inattendu : " .. event.reason) end
    every(200, function()
        if done then return end
        local text = ai.tool("list_strings", {filter = expect})
        if text:find("^error:") then return end -- analyse en cours
        if stops == 1 then
            if not text:find("still packed", 1, true) then return finish(false, "compression non signalée : " .. text) end
            stops = 1.5
            dbg.runToUnpacked()
        elseif stops > 2 and text:find('"[^"]*' .. expect) then
            if text:find("still packed", 1, true) then return finish(false, "image encore donnée pour compressée : " .. text) end
            -- decode_table : formule appliquée à chaque enregistrement de la chaîne trouvée.
            local at = text:match('(%x+)  "' .. expect)
            local function decode(size, count, formula)
                return ai.tool("decode_table", {address = at, record_size = size, count = count, formula = formula})
            end
            local odd = expect:gsub("(.).", "%1")
            for _, case in ipairs({
                {1, #expect, "b[0]", expect}, {1, #expect, "((b[0] ^ 0x5A) + 200 - 0xC8) ^ 90", expect},
                {1, #expect, "ror(rol(b[0], 3), 3)", expect}, {2, #expect // 2, "b[0]", odd},
                {1, 4, "65 + i * 2", "ACEG"}, {1, 4, "o[i - 1] + 1 + 64 * (1 - ((i + 255) >> 8))", "ABCD"}, {1, 258, "65 + (i >> 8)", ("A"):rep(256) .. "BB"}, {1, 1, "~(-1 - 0x41) & 0xFF | 0", "A"}, {1, 2, "(b[1] * 4) >> 2", "%3"}, {1, 1, "b[0", "error:"},
                {1, 1, "b[0] 1", "error:"}, {1, 1, "5 % 0", "error:"}, {1, 1, "", "error:"}}) do
                local result = decode(case[1], case[2], case[3])
                local ok = case[4] == "error:" and result:find("^error:") or result:find('"' .. case[4] .. '"', 1, true)
                if not ok then return finish(false, case[3] .. " → " .. result) end
            end
            -- run_script : calcul en Lua sur la mémoire lue, rien d'autre.
            local function script(code) return ai.tool("run_script", {code = code}) end
            for _, case in ipairs({
                {"return readString('" .. at .. "', " .. #expect .. ")", "^" .. expect .. "$"},
                {"local b = readBytes(0x" .. at .. ", 2) print(hex(b), bytesToString(b))", "^%x%x %x%x\t" .. expect:sub(1, 2) .. "$"},
                {"return inv8(0xB7), rol8(0x81, 1), ror8(0x03, 1)", "^7\t3\t129$"},
                {"1 + 1", "^2$"},
                {"while true do end", "^error: .*longer than"},
                {"return io.open('/etc/passwd')", "^error:"},
                {"return os.execute('true')", "^error:"},
                {"local t = {} for i = 1, 1e8 do t[i] = i end", "^error:"},
                {"return readByte(0)", "^error: .*not readable"},
                {"", "^error:"}}) do
                local result = script(case[1])
                if not result:find(case[2]) then return finish(false, "run_script " .. case[1] .. " → " .. result) end
            end
            finish(true, "image décompressée lue : " .. text)
        end
    end)
end)
every(20000, function() finish(false, "délai dépassé") end)
launch(os.getenv("TARGET"))
