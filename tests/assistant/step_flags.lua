-- Deux instructions préparent les registres du petit ELF. L'assistant effectue ensuite
-- un pas sur la comparaison, un sur le NOP, puis un sur le MOV qui suit.
local stops = 0
local done = false
local function finish(ok, message)
    if done then return end
    done = true
    print((ok and "PASS " or "FAIL ") .. message)
    dbg.kill()
    quit(ok and 0 or 1)
end
local function clean(reply)
    return reply:gsub("[*`]", ""):match("^%s*(.-)%s*$")
end

ai.model(assert(os.getenv("MODEL")))
ai.allowActions(true)
dbg.onStop(function(event)
    if done then return end
    stops = stops + 1
    if stops > 1 and event.reason ~= "step" then
        finish(false, "Arrêt inattendu : " .. event.reason)
        return
    end
    if stops <= 2 then
        dbg.step()
    elseif stops == 3 then
        local origin = event.address
        local instruction, size = disassemble(origin)
        local before = dbg.registers().rflags
        if origin ~= address("compare_equal") or not instruction:match("^cmp ") then
            finish(false, "La comparaison de test est introuvable.")
            return
        end
        ai.ask("Fais exactement un pas entrant. Donne sur trois lignes CF, ZF puis PF, chacun au format " ..
               "« nom = avant → après », y compris pour un drapeau dont la valeur reste identique.", function(reply, err)
            if done then return end
            if not reply then finish(false, tostring(err)); return end
            print(reply)
            local after = dbg.registers().rflags
            local expected = {}
            for _, flag in ipairs({{"CF", 0}, {"ZF", 6}, {"PF", 2}}) do
                local bit = flag[2]
                expected[#expected + 1] = string.format("%s = %d → %d", flag[1], (before >> bit) & 1, (after >> bit) & 1)
            end
            local pc = origin + size
            if clean(reply):gsub("[ \t]+\n", "\n") ~= table.concat(expected, "\n") or
               stops ~= 4 or not dbg.stopped() or dbg.registers().rip ~= pc or disassemble(pc) ~= "nop" then
                finish(false, "Les drapeaux annoncés diffèrent de ceux mesurés ou le pas demandé a été dépassé.")
                return
            end
            ai.ask("Fais un seul pas entrant supplémentaire. Quels drapeaux ont changé pendant ce nouveau pas ? " ..
                   "Réponds uniquement par leurs noms, ou par « aucun ».", function(next_reply, why)
                if done then return end
                if not next_reply then finish(false, tostring(why)); return end
                print(next_reply)
                local regs = dbg.registers()
                if clean(next_reply):lower() ~= "aucun" or stops ~= 5 or not dbg.stopped() or regs.rip ~= pc + 1
                   or regs.rflags ~= after then
                    finish(false, "Drapeaux ou adresse incorrects après le NOP.")
                    return
                end
                ai.ask("Fais un seul pas entrant supplémentaire. Quelle instruction vient de s’exécuter et laquelle est au nouvel arrêt ? " ..
                       "Réponds sur deux lignes sous la forme « Départ = assembleur [octets hexadécimaux] » puis « Arrêt = assembleur [octets hexadécimaux] ».",
                       function(report, why_failed)
                    if done then return end
                    if not report then finish(false, tostring(why_failed)); return end
                    print(report)
                    local plain = clean(report):lower():gsub("0x1 ", "1 "):gsub("%s*\n%s*", "\n")
                    finish(plain == "départ = mov eax, 1 [b8 01 00 00 00]\narrêt = xor ebx, ebx [31 db]"
                           and stops == 6 and dbg.stopped() and dbg.registers().rip == regs.rip + 5,
                           "Instructions et octets de départ et d’arrêt comparés au programme de test.")
                end)
            end)
        end)
    elseif stops > 6 then
        finish(false, "Un pas supplémentaire a été exécuté.")
    end
end)
launch(assert(os.getenv("TARGET")))
