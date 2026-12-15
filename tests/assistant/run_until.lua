-- Exécution conditionnelle sur testgame (--fast) : jusqu'au prochain saut, jusqu'au ret, jusqu'à une condition,
-- jusqu'au code du programme depuis la libc. Code de retour 0 si chaque arrêt tombe où il faut.
local stage = 0
local function insn(a) return ai.tool("disassemble", {address = hex(a), count = 1}) end
local function fail(code, what) print("échec : " .. what); quit(code) end
-- Adresse d'une fonction (nom de l'analyse ou symbole) : première adresse du désassemblage.
local function addrOf(name)
  local at = ai.tool("list_functions", {filter = name}):match("^(%x+)")
  return at and ("0x" .. at)
end
local damage
local tallyAt
dbg.onStop(function(ev)
  stage = stage + 1
  print("arrêt " .. stage .. " : " .. ev.reason .. " en " .. describe(ev.address) .. (ev.message ~= "" and (" — " .. ev.message) or ""))
  if ev.reason == "exited" then return fail(2, "programme terminé") end
  if stage == 1 then
    -- L'analyse tourne en arrière-plan : attendre qu'elle connaisse les fonctions.
    local waiting = true
    every(200, function()
      if not waiting then return end
      damage, tallyAt = addrOf("takeDamage"), addrOf("tally")
      if not damage or not tallyAt then return end
      waiting = false
      if not dbg.breakpoint(damage) then return fail(14, "point d'arrêt sur takeDamage") end
      dbg.continue()
    end)
  elseif stage == 2 then
    dbg.removeBreakpoint(damage)
    dbg.runToBranch()
  elseif stage == 3 then
    local i = insn(ev.address)
    if not (i:find("\n%x+%s+j") or i:find("  j%a+ ") or i:find("ret")) then print(i); return fail(3, "pas sur un saut") end
    if not describe(ev.address):find("takeDamage") then return fail(4, "sorti de takeDamage") end
    dbg.runToRet()
  elseif stage == 4 then
    local i = insn(ev.address)
    if not i:find("ret") then print(i); return fail(5, "pas sur le ret") end
    if not describe(ev.address):find("takeDamage") then return fail(6, "ret hors de takeDamage") end
    local ok, err = dbg.runUntil("rip == " .. tallyAt, 200000, false)
    if not ok then return fail(7, "condition refusée : " .. tostring(err)) end
  elseif stage == 5 then
    if not describe(ev.address):find("tally") or not ev.message:find(tallyAt:sub(3), 1, true) then return fail(8, "condition pas atteinte") end
    local bad = dbg.runUntil("rip ==== 1")
    if bad then return fail(9, "condition invalide acceptée") end
    local ok, why = dbg.runToUser()
    if ok then return fail(10, "déjà dans le programme : runToUser aurait dû refuser") end
    print("runToUser refusé : " .. why)
    if not dbg.breakpoint("fflush") then return fail(15, "point d'arrêt sur fflush") end
    dbg.continue()
  elseif stage == 6 then
    dbg.removeBreakpoint("fflush")
    if describe(ev.address):find("testgame") then return fail(11, "fflush dans testgame ?") end
    local ok, why = dbg.runToUser()
    if not ok then return fail(12, "runToUser : " .. tostring(why)) end
  elseif stage == 7 then
    if not describe(ev.address):find("main") then return fail(13, "pas revenu dans main : " .. describe(ev.address)) end
    -- ui.* : page, panneau, capture (le fichier doit exister et ne pas être vide).
    if not ui.page("analysis") or ui.page("nope") then return fail(16, "ui.page") end
    local shot = os.tmpname() .. ".png"
    local ok, why = ui.screenshot(shot, "functions")
    local f = ok and io.open(shot, "rb")
    local size = f and f:seek("end") or 0
    if f then f:close() end
    os.remove(shot)
    if not ok or size < 100 then return fail(17, "ui.screenshot : " .. tostring(why)) end
    if ui.screenshot(shot, "pas-un-panneau") then return fail(18, "panneau inconnu accepté") end
    print("exécution conditionnelle : ok")
    dbg.kill()
    quit(0)
  end
end)
every(25000, function() fail(20, "délai dépassé à l'étape " .. stage) end)
launch(assert(os.getenv("TARGET")), {"--fast"})
