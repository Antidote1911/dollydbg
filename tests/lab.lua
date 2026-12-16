-- DollyDbg - table Lua « lab » et outils lab_* de l'assistant, sur examples/labtarget.c. $TARGET : labtarget.
local done = false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "ÉCHEC ") .. tostring(message))
  dbg.kill()
  quit(ok and 0 or 1)
end
local function check(ok, what)
  if not ok then error("contrôle : " .. what, 2) end
end
local function contains(text, ...)
  for _, part in ipairs({...}) do
    if not text:find(part, 1, true) then error("« " .. part .. " » absent de : " .. text, 2) end
  end
end

local function atCheck()
  -- Arrêt à l'entrée de check("LabX!7"), appelée par main.
  local regs = dbg.registers()
  local typed = regs.rdi
  local r = lab.whatIf({})
  check(r.status == "returned" and r.result & 0xFFFFFFFF == 0, "référence")
  r = lab.whatIf({memory = {[typed] = "Labo!7"}, read = {{typed, 6}}})
  check(r.result & 0xFFFFFFFF == 1 and r.memory[1] == "Labo!7", "mémoire changée")
  check(lab.whatIf({memory = {rdi = "Labo!7"}}).result & 0xFFFFFFFF == 1, "adresse donnée par un registre")
  r = lab.whatIf({registers = {rdi = 16}})
  check(r.status == "crashed" and r.signal == "SIGSEGV" and r.fault >= 16 and r.fault < 32 and r.pc, "pointeur invalide")
  check(readString(typed) == "LabX!7" and dbg.registers().rip == regs.rip, "programme intact")
  local bytes = lab.influence({address = "rdi", size = 6})
  check(#bytes == 6 and bytes[4].effectAt and #bytes[4].touched > 0, "influence depuis l'arrêt")

  contains(ai.tool("lab_what_if", {memory = 'rdi+3="o"'}), "returned 0x0 ", "returned 0x1 ", "makes a difference")
  contains(ai.tool("lab_what_if", {registers = "r11=5"}), "makes no difference")
  contains(ai.tool("lab_what_if", {registers = "rdi=0x10"}), "crashed with SIGSEGV at 0x", "accessing address 0x10")
  contains(ai.tool("lab_what_if", {}), "error: give")
  contains(ai.tool("lab_what_if", {registers = "eax=1"}), "error: 'eax'")
  contains(ai.tool("lab_what_if", {memory = "rdi=5"}), "error: the value '5' needs a type")
end

local function atReady()
  check(lab.call("mba_add", {40, 2}).result == 42, "appel")
  check(lab.call("fnv1a", {"hello", 5}).result & 0xFFFFFFFF == 0x4F9F2CAB, "texte en argument")
  check(lab.call("upper", {"hello"}).buffers[1] == "HELLO", "tampon modifié sur place")
  check(lab.call("encode", {lab.output, {0x41, 0x42, 0x43}, 3}, {out = 3}).output == "\x03\x01\x03", "tampon de sortie")
  local r = lab.call("touches_file", {"x"})
  check(r.status == "blocked" and r.syscall == "write", "appel système refusé")
  check(lab.call("loops", {1}, {timeout = 0.05}).status == "timeout", "durée limitée")
  check(lab.formula("mba_add", 2) == "x + y", "formule")
  local none, info = lab.formula("scramble")
  check(none == nil and info.status == "returned" and info.avalanche > 0.3, "pas de formule")
  local bytes, base = lab.influence("check", "Labo!7", {args = {lab.input}, mark = true})
  check(base.result & 0xFFFFFFFF == 1 and #bytes == 6 and bytes[1].changesResult and bytes[1].branchAt, "influence")
  local text, how = lab.climb("check")
  check(text == "Labo!7" and how.found == 6 and how.changed, "escalade")
  local found, complete = lab.find({{"hello", 0x4F9F2CAB}})
  check(complete and #found == 1 and found[1].name == "fnv1a" and found[1].args[2] == "length" and found[1].where == "result", "par l'exemple")
  -- Erreurs : messages, pas de plantage.
  for what, f in pairs({
    inconnue = function() lab.call("nulle_part") end, arguments = function() lab.call("check", {{}, print}) end,
    formule = function() lab.formula("check", 9) end, exemples = function() lab.find({{"a"}}) end,
    influence = function() lab.influence("check", "") end, registre = function() lab.whatIf({registers = {eax = 1}}) end,
  }) do
    local ok, message = pcall(f)
    check(not ok and #tostring(message) > 10, "erreur attendue : " .. what)
  end

  contains(ai.tool("lab_call", {address = "fnv1a", args = '"hello", 5'}), "fnv1a returned 0x4F9F2CAB")
  contains(ai.tool("lab_call", {address = "encode", args = "out, hex:41 42 43, 3"}), "03 01 03")
  contains(ai.tool("lab_call", {address = "crashes", args = "16"}), "crashed with SIGSEGV", "accessing address 0x10")
  contains(ai.tool("lab_call", {address = "touches_file", args = '"x"'}), "system call write", "the rest is unknown")
  contains(ai.tool("lab_call", {address = "check", args = "pas_un_symbole"}), "error: argument 'pas_un_symbole'")
  contains(ai.tool("lab_call", {address = "nulle_part"}), "error: cannot resolve")
  contains(ai.tool("lab_formula", {address = "mba_add", arguments = 2}), "= x + y", "not proven")
  contains(ai.tool("lab_influence", {address = "check", input = '"Labo!7"', args = "input"}), "byte 0 (\"L\" (4c))", "then the function returned 0x0")
  contains(ai.tool("lab_find_function", {input = '"hello"', output = "0x4F9F2CAB"}), "1 of ", "fnv1a(input, length): result returned")
  contains(ai.tool("lab_find_function", {input = "200", output = "6", input2 = "1000", output2 = "30"}), "modulo(input)")
  check(dbg.registers().rip == address("ready"), "programme intact")
end

local stage = 0
dbg.onStop(function(ev)
  stage = stage + 1
  if stage == 1 then
    dbg.breakpoint("check")
    dbg.breakpoint("ready")
    dbg.continue()
    return
  end
  every(100, function()
    if done then return end
    local ok, list = pcall(functions)
    if not ok or #list == 0 or not dbg.stopped() then return end -- analyse en cours
    local rip = dbg.registers().rip
    if rip == address("check") and stage == 2 then
      stage = 10
      local fine, why = pcall(atCheck)
      if not fine then return finish(false, why) end
      dbg.continue()
    elseif rip == address("ready") and stage >= 10 and stage < 20 then
      stage = 20
      local fine, why = pcall(atReady)
      finish(fine, why or "lab")
    end
  end)
end)
launch(os.getenv("TARGET"))
