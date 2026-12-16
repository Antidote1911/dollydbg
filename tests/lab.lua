-- DollyDbg - table Lua « lab » et outils lab_* de l'assistant, sur examples/labtarget.c. $TARGET : labtarget, en 64 ou
-- 32 bits, pour Linux ou pour Windows (sous Wine).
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
  local is64 = process().is64
  local windows = os.getenv("TARGET"):find("%.exe$") ~= nil
  local arg = windows and "rcx" or "rdi" -- registre de l'argument ; en 32 bits, il est sur la pile
  local typed = is64 and regs[arg] or readInteger(regs.rsp + 4) & 0xFFFFFFFF
  local r = lab.whatIf({})
  check(r.status == "returned" and r.result & 0xFFFFFFFF == 0, "référence")
  r = lab.whatIf({memory = {[typed] = "Labo!7"}, read = {{typed, 6}}})
  check(r.result & 0xFFFFFFFF == 1 and r.memory[1] == "Labo!7", "mémoire changée")
  if is64 then
    check(lab.whatIf({memory = {[arg] = "Labo!7"}}).result & 0xFFFFFFFF == 1, "adresse donnée par un registre")
    r = lab.whatIf({registers = {[arg] = 16}})
  else
    r = lab.whatIf({memory = {["esp+4"] = string.pack("<I4", 16)}})
  end
  check(r.status == "crashed" and r.signal == "SIGSEGV" and r.fault >= 16 and r.fault < 32 and r.pc, "pointeur invalide")
  check(readString(typed) == "LabX!7" and dbg.registers().rip == regs.rip, "programme intact")
  local bytes = lab.influence({address = is64 and arg or typed, size = 6})
  check(#bytes == 6 and bytes[4].effectAt and #bytes[4].touched > 0, "influence depuis l'arrêt")

  local where = is64 and arg .. "+3" or string.format("0x%X", typed + 3)
  contains(ai.tool("lab_what_if", {memory = where .. '="o"'}), "returned 0x0 ", "returned 0x1 ", "makes a difference")
  contains(ai.tool("lab_what_if", {registers = is64 and "r11=5" or "eax=5"}), "makes no difference")
  contains(ai.tool("lab_what_if", is64 and {registers = arg .. "=0x10"} or {memory = "esp+4=int32:16"}), "crashed with SIGSEGV at 0x", "accessing address 0x10")
  contains(ai.tool("lab_what_if", {}), "error: give")
  contains(ai.tool("lab_what_if", {registers = is64 and "eax=1" or "rax=1"}), is64 and "error: 'eax'" or "error: 'rax'")
  contains(ai.tool("lab_what_if", {memory = where .. "=5"}), "error: the value '5' needs a type")
end

-- Arrêt à l'entrée de unlock("je-tente"), qui déchiffre un mot sur place puis compare tout d'un bloc.
local function atUnlock()
  local is64 = process().is64
  local r = lab.whatIf({texts = true, timeout = 2})
  check(r.status == "returned" and r.result & 0xFFFFFFFF == 0, "mauvais mot")
  local found = false
  for _, t in ipairs(r.texts) do found = found or t.text:find("sesame42", 1, true) ~= nil end
  check(found, "texte déchiffré sur place")
  check(lab.whatIf({}).texts == nil, "textes sur demande seulement")
  -- Arrêt jamais atteint : l'essai finit au retour de la fonction.
  check(lab.whatIf({stop = "ready"}).result & 0xFFFFFFFF == 0, "arrêt manqué")
end

local function atReady()
  check(lab.call("mba_add", {40, 2}).result == 42, "appel")
  check(lab.call("inner", {41}).result == 42, "fonction interne à son fichier")
  check(readInteger(address("normalCounter")) == 0 and readInteger(readPointer(address("sharedCounter"))) == 7, "variables par leur nom")
  check(lab.call("fnv1a", {"hello", 5}).result & 0xFFFFFFFF == 0x4F9F2CAB, "texte en argument")
  check(lab.call("upper", {"hello"}).buffers[1] == "HELLO", "tampon modifié sur place")
  check(lab.call("encode", {lab.output, {0x41, 0x42, 0x43}, 3}, {out = 3}).output == "\x03\x01\x03", "tampon de sortie")
  local r = lab.call("touches_file", {"x"})
  check(r.status == "blocked" and r.syscall == "write", "appel système refusé")
  if not process().is64 then -- arguments en registres, reconnus d'après le code
    local self = string.pack("<i4", 4)
    check(lab.call("this_sum", {self, 2}).result == 42, "thiscall")
    check(lab.call("this_forward", {self, 2}).result == 43, "thiscall transmis")
    check(lab.call("fast_sum", {1, 2, 3}).result == 321, "fastcall")
    check(lab.call("reg_sum", {1, 2, 3, 4}).result == 4321, "regparm")
    check(lab.call("stack_sum", {1, 2}).result == 21, "pile")
    check(lab.call("fast_sum", {1, 2, 3}, {stack = true}).result ~= 321, "registres refusés")
    check(lab.formula("fast_sum", 2) ~= nil, "formule en fastcall")
    check(lab.formula("stack_sum", 2, {stack = true}) == lab.formula("stack_sum", 2), "formule, pile forcée")
    contains(ai.tool("lab_call", {address = "fast_sum", args = "1, 2, 3"}), "0x141")
    check(not ai.tool("lab_call", {address = "fast_sum", args = "1, 2, 3", stack = true}):find("0x141", 1, true), "assistant, pile forcée")
  end
  check(lab.call("loops", {1}, {timeout = 0.05}).status == "timeout", "durée limitée")
  check(lab.formula("mba_add", 2) == "x + y", "formule")
  local none, info = lab.formula("scramble")
  check(none == nil and info.status == "returned" and info.avalanche > 0.3, "pas de formule")
  local bytes, base = lab.influence("check", "Labo!7", {args = {lab.input}, mark = true})
  check(base.result & 0xFFFFFFFF == 1 and #bytes == 6 and bytes[1].changesResult and bytes[1].branchAt, "influence")
  local text, how = lab.climb("check")
  check(text == "Labo!7" and how.found == 6 and how.changed, "escalade")
  local list, input, changed = lab.compare("licence")
  check(input == "K7-blocs-Labo-42" and changed and list[1].length == 16 and list[2].offset == 0, "comparaison par blocs : " .. input)
  list, input, changed = lab.compare("password", "abc")
  check(input == "tournesol" and changed and list[1].expected == "tournesol", "strcmp reconnu : " .. input)
  list, input = lab.compare("hashed", "abcd")
  check(#list == 1 and not list[1].solved and input == "abcd", "hachage")
  contains(ai.tool("lab_compare", {address = "licence"}), "expects an input of 16 bytes", 'input that passes the tests found: "K7-blocs-Labo-42"', "returned 0x1")
  local found, complete = lab.find({{"hello", 0x4F9F2CAB}})
  check(complete and #found == 1 and found[1].name == "fnv1a" and found[1].args[2] == "length" and found[1].where == "result", "par l'exemple")
  -- Erreurs : messages, pas de plantage.
  for what, f in pairs({
    inconnue = function() lab.call("nulle_part") end, arguments = function() lab.call("check", {{}, print}) end,
    formule = function() lab.formula("check", 9) end, exemples = function() lab.find({{"a"}}) end,
    influence = function() lab.influence("check", "") end, registre = function() lab.whatIf({registers = {al = 1}}) end,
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
every(100, function()
  if done or not dbg.stopped() then return end
  local found, at = pcall(address, "ready")
  if not found or not at then return end -- programme pas encore chargé (Wine)
  local ok, list = pcall(functions, at)
  if not ok or #list == 0 then return end -- analyse en cours
  local pc = dbg.registers().rip
  if stage == 0 then
    stage = 1
    dbg.breakpoint("check")
    dbg.breakpoint("unlock")
    dbg.breakpoint("ready")
    dbg.continue()
  elseif stage == 1 and pc == address("check") then
    stage = 2
    local fine, why = pcall(atCheck)
    if not fine then return finish(false, why) end
    dbg.continue()
  elseif stage == 2 and pc == address("unlock") then
    stage = 3
    local fine, why = pcall(atUnlock)
    if not fine then return finish(false, why) end
    dbg.continue()
  elseif stage == 3 and pc == at then
    stage = 4
    local fine, why = pcall(atReady)
    finish(fine, why or "lab")
  end
end)
every(50000, function() finish(false, "délai dépassé, étape " .. stage) end)
local started, why = pcall(launch, assert(os.getenv("TARGET")))
if not started then finish(false, why) end
