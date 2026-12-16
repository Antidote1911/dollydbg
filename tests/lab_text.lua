-- Labo : à quoi un QString ou un std::string est-il comparé ? $TARGET : tests/labtext.cpp, avec ou sans optimisation.
local done = false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "ÉCHEC ") .. tostring(message))
  dbg.kill()
  quit(ok and 0 or 1)
end
local function check(list, input, changed, want, what)
  if input == want and changed then return end
  for _, c in ipairs(list) do print(string.format("  %X %s → %s", c.address, c.value or "longueur", c.expected or c.length)) end
  error(what .. " : « " .. input .. " »", 2)
end
local function called()
  for name, want in pairs({qtext = "tournesol", qlatin = "girouette", nested = "tournesol"}) do
    local list, input, changed = lab.compare(name, "abc", {as = "QString"})
    check(list, input, changed, want, name)
  end
  local list, input, changed = lab.compare("qcase", "abc", {as = "QString"})
  check(list, input:lower(), changed, "moulin", "qcase")
  for name, want in pairs({text = "un moulin sans ses ailes", ordered = "vent", entered = "un moulin sans ses ailes"}) do
    list, input, changed = lab.compare(name, "abc", {as = "std::string"})
    check(list, input, changed, want, name)
  end
  local answer = ai.tool("lab_compare", {address = "nested", input = '"abc"', as = "qstring"})
  if not answer:find('"tournesol"', 1, true) then error(answer) end
end
-- Depuis l'arrêt : l'objet, reconnu à l'adresse donnée par rdi, puis ses caractères.
local function stopped(want, data)
  local list, input, changed = lab.compare({address = "rdi"})
  check(list, input, changed, want, "objet, depuis l'arrêt")
  list, input, changed = lab.compare({address = readPointer(dbg.registers().rdi + data)})
  check(list, input, changed, want, "caractères, depuis l'arrêt")
end
local steps = {{"qtext", called}, {"nested", function() stopped("tournesol", 8) end}, {"entered", function() stopped("un moulin sans ses ailes", 0) end}}
local stage = 0
every(100, function()
  if done or not dbg.stopped() then return end
  local found, at = pcall(address, "qtext")
  if not found or not at then return end
  local ok, list = pcall(functions, at)
  if not ok or #list == 0 then return end
  local pc = dbg.registers().rip
  if stage == 0 then
    for _, s in ipairs(steps) do dbg.breakpoint(s[1]) end
    stage = 1
    dbg.continue()
  elseif pc == address(steps[stage][1]) then
    local fine, why = pcall(steps[stage][2])
    if not fine or stage == #steps then return finish(fine, why or "textes") end
    stage = stage + 1
    dbg.continue()
  elseif pc == at then -- qtext, appelée par nested
    dbg.continue()
  end
end)
every(50000, function() finish(false, "délai dépassé, étape " .. stage) end)
local started, why = pcall(launch, assert(os.getenv("TARGET")))
if not started then finish(false, why) end
