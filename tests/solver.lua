-- Solveur (tests/solver/ladder.c) : chaque défi de l'échelle résolu sans aide, réponse vérifiée en rejouant la fonction.
-- Variable : TARGET.
local done = false
local module = assert(os.getenv("TARGET")):match("[^/]+$")
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "ÉCHEC ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
-- Réponse attendue ; nil : toute entrée acceptée convient (hachage).
local ladder = {
  {"xored", "xor-key!"}, {"mixed", "Z3rock"}, {"boxed", "s-box:42"}, {"hashed"}, {"vm", "vm-crack"},
  {"shifted", "tournesol"}, {"counted", "abacus12"},
}
local function check()
  for _, step in ipairs(ladder) do
    local name, want = step[1], step[2]
    local r = lab.solve(name, {timeout = 40})
    if r.status ~= "solved" then return name .. " : " .. r.status .. " après " .. r.runs .. " essais" end
    if want and r.input ~= want then return name .. " : « " .. r.input .. " »" end
    local again = lab.emulate(name, {r.input})
    if again.status ~= "returned" or again.result & 0xffffffff == 0 then return name .. " : « " .. r.input .. " » refusée" end
    print(string.format("   %-8s « %s » en %d essais", name, r.input, r.runs))
  end
  -- Rien à trouver : la fonction ne dépend pas de l'entrée.
  local r = lab.solve("main", {runs = 3, timeout = 5})
  if r.status == "solved" then return "main : « " .. r.input .. " »" end
end
every(200, function()
  if done or not dbg.stopped() then return end
  local analyzed, list = pcall(functions)
  if not analyzed or not list[1] or not describe(list[1].address):find(module, 1, true) then return end
  local ok, message = pcall(check)
  finish(ok and not message, tostring(message or "échelle résolue"))
end)
every(200000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
