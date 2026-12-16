-- Chef d'orchestre (tests/solver/crack_*.c) : le mot de passe trouvé sans aide, vérifié dans le vrai programme.
-- Variables : TARGET ; EXPECT (facultatif) : la réponse attendue.
local done = false
local module = assert(os.getenv("TARGET")):match("[^/]+$")
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "ÉCHEC ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
every(200, function()
  if done or not dbg.stopped() then return end
  local analyzed, list = pcall(functions)
  if not analyzed or not list[1] or not describe(list[1].address):find(module, 1, true) then return end
  local ok, r = pcall(lab.crack, {timeout = 100})
  if not ok then return finish(false, tostring(r)) end
  for _, line in ipairs(r.story) do print("   " .. line) end
  if not r.found then return finish(false, "rien trouvé") end
  local want = os.getenv("EXPECT")
  if want and want ~= "" and r.input ~= want then return finish(false, "« " .. r.input .. " »") end
  finish(true, string.format("« %s » (%s)", r.input, r.from))
end)
every(200000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
