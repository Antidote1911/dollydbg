-- Noms appris d'un programme avec symboles (TARGET), retrouvés dans sa copie sans symboles (STRIPPED).
local done, learned = false, nil
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  for _, f in ipairs({"essai.x64.fid"}) do os.remove(os.getenv("DOLLYDBG_LEARNED_DIR") .. "/" .. f) end
  dbg.kill()
  quit(ok and 0 or 1)
end
local function has(list, name)
  for _, f in ipairs(list) do if f.name == name then return f end end
end
every(200, function()
  if done or not dbg.stopped() or not pcall(functions) then return end
  local ok, message = pcall(function()
    local list = functions()
    if not learned then
      if not has(list, "tally") then return "tally absente du programme d'essai" end
      if pcall(learnFunctions, "  ") then return "nom vide accepté" end
      learned = learnFunctions("essai")
      if learned < 3 then return learned .. " noms appris" end
      dbg.kill()
      launch(assert(os.getenv("STRIPPED")))
      return "suite"
    end
    local f, main = has(list, "tally"), has(list, "main")
    if not f then return process().name:find("stripped") and "tally non retrouvée" or "suite" end
    if not f.learned then return "suite" end -- encore le premier programme
    if f.learned ~= "essai" or f.library or not main then return "nom sans origine" end
    if address("tally") ~= f.address or not describe(f.address + 2):find("^tally") then return "adresse de tally" end
  end)
  if ok and message == "suite" then return end
  finish(ok and not message, ok and (message or "noms appris retrouvés") or tostring(message))
end)
every(40000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
