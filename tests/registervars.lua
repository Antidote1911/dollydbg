-- Lire les paramètres à l'entrée, avant la première réutilisation des registres.
local done, started
local steps = 0
local function finish(ok, why)
  if done then return end
  done = true
  print((ok and "PASS" or "FAIL") .. " registervars " .. tostring(why or ""))
  dbg.kill()
  quit(ok and 0 or 1)
end
local function check(expr, expected)
  local text, ok = evaluate(expr)
  assert(ok and text == expected, expr .. " = " .. text .. " (attendu " .. expected .. ")")
end
dbg.onStop(function(ev)
  if done then return end
  local ok, why = pcall(function()
    assert(ev.reason ~= "exited", "sortie prématurée")
    if not started then
      started = true
      dbg.breakpoint(address("inspectFloat"))
      return dbg.continue()
    end
    if started == true then
      check("ratio", "-12.5")
      check("weight", "3.25")
      if os.getenv("TARGET"):match("%.exe$") then return finish(true) end
      started = "pieces"
      dbg.breakpoint(address("inspectPair"))
      return dbg.continue()
    end
    -- Clang peut ne localiser que le double à l’entrée, puis les trois champs après le décalage initial.
    check("pair.amount", "1.25")
    local pair = evaluate("pair")
    if pair:find("?", 1, true) then
      local _, available = evaluate("pair.left")
      assert(not available and pair:find("left = ?", 1, true), pair)
      steps = steps + 1
      assert(steps <= 4, "structure toujours incomplète")
      return dbg.step()
    end
    check("pair", "{left = -3, right = 99, amount = 1.25}")
    check("pair.left", "-3")
    check("pair.right", "99")
    check("duo", "{first = 111, second = -222}")
    check("duo.second", "-222")
    local _, addressable = evaluate("&duo.first")
    assert(not addressable, "adresse fictive pour un membre en registre")
    finish(true)
  end)
  if not ok then finish(false, why) end
end)
every(30000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
