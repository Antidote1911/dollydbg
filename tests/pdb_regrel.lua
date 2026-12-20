local line, marker = 0
for text in io.lines(assert(os.getenv("SOURCE"))) do
  line = line + 1
  if text:find("// check", 1, true) then marker = line end
end
local started, done, steps = false, false, 0
local function finish(ok, message)
  done = true
  print(ok and "PASS S_REGREL32" or tostring(message))
  dbg.kill()
  quit(ok and 0 or 1)
end
dbg.onStop(function(ev)
  if done then return end
  local ok, err = pcall(function()
    assert(ev.reason ~= "exited")
    if not started then
      started = true
      dbg.breakpoint(address("inspectRelative"))
      return dbg.continue()
    end
    local _, current = sourceLine(dbg.registers().rip)
    steps = steps + 1
    assert(steps < 12, "ligne non atteinte")
    if current ~= marker then return dbg.nextLine() end
    local vars = ai.tool("frame_variables", {frame=0})
    print(vars)
    assert(vars:find("argument arg (int) = 17", 1, true))
    assert(vars:find("    local (int) = -25", 1, true))
    for name, expected in pairs({arg="17", ["local"]="-25"}) do
      local value, available = evaluate(name)
      assert(available and value == expected, name .. " = " .. value)
    end
    finish(true)
  end)
  if not ok then finish(false, err) end
end)
every(35000, function() if not done then finish(false, "délai dépassé") end end)
launch(assert(os.getenv("TARGET")))
