local lines, index = {}, 0
for text in io.lines(assert(os.getenv("SOURCE"))) do
  index = index + 1
  local which = text:match("// check(%d+)")
  if which then lines[tonumber(which)] = index end
end
local started, done, steps, alignment = false, false, 0, 32
local function finish(ok, message)
  done = true
  print(ok and "PASS FPO" or tostring(message))
  dbg.kill()
  quit(ok and 0 or 1)
end
dbg.onStop(function(ev)
  if done then return end
  local ok, err = pcall(function()
    assert(ev.reason ~= "exited")
    if not started then
      started = true
      dbg.breakpoint(address("aligned32"))
      dbg.breakpoint(address("aligned16"))
      return dbg.continue()
    end
    local _, line = sourceLine(dbg.registers().rip)
    steps = steps + 1
    assert(steps < 24, "ligne non atteinte")
    if line ~= lines[alignment] then return dbg.nextLine() end
    local arg = alignment == 32 and 31 or 17
    for expr, value in pairs({arg=arg, scalar=arg+12, ["values[2]"]=arg+2}) do
      local text, available = evaluate(expr)
      print(alignment, expr, text)
      assert(available and text == tostring(value), expr .. " " .. text)
    end
    if alignment == 32 then alignment = 16; return dbg.continue() end
    finish(true)
  end)
  if not ok then finish(false, err) end
end)
every(35000, function() if not done then finish(false, "délai dépassé") end end)
launch(assert(os.getenv("TARGET")))
