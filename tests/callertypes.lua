local done, started
local function finish(ok, message)
  done = true
  print(ok and "PASS callertypes" or tostring(message))
  dbg.kill()
  quit(ok and 0 or 1)
end
dbg.onStop(function(ev)
  if done then return end
  local ok, err = pcall(function()
    assert(ev.reason ~= "exited")
    if not started then
      started = true
      dbg.breakpoint(address("inspectCaller"))
      return dbg.continue()
    end
    local here = ai.tool("frame_variables", {frame=0})
    local caller = ai.tool("frame_variables", {frame=1})
    print(here, caller)
    assert(here:match("argument state [^\n]* = %-1 %(Retry%)"))
    assert(caller:find("#1 typedCaller", 1, true) and not caller:find("#0 ", 1, true))
    assert(caller:match("state [^\n]* = 255 %(Complete%)"))
    assert(caller:match("previous [^\n]* = %-1 %(Retry%)"))
    assert(caller:match("unknown [^\n]* = 200\n"))
    assert(caller:find("{mode = 1 (Waiting), status = -1 (Retry)}", 1, true))
    assert(caller:match("adjustment [^\n]* = %-19"))
    finish(true)
  end)
  if not ok then finish(false, err) end
end)
every(35000, function() if not done then finish(false, "délai dépassé") end end)
launch(assert(os.getenv("TARGET")))
