local started = false
dbg.onStop(function(ev)
  if not started then
    started = true
    dbg.continue()
    return
  end
  if ev.reason ~= "signal" then quit(1); return end
  local source = ai.tool("source_location")
  print(source)
  if not source:find("averagePerItem%(int, int%) at [^\n]*c11_inline%.cpp:3\ndisplayAverage%(int, int%) at [^\n]*c11_inline%.cpp:8$") then
    quit(2); return
  end
  local caller = ai.tool("source_location", {frame = 1})
  print(caller)
  if not caller:find("main at [^\n]*c11_inline%.cpp:13$") then quit(3); return end
  for _, args in ipairs({{frame = -1}, {frame = 24}, {frame = 0.5}, {frame = "1"}, {unknown = 0}}) do
    if not ai.tool("source_location", args):find("^error: expected") then quit(4); return end
  end
  dbg.kill()
  quit(0)
end)
launch(os.getenv("TARGET"))
