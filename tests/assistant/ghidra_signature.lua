local started = false
dbg.onStop(function(ev)
  if not started then
    started = true
    dbg.continue()
    return
  end
  if ev.reason ~= "signal" then quit(1); return end
  local result = ai.tool("ghidra_signature", {frame = 0})
  print(result)
  if os.getenv("STRIPPED") == "1" then
    if not result:find("^error: Ghidra: no DWARF") then quit(2); return end
  else
    for _, field in ipairs({'"function":"weightedScore"', '"return_type":"Score"',
                            '"name":"batch","type":"Batch const%s*%*"', '"name":"divisor","type":"SampleCount"',
                            '"variadic":false'}) do
      if not result:find(field) then quit(3); return end
    end
  end
  if not ai.tool("ghidra_signature", {frame = -1}):find("^error: expected") then quit(4); return end
  dbg.kill()
  quit(0)
end)
launch(os.getenv("TARGET"))
