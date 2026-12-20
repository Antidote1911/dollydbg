local target = assert(os.getenv("TARGET"))
local second = assert(os.getenv("SECOND_TARGET"))
local switched = false
local finished = false
dbg.onStop(function()
  if finished then return end
  local function check()
    local first = ai.tool("ghidra_program")
    print(first)
    assert(first:find('"cache_hit":false', 1, true))
    assert(first:find('"format":"Executable and Linking Format (ELF)"', 1, true))
    if switched then
      assert(first:find('"binary":"signature_stripped"', 1, true))
      finished = true
      dbg.kill()
      quit(0)
      return
    end
    assert(first:find('"binary":"signature_dwarf"', 1, true))
    local named = ai.tool("ghidra_program", {function_name = "weightedScore"})
    assert(named:find("^error:"))
    named = ai.tool("ghidra_program", {["function"] = "weightedScore"})
    print(named)
    assert(named:find('"cache_hit":true', 1, true) and named:find('"match_count":1', 1, true))
    assert(named:find('"name":"weightedScore"', 1, true))
    assert(named:find('"body_location":"in this binary"', 1, true) and named:find('"generated_name":false', 1, true))
    local offset = tonumber(assert(named:match('"module_offset":(%d+)')))
    local base
    for _, m in ipairs(modules()) do
      if m.name == "signature_dwarf" then base = m.base end
    end
    assert(base and base + offset == address("weightedScore"), "adresse Ghidra incorrecte")
    local absent = ai.tool("ghidra_program", {["function"] = "absentFromTestFixture"})
    assert(absent:find('"match_count":0', 1, true))
    switched = true
    launch(second)
  end
  local ok, err = pcall(check)
  if not ok then print(err); quit(1) end
end)
launch(target)
