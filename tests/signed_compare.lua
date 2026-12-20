local done = false
dbg.onStop(function()
  if done then return end
  done = true
  local ok, err = pcall(function()
    for _, name in ipairs({"le8", "le16", "le32", "le64", "leBranch"}) do
      local text = assert(decompile(address(name)))
      print(text)
      assert(not text:find("SBORROW", 1, true) and text:find("a <= b", 1, true), name)
    end
    local text = assert(decompile(address("otherSign")))
    print(text)
    assert(text:find("SBORROW", 1, true) and text:find("c", 1, true), "signe indépendant")
  end)
  if not ok then print(err) end
  dbg.kill()
  quit(ok and 0 or 1)
end)
launch(assert(os.getenv("TARGET")))
