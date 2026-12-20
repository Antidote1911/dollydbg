-- Le nom et la case sont stables, son contenu et l'état changent au premier appel.
local done, before
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS" or "FAIL") .. " imports différés " .. tostring(message or ""))
  dbg.kill()
  quit(ok and 0 or 1)
end
dbg.onStop(function(ev)
  if done then return end
  local ok, why = pcall(function()
    assert(ev.reason ~= "exited", "sortie prématurée")
    local delayed, regular = nil, 0
    for _, item in ipairs(imports(address("afterLoad"))) do
      if item.delayed then
        assert(not delayed, "doublon")
        assert(item.name == "GetFileVersionInfoSizeA" and item.library:lower() == "version.dll", item.name)
        assert(item.slot ~= 0 and item.address ~= 0)
        delayed = item
      else
        assert(not item.pending)
        regular = regular + 1
      end
    end
    assert(regular > 0 and delayed, "imports ordinaires ou différés absents")
    if not before then
      assert(delayed.pending, "déjà lié avant l'appel")
      before = delayed
      dbg.breakpoint(address("afterLoad"))
      return dbg.continue()
    end
    assert(not delayed.pending, "encore en attente")
    assert(delayed.slot == before.slot and delayed.address ~= before.address, "case ou adresse incorrecte")
    finish(true)
  end)
  if not ok then finish(false, why) end
end)
every(40000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
