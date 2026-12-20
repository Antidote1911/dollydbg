-- Le COFF conserve le symbole, mais le DWARF du mauvais fichier doit être ignoré.
local done
dbg.onStop(function(ev)
  if done then return end
  done = true
  local ok, why = pcall(function()
    assert(ev.reason ~= "exited")
    local pc = assert(address("inspect"))
    assert(not sourceLine(pc), "fichier de débogage périmé accepté")
  end)
  print(ok and "PASS debuglink CRC" or tostring(why))
  dbg.kill()
  quit(ok and 0 or 1)
end)
every(30000, function() quit(1) end)
launch(assert(os.getenv("TARGET")))
