-- Textes déchiffrés sur place (tests/hidden_inline.c), sans appel à rejouer. Variable : TARGET.
local done = false
local module = assert(os.getenv("TARGET")):match("[^/]+$")
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "ÉCHEC ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
local wanted = {["lighthouse-904"] = "branches", ["behind the curtains, a key"] = "branches", ["wooden ladder"] = "inPlace", ["harbour/gate"] = "rolling"}
local function check()
  local count, list = 0, lab.hiddenTexts()
  for _, h in ipairs(list) do
    print(describe(h.address), describe(h["function"]), h.text)
    if wanted[h.text] then count = count + 1 end
  end
  if count ~= 4 then return count .. " textes sur 4" end
  -- Wine : le démarrage de MinGW recopie le chemin du programme.
  if #list > 4 and not module:find("_w64", 1, true) then return #list .. " textes au lieu de 4" end
  local named, branches = pcall(address, "branches")
  if named and #lab.hiddenTexts(branches) < 2 then return "textes d'une seule fonction" end
end
every(200, function()
  if done or not dbg.stopped() then return end
  local analyzed, list = pcall(functions)
  if not analyzed or not list[1] or not describe(list[1].address):find(module, 1, true) then return end
  local ok, message = pcall(check)
  finish(ok and not message, tostring(message or "textes déchiffrés sur place"))
end)
every(50000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
