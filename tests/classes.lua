-- Classes C++ d'un programme sans symboles (tests/classes.cpp) : héritage, tables, noms des méthodes, taille des objets, « this »
-- dans le décompilateur, objets en mémoire. Variable : TARGET.
local done, started = false, false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
local target = assert(os.getenv("TARGET"))
local module = target:match("[^/]+$")
local function entry()
  local analyzed, list = pcall(functions)
  if analyzed and list[1] and describe(list[1].address):find(module, 1, true) then return list end
end
local by = {}
local function check()
  for _, c in ipairs(classes()) do by[c.name] = c end
  for _, name in ipairs({"geo::Shape", "geo::Square", "geo::Box", "Button", "Both", "Holder<int>", "Failure"}) do
    if not by[name] then return "classe absente : " .. name end
  end
  local box, button, both = by["geo::Box"], by["Button"], by["Both"]
  if box.bases[1].name ~= "geo::Square" or by["geo::Square"].bases[1].name ~= "geo::Shape" then return "héritage simple" end
  if not by["geo::Shape"].abstract or box.abstract then return "classe abstraite" end
  if #button.bases ~= 2 or button.bases[2].name ~= "Drawable" or button.tables[2].offset ~= button.bases[2].offset then return "héritage multiple" end
  if by["Left"].bases[1].virtual ~= true or #both.bases ~= 2 then return "héritage virtuel" end
  if not box.size or box.size < 20 or box.size <= by["geo::Square"].size then return "taille : " .. tostring(box.size) end
  local names = {}
  for i, m in ipairs(box.tables[1].methods) do names[i] = m.name end
  if #names ~= 4 or names[1] ~= "~" or names[2] ~= "~delete" or not names[3]:find("^virt_0x") then return "cases : " .. table.concat(names, " ") end
  if by["Failure"].library or by["Failure"].bases[1].name ~= "std::exception" then return "std::exception" end
  -- Noms : « Box::virt_0x10 » désigne la méthode, « Box::vtable » la table.
  local area = box.tables[1].methods[3].address
  if address("Box::" .. names[3]) ~= area or address("geo::Box::vtable") ~= box.tables[1].address then return "noms" end
  local c = ai.tool("decompile", {address = string.format("%x", area)})
  if not c:find("geo::Box *this", 1, true) or not c:find("this->field_", 1, true) then return "décompilation : " .. c end
  if not ai.tool("cpp_classes", {}):find("geo::Box : geo::Square", 1, true) then return "outil cpp_classes" end
  if #objects("geo::Shape") ~= 0 then return "objet avant le démarrage" end
end
every(200, function()
  if done or not dbg.stopped() then return end
  if not started then
    if not entry() then return end
    local ok, message = pcall(check)
    if not ok or message then return finish(false, tostring(message)) end
    started = true
    -- GCC recopie parfois une des méthodes chez l'appelant : un arrêt dans n'importe laquelle.
    for _, name in ipairs({"geo::Square", "geo::Box"}) do
      for i = 3, 4 do dbg.breakpoint(by[name].tables[1].methods[i].address) end
    end
    dbg.continue()
    return
  end
  local found = objects("geo::Shape")
  if #found < 2 then return finish(false, #found .. " objets") end
  local kinds = {}
  for _, o in ipairs(found) do
    kinds[o.class] = true
    if classOf(o.address).name ~= o.class then return finish(false, "classOf") end
  end
  if not kinds["geo::Square"] or not kinds["geo::Box"] then return finish(false, "classes des objets") end
  local t = ai.tool("cpp_classes", {object = string.format("%x", found[1].address)})
  if not t:find("class geo::", 1, true) then return finish(false, "objet : " .. t) end
  finish(true, "classes, méthodes et objets")
end)
every(50000, function() finish(false, "délai dépassé") end)
launch(target)
