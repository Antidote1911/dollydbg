-- Classes au format de Visual C++ (tests/classes_msvc.cpp), sans symboles. Variable : TARGET.
local done = false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
local module = assert(os.getenv("TARGET")):match("[^/]+$")
local function check()
  local by = {}
  for _, c in ipairs(classes()) do by[c.name] = c end
  for _, name in ipairs({"geo::Shape", "geo::Square", "geo::Box", "Button", "Holder<int>"}) do
    if not by[name] then return "classe absente : " .. name end
  end
  local box, button = by["geo::Box"], by["Button"]
  if box.bases[1].name ~= "geo::Square" or #box.bases ~= 1 then return "héritage simple" end
  if #button.bases ~= 2 or button.bases[2].name ~= "Drawable" or button.bases[2].offset ~= button.tables[2].offset then return "héritage multiple" end
  local names = {}
  for i, m in ipairs(box.tables[1].methods) do names[i] = m.name end
  if #names ~= 3 or names[1] ~= "~delete" or not names[2]:find("^virt_0x") then return "cases : " .. table.concat(names, " ") end
  if not box.size or box.size <= by["geo::Square"].size then return "taille : " .. tostring(box.size) end
  local c = ai.tool("decompile", {address = string.format("%x", button.tables[1].methods[1].address)})
  if not c:find("Button *this,int param_2)", 1, true) or not c:find("this->field_", 1, true) then return "décompilation : " .. c end
end
every(200, function()
  if done or not dbg.stopped() then return end
  local analyzed, list = pcall(functions)
  if not analyzed or not list[1] or not describe(list[1].address):find(module, 1, true) then return end
  local ok, message = pcall(check)
  finish(ok and not message, ok and (message or "classes de Visual C++") or tostring(message))
end)
every(50000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
