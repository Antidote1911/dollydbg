-- Classes avec noms C++ mais sans informations de débogage.
local done = false
local function check(by)
  local catalog, screen, bag = assert(by["catalog::Item"]), assert(by["screen::Item"]), assert(by["catalog::Bag<int>"])
  assert(#catalog.constructors == 2 and #screen.constructors == 1 and #bag.constructors == 1, "surcharges")
  local found = {}
  for _, c in ipairs({catalog, screen, bag}) do
    for _, ctor in ipairs(c.constructors) do
      print(ctor.name)
      assert(ctor.address ~= 0 and not found[ctor.address], "alias de constructeur")
      assert(ctor.name:sub(1, #c.name + 2) == c.name .. "::", "classe homonyme")
      found[ctor.address] = true
    end
  end
  local total
  for _, method in ipairs(catalog.tables[1].methods) do
    if method.name == "total" then total = method.address end
  end
  local code = assert(decompile(assert(total)))
  print(code)
  assert(code:find("catalog::Item *this", 1, true), code)
  assert(code:find("screen::Item *param_2", 1, true), code)
  assert(code:find("catalog::Item *param_3", 1, true), code)
  assert(code:find("param_2->", 1, true) and code:find("param_3->", 1, true), code)
  assert(#catalog.fields == 2 and #screen.fields == 1, "champs de classes homonymes")
  local first, second = catalog.fields[1], catalog.fields[2]
  assert((first.offset == 4 or first.offset == 8) and second.offset == first.offset + 4)
  for _, field in ipairs(catalog.fields) do
    assert(field.size == 4 and field.methods >= 2 and field.firstUse > 0, field.name)
    assert(code:find("this->" .. field.name, 1, true), code)
  end
  assert(#by.Views.fields == 0, "lectures qui se chevauchent")
  local info = ai.tool("cpp_classes", {class = "catalog::Item"})
  assert(info:find("catalog::Item::Item(int)", 1, true) and info:find("catalog::Item::Item()", 1, true), info)
  assert(not info:find("screen::Item::Item", 1, true), info)
  assert(info:find("inferred " .. second.name, 1, true), info)
end

every(100, function()
  if done or not dbg.stopped() then return end
  local ok, list = pcall(classes)
  if not ok or #list == 0 then return end
  local by = {}
  for _, c in ipairs(list) do by[c.name] = c end
  done = true
  local pass, err = pcall(check, by)
  if not pass then print(err) end
  dbg.kill()
  quit(pass and 0 or 1)
end)
every(20000, function() if not done then print("classes absentes"); quit(1) end end)
launch(assert(os.getenv("TARGET")))
