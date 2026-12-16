-- Programme de Visual C++ sans symboles (lanceur de pip ou de setuptools) : fonctions de bibliothèque nommées d'après leur
-- code (Function ID), fonction principale retrouvée. Variable : TARGET.
local done = false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
local target = assert(os.getenv("TARGET"))
local module = target:match("[^/]+$")
every(200, function()
  if done or not dbg.stopped() then return end
  local found, entry = pcall(address, module .. "!EntryPoint")
  if not found then found, entry = pcall(address, "EntryPoint") end
  if not found or not describe(entry):find(module, 1, true) or not pcall(functions, entry) then return end
  local names, library = {}, 0
  for _, f in ipairs(functions(entry)) do
    if f.library then
      library = library + 1
      if not f.library:find("^Visual C%+%+") then return finish(false, f.name .. " : " .. f.library) end
    end
    names[f.name] = f
  end
  local main = names.main or names.WinMain or names.wmain or names.wWinMain
  if library < 15 then return finish(false, library .. " fonctions de bibliothèque") end
  if not main or main.library then return finish(false, "fonction principale absente") end
  local text = ai.tool("disassemble", {address = string.format("%x", entry)})
  if not text:find("__security_init_cookie", 1, true) then return finish(false, "point d'entrée : " .. text) end
  finish(true, library .. " fonctions de Visual C++")
end)
every(45000, function() finish(false, "délai dépassé") end)
launch(target)
