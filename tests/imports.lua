-- Imports et exports d'un programme sans symboles (ELF 64 et 32 bits, .exe sous Wine), valeurs du panneau Expressions.
-- Variable : TARGET.
local target = assert(os.getenv("TARGET"))
local module, windows = target:match("[^/]+$"), target:find("%.exe$") ~= nil
local done = false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end

local function check()
  local list, linked, offered = imports(), 0, {}
  if #list < 3 then return "imports : " .. #list end
  for _, i in ipairs(list) do
    if i.name == "" or i.slot == 0 then return "import incomplet : " .. i.name end
    if windows and not (i.library and i.library:lower():find("%.dll$")) then return "DLL de " .. i.name .. " : " .. tostring(i.library) end
    -- La case mène à une fonction que sa bibliothèque exporte sous ce nom (hors renvois et fonctions choisies au chargement).
    if i.address ~= 0 then
      local names = {}
      local ok, found = pcall(exports, i.address)
      for _, e in ipairs(ok and found or {}) do
        if e.address == i.address then names[e.name] = true end
      end
      if names[i.name] then linked = linked + 1 end
    end
  end
  if linked < 2 then return "imports retrouvés dans les exports : " .. linked .. " sur " .. #list end
  if windows then
    local numbered, forwards, data = 0, 0, 0
    for _, e in ipairs(exports(address("kernel32.dll"))) do
      if e.ordinal then numbered = numbered + 1 end
      if e.forward then forwards = forwards + 1 end
    end
    if numbered < 500 or forwards < 1 then return "kernel32 : " .. numbered .. " numéros, " .. forwards .. " renvois" end
  end
  local text, ok = evaluate("10+6")
  if not ok or text:sub(1, 9) ~= "0x16 (22)" then return "10+6 : " .. text end
  text, ok = evaluate("[" .. string.format("%x", list[1].slot) .. "]")
  if not ok or not text:find("^0x") then return "case : " .. text end
  text, ok = evaluate("rien_de_tel")
  if ok or text == "" then return "nom inconnu accepté" end
  text, ok = evaluate("[0]")
  if ok then return "adresse nulle lue : " .. text end
  print(#list .. " imports, " .. linked .. " retrouvés dans leur bibliothèque")
end

every(200, function()
  if done or not dbg.stopped() then return end
  local analyzed, list = pcall(functions)
  if not analyzed or not list[1] or not describe(list[1].address):find(module, 1, true) then return end
  local ok, message = pcall(check)
  finish(ok and not message, ok and (message or "imports et exports") or tostring(message))
end)
every(50000, function() finish(false, "délai dépassé") end)
launch(target)
