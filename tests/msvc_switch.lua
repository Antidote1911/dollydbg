-- Tables de sauts de Visual C++ (tests/msvc_switch64.s et 32.s) : décalages ajoutés à la base de l'image, table d'octets
-- « cas → entrée », indice masqué après un cmp sans rapport. Variable : TARGET.
local done = false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
-- Pour chaque switch : nombre de cas, puis numéros des cas qui mènent à chaque destination (reconnue à son code).
local first = {[0] = "mov eax, 0x64", "mov eax, 0x65", "mov eax, 0x66", "mov eax, 0x67", default = "xor eax, eax"}
local expected = {
  sw_plain = {count = 5, [0] = "case 0", "cases 1, 4", "case 2", "case 3"},
  sw_bytes = {count = 10, [0] = "cases 0, 9", "cases 3-4", "case 6", default = "cases 1-2, 5, 7-8"},
  sw_masked = {count = 4, [0] = "case 0", "case 1", "case 2", "case 3"},
}
every(200, function()
  if done or not dbg.stopped() then return end
  local found, entry = pcall(address, "sw_plain")
  if not found or not entry or not pcall(functions, entry) then return end -- programme pas encore chargé, ou analyse en cours
  for name, cases in pairs(expected) do
    local text = ai.tool("jump_table", {address = name})
    local jump = text:match("used by the jmp at (%x+)")
    if not jump or not text:find(" " .. cases.count .. " case(s)\n", 1, true) then return finish(false, name .. " : " .. text) end
    if ai.tool("jump_table", {address = jump}) ~= text then return finish(false, name .. " : réponse différente depuis le jmp") end
    for label, numbers in pairs(cases) do
      if label ~= "count" then
        local target
        for line in text:gmatch("[^\n]+") do
          if line:find(numbers .. " → ", 1, true) and line:find(first[label], 1, true) then target = line:match("→ (%x+)") end
        end
        if not target then return finish(false, name .. ", attendu « " .. numbers .. " → " .. first[label] .. " » : " .. text) end
        local case = false
        for _, r in ipairs(xrefs(tonumber(target, 16))) do case = case or r.from == tonumber(jump, 16) end
        if not case then return finish(false, name .. " : aucune référence du jmp vers " .. target) end
      end
    end
  end
  finish(true, "switchs de Visual C++")
end)
every(45000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
