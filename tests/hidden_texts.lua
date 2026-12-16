-- Exécution simulée (tests/hidden_texts.c) : fonctions appelées sans faire avancer le programme, textes chiffrés retrouvés,
-- même dans du code jamais exécuté, et sans symboles. Variable : TARGET.
local done = false
local module = assert(os.getenv("TARGET")):match("[^/]+$")
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
local function check()
  local texts = {}
  local list = lab.hiddenTexts()
  for _, h in ipairs(list) do texts[h.text] = h end
  for _, t in ipairs({"secret.example.org", "/etc/shadow.bak", "open the vault", "token-4711"}) do
    if not texts[t] then return "texte caché non trouvé : " .. t end
  end
  if #list > 5 then return #list .. " textes au lieu de 4" end
  local reveal, decode, build = texts["secret.example.org"]["function"], texts["open the vault"]["function"], texts["token-4711"]["function"]
  if texts["/etc/shadow.bak"]["function"] ~= reveal or #lab.hiddenTexts(reveal) ~= 2 then return "textes d'une seule fonction" end
  local r = lab.emulate(build, {1})
  if r.status ~= "returned" or r.text ~= "token-4711" then return "build : " .. r.status .. " " .. tostring(r.text) end
  r = lab.emulate(decode, {lab.output, "\x04\x15\x00\x05", 4, "kee"})
  if not r.output or r.output:sub(1, 5) ~= "open\0" then return "decode : " .. r.status end
  if lab.emulate(reveal, {0, 4}).status ~= "memory" then return "adresse nulle non signalée" end
  if lab.emulate(reveal, {0, 4}, {steps = 1}).status == "returned" then return "limite d'instructions" end
  if pcall(lab.emulate, reveal, {{}, {{}}}) then return "argument refusé" end
  local found, mix = pcall(address, "mix")
  if found then
    r = lab.emulate(mix, {1, 2, 3, 4, 5, 6, 7})
    if r.result ~= 140 then return "mix : " .. tostring(r.result) end
    local t = ai.tool("emulate", {address = "mix", args = "-1, 0, 0, 0, 0, 0, 1"})
    if not t:find("as signed: 6)", 1, true) then return "outil emulate : " .. t end
  end
  if os.getenv("TARGET"):find("_w64.exe", 1, true) then -- MinGW-w64, sans symboles : démarrage et fonction principale reconnus
    for _, f in ipairs(functions()) do
      if f.name:find("__scrt", 1, true) or (f.library or ""):find("Visual", 1, true) then return "pris pour Visual C++ : " .. f.name end
    end
    if not pcall(address, "main") then return "fonction principale non reconnue" end
  end
  if not ai.tool("hidden_strings"):find('"/etc/shadow.bak"', 1, true) then return "outil hidden_strings" end
end
every(200, function()
  if done or not dbg.stopped() then return end
  local analyzed, list = pcall(functions)
  if not analyzed or not list[1] or not describe(list[1].address):find(module, 1, true) then return end -- Wine : d'abord arrêté ailleurs
  local ok, message = pcall(check)
  finish(ok and not message, ok and (message or "textes cachés et fonctions simulées") or tostring(message))
end)
every(50000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
