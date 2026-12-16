-- Programme Rust sans symboles (tests/rust) : fonctions situées dans leur fichier source d'après les messages de panic,
-- main retrouvé, bibliothèque standard reconnue et mise de côté par l'assistant. Variable : TARGET.
local done = false
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message)
  dbg.kill()
  quit(ok and 0 or 1)
end
local function check()
  local score, ratio, standard, own, all = nil, nil, 0, 0, functions()
  for _, f in ipairs(all) do
    if f.name == "board.rs:3" then score = f end
    if f.name == "board.rs:11" then ratio = f end
    if f.library then standard = standard + 1 else own = own + 1 end
  end
  if not score or score.library or not (score.source or ""):find("board.rs:3-4", 1, true) then return "score() non située" end
  if not ratio or ratio.library then return "ratio() non située" end
  if standard < 200 or own > 600 then return standard .. " fonctions de bibliothèque, " .. own .. " autres" end
  if address("board.rs:3") ~= score.address or address("board.rs:3+4") ~= score.address + 4 then return "adresse de board.rs:3" end
  if not describe(score.address + 2):find("^board.rs:3%+2 ") then return "describe : " .. describe(score.address + 2) end
  local main = address("rust_main")
  local calls = false
  for _, r in ipairs(xrefs(score.address)) do calls = calls or describe(r.from):find("^rust_main") or describe(r.from):find("^main.rs") end
  if not main or not calls then return "main du programme" end
  -- L'assistant : la bibliothèque est seulement comptée, sauf si on la demande.
  local list = ai.tool("list_functions")
  if not list:find("source=board.rs:3-4", 1, true) or list:find("library=", 1, true) or not list:find("recognized library functions not listed", 1, true) then
    return "list_functions : " .. list
  end
  if not ai.tool("list_functions", {filter = "library"}):find("library=Rust", 1, true) then return "list_functions, filtre library" end
  local c = ai.tool("decompile", {address = "board.rs:3"})
  if not c:find("^function board.rs:3 at ") or not c:find("%x+  ") or not c:find("return") or not c:find("0x1f", 1, true) then return "decompile : " .. c end
  if not ai.tool("decompile", {address = "nulle_part"}):find("^error: cannot resolve") then return "decompile, adresse inconnue" end
end
every(200, function()
  if done or not dbg.stopped() or not pcall(functions) then return end
  local ok, message = pcall(check)
  finish(ok and not message, ok and (message or "fonctions d'un programme Rust") or tostring(message))
end)
every(45000, function() finish(false, "délai dépassé") end)
launch(assert(os.getenv("TARGET")))
