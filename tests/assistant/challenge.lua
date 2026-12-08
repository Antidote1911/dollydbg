-- Banc d'essai de l'assistant (dollydbg --headless --script challenge.lua). Variables d'environnement :
--   TARGET   programme du défi
--   MODE     crash : jusqu'au plantage ; hang : pause après 2 s ; static : arrêt sur main
--   QUESTION question posée à l'assistant
--   EXPECT   groupes de mots attendus, séparés par « ; » ; dans un groupe, variantes séparées par « | »
--            (la réponse doit contenir au moins une variante de chaque groupe, casse ignorée)
--   MODEL    modèle (facultatif)
-- Écrit « RESULT PASS » ou « RESULT FAIL », puis la réponse.
local mode, asked = os.getenv("MODE") or "crash", false
local model = os.getenv("MODEL")
if model and model ~= "" then ai.model(model) end -- vide : modèle des préférences

local function check(answer)
  local text = answer:lower()
  for group in (os.getenv("EXPECT") or ""):gmatch("[^;]+") do
    local ok = false
    for word in group:gmatch("[^|]+") do
      if text:find(word:lower(), 1, true) then ok = true end
    end
    if not ok then return false, group end
  end
  return true
end

local function ask()
  if asked then return end
  asked = true
  local t0 = os.time()
  ai.ask(os.getenv("QUESTION"), function(answer, err)
    local ok, missing = false, nil
    if answer then ok, missing = check(answer) end
    print(("RESULT %s (%d s)%s"):format(ok and "PASS" or "FAIL", os.time() - t0, missing and (" — manque : " .. missing) or ""))
    print(answer or ("ERREUR : " .. tostring(err)))
    dbg.kill(); quit(0)
  end)
end

local stops = 0
dbg.onStop(function(ev)
  stops = stops + 1
  if ev.reason == "exited" then print("RESULT FAIL — le programme s'est terminé sans s'arrêter"); quit(0) end
  if stops == 1 then
    if mode == "static" then dbg.breakpoint("main") end
    dbg.continue()
    if mode == "hang" then every(2000, function() if not asked and not dbg.stopped() then dbg.pause() end end) end
    return
  end
  if mode == "crash" and ev.reason ~= "signal" then dbg.continue(); return end
  -- Laisse l'analyse du module finir avant la question.
  every(1500, ask)
end)
every(120000, function() print("RESULT FAIL — délai dépassé"); quit(0) end)
launch(os.getenv("TARGET"))
