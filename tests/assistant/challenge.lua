-- Banc d'essai de l'assistant (dollydbg --headless --script challenge.lua). Variables d'environnement :
--   TARGET   programme du défi
--   MODE     crash : jusqu'au plantage ; hang : pause après 2 s ; static : arrêt sur main ; entry : arrêt au point d'entrée
--   QUESTION question posée à l'assistant
--   EXPECT   groupes de mots attendus, séparés par « ; » ; dans un groupe, variantes séparées par « | »
--            (la réponse doit contenir au moins une variante de chaque groupe, casse ignorée)
--   CHECK_FAULT=1 vérifie le champ « Adresse fautive » de la réponse contre l’événement du moteur
--   CHECK_REGISTER vérifie la valeur hexadécimale d’un registre relevée avant la question
--   DIAGNOSIS   verdict calculé par check_tools.py sur les observations et la réponse délimitée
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

local register = os.getenv("CHECK_REGISTER") or ""
local facts = {}
local function score(answer)
  local prose, seen, values = {}, {}, {}
  for line in (answer or ""):gmatch("[^\r\n]+") do
    local plain = line:lower():gsub("[*`]", ""):gsub(" ", " "):gsub(" ", " ")
    local label, value = plain:match("^%s*%-?%s*([^:]-)%s*:%s*(.-)%s*$")
    if label and facts[label] then
      seen[label] = (seen[label] or 0) + 1
      local digits = value:match("^0x(%x+)%.?$")
      if digits and #digits <= 16 then values[label] = tonumber(digits, 16) end
    else
      prose[#prose + 1] = line
    end
  end
  local ok, missing = check(table.concat(prose, "\n"))
  if not answer or not answer:find("%S") then ok, missing = false, "réponse vide" end
  print("CAUSE " .. (ok and "PASS" or "FAIL"))
  for label, fact in pairs(facts) do
    local actual = values[label]
    local match = seen[label] == 1 and actual ~= nil and actual == fact.expected
    local function hex(v) return v and ("0x%x"):format(v) or "indisponible" end
    print(("FAIT %s — %s (moteur %s, réponse %s)"):format(match and "PASS" or "FAIL", label, hex(fact.expected), hex(actual)))
    if not match then ok, missing = false, missing or label end
  end
  return ok, missing
end

local function ask()
  if asked then return end
  asked = true
  local t0 = os.time()
  ai.ask(os.getenv("QUESTION"), function(answer, err)
    if (os.getenv("DIAGNOSIS") or "") ~= "" then
      if answer and answer:find("%S") and not err then
        print("RÉPONSE")
        print(answer)
      else
        print("RESULT FAIL — " .. tostring(err or "réponse vide"))
      end
      dbg.kill(); quit(0)
      return
    end
    local ok, missing = score(answer)
    print(("RESULT %s (%d s)%s"):format(ok and "PASS" or "FAIL", os.time() - t0, missing and (" — manque : " .. missing) or ""))
    print(answer or ("ERREUR : " .. tostring(err)))
    dbg.kill(); quit(0)
  end)
end

local stops = 0
dbg.onStop(function(ev)
  stops = stops + 1
  if ev.reason == "exited" then print("RESULT FAIL — le programme s'est terminé sans s'arrêter"); quit(0) end
  if stops == 1 and mode == "entry" then
    ai.allowActions(true)
    every(1500, ask)
    return
  end
  if stops == 1 then
    if mode == "static" then dbg.breakpoint("main") end
    dbg.continue()
    if mode == "hang" then every(2000, function() if not asked and not dbg.stopped() then dbg.pause() end end) end
    return
  end
  if mode == "entry" then return end -- arrêts provoqués par l'assistant
  if mode == "crash" and ev.reason ~= "signal" then dbg.continue(); return end
  if asked then return end
  if os.getenv("CHECK_FAULT") == "1" then facts["adresse fautive"] = {expected = ev.faultAddress} end
  if register ~= "" then
    local regs = dbg.registers()
    facts[register] = {expected = regs and regs[register]}
  end
  if os.getenv("DIAGNOSIS") == "c4_hang" then
    local ready = address("g_ready") or address("_ZL7g_ready")
    print("G_READY " .. tostring(ready and readByte(ready)))
  end
  -- Laisse l'analyse du module finir avant la question.
  every(1500, ask)
end)
every(120000, function() print("RESULT FAIL — délai dépassé"); quit(0) end)
launch(os.getenv("TARGET"))
