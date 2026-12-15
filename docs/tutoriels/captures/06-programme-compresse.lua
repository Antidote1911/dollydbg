-- Captures du tutoriel 06 « Un programme compressé » : crackme.upx, de l'amorce UPX au programme décompressé.
-- scripts/tutorial-captures.sh docs/tutoriels/captures/06-programme-compresse.lua
local S = os.getenv("SHOTS")
local function shot(name, panel)
  local ok, err = ui.screenshot(S .. "/" .. name .. ".png", panel)
  print(name, ok and "ok" or err)
  -- Fond transparent des barres : couleur des panneaux.
  os.execute(("magick '%s/%s.png' -background '#212124' -flatten '%s/%s.png'"):format(S, name, S, name))
end
every(90000, function() print("délai dépassé"); quit(1) end)

-- Entrée standard du programme : un mauvais mot de passe de 10 caractères.
local input = os.tmpname()
local f = io.open(input, "w"); f:write("ABCDEFGHIJ\n"); f:close()

ui.resize(1600, 1000)
ui.page("debug")
local step, base, check = 0, nil, nil

-- Laisse l'interface se mettre à jour (registres, CPU) avant une capture.
local function later(f)
  local id
  id = every(700, function() stopTimer(id); f() end)
end

local function memModule()
  for _, m in ipairs(modules()) do if m.name:match("%.mem$") then return m end end
end

dbg.onStop(function(ev)
  step = step + 1
  print("arrêt", step, ev.reason, ev.message)
  if step == 1 then
    -- 1. Le programme compressé, arrêté au point d'entrée de l'amorce UPX.
    base = modules()[1].base
    every(1500, function()
      if step ~= 1 then return end
      step = 1.5
      print(ai.tool("list_functions", {}))
      ui.page("analysis")
      ui.show("functions")
      ui.graph(ev.address)
      shot("06-amorce-fonctions")
      ui.show("strings")
      shot("06-amorce-chaines", "strings")
      ui.page("memory")
      ui.data(base + 0x210)        -- « UPX! » juste après l'en-tête ELF
      shot("06-signature-upx", "hex")
      ui.page("debug")
      print("signature :", readString(base + 0x21c, 4))
      step = 1
      dbg.runToUnpacked()
    end)
  elseif step == 2 then
    -- 2. Le programme d'origine, décompressé en mémoire : nouvelle analyse.
    every(1500, function()
      if step ~= 2 then return end
      local main = ai.tool("list_functions", {filter = "main"}):match("^(%x%x%x%x%x+)%s")
      if not main then return end
      step = 2.5
      local mem = memModule()
      print("module", mem.name, hex(mem.base))
      ui.show("log")
      shot("06-journal-decompresse", "log")
      ui.page("analysis")
      ui.show("functions")
      ui.code(address("0x" .. main))
      ui.graph(address("0x" .. main))
      shot("06-programme-fonctions")
      ui.show("strings")
      shot("06-programme-chaines", "strings")
      -- La fonction appelée par main juste avant « Mot de passe incorrect. » : checkPassword, sans son nom.
      print(ai.tool("disassemble", {address = "0x" .. main, count = 32}))
      check = mem.base + 0x1280
      print("contrôle", describe(check))
      print(ai.tool("disassemble", {address = hex(check), count = 18}))
      ui.page("debug")
      ui.code(check)
      shot("06-controle", "cpu")
      assert(dbg.breakpoint(check), "point d'arrêt int3 dans l'image décompressée")
      step = 2
      dbg.continue()
    end)
  elseif step == 3 then
    -- 3. Arrêt dans le contrôle : rdi pointe sur le mot de passe saisi.
    local r = dbg.registers()
    print("rip", hex(r.rip), "rdi", hex(r.rdi), readString(r.rdi, 20))
    ui.page("debug")
    later(function()
      shot("06-arret-controle", "registers")
      -- Retour dans main, sur « test al, al » : Ctrl+F9 jusqu'au ret, puis un pas.
      step = 34 -- l'arrêt suivant ajoute 1 : 35
      dbg.runToRet()
    end)
  elseif step == 35 then
    -- Arrêt sur le ret du contrôle : un pas (F7) revient dans main, sur « test al, al ».
    step = 3 -- l'arrêt suivant ajoute 1 : 4
    later(function() dbg.step() end)
  elseif step == 4 then
    local r = dbg.registers()
    print("retour", describe(r.rip), "rax", hex(r.rax))
    later(function()
      ui.code(r.rip)
      shot("06-verdict", "cpu")
      ui.show("log")
      shot("06-journal-arret", "log")
      finish()
    end)
  end
end)

-- 4. Export de l'image décompressée en ELF (comme Analyse › Enregistrer le module du CPU en ELF…).
function finish()
  local out = os.tmpname()
  print("export", dumpModule(memModule().base, out), "octets")
  os.execute("chmod +x " .. out .. " && echo DOLLY-2026 | " .. out)   -- le fichier exporté se lance
  os.remove(out); os.remove(input)
  dbg.kill()
  quit(0)
end
launch(os.getenv("BUILD") .. "/crackme.upx", {stdin = input})
