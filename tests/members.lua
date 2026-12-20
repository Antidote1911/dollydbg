-- Accès à la C dans les expressions (tests/members.cpp, avec informations de débogage). Variables : TARGET, SOURCE.
local line = 0
for text in io.lines(assert(os.getenv("SOURCE"))) do
  line = line + 1
  if text:find("// arret", 1, true) then break end
end
local values = {
  {"player->flags.enabled", "1"},
  {"hero.flags.delta", "-17"},
  {"player->flags.count", "777"},
  {"localFlags", "{enabled = 1, delta = -17, count = 777}"},
  {"hero.flags", "{enabled = 1, delta = -17, count = 777}"},
  {"player->health", "-100"},
  {"player.health", "-100"},
  {"player->next->health", "80"},
  {"player->next->next", "NULL"},
  {"player->id", "7"},            -- classe de base
  {"player->at.x", "1.5"},
  {"player->mana", "42"},         -- union sans nom
  {"player->bag[1][2]", "12"},
  {"player->name[0]", "72"},
  {"other.health", "80"},         -- référence
  {"numbers[i]", "16"},
  {"numbers[10]", "256"},         -- indices en hexadécimal
  {"numbers[#10]", "100"},
  {"*numbers", "0"},
  {"grid[1][2]", "25"},
  {"(*player).health", "-100"},
  {"world.level", "200"},
  {"world.players[0]->health", "-100"},
  {"world.players[B]->health", "80"},
  {"world.boss.health", "999"},
  {"((Player*)world.players[0])->health", "-100"},
  {"((Player*)hero.next)->health", "80"},
  {"*&player->health", "-100"},
}
local failures = {
  {"&player->flags.delta", nil},
  {"player->nothing", "nothing"},
  {"player->next->next->health", nil},
  {"player->health->x", nil},
  {"((Nothing*)player)->health", "Nothing"},
  {"player->", nil},
  {"player->health+1", "+1"},
  {"numbers[", nil},
  {"nobody->health", "nobody"},
}
local function check()
  local bad = {}
  if not os.getenv("TARGET"):match("%.exe$") then
    local code, why = decompile(address("countFlags"))
    if not code or not code:find("->count", 1, true) then bad[#bad + 1] = "champ décompilé : " .. (code or why) end
  end
  for _, c in ipairs(values) do
    local text, ok = evaluate(c[1])
    if not ok or text ~= c[2] then bad[#bad + 1] = c[1] .. " : " .. text .. " au lieu de " .. c[2] end
  end
  for _, c in ipairs(failures) do
    local text, ok = evaluate(c[1])
    if ok or (c[2] and not text:find(c[2], 1, true)) then bad[#bad + 1] = c[1] .. " accepté ou mal expliqué : " .. text end
  end
  -- Une adresse dans un registre, sans variable pour la nommer.
  local address = address("hero")
  dbg.setRegister("rbx", address)
  local text = evaluate("((Player*)rbx)->name")
  if not text:find("Heros", 1, true) then bad[#bad + 1] = "registre converti : " .. text end
  text = evaluate("&player->health")
  if not text:find("^0x") or text ~= evaluate("&hero.health") then bad[#bad + 1] = "adresse du champ : " .. text end
  text = evaluate("*player")
  if not text:find("health = -100", 1, true) then bad[#bad + 1] = "structure entière : " .. text end
  text = evaluate("rbx+10")
  if text:upper():find(string.format("%X", address + 16), 1, true) == nil then bad[#bad + 1] = "rbx+10 : " .. text end
  return bad
end
local done
local function finish(bad)
  if done then return end
  done = true
  print((#bad == 0 and "PASS" or "FAIL") .. " accès aux champs\n  " .. table.concat(bad, "\n  "))
  dbg.kill()
  quit(#bad == 0 and 0 or 1)
end
local started, steps = false, 0
dbg.onStop(function(ev)
  if done or ev.reason == "exited" then return done or finish({"programme terminé"}) end
  local ok, why = pcall(function()
    if not started then
      started = true
      dbg.breakpoint(address(os.getenv("INSPECT") or "inspect"))
      return dbg.continue()
    end
    local _, here = sourceLine(dbg.registers().rip)
    steps = steps + 1
    assert(steps < 20, "ligne de l'arrêt non atteinte")
    if here ~= line then return dbg.nextLine() end
    finish(check())
  end)
  if not ok then finish({tostring(why)}) end
end)
every(30000, function() finish({"délai dépassé"}) end)
launch(assert(os.getenv("TARGET")))
