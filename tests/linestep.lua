-- Pas à pas par ligne de source (tests/linestep.c, sans optimisation). Variables : TARGET, SOURCE.
local target, marks = assert(os.getenv("TARGET")), {}
do
  local n = 0
  for text in io.lines(assert(os.getenv("SOURCE"))) do
    n = n + 1
    marks[n] = text:match("// (%l+)$")
  end
end
-- Une lettre par ligne suivie : « n » ligne suivante, « s » en entrant. Puis la ligne attendue.
local plan = {
  {"n", "debut"}, -- du point d'entrée à main, puis après le prologue
  {"n", "appel"},
  {"n", "libc"},   -- factorial en entier, récursion comprise
  {"n", "boucle"},
  {"n", "corps"},
  {"s", "double"}, -- dans twice, après le prologue
  {"n", "rendu"},
  {"out", "corps"}, -- retour au milieu de la ligne qui appelle
  {"s", "boucle"},
  {"n", "corps"},
  {"n", "boucle"},
  {"n", "tri"},
  {"s", "affiche"}, -- qsort n'a pas de source : franchie
  {"restart"},
}
local step, waiting, done = 0, false, false
local trail = {}
local function finish(ok, message)
  if done then return end
  done = true
  print((ok and "PASS " or "FAIL ") .. message .. "\n  " .. table.concat(trail, " "))
  dbg.kill()
  quit(ok and 0 or 1)
end
local function mark()
  local file, line = sourceLine(dbg.registers().rip)
  if not line or not file:find("linestep.c", 1, true) then return "?" end -- le code de démarrage de MinGW a aussi des lignes
  return marks[line] or tostring(line), line
end
local recursion = 0
local function advance()
  local here = mark()
  trail[#trail + 1] = here
  if step == 0 then -- point d'entrée, main, accolade : jusqu'à la première ligne repérée
    if here == "debut" then step = 2 else
      assert(#trail < 8, "main n'est pas atteinte")
      local ok, why = dbg.nextLine()
      if not ok then error(why) end
      return
    end
  else
    local want = plan[step][2]
    if want and here ~= want then
      -- L'accolade fermante est une ligne comme une autre, avant le retour.
      if plan[step][1] == "out" and #trail < 60 and here ~= "double" then return dbg.nextLine() end
      return finish(false, "étape " .. step .. " : " .. here .. " au lieu de " .. want)
    end
    step = step + 1
  end
  local action = plan[step][1]
  if action == "restart" then -- dans la récursion, la ligne suivante est celle du même appel
    recursion = 1
    return dbg.restart()
  end
  return action == "s" and dbg.stepLine() or dbg.nextLine()
end
local depth
local function recursive()
  local here = mark()
  trail[#trail + 1] = here
  if recursion == 1 then
    dbg.breakpoint(address("factorial"))
    recursion = 2
    return dbg.continue()
  elseif recursion == 2 then
    assert(dbg.removeBreakpoint(address("factorial")))
    recursion = 3
    return dbg.nextLine()
  elseif recursion == 3 then
    if here ~= "recursion" then return dbg.nextLine() end
    depth = dbg.registers().rsp
    recursion = 4
    return dbg.nextLine()
  elseif recursion == 4 then
    if here ~= "produit" then return finish(false, "après la récursion : " .. here) end
    if dbg.registers().rsp ~= depth then return finish(false, "arrêté dans un appel plus profond") end
    if evaluate("below") ~= "24" then return finish(false, "below : " .. evaluate("below")) end
    -- Un point d'arrêt dans une fonction franchie arrête quand même.
    dbg.breakpoint(address("twice"))
    recursion = 5
    return dbg.nextLine()
  elseif recursion == 5 then
    if dbg.registers().rip == address("twice") then return finish(true, "pas à pas par ligne") end
    if #trail > 80 then return finish(false, "point d'arrêt de twice ignoré") end
    return dbg.nextLine()
  end
end
dbg.onStop(function(ev)
  if done or ev.reason == "exited" then return done or finish(false, "programme terminé") end
  local ok, why = pcall(recursion > 0 and recursive or advance)
  if not ok then finish(false, tostring(why)) end
end)
every(30000, function() finish(false, "délai dépassé, étape " .. step) end)
launch(target)
