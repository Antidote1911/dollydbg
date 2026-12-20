-- Les deux exemples de F6, pour les tutoriels 01 et 04. Les programmes restent au point d’entrée.
local examples = {
  {file = os.getenv("BUILD") .. "/testgame", name = "takeDamage", image = "01-decompilateur", width = 1800, height = 660},
  {file = os.getenv("CHENILLE"), name = "Game::primary_action", image = "04-decompilateur", width = 2900, height = 855},
}
local index, ready = 1, false
local function later(delay, fn)
  local timer
  timer = every(delay, function()
    stopTimer(timer)
    local ok, err = pcall(fn)
    if not ok then print(err); pcall(dbg.kill); quit(1) end
  end)
end
local function start()
  local example = examples[index]
  ui.resize(example.width, example.height)
  ui.page(index == 1 and "debug" or "analysis")
  ready = false
  launch(example.file)
end
local function capture()
  local example = examples[index]
  local path = os.getenv("SHOTS") .. "/" .. example.image .. ".png"
  assert(ui.screenshot(path, "decompiler"))
  if index == #examples then dbg.kill(); quit(0); return end
  index = index + 1
  start()
end
local function locate()
  if not dbg.stopped() then return later(150, locate) end
  local ok, list = pcall(functions)
  if ok then
    for _, f in ipairs(list) do
      if f.name == examples[index].name then
        local at = index == 2 and address("Game::primary_action") or f.address
        assert(at == f.address, "fonction inattendue")
        local text = assert(decompile(at))
        assert(text:find(index == 1 and "p->health" or "Game::start_level", 1, true), text)
        print(text)
        ui.code(f.address)
        ui.show("decompiler")
        return later(1800, capture)
      end
    end
  end
  later(150, locate)
end
dbg.onStop(function()
  if ready then return end
  ready = true
  later(200, locate)
end)
later(60000, function() error("délai dépassé pour " .. examples[index].name) end)
start()
