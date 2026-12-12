ai.model(os.getenv("MODEL"))
local asked = false
dbg.onStop(function()
  if asked then return end
  asked = true
  ai.ask("Résous dollytest07.", function(answer, err)
    if not answer then print(err); quit(1); return end
    print("ANSWER\n" .. answer)
    dbg.kill()
    quit(0)
  end)
end)
launch(os.getenv("TARGET"))
