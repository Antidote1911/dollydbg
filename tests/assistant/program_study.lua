local target = assert(os.getenv("TARGET"))
local name = assert(target:match("[^/]+$"))
ai.model(assert(os.getenv("MODEL")))
local asked = false
local function ask(question, receive)
  print("QUESTION\n" .. question)
  io.stdout:flush()
  ai.ask(question, function(answer, err)
    if not answer then print(err); quit(1); return end
    print("RÉPONSE\n" .. answer)
    io.stdout:flush()
    receive()
  end)
end
dbg.onStop(function()
  if asked then return end
  asked = true
  ask("Étudie " .. name, function()
    ask("Et quelle taille fait `entry` ?", function()
      ask("Et pour `absenteDeCetIndex` ?", function()
        dbg.kill()
        quit(0)
      end)
    end)
  end)
end)
launch(target)
