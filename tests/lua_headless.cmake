# Lance le scénario Lua sans interface.
set(ENV{TESTGAME} ${TESTGAME})
set(ENV{QT_QPA_PLATFORMTHEME} none)
execute_process(COMMAND ${DOLLYDBG} --headless --clean-settings --no-plugins --script ${SCRIPT} RESULT_VARIABLE code TIMEOUT 50)
if(NOT code EQUAL 0)
    message(FATAL_ERROR "scénario Lua sans interface : code ${code}")
endif()
