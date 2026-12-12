set(fixture "${CMAKE_CURRENT_BINARY_DIR}/offline-elf-testgame.bin")
execute_process(COMMAND "${OBJCOPY}" --strip-all "${TESTGAME}" "${fixture}" COMMAND_ERROR_IS_FATAL ANY)
file(CHMOD "${fixture}" PERMISSIONS OWNER_READ OWNER_WRITE)
execute_process(COMMAND "${CMAKE_COMMAND}" -E env QT_QPA_PLATFORM=offscreen QT_QPA_PLATFORMTHEME=none
                "${DOLLYDBG}" --no-plugins --self-test --elf "${fixture}" RESULT_VARIABLE status)
file(REMOVE "${fixture}")
if(NOT status EQUAL 0)
    message(FATAL_ERROR "Stripped ELF navigation failed (${status})")
endif()
