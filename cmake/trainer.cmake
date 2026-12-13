# Stub de trainer et de patcher autonomes : programme sans dépendance, auquel le générateur ajoute la table
# de triche ou les différences entre deux fichiers.
if(WIN32)
    set(DD_STUB_NAME trainer-stub-windows)
else()
    set(DD_STUB_NAME trainer-stub-linux)
endif()
set(TRAINER_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src/trainer)
add_executable(trainer-stub
    ${TRAINER_DIR}/main.cpp ${TRAINER_DIR}/engine.cpp ${TRAINER_DIR}/patchengine.cpp ${TRAINER_DIR}/loaderengine.cpp ${TRAINER_DIR}/filechooser.cpp
    ${TRAINER_DIR}/hotkeys.cpp ${TRAINER_DIR}/gui.cpp
    ${TRAINER_DIR}/music.cpp ${TRAINER_DIR}/console.cpp ${TRAINER_DIR}/sysuser.cpp ${TRAINER_DIR}/window_x11.cpp
    ${TRAINER_DIR}/window_win.cpp ${TRAINER_DIR}/audio_linux.cpp ${TRAINER_DIR}/audio_win.cpp)
target_include_directories(trainer-stub PRIVATE ${TRAINER_DIR})
target_link_libraries(trainer-stub PRIVATE cmcore)
set_target_properties(trainer-stub PROPERTIES OUTPUT_NAME ${DD_STUB_NAME}
                      RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/stubs WIN32_EXECUTABLE ON)
if(WIN32)
    target_sources(trainer-stub PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/resources/trainer.rc)
    target_link_libraries(trainer-stub PRIVATE winmm gdi32 user32 comdlg32 shell32)
endif()

# Musique : libxm (modules .xm/.mod/.s3m, WTFPL), en C23 avec extensions GNU.
if(CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$")
    set(XM_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/libxm)
    add_library(cmxm STATIC ${XM_DIR}/xm.c ${XM_DIR}/load.c ${XM_DIR}/play.c)
    set_target_properties(cmxm PROPERTIES C_STANDARD 23 C_STANDARD_REQUIRED ON C_EXTENSIONS ON)
    target_include_directories(cmxm PUBLIC ${XM_DIR})
    target_compile_options(cmxm PRIVATE -w)
    target_compile_definitions(cmxm PRIVATE
        XM_VERBOSE=0 XM_LINEAR_INTERPOLATION=1 XM_RAMPING=1 XM_LIBXM_DELTA_SAMPLES=1 XM_STRINGS=1
        XM_TIMING_FUNCTIONS=0 XM_MUTING_FUNCTIONS=0 XM_SAMPLE_RATE=0 XM_MICROSTEP_BITS=12
        XM_PANNING_TYPE=8 XM_LOOPING_TYPE=0
        XM_DISABLED_EFFECTS=0ULL XM_DISABLED_VOLUME_EFFECTS=0ULL XM_DISABLED_FEATURES=0ULL)
    target_link_libraries(trainer-stub PRIVATE cmxm)
    target_compile_definitions(trainer-stub PRIVATE CM_HAVE_XM)
endif()

if(MSVC)
    set_property(TARGET trainer-stub PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
    target_compile_options(trainer-stub PRIVATE /utf-8)
    target_link_options(trainer-stub PRIVATE /ENTRY:mainCRTStartup)
else()
    target_compile_options(trainer-stub PRIVATE -Wall -Wextra)
    target_link_options(trainer-stub PRIVATE -static -s) # aucune dépendance sur la machine du joueur
endif()

# Stub Windows compilé depuis Linux avec MinGW (trainers .exe).
if(DOLLYDBG_WINDOWS_STUB AND UNIX AND NOT CMAKE_CROSSCOMPILING)
    find_program(MINGW_CXX x86_64-w64-mingw32-g++)
    if(MINGW_CXX)
        include(ExternalProject)
        ExternalProject_Add(windows-stub
            SOURCE_DIR ${CMAKE_SOURCE_DIR}
            BINARY_DIR ${CMAKE_BINARY_DIR}/windows-stub
            CMAKE_ARGS
                -DCMAKE_TOOLCHAIN_FILE=${CMAKE_SOURCE_DIR}/cmake/mingw-w64.cmake
                -DCMAKE_BUILD_TYPE=Release
                -DDOLLYDBG_BUILD_GUI=OFF
                -DDOLLYDBG_BUILD_TESTS=OFF
                -DDOLLYDBG_WINDOWS_STUB=OFF
            BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --target trainer-stub
            INSTALL_COMMAND ${CMAKE_COMMAND} -E copy
                <BINARY_DIR>/stubs/trainer-stub-windows.exe ${CMAKE_BINARY_DIR}/stubs/trainer-stub-windows.exe
            BUILD_ALWAYS ON)
        message(STATUS "MinGW trouvé : le stub de trainer Windows sera aussi construit")
    endif()
endif()
