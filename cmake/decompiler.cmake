# Décompilateur de Ghidra (third_party/ghidra, copie non modifiée) : le moteur C++, sans Java, et les tables x86 que son
# compilateur SLEIGH produit pendant la construction.
set(GHIDRA_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ghidra)
file(GLOB GHIDRA_SOURCES ${GHIDRA_DIR}/cpp/*.cc)
set(SLEIGH_COMPILER_SOURCES ${GHIDRA_DIR}/cpp/slgh_compile.cc ${GHIDRA_DIR}/cpp/slghparse.cc ${GHIDRA_DIR}/cpp/slghscan.cc)
list(REMOVE_ITEM GHIDRA_SOURCES ${SLEIGH_COMPILER_SOURCES})
file(GLOB GHIDRA_ZLIB ${GHIDRA_DIR}/zlib/*.c)

# OBJECT et non STATIC : des parties de Ghidra (la sortie en C, par exemple) s'inscrivent seules au démarrage sans que
# personne ne les nomme ; l'éditeur de liens de MinGW les laisserait dans l'archive.
add_library(ghidra_decompiler OBJECT ${GHIDRA_SOURCES} ${GHIDRA_ZLIB})
target_include_directories(ghidra_decompiler SYSTEM PUBLIC ${GHIDRA_DIR}/cpp)
# Z_PREFIX : la zlib de Ghidra ne prend pas la place de celle de Qt, dont elle porterait sinon les noms.
target_compile_definitions(ghidra_decompiler PUBLIC LOCAL_ZLIB NO_GZIP Z_PREFIX)
if(WIN32)
    target_compile_definitions(ghidra_decompiler PRIVATE _WINDOWS)
endif()
add_executable(sleigh_compiler ${SLEIGH_COMPILER_SOURCES})
target_link_libraries(sleigh_compiler PRIVATE ghidra_decompiler)
set_target_properties(ghidra_decompiler sleigh_compiler PROPERTIES AUTOMOC OFF AUTOUIC OFF AUTORCC OFF CXX_STANDARD 17 POSITION_INDEPENDENT_CODE ON)
foreach(t ghidra_decompiler sleigh_compiler)
    if(MSVC)
        target_compile_options(${t} PRIVATE /w)
    else()
        target_compile_options(${t} PRIVATE -w)
        if(WIN32)
            target_compile_options(${t} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-include${CMAKE_CURRENT_SOURCE_DIR}/src/decompiler/long64.h>)
        endif()
    endif()
endforeach()
if(MINGW)
    target_link_options(sleigh_compiler PRIVATE -static)
endif()

set(GHIDRA_TABLES ${CMAKE_CURRENT_BINARY_DIR}/decompiler)
file(MAKE_DIRECTORY ${GHIDRA_TABLES})
file(GLOB SLEIGH_INCLUDES ${GHIDRA_DIR}/languages/*.sinc)
foreach(table x86 x86-64)
    add_custom_command(OUTPUT ${GHIDRA_TABLES}/${table}.sla
        COMMAND sleigh_compiler ${GHIDRA_DIR}/languages/${table}.slaspec ${GHIDRA_TABLES}/${table}.sla > ${GHIDRA_TABLES}/${table}.log 2>&1
        DEPENDS sleigh_compiler ${GHIDRA_DIR}/languages/${table}.slaspec ${GHIDRA_DIR}/languages/x86.slaspec ${SLEIGH_INCLUDES}
        COMMENT "Tables du décompilateur : ${table}" VERBATIM)
endforeach()
