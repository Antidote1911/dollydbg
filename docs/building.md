# Building DollyDbg

[← README](../README.md) · **English** · [Français](building.fr.md)

## Linux

### Arch Linux

```sh
sudo pacman -S --needed base-devel cmake ninja git qt6-base qt6-svg capstone
# optional: lua (otherwise Lua 5.4 is downloaded), elfutils (DWARF lines),
#           mingw-w64-gcc (Windows trainers), clang lld wine (PDB test)
cmake -S . -B build -G Ninja
cmake --build build
./build/dollydbg
ctest --test-dir build
```

For a quick local build, [`build.sh`](../build.sh) configures and compiles the project automatically:

```sh
./build.sh
./build.sh --no-plugins       # build in build-no-plugins
./build.sh --test    # build and run the tests
./build.sh --sanitize --test  # engine tests with AddressSanitizer and UBSan
```

With CMake, `-DDOLLYDBG_BUILD_PLUGINS=OFF` skips all bundled plugins, including the calculator.
By default, the build includes only plugins whose sources are present. You can remove individual directories
under `plugins/`, the entire directory, or the example under `examples/plugins/`.
An older library in `build/plugins/` can still load at startup. By default, `./build.sh --no-plugins` uses a separate build directory.

**Debian / Ubuntu**: packages `build-essential cmake ninja-build git qt6-base-dev libqt6svg6-dev
libcapstone-dev`, plus `libdw-dev` (optional). The project is tested with Qt 6.8 and Qt 6.12.

## Windows

With MSYS2, in the UCRT64 environment:

```sh
pacman -S --needed git mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,qt6-base,qt6-svg,capstone}
cmake -S . -B build -G Ninja -DDOLLYDBG_BUNDLED_LUA=ON
cmake --build build
```

## CMake options

`DOLLYDBG_BUILD_TESTS`, `DOLLYDBG_WINDOWS_STUB` (Windows trainers built from Linux with MinGW),
`DOLLYDBG_BUNDLED_LUA` (Lua 5.4 built with the project), `DOLLYDBG_BUILD_EXAMPLE_PLUGINS`.
To build only the engine and its tests without Qt, use:
`-DDOLLYDBG_BUILD_GUI=OFF -DDOLLYDBG_ENGINE_TESTS_ONLY=ON`.

## Releases

Releases are built by the [workflow](../.github/workflows/build.yml): pushing a `v*` tag
(`git tag v0.5.24 && git push origin v0.5.24`) builds Windows and Linux and publishes a release with the AppImage and
the Windows installer and archive. It can also be started by hand from the Actions tab (build only, no release).

## Assistant evaluation

These scripts check the assistant against the levels of the `dollydbg_tests_suite` debugging challenges (`dollytest01` to `dollytest07`).

For the maze challenge, open `dollytest07` and ask **“Solve dollytest07”**. The `maze_route`
tool identifies the ASCII grid in the analyzed module and computes a shortest path from its
top left to its bottom right corner. Run `python3 tests/assistant/maze_solution.py /path/to/dollydbg_tests_suite`
to check the final answer against the level’s own validator. Add `--runs 3 --output /tmp/dolly-07`
to start three independent sessions and save their tool calls, answers and verdicts in a new directory.

To grade final answers for all seven levels on Linux, run
`python3 tests/assistant/grade_answers.py /path/to/dollydbg_tests_suite answers.json`.
Map each level name to its answer string in the JSON file. For `dollytest03`, supply an
object with the string fields `user` and `serial`. Omit levels with no answer.
The report lists accepted, rejected and missing answers and flags levels the environment
could not evaluate. The script builds the suite validators with `cc` and `c++`.
Pass `--cm6 tigress` to test the Tigress version of level 06 (default `plain`).

## Architecture

```
src/engine     Qt-free engine: processes, debugger, symbols (ELF, DWARF, PDB), disassembler,
               static analysis, assembler, value and pointer scanners, scripts, trainers
src/decompiler Ghidra's engine run in a separate process (third_party/ghidra), facts sent to it, user types
src/app        Workspace: process, debugger, symbols, cheat table, session, Lua console
src/ui         main window (ADS panels, pages, menus), theme, tool registry
src/views      views: disassembler, hex, registers, stack, cheat table, scanner, pointers…
src/tools      tools declared in builtins.cpp (one tool = one menu entry = one panel)
src/plugin     plugin interface (dollydbgplugin.h)
src/speedhack  library loaded into the game (speedhack)
src/trainer    standalone trainer template (X11 / Win32, libxm music)
examples       tutorial programs (testgame, crackme, the Rust game Chenille Néon: cargo build --release
               --manifest-path examples/chenille-neon/Cargo.toml) and example plugin
tests          engine and PDB tests
```

**Adding a tool**: write a `QWidget* (Workspace&)` function and register it in `src/tools/builtins.cpp`. It
shows up in the View menu and can be placed on any page.

**Plugins**: a Qt library that implements `DollyDbgPlugin` (`src/plugin/dollydbgplugin.h`) and declares its
tools with `tools::add()`. It must be built with the same headers and Qt version as DollyDbg (example:
`examples/plugins/calculator`). Search paths: `$DOLLYDBG_PLUGIN_PATH`, `~/.local/share/DollyDbg/plugins` (or the former `~/.local/share/DollyDbg/DollyDbg/plugins`),
`<dollydbg directory>/plugins`, `<prefix>/lib/dollydbg/plugins`.

Planned work is listed in [todo.md](../todo.md) (in French).
