<p align="center">
  <img src="resources/icons/dollydbg.svg" width="96" alt="DollyDbg icon">
</p>

<h1 align="center">DollyDbg</h1>

<p align="center"><b>English</b> · <a href="README.fr.md">Français</a></p>

<p align="center">
  <b>x86 / x64 debugger for Linux and Windows</b>, with a built-in memory scanner and cheat tools.<br>
  In the spirit of edb, with a dockable panel interface.
</p>

<p align="center">
  <a href="https://github.com/Antidote1911/dollydbg/releases/latest"><img src="https://img.shields.io/github/v/release/Antidote1911/dollydbg?include_prereleases&label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-orange" alt="License GPL-3.0"></a>
  <img src="https://img.shields.io/badge/C%2B%2B20-Qt%206-blue" alt="C++20 / Qt 6">
</p>

![DollyDbg stopped on a breakpoint in Game::update of Chenille Néon](docs/screenshot.webp)

*DollyDbg stopped inside a game's main loop (right) as the round starts: the instruction that changes the
game state, the annotated switch cases, the registers and the stack.*

## Highlights

**Debugging**
- Launch a program under the debugger (stops at its entry point) or attach to a running process without
  stopping it.
- Continue, pause, step into, step over, step out, run to cursor.
- Software, hardware, conditional and data breakpoints, "set registers here" breakpoints, tracing.
- Signals and exceptions (SIGSEGV, access violation…) with the faulting address, configurable one by one.
- Registers, stack, call stack rebuilt without debug information, threads, modules, memory map.
- Per-program session: comments, labels, bookmarks, breakpoints and patches are saved and survive ASLR.

**Analysis**
- Static analysis of a module in a fraction of a second: functions, strings, cross-references.
- Annotated disassembler: jump arrows, switches and their cases, float constants, incoming references,
  source lines.
- "Accesses to the same field (+0x190)": every read and write of a structure field.
- Function graph: basic blocks, taken and not-taken branches, loops.
- ELF symbols, DWARF lines, **PDB** symbols and lines; readable Rust and C++ names.

![Analysis page: function list and a function graph](docs/screenshot-analysis.webp)

**Cheating**
- Memory scanner: integers, floats, text, byte signatures; next scan and undo.
- Cheat table: frozen values, groups, Auto Assembler-style scripts (`.cmt`, `.ct` import).
- Pointer scanner, structure dissector, value history, "what writes to this address?".
- Patch templates: NOP, invert or redirect a jump, code injection, capture a register into a pointer, with
  an automatically generated unique signature.
- Speedhack (64-bit Linux games) and **standalone trainer** generator for Linux and Windows.

**Hex editor**
- Files of any size and the live memory of the debugged process, with undo/redo, insert and overwrite modes,
  modified bytes highlighted, bookmarks and byte colors by value.
- Data inspector: integers of every width, floats (16/32/64), characters and strings, LEB128, dates (time_t,
  FILETIME, DOS), GUID, colors; every value can be edited in place.
- **Templates** in a C-like language that mixes the best of 010 Editor and ImHex: structs, unions, enums,
  bitfields, arrays, `@` placement, conditions and loops, attributes (`[[color]]`, `[[comment]]`…). Fields are
  colored in the editor and editable from the tree; ELF, PE, PNG, BMP and WAV examples included.
- Search: hex with `??` wildcards, text, UTF-16, numbers; find all, replace.
- Entropy graph, byte histogram, file type, CRC32/MD5/SHA hashes; side-by-side comparison of two files.
- Selection operations (fill, XOR/AND/OR, add, rotate, byte swap), copy as C, Python, Rust, Java or Base64.

![Hex editor: ELF template, data inspector and search](docs/screenshot-hex.webp)

**Windows programs**
- On Windows, native debugging (Debug API).
- On Linux, a `.exe` can be launched directly: DollyDbg runs it through Wine and stops at the program's own
  entry point. 32-bit `.exe` files are followed into the new process Wine creates for them.

**And also**
- **Lua** console: memory, symbols, disassembly, cheat table, debugger, analysis; Tab completion, startup scripts
  (`autorun` folder, `--script`).
- Qt **plugins** that add their own panels. Four are bundled:
  - **UPX Unpack** — choose a UPX-packed executable to write a decompressed copy next to it
    (for example, `game.unpacked.exe`). Requires `upx` on the PATH.
  - **Call tracer** — logs calls to chosen functions (malloc, fopen, CreateFileW…) with their arguments and
    caller, without stopping the program.
  - **Binary security** — a module's protections (PIE, NX, RELRO, canary, FORTIFY, CET; ASLR, DEP, CFG, SafeSEH),
    plus its segments with permissions and entropy.
  - **ROP gadgets** — finds ROP gadgets in executable code, with a filter, bad-byte exclusion and Python export.
- Debug, Memory, Cheat, Analysis and Hex pages, each with its own layout; every tool is a panel that can be
  placed on any page.
- **English** or **French** interface (View › Language, or `--lang en`).

## Download

Prebuilt versions are on the [Releases](https://github.com/Antidote1911/dollydbg/releases) page:

| System | File | Usage |
|---|---|---|
| Linux x86-64 | `DollyDbg-<version>-x86_64.AppImage` | `chmod +x DollyDbg-*.AppImage`, then run it |
| Windows x64 | `DollyDbg-<version>-windows-x64.zip` | Unzip, then run `dollydbg.exe` |

**Linux: debugging permissions.** Launching a program from DollyDbg (Ctrl+L) works out of the box.
Attaching to a process that is already running requires `kernel.yama.ptrace_scope = 0`
(`sudo sysctl kernel.yama.ptrace_scope=0`) or the `CAP_SYS_PTRACE` capability.

## Getting started

| Action | Shortcut |
|---|---|
| Open a process / launch a program | Ctrl+O / Ctrl+L |
| Continue / continue without the signal / pause | F9 / Shift+F9 / F12 |
| Step into / step over / step out | F7 / F8 / Shift+F8 |
| Run to cursor / toggle breakpoint | F4 / F5 |
| Cross-references / graph / comment / label (in the CPU view) | X / G / ; / N |
| Analyze another module | Ctrl+Shift+A |
| Open a file in the hex editor / run a template | Ctrl+Shift+H / F5 |

Command line: `dollydbg --run <program>`, `--attach <pid>`, `--table <file.cmt>`, `--script <file.lua>`,
`--lang en|fr|auto`, `--no-plugins`, `--hex <file>` (or just the file names).

The guide [docs/infos.html](docs/infos.html) (in French, open it in a browser) walks step by step, with
screenshots, through building a complete cheat table for a game without its source code: infinite lives,
invulnerability, score.

## Building

**Arch Linux**

```sh
sudo pacman -S --needed base-devel cmake ninja git qt6-base qt6-svg capstone
# optional: lua (otherwise Lua 5.4 is downloaded), elfutils (DWARF lines),
#           mingw-w64-gcc (Windows trainers), clang lld wine (PDB test)
cmake -S . -B build -G Ninja
cmake --build build
./build/dollydbg
ctest --test-dir build
```

For a quick local build, [`build.sh`](build.sh) configures and compiles the project automatically:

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

**Windows** (MSYS2, UCRT64 environment):

```sh
pacman -S --needed git mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,qt6-base,qt6-svg,capstone}
cmake -S . -B build -G Ninja -DDOLLYDBG_BUNDLED_LUA=ON
cmake --build build
```

CMake options: `DOLLYDBG_BUILD_TESTS`, `DOLLYDBG_WINDOWS_STUB` (Windows trainers built from Linux with MinGW),
`DOLLYDBG_BUNDLED_LUA` (Lua 5.4 built with the project), `DOLLYDBG_BUILD_EXAMPLE_PLUGINS`.
To build only the engine and its tests without Qt, use:
`-DDOLLYDBG_BUILD_GUI=OFF -DDOLLYDBG_ENGINE_TESTS_ONLY=ON`.

Releases are built by the [workflow](.github/workflows/build.yml): pushing a `v*` tag
(`git tag v0.3.0 && git push origin v0.3.0`) builds Windows and Linux and publishes a release with the AppImage and
the Windows archive. It can also be started by hand from the Actions tab (build only, no release).

## Architecture

```
src/engine     Qt-free engine: processes, debugger, symbols (ELF, DWARF, PDB), disassembler,
               static analysis, assembler, value and pointer scanners, scripts, trainers
src/app        Workspace: process, debugger, symbols, cheat table, session, Lua console
src/ui         main window (ADS panels, pages, menus), theme, tool registry
src/views      views: disassembler, hex, registers, stack, cheat table, scanner, pointers…
src/tools      tools declared in builtins.cpp (one tool = one menu entry = one panel)
src/plugin     plugin interface (dollydbgplugin.h)
src/speedhack  library loaded into the game (speedhack)
src/trainer    standalone trainer template (X11 / Win32, libxm music)
examples       example game and example plugin
tests          engine and PDB tests
```

**Adding a tool**: write a `QWidget* (Workspace&)` function and register it in `src/tools/builtins.cpp`. It
shows up in the View menu and can be placed on any page.

**Plugins**: a Qt library that implements `DollyDbgPlugin` (`src/plugin/dollydbgplugin.h`) and declares its
tools with `tools::add()`. It must be built with the same headers and Qt version as DollyDbg (example:
`examples/plugins/calculator`). Search paths: `$DOLLYDBG_PLUGIN_PATH`, `~/.local/share/DollyDbg/DollyDbg/plugins`,
`<dollydbg directory>/plugins`, `<prefix>/lib/dollydbg/plugins`.

Planned work is listed in [todo.md](todo.md) (in French).

## License and credits

DollyDbg is released under the [GPL-3.0](LICENSE) license.

The engine, memory scanner and trainers come from [CheatMagic](https://github.com/Antidote1911/cheatmagic)
(MIT), integrated into the project. The theme comes from [Hydra64](https://github.com/Antidote1911/Hydra64).
DollyDbg uses Qt, Qt Advanced Docking System, Capstone, Lua, elfutils, raw_pdb and libxm: see
[THIRD-PARTY.md](THIRD-PARTY.md). edb-debugger, ImHex and 010 Editor served as references only; no code was taken from them.

> The software was previously named *Dollydebug*: on first launch, its settings and sessions
> (`~/.config/Dollydebug`, `~/.local/share/Dollydebug`) are migrated to the new name.
