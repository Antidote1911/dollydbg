<p align="center">
  <img src="resources/icons/dollydbg.svg" width="96" alt="DollyDbg icon">
</p>

<h1 align="center">DollyDbg</h1>

<p align="center"><b>English</b> · <a href="README.fr.md">Français</a></p>

<p align="center">
  <b>Open-source debugger and reverse-engineering environment for x86/x64 on Linux and Windows</b>:<br>
  debugging, binary analysis, memory inspection and scripting. Extensible, built with C++20 and Qt 6.
</p>

<p align="center">
  <a href="https://github.com/Antidote1911/dollydbg/releases/latest"><img src="https://img.shields.io/github/v/release/Antidote1911/dollydbg?include_prereleases&label=release" alt="Release"></a>
  <a href="https://github.com/Antidote1911/dollydbg/releases"><img src="https://img.shields.io/github/downloads/Antidote1911/dollydbg/total?label=downloads" alt="Downloads"></a>
  <a href="https://github.com/Antidote1911/dollydbg/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/Antidote1911/dollydbg/build.yml?event=push&label=build%20%2B%20tests" alt="Build + tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-orange" alt="License GPL-3.0"></a>
  <img src="https://img.shields.io/badge/C%2B%2B20-Qt%206-blue" alt="C++20 / Qt 6">
</p>

![DollyDbg stopped on a breakpoint](docs/screenshot-debugger.webp)

## Highlights

**Debugging**
- Launch a program under the debugger (stops at its entry point) or attach to a running process without
  stopping it.
- Continue, pause, step into, step over, step out, run to cursor.
- Software, hardware, conditional and data breakpoints, "set registers here" breakpoints, tracing.
- Signals and exceptions (SIGSEGV, access violation…) with the faulting address, configurable one by one.
- Registers, stack, call stack rebuilt without debug information, threads, modules, memory map.
- Per-program session: comments, labels, bookmarks, breakpoints and patches are saved and survive ASLR.
- From the Patches tab, a **standalone patcher or loader** for Linux or Windows: the patcher writes the patches
  into the module's file, the loader launches the program and writes them in memory (packed program, several
  modules), only where the original bytes are found.

**Analysis**
- Static analysis of a module in a fraction of a second: functions, strings, cross-references.
- Annotated disassembler: jump arrows, switches and their cases, float constants, incoming references,
  source lines.
- "Accesses to the same field (+0x190)": every read and write of a structure field.
- Function graph: basic blocks, taken and not-taken branches, loops.
- ELF symbols, DWARF lines, **PDB** symbols and lines; readable Rust and C++ names.
- **Delphi and C++Builder** programs without symbols: classes and methods recovered from RTTI (TClass.Method),
  class of an object, Delphi exceptions passed on without stopping.

![Analysis page: function list and a function graph](docs/screenshot-analysis.webp)

**Cheating**
- Memory scanner: integers, floats, text, byte signatures; next scan and undo.
- Cheat table: frozen values, groups, Auto Assembler-style scripts (`.cmt`, `.ct` import).
- Pointer scanner, structure dissector, value history, "what writes to this address?".
- Patch templates: NOP, invert or redirect a jump, code injection, capture a register into a pointer, with
  an automatically generated unique signature.
- Speedhack (64-bit Linux games) and **standalone trainer** generator for Linux and Windows.

**Hex editor**

Choose **File → Explore an ELF offline…** or run `dollydbg --elf file` to inspect a file without
starting it. Filter functions by name, select one, then click an instruction to select its bytes
in the same hex document. The explorer reads symbols from x86 and x86-64 ELF files. For a stripped
executable, you can start at its entry point when the file contains the corresponding bytes.
Code ranges recorded in the common GNU unwind table encoding are also available without function names.
For a relocatable object, each function shows its offset within its section, the section number
and its name when available. Two functions at offset `0x0` can select different bytes in the file.
To go the other way, place the hex cursor on a byte and click **Instruction at hex cursor**.
The explorer selects the entire instruction containing that byte and clears the filter
if it hides the matching function. For a byte outside the indexed code ranges, the
explorer reports the file offset. After jumping into a long function, **Load previous
page** shows earlier instructions and keeps the selected bytes highlighted.

Click **Explain instruction** to ask the assistant about the selected row. It receives the
disassembly, bytes and file offset from the editor, including unsaved edits. Follow-up questions
use the same captured selection. If the next instruction in file order can be decoded within
the code range, the assistant can use it to explain how a register is used locally.
**Close ELF selection** returns to the debugger context.
After an edit, **Refresh** finds the same function and selects the instruction containing
the previously selected byte when it still falls within the function. If an edit makes the ELF
header unreadable, undo it and click **Refresh** to return to the selection. An open explanation
keeps its captured bytes. The panel flags subsequent edits or closure of the document.
Click **Explain instruction** again to use the updated bytes.

- Files of any size and the live memory of the debugged process, with undo/redo, insert and overwrite modes,
  modified bytes highlighted, bookmarks and byte colors by value.
- Data inspector: integers of every width, floats (16/32/64), characters and strings, LEB128, dates (time_t,
  FILETIME, DOS), GUID, colors; every value can be edited in place.
- **Templates** in a C-like language that mixes the best of 010 Editor and ImHex: structs, unions, enums,
  bitfields, arrays, `@` placement, conditions and loops, attributes (`[[color]]`, `[[comment]]`…). Fields are
  colored in the editor and editable from the tree; ELF, PE, PNG, BMP and WAV examples included.
- Search: hex with `??` wildcards, text, UTF-16, numbers; find all, replace.
- Entropy graph, byte histogram, file type, CRC32/MD5/SHA hashes; side-by-side comparison of two files,
  and a **standalone patcher** for Linux or Windows built from their differences (checks the file, keeps a .bak
  copy, can restore the original; `--apply` and `--restore` without a window).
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
| Windows x64 | `DollyDbg-<version>-windows-x64-setup.exe` | Installer (for the current user, no administrator rights needed) |
| Windows x64 | `DollyDbg-<version>-windows-x64.zip` | Portable version: unzip, then run `dollydbg.exe` |

**Windows: updates.** At startup (at most once a day), DollyDbg asks GitHub for the latest release; when a newer
one exists, **Install** downloads it and checks its SHA-256 checksum. The installed version runs the new installer
silently, which replaces DollyDbg and restarts it; the portable version replaces its own files (its folder must be
writable). Help menu: *Check for updates…*, and an option to turn off the startup check.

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

In the Assistant panel, turn on **Automatic stop report** to see the thread, instruction and
available source line at each stop, including after a single step or a pause. The report
is hidden while the program runs. A watchpoint also shows the watched range.
If you edit or restore the instruction while paused, the report updates immediately. It also
decodes the original instruction when its bytes are fully recorded. For a partial record it
shows the address and the bytes known to have changed. This works without a model.

The **Server…** button accepts an Ollama server or an OpenAI-compatible one (llama.cpp `llama-server`, detected
automatically): `http://host:port`, or `unix:/path/to/socket` for a local socket (Qt 6.8 or later).

After manually editing the stopped instruction, ask the assistant “Restore the original
instruction here.” When the recorded edit covers exactly one complete instruction, the
confirmation shows the address, current bytes and original bytes. DollyDbg reads back
the restored bytes and keeps the program paused.

With a model connected and the program paused, ask “Set a breakpoint on `main` and leave the
program paused.” The assistant asks for confirmation before creating the breakpoint and can
read back its ID, location and condition. You can also ask “Which breakpoints and watchpoints
are configured?”

If the open program is packed with UPX, the assistant knows it. On Linux, with the program stopped at its
entry point, it offers to run it until it is unpacked in memory, after confirmation, then reads the strings
and code of the original program.

Ask “Step into one instruction and give me the starting and stopping addresses.” The
confirmation shows the thread and starting address. If you advance the program while the
confirmation is open, DollyDbg cancels the request. The assistant can verify its answer
using the new stop and the registers.
You can also ask “Which instruction just executed, and which one is at the new stop?”
DollyDbg reads the assembly and bytes at the starting address before the step and at the
stopping address afterwards. If a signal interrupts the step, the starting instruction
may not have completed.
To follow a call, ask “Step into the call and name the function at the new stop,” then
“Step out of this function and give the return address.” The observation includes a symbol
name and offset when the address matches the symbol or falls within its known range.
If you set a breakpoint at the return address, stepping over the call can reach both targets
at once. Ask “Which breakpoint did I hit and what is its hit count?” The count includes
encounters where the breakpoint condition was false.
Ask “Step into one instruction and give the old and new values of each changed register.”
DollyDbg compares general registers and flags when the step completes on the same thread.
You can ask for specific flags, for example “Step into one instruction and give CF and ZF
before and after.” The assistant receives the measured values for all nine flags shown
in the register view, including flags whose values stayed the same.
If a signal interrupts the step, ask “Which signal interrupted the step and at which
instruction address?” For a memory access fault, the assistant also receives the faulting
memory address when the system supplies one, including address zero.

On Linux, if a paused process is killed externally, DollyDbg closes the session and cancels
pending confirmations. If the process reloads its ELF or runs another program under the same PID, DollyDbg
cancels the pending confirmation and discards breakpoints from the previous image. When the
same ELF reloads, edits saved in its session remain available to reapply manually.

A Lua script can launch the next program from `dbg.onStop` when it receives
`exited`. The new program stops at its own entry point. The assistant can then
read its PID, stop address and registers with `debug_state`.
A condition callback passed to `dbg.breakpoint` belongs to that breakpoint.
When a later session restores the breakpoint, the script can assign it a new callback.

On Linux with `libdw` and Ghidra (tested with 12.2), ask the assistant “What is the declared
signature of the stopped function?” DollyDbg runs `analyzeHeadless` in the background to read
the DWARF declaration for the requested frame. It finds Ghidra on `PATH` or under `/opt/ghidra`.
For another installation, set `GHIDRA_INSTALL_DIR` to its root. Set `DOLLYDBG_AI_NOGHIDRA=1`
to disable this tool.

For an overview, open the target in DollyDbg and ask **“Study dollytest01”**, substituting your
program’s name. Ghidra analyzes the main module file and reports its format, architecture, libraries,
imports and functions. You can then ask **“How big is `entry`?”** and **“What about `main`?”**.
DollyDbg reads the size from the target’s index and reports missing names. If several functions
share a name, reply with one of the suggested IDs, such as `#12`. Stripped binaries can have automatically named functions.
The lists in the overview are samples.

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

To examine a crash after the process has exited, click **Open core…** in the Assistant panel
and select an uncompressed x86 Linux ELF core. DollyDbg uses GDB with Python to read the
recorded signal, PID, selected Linux TID and thread count. **Close core** returns the assistant
to the debugger. In Lua, use `ai.core(path)`, `ai.tool("gdb_core_summary")` and `ai.core(nil)`.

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
(`git tag v0.5.10 && git push origin v0.5.10`) builds Windows and Linux and publishes a release with the AppImage and
the Windows installer and archive. It can also be started by hand from the Actions tab (build only, no release).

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
