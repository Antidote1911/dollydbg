# DollyDbg user guide

[← README](../README.md) · **English** · [Français](user-guide.fr.md)

Every feature of DollyDbg in detail. To build it from source, see [building.md](building.md).

- [Debugging](#debugging)
- [Analysis](#analysis)
- [Cheating](#cheating)
- [Hex editor](#hex-editor)
- [Windows programs](#windows-programs)
- [Assistant](#assistant)
- [Lua, plugins and interface](#lua-plugins-and-interface)
- [Installation notes](#installation-notes)
- [Shortcuts and command line](#shortcuts-and-command-line)

## Debugging

- Launch a program under the debugger (stops at its entry point) or attach to a running process without
  stopping it.
- Continue, pause, step into, step over, step out, run to cursor.
- The **CPU navigation bar** maps the current module. Blue indicates code, purple writable data, gray read-only data
  and hatching inaccessible regions. The line shows the selection, the orange triangle the current instruction,
  red marks enabled breakpoints and green marks bookmarks. Hover to see the address, section and symbol when available. Click or drag
  to jump to code or open data in the hex view. Alt+Left returns to the previous CPU location.
  Tab to the bar. Left and Right move the cursor, Up and Down move between markers, and Page Up and Page Down
  move between readable regions. Home and End reach the module boundaries. Enter or Space opens the destination.
  Escape returns to the disassembler without jumping.
- **Turquoise marks** in the CPU, navigation bar and graph show instructions seen at stops and in traces.
  Free running leaves the path between stops unknown. Right-click the CPU and choose **Clear execution marks**
  to start over. The recorded trace remains available.
- Crash banner: cause, faulting address, button to the faulting call in your own code.
- Software, hardware, conditional and data breakpoints, "set registers here" breakpoints, tracing.
- Signals and exceptions (SIGSEGV, access violation…) with the faulting address, configurable one by one.
- The essentials show without a click: **arguments of the call** about to run (`strcmp ▶ ("abc", "Labo!7")`), pointers
  followed over several levels in registers and stack (`→ "Heros"`), values changed since the previous stop in red
  (registers, stack, hex), and a **hover preview** of a call, an address or a pointer.
- **Watched expressions** (Expressions panel): registers, memory (`[rbx+10]`) or program variables by name, read again at
  every stop. See [below](#expressions-imports-and-source-code).
- **Source code** (Analysis › Source code) next to the CPU view, when the program has debug information.
- Registers, stack, call stack rebuilt without debug information, threads, modules, memory map.
- Per-program session: comments, labels, bookmarks, breakpoints and patches are saved and survive ASLR. It is
  saved as you make changes, so a crash loses nothing.
- **Debug › Execution › Restart** (Ctrl+F2) starts the program again with the same arguments; **Terminate the
  program** (Alt+F2) kills it. **Close process** terminates a program launched from DollyDbg, but leaves running a
  process the debugger attached to.
- From the Patches tab, a **standalone patcher or loader** for Linux or Windows: the patcher writes the patches
  into the module's file, the loader launches the program and writes them in memory (packed program, several
  modules), only where the original bytes are found.
- Right-click in the Patches tab › **Add to the cheat table** (or **Add all**): each patch becomes a table script,
  found by a signature of the original code, that applies the patch when enabled and puts the original code back
  when disabled; a trainer can then toggle it with a key. The patch leaves the list: an applied patch stays in
  place, taken over by its script.

### Heap

**Memory › Heap** lists blocks when you open the panel and at each stop while the panel is visible.
Filter by usage, sort by size and double-click a block to see its data in the hex view. For an undebugged
process, use the refresh button. Its data may change while being read. The panel flags incomplete snapshots
and displays up to 200,000 blocks.

On Linux, this covers the main glibc `[heap]` region. Sizes include headers. Freed blocks kept in caches
may still appear in use. Other arenas and separate `mmap` allocations are outside this view. On Windows,
the list comes from Toolhelp.

### Compare memory

In **Memory › Compare memory**, enter an address or expression and a decimal byte count (up to 16 MiB).
The hex button takes the selection from the memory view. Click **Capture A**, perform an action in the program,
then click **Compare with A**. Pause the program for each capture to get stable snapshots. The second capture uses
the original address even if the expression now points elsewhere.

Each row groups up to 16 consecutive changed bytes. Double-click to select them in the hex view.
Compare repeatedly with A or choose **Use B as A** to make the latest snapshot the new baseline.
The trash button clears the range for a new capture. Closing the process discards both snapshots.

## Analysis

- Static analysis of a module in a fraction of a second: functions, strings, cross-references.
- Annotated disassembler: jump arrows, switches and their cases, float constants, incoming references,
  source lines.
- "Accesses to the same field (+0x190)": every read and write of a structure field.
- Function graph: basic blocks, taken and not-taken branches, loops.
- In the CPU view, the ← → arrows (Alt+Left, Alt+Right, side mouse buttons) go back and forward; the list next to them
  shows the visited places.
- **Analysis › Call tree** starts at the CPU function. You can also right-click an entry in Functions.
  Select **Callees** or **Callers**, then expand branches. The tree shows direct calls found in the module.
  Recursive branches stop at the repeated function. A × count indicates multiple call sites. Right-click
  to open individual call sites or set a new root. Double-click a function to open it in the CPU.
- **Decompiler** (F6): the function shown by the CPU, translated to C. See [below](#decompiler).
- On Linux, place a MinGW executable’s separate debug file next to the `.exe` or in its `.debug/` subdirectory.
  DollyDbg checks the CRC32 recorded in `.gnu_debuglink` before reading source lines or variables.
- ELF and COFF (MinGW `.exe`) symbols, DWARF lines, variables and types (ELF, and MinGW `.exe` on Linux), **PDB** symbols, lines, local variables and types; readable Rust and C++ names.
- **Delphi and C++Builder** programs without symbols: classes and methods recovered from RTTI (TClass.Method),
  class of an object, Delphi exceptions passed on without stopping.
- Programs without symbols, including **Visual C++ and Rust**: see [just below](#programs-without-symbols).

![Analysis page: function list and a function graph](screenshot-analysis.webp)

### Programs without symbols

DollyDbg finds the functions of a program shipped without symbols from its calls, its unwind tables and the function
starts known for each compiler. Library code is then set aside, so that the function list shows the program's own code
first.

- **Visual C++**: the runtime library functions linked into the executable (`memcpy`, `_malloc_base`, `std::string`…)
  get their names back, from Visual Studio 1998 to 2019 (2005 to 2019 for 64-bit). `main` or `WinMain` is found from the
  startup code.
- **MinGW-w64** (GCC on Windows): `main` is found, and the functions of its startup code are set aside.
- **Rust**: for its error messages, a Rust program keeps the file and line of many instructions. A function without a
  name is then called after them: `app.rs:212` for the program, `egui/context.rs:2023` for a library. The real start of
  `main` is called `rust_main`. A function that cannot fail anywhere leaves no such trace and stays unnamed.
- In the **Functions** panel, the button with the books hides or shows the library functions; they are in blue, and the
  tooltip gives the library and the source lines. The filter also searches both: `egui`, `board.rs`.
- **Learned names**: **Analysis › Learned names…** learns the names of a program that has its symbols (and your labels),
  then gives them back to the same functions in a program without symbols: another version, or another program built with
  the same library and compiler. A database is a file, which you can copy. A function whose code changed is not
  recognized; two functions with identical code can be mistaken for each other. In Lua: `learnFunctions("name")`.
- These names work wherever an address is expected: `app.rs:212` in “Go to”, or `address("app.rs:212")` in Lua. For your
  own program, keep its symbols instead: on Windows, Visual C++ and Rust write them to a `.pdb` file next to the
  executable (`target\release` for Rust). Leave it next to the `.exe`, or add its folder in
  **Analysis › PDB symbol folders…**: every name comes back.

### Decompiler

**Analysis › Decompile the function** (F6) opens the function next to the CPU, rebuilt as C. The engine is
[Ghidra](https://ghidra-sre.org)'s, built into DollyDbg on Linux and Windows alike: there is nothing to install. It reads
the program's memory, so your patches and the code of a program unpacked in memory are included.

- Both views follow each other: a click in the C selects the instruction, and the other way round. The line of the
  current instruction is highlighted, those with breakpoints are red; F5 and "Run to here" work from the C.
- Names, structures and prototypes come from the debug information (DWARF, PDB) when there is some, and from a database of
  libc and Windows functions.
- While paused, **hover over a variable** to see its value. Globals also keep their memory preview.
  Arguments and locals come from the current function. The tooltip indicates when their location is unknown
  or you are viewing a different function. Renaming a variable preserves the link to its value.
- **N** renames a function, a global (as a label, visible everywhere) or a local variable. Double-click: go to the
  function, or to the variable in the hex view.
- **Y** changes the type of a variable or the prototype of a function, written in C: `Player *`, `int[8]`,
  `int read_name(char *name, int size)`. An empty text restores the original type.
- **Types…** holds the program's structures, unions, enumerations, `typedef`s and prototypes. Errors are reported while
  you type, with their line; the size of each type is shown below.
- **Create a structure from the use of…** (right click on a pointer) deduces the fields from the accesses made by the
  function. The structure is added to **Types…**, where you can rename and complete its fields.
- Names and types are saved in the session. In Lua, `decompile(address)` returns the C text.
- **Full Ghidra** (Linux) hands the analysis of the whole file to the Ghidra installed on the machine, looked up in
  `GHIDRA_INSTALL_DIR`, `PATH` and `/opt/ghidra`. It is slower (minutes for a large file) and uses its signature
  databases; it reads the file on disk, without your patches. The result is kept in `~/.cache`.

This C is a reconstruction: names and types are guesses when the program has no debug information, and the compiler may
have rearranged the code.

## Cheating

- Memory scanner: integers, floats, text, byte signatures; next scan and undo.
- Cheat table: frozen values, groups, Auto Assembler-style scripts (`.cmt`, `.ct` import).
- Pointer scanner, structure dissector, value history, "what writes to this address?".
- Patch templates: NOP, invert or redirect a jump, code injection, capture a register into a pointer, with
  an automatically generated unique signature.
- Speedhack (64-bit Linux games) and **standalone trainer** generator for Linux and Windows.
- **Compress with UPX** (trainers, patchers, loaders): an executable two to three times smaller, checked with
  `upx -t` (on failure, the file stays uncompressed). Unchecked by default: on Windows, some antivirus programs
  wrongly flag UPX-packed programs.
- **UPX** ships with the official builds (Windows archive, installer, AppImage). When it can't be found (a build of
  your own…), DollyDbg offers to download it: version 5.3.1 from the official release, SHA-256 checked, stored in
  `~/.local/share/DollyDbg/upx` (`%LOCALAPPDATA%\DollyDbg\upx` on Windows). Nothing is downloaded without your
  consent.

## Lab

The Lab page (Shift+6, Linux; 64-bit and 32-bit programs, `.exe` under Wine included) answers questions by **running experiments**. The program must be stopped
under the debugger: it is duplicated, and each experiment runs in a disposable copy. The program itself does not move and
its memory does not change. Right-click › "Study this function in the Lab" in the CPU, or "Study in the Lab" in the
function list.

- **What is the password?** On its own, for a console program: success and failure messages found, the code that prints
  them simulated with an unknown input, the answer asked from the solver, then checked by running a copy of the program
  outside the debugger. The steps show up as the search goes; the answer is only given if success was printed. Details:
  `lab.crack` below.
- **What does this call do?** Select a function, set the argument count (0 to 12) and choose a type for each argument.
  Enter an **integer** in decimal or hexadecimal (`0x2A`). An **address** can also be a symbol or a register at the
  current stop. The copy of the program receives its own **text** (zero-terminated UTF-8) and **bytes** (such as
  `41 00 FF`). For output, choose **Output buffer** and set how many bytes to read back. If the function expects a
  length, pass it separately as an integer.

  When debug information, C declarations in the decompiler or a recognized library function provide a prototype,
  the Lab shows the signature and suggests argument and return types. Review the suggestions, especially how
  pointers are used. You can edit all fields. For variadic functions, add the optional arguments yourself.

  To try `upper` in `examples/labtarget.c`, choose one **Text** argument and enter `hello` without quotes. Select
  **None (void)** for the return type and click **Call function**. The table shows `hello` before the call and
  `HELLO` afterwards. Edit the text and run the call again to try another value from the same stop.

  **Automatic** shows the return register in decimal and hexadecimal and displays the text if it points to a readable
  UTF-8 string. Choose **Signed 32-bit integer** for an `int` that may be negative. The table compares buffers and
  memory changes in the copy. Calls time out after three seconds. **Copy as Lua** copies the call to the clipboard
  so you can run it again in the console. Addresses taken from registers keep their values at the time of copying.
  The Lua result contains the raw value in `result`, input buffers indexed by argument number in `buffers` and the
  optional output buffer in `output`.

  To compare two runs, click **Keep as A** after calling `upper("hello")`. Change the text to `Hello`, then click
  **Compare A and B**. The Lab replays both calls in separate copies of the same paused program. Both produce
  `HELLO`. A changes five bytes and B changes four. The table shows the first observed difference in a register,
  flags or a memory write, and the first divergent branch. Double-click the branch or either destination to
  open that address in the CPU. Double-click a program memory difference to open it in the hex editor.

  **Graph** highlights instructions and edges taken by A, B or both. A loop can take the same edge on different
  iterations. The Lab traces up to 50,000 instructions per call in the selected function and flags incomplete
  traces. **Back to the Lab** returns to the table and both calls. To clear the reference and the highlighting,
  click **Clear A**, switch functions or resume execution.
- **What does this function compute?** For a function with one, two or three integer arguments: the shortest formula that
  gives the same results (`f(x, y) = x + y`), even if the code is disguised. When there is no short formula, the Lab tells
  whether the result is a XOR mix of bits (CRC, xorshift) or looks like a hash. The formula is checked on dozens of
  values: very likely, but not proven.
- **Where does each byte act?** Each input byte is changed in turn: instruction that reads it, first instruction it
  influences, jump it flips, effect on the result. Give the input, or start from the current stop with the address of the
  bytes (`rdi`, for example); the run then goes on until the function returns, or
  up to the address chosen in "Stop at". At most three values are tried per byte:
  "no effect" holds for those. The instructions affected are marked in the CPU with the byte numbers (`◆ bytes 0-3`);
  right-click › "Clear the Lab marks".
- **Which input goes furthest?** For a function that compares a text one character at a time and stops at the first
  mistake: the expected text is discovered character by character, in any order. If the comparison is made in one block,
  the Lab moves on to the next question by itself.
- **What is the input compared with?** Every equality test that depends on the input, with the expected value: byte by
  byte, by blocks of 8 or 16 bytes, by `memcmp`, `strcmp`, `QString` (Qt 6) or `std::string`, and the expected length. The Lab puts the expected value in
  place of the compared bytes and starts again, to reach the next comparison. A value transformed byte by byte (XOR) is
  solved; the one of a hash is shown, without searching for the input that gives it. If the function itself is not enough,
  those of the same module it calls are followed too. From the stop, give the address of a `QString` or a `std::string`
  (or of its characters): it is recognised, and its length can change. To call the function, choose `f(const QString&)`
  or `f(const std::string&)`: the Lab builds the object.
- **Which function turns this into that?** An input and the expected result (text, bytes or number): every function of
  the analysed module is tried with several argument orders. A second example rules out coincidences; a key or a seed goes
  into "Other arguments".
- **What if…?** The Lab goes on from the stop with another value in a register or in memory, and compares with what
  normally follows: first jump that flips in the function, memory changed, **texts that appear**. With nothing changed, it
  shows what is going to happen; a text that the function decrypts in place is then simply displayed. "Stop at" chooses
  where the experiment ends: useful when the function opens a window or writes a file before it ends, because the
  experiment would be stopped there. Only the final state counts: a text written then erased meanwhile does not show.

These fields can be filled with a right-click: "Try another value in the Lab" on a register or a local variable, "Study
these bytes in the Lab" in the hex editor, "What happens until here?" in the CPU.

**From a Lua script**, the `lab` table runs the same experiments (the interface waits for each one, 30 s at most;
`timeout = seconds` changes that limit):

```lua
lab.call("fnv1a", {"hello", 5}).result            -- calls the function in a copy
lab.call("encode", {lab.output, "ABC", 3}, {out = 3}).output -- reads 3 bytes from the output buffer
lab.whatIf({registers = {rdi = 0}})               -- goes on from the stop with rdi = 0: does it still crash?
lab.whatIf({memory = {counter = string.pack("<i4", 5)}})
lab.whatIf({stop = 0x401234, texts = true}).texts -- texts written until then: {{address, text, wide}…}
lab.formula("mba_add", 2)                         -- "x + y"
lab.influence("check", "LabX!7", {mark = true})   -- mark: marks the instructions affected in the CPU
lab.climb("check", {length = 6})
lab.compare("licence", "abc")                     -- {{address, value, expected, offset…}…}, input that passes, result changed
lab.compare("verify", "abc", {as = "QString"})    -- or "std::string"; from the stop: lab.compare({address = "rdi"})
lab.find({{"hello", 0x4F9F2CAB}})[1].name         -- "fnv1a"
```

`lab.call` and `lab.whatIf` return a table whose `status` is `returned`, `crashed` (with `signal`, `fault` and `pc`),
`blocked` (refused system call: `syscall`), `shared`, `timeout` or `lost`.

**The assistant** has the same experiments when the program is stopped: it can call a function, rerun the current
function with a register or a variable changed, look for a formula, the effect of each byte or a function by example. It
can thus check a hypothesis instead of assuming it. No approval is asked, since the program does not move.

Double-click an address in the results to show it in the CPU, or in memory for data.

**Limits.** A system call that would act outside the copy (file, network, another process) stops the experiment before it
is executed, and shared memory is read-only. Only the stopped thread exists in a copy: a lock held by another thread makes
the experiment run out of time. In a 32-bit program, arguments are passed on the stack, unless the function
reads `ecx`, `edx` or `eax` before writing them (`thiscall`, `fastcall`): the first ones then go there, starting with the
object (`this`). This is deduced from the code; if it is wrong, tick "Pass every argument on the stack" on the page, or give
the option `stack = true` in Lua.
A 64-bit integer counts as two arguments, low half first.

### Expressions, imports and source code

**Local variables** shows arguments and locals with each caller’s own types. Enum values use the signedness
of their underlying type and show the name when known, for example `255 (Complete)`. An optimized field
with no known location shows `?`. On Windows and Wine, the PDB reader uses FPO rules for x86 stacks realigned from EBP.

**Expressions** (Debugging page, next to the local variables). Type an expression and press Enter:

- `rax`, `rbx+10`: the number, and what it points to. Numbers are hexadecimal, `#16` for decimal.
- `[rbx+10]`: the contents of memory. Right-click an instruction in the CPU view › “Watch [rbx+0x10]” writes it for you.
- `player`, `g_world`: a variable of the program, with its type, if it has debug information. Registers come before
  variables of the same name.
- `player->health`, `world.players[2]->name`, `*p`, `&world.level`: as in the source, inherited fields included. `->` and
  `.` are equivalent. The index is hexadecimal too: `tab[#10]` for the eleventh element.
- `((Player*)rdi)->health`: when only a register, or a memory cell (`((Player*)[rsp+8])->health`), holds the address.

In the source code, right-clicking `health` in `player->health` offers to watch the whole. Bit-fields from 1 to 64 bits retain their signedness. You can watch `player->flags.enabled`, but a bit-field has no address of its own.

When paused, the current frame exposes floating-point values in XMM registers. For structures split across registers,
use `.` to read available members. A `?` marks a missing field. Caller frames never borrow XMM values from the current frame.

The list to the right of the field forces a reading: `[rbx+10]` as Float, `rdi` as Text (the string at that address). A value
changed since the previous stop is red. While the program runs, whatever does not depend on registers is read again twice a
second. Expressions are saved with the session.

**Imports and exports** (Analysis page). Click the circle on the left to set or remove a breakpoint on the function.
Right-click an import › “Calls in this module”. On Linux, an import “not bound yet” will be on its first call: until then,
the breakpoint is set on the module's stub. For Windows delay-loaded DLLs the panel shows “delayed, pending”
while the slot points to the local stub, then “delayed, bound” at the next stop after resolution. In Lua,
`imports([a])` exposes the load mode in `delayed` and the current state in `pending`. Use `exports([a])` for exports.

**Source code**. The panel follows the current instruction; inside a library, it shows the call that led there. Click a line
to see its code in the CPU view, click the margin to set a breakpoint, in every copy of the function if the compiler made
several. Lines with a gray number have no code. If the sources have moved since compilation, “Show where this file is…” is
enough once for all the files of the same folder.

**Stepping by line.** F10 goes to the next source line, F11 enters the called functions that have source code (others, such
as those of the libc, are executed whole). At the end of a function, the program stops in the caller, on the line that made
the call. Stopped in a library, F10 runs until it returns to code that has source; at a program's entry point, until `main`.
In an optimized program, lines may come out of order. An `.exe` or a DLL needs a PDB, or a MinGW build with
`-g` (read by DollyDbg on Linux only). In Lua: `dbg.nextLine()`, `dbg.stepLine()`, `sourceLine(a)`.

### C++ classes

A C++ compiler leaves in the program the description of its classes with virtual methods, even without symbols. The
**Classes** panel (Analysis page, or **Analysis › Classes**) lists them, with their base classes and the size of an object
when known; Delphi classes are there too. Opening a class shows its virtual methods: double-click to see their code.
Supported formats: GCC, Clang, MinGW and Visual C++, 32- and 64-bit.

When C++ symbols are available, constructors appear with their signatures above the virtual methods. Filter by
`Item::Item(int)` to find an overload. Double-click to open its code in the CPU view. In Lua, each class returned
by `classes()` lists constructor names and addresses in `constructors`.
Even without debug information, the decompiler can recover object types from pointers and references in constructor
and virtual method signatures. It displays C++ references as C pointers.

The panel combines direct accesses to `this` at the start of constructors and virtual methods. A field such as
`field_0xC` starts at byte 12 in the object. Its row shows its width in bytes and how many methods use it.
Double-click to open the first observed access in the CPU view. Conflicting accesses and virtual table pointers
are excluded. Lua exposes the same information in `classes()[i].fields`. Debug types and your own declarations
take precedence in the decompiler.

For Delphi classes, the **Unit** column shows where the class is defined. You can filter by unit or virtual method
table (VMT) address. Enter an object or VMT address in the second field and press **Enter** to select its class
in the chosen module and see its ancestors. The VMT distinguishes classes with the same name.

- A method without a name gets that of its class and its place in the table: `Player::virt_0x18` is the one called by
  `call [rax+0x18]`. If it overrides a method with a known name, it takes that name: `Player::what`. These names work
  everywhere; the table is called `Player::vtable`.
- The decompiler knows the object: `this`, with the type of the class, in its virtual methods.
- Right-click a class › “Objects of this class in memory”: the objects present, derived classes included. A destroyed object
  may still appear.
- In Lua: `classes()`, `classOf(object)`, `objects("Player")`.

A program compiled without this information (`-fno-rtti`, `/GR-`) shows nothing, nor does a class without virtual methods.

### Hidden texts and simulated execution

Many programs keep their texts encrypted and only decode them when needed: the Strings panel does not show them.
**Analysis › Hidden texts** simulates the program's functions, with the arguments the code gives them, and lists the
resulting texts in **Results**, with the call that produces each one. Calls that never ran are covered too. When the
compiler has copied the decoding into the function that uses the text, there is no call to replay: the body of the function
is then simulated, path by path, and the result leads to the decoding loop. Right-click › "Texts decoded by this function"
is limited to one function. 32-byte AVX registers are not simulated yet.

DollyDbg interprets the code from Ghidra's description of the instructions: the program does not move, its memory does not
change and no system call is made. This works on Linux and Windows, 64-bit and 32-bit, even when the program is not stopped.

```lua
lab.emulate("decode", {lab.output, "\x04\x15", 2, "key"}).output -- calls the function in simulation
lab.emulate("build", {1}).text                                  -- text at the returned address
lab.hiddenTexts("reveal")                                       -- texts produced by the calls of reveal
```

**Limits.** A text whose decoding depends on a value known only at run time (file, network, input) is not found. AVX
instructions, self-modifying code and system calls stop the simulation; `status` and `error` say so. A message made mostly
of already visible pieces is not listed.

### Finding the password (`lab.solve`)

`lab.solve(f)` looks for the text that makes the check function `f` return something other than 0. The function is
simulated with a text whose bytes stay unknowns: every test that depends on them is written down as an equation, and the
Z3 solver gives the text that takes the other way. Run after run, the solver goes through the function until it is
accepted. Character comparisons, XOR and additions, substitution tables, hashes on short inputs, small virtual machines
and `strcmp`/`memcmp` are handled; the answer is checked by replaying the function.

```lua
lab.solve("check")                                -- {status = "solved", input = "…", runs = n}
lab.solve("check", {size = 16, printable = false}) -- at most 16 bytes, any byte allowed
lab.solve("verify", {args = {"input", 8}})         -- verify(text, 8)
lab.solve("main_loop", {goal = 0x401234})          -- the text that reaches this address
```

`status` is `solved`, `exhausted` (every way tried, none accepted) or `limit` (time or runs used up). Options: `size` (32
bytes by default), `start` (first text tried), `goal` and `avoid` (addresses), `runs`, `timeout` (seconds). The solver is
built in when the Z3 library is present at build time; otherwise `lab.solve` says it is missing.
Strong hashes (MD5, SHA) and long hashes over the whole input stay out of reach.

`from = "stdin"` makes the typed line the unknown (`fgets`, `scanf("%s")`, `getchar`, `read`) and `from = "argv"` the
first program argument; the function is then called like `main(argc, argv, envp)`. For a Qt window program,
`from = "window"` (signal relay, `impl(1, object…)`) or `"window-object"` (method or lambda, object first) makes the text of
a field (`QLineEdit::text()` then `toStdString()`) the unknown, and `QLabel::setText` prints the success message (a literal,
or converted by `QString::fromUtf8`, `fromLatin1`, `fromLocal8Bit`). `success = true` sets the goal to
printing the program's success message instead of returning non-zero.

### Finding the password unaided (`lab.crack`)

`lab.crack()` does the whole job on the open program (console programs for now):

1. it recognizes the success and failure messages from their words (“Bravo”, “Correct”, “Access granted”; “Wrong”,
   “Nope”, “Access denied”…);
2. it simulates each function that prints the success message, with the input coming from the keyboard, the first
   program argument or the function's argument, and asks the solver for the input that prints it;
3. it runs the real program with the answer, outside the debugger, and keeps it only if the success message appears.

```lua
r = lab.crack()
print(r.found, r.input, r.from)          -- true  0rch3str  stdin
for _, step in ipairs(r.story) do print(step) end
```

Nothing is announced without a verified success. For a Qt window program (input field, button, label), the real window
is not driven: the answer is said to be "verified in simulation", because a concrete run of its code with that answer
printed the success message; type it in the field to confirm. The program must already be analyzed; `timeout` (seconds, 120 by
default) and `size` (longest answer, 32) can be given.

The solver also follows numbers (`scanf("%d")`, `%u`, `%x`, `sscanf`, `atoi`, `strtol`, with the C library's overflow
rule) and the common text and character functions (`strchr`, `strstr`, `strpbrk`, `toupper`, `isdigit`…), and runs
the other C library functions in the real one (64-bit Linux). The simulated program believes it runs without a
debugger: `ptrace(PTRACE_TRACEME)` succeeds, `getenv` finds neither `LD_PRELOAD` nor `LINES`, `IsDebuggerPresent` says
no. The answer given is the shortest start of the solver's answer that the real program accepts.

## Hex editor

- Files of any size and the live memory of the debugged process, with undo/redo, insert and overwrite modes,
  modified bytes highlighted, bookmarks and byte colors by value.
- Files over 256 MiB are not loaded: only your changes take up memory, and deleting several GiB can be undone like
  anything else. If the size has not changed, saving writes only the modified bytes, directly into the file (so a
  power cut at that moment can leave it partly modified). Otherwise a full copy replaces the file: make sure there
  is enough disk space.
- Data inspector: integers of every width, floats (16/32/64), characters and strings, LEB128, dates (time_t,
  FILETIME, DOS), GUID, colors; every value can be edited in place.
- **Templates** in a C-like language that mixes the best of 010 Editor and ImHex: structs, unions, enums,
  bitfields, arrays, `@` placement, conditions and loops, attributes (`[[color]]`, `[[comment]]`…). Fields are
  colored in the editor and editable from the tree; ELF, PE, PNG, BMP and WAV examples included.
- Search: hex with `??` wildcards, text, UTF-16, numbers; find all, replace. With **Similarity** below 100%,
  **Find all** also lists the sequences that resemble the pattern, and **All open files** searches each of them
  (see below).
- Entropy graph, byte histogram, file type, CRC32/MD5/SHA hashes; side-by-side comparison of two or three
  files, **carrying changes over** from one file to another (see below), and a **standalone patcher** for Linux or Windows built from their differences (checks the file, keeps a .bak
  copy, can restore the original; `--apply` and `--restore` without a window).
- Selection operations (fill, XOR/AND/OR, add, rotate, byte swap), copy as C, Python, Rust, Java or Base64.

![Hex editor: ELF template, data inspector and search](screenshot-hex.webp)

### Comparing two or three files

In **Compare**, choose A and B, and a third file C if you want one. The views scroll together and bytes that differ
at the same address are highlighted. With three files, only the minority byte is: the one that differs from both
others. If all three differ, all are highlighted. A missing byte (shorter file) counts as a difference.

The line under the toolbar gives the number of differing ranges and bytes, then the **similarity** of each pair
(A/B, A/C, B/C): the bytes identical at the same address, divided by the size of the larger of the two files.
**Copy selection across** writes the selected bytes into another of the compared files, at the same address. Nothing
is written if the range runs past the end of the destination file. **Generate patcher…** always works on A and B.

### Similarity search and common blocks

In **Find (hex)**, three settings help relate files to each other:

- **Similarity** (50 to 100%): the share of the pattern's bytes that must be present. `??` wildcards do not count.
  At 75%, a four-byte pattern is found wherever three bytes match. **Find all** ranks the results by score, then by
  address, and keeps the best 4,096 per file. A shifted sequence is found, but a byte inserted in the middle of the
  pattern does not trigger a realignment.
- **All open files**: the pattern is searched in every file open in the hex editor. To look for a range elsewhere,
  select it, press **Ctrl+F** (the pattern is filled in), then tick the box.
- **Blocks common to the open files** type: enter a minimum length in bytes (16 if the field is empty). **Find all**
  lists the sequences identical at the same address in all open files. Clicking a row selects the block in each.

With any of these settings, **Next** and **Previous** step through the result list. The first two settings are not
remembered between sessions.

### Carrying changes over into another file

You have an original file, the same file once changed (a patch, a tweak), and another version of that file where
you want to redo the same changes. The addresses are no longer the same. **Carry changes over** (Hex page, or the
View menu) finds the right places from the neighbouring bytes.

| File | Role |
| --- | --- |
| **A · original** | Before the change, read-only in this tool |
| **B · changed** | The same file after the change, read-only in this tool |
| **C · target** | The file to adapt: the only one that is modified |

To try it, click **Example**: three small files open in memory, with five changes between A and B. The first one,
at address `0x30` in A, is proposed at `0x48` in C: the bytes to replace are those of A and 31 of the 32 neighbouring
bytes match. Click **Apply to C**, then press **Ctrl+Z** in view C to undo. The third change is already present in
C, the fourth is on a different value, and the fifth has two locations with the same score.

The list on the left shows each change from A to B with the best position found in C. The one on the right gives
the proposed locations for the chosen change, up to twelve. Each of the three views shows its own area. **Context ±**
sets how many neighbouring bytes are examined on each side, from 4 to 128 (16 by default): raise it to tell
repeated sequences apart, lower it if the surroundings of the change are very different in C. Neighbours that
themselves change between A and B do not count.

| State | Meaning |
| --- | --- |
| Matches A | The bytes to replace are those of A and the context matches well enough. |
| Already changed | The content of B is already at this address. There is nothing to apply. |
| Different value | The context points to this place, but the bytes are neither those of A nor those of B. |
| Ambiguous | The two best scores are within five points of each other. Compare the two addresses. |
| Needs checking | The context is short or the score is low. |
| Not located | There is not enough evidence. Try another context size or choose the address by hand. |

To choose the address yourself, place the cursor in view C and click **Use C's cursor**. **Apply to C** carries
over a single change. You are asked to confirm for an address chosen by hand, for a location that is ambiguous,
uncertain or not the first one proposed, and when the size of C is about to change (insertion or deletion, shown as
`∅` when the range is empty). Positions are recomputed after every change to C. The file on disk only changes when
you save.

The score measures how alike the bytes are: identical neighbours count for 80 points, the exact presence of the
bytes of A or B for 20. **A score of 100% does not guarantee that the change will have the same effect.** The tool
does not know the file format and recomputes no lengths, internal references or checksums. Check the copy in the
program that uses it.

Limits: all three files must fit in memory (256 MiB each at most). The first 100,000 changes are kept. When A and B
differ in size, the comparison resumes at the first common sequence found in the next 4,096 bytes, so a complex
reorganisation may show up as one large change. Above 64 KiB, the search in C starts from short exact patterns
taken around the change, and some approximate matches may be missed.

### Exploring an ELF file offline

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

### Explaining an instruction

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

## Windows programs

- On Windows, native debugging (Debug API).
- On Linux, a `.exe` can be launched directly: DollyDbg runs it through Wine and stops at the program's own
  entry point. 32-bit `.exe` files are followed into the new process Wine creates for them.
- A function name without a module (`fflush`, in “Go to”, a breakpoint or Lua `address()`) is looked up in the
  program first, then in the Windows DLLs, before Wine’s Linux libraries. `module!name` picks the module:
  `kernel32.dll!Sleep`, `kernel32!Sleep`, `libc.so.6!fflush`.

## Assistant

The Assistant panel connects DollyDbg to a language model, on your machine or at an online service. Actions that change the program ask for confirmation first.

On Linux, if you've set up the assistant under your own account, `sudo ./dollydbg` uses your server, model and the
API keys for your saved addresses. Changes to the assistant settings last only for that session. Installed models
run under your account. To install or remove a model or save new settings, run DollyDbg without `sudo`.
The `--clean-settings` option also skips this profile.

If you built DollyDbg yourself, go to `build` and keep the `./` in `sudo ./dollydbg`. The command
`sudo dollydbg` searches the `PATH` used by `sudo` and may open a different version. Compare the two
with `./dollydbg --version` and `sudo dollydbg --version`.

### A free model, with nothing else to install

The **Free models…** button offers open models that DollyDbg downloads, checks (SHA-256) and runs itself. The window
tells you which one suits your computer.

| Model | Download | For |
|---|---|---|
| Qwen4 35B | 35 GB | a good graphics card and 32 GB of memory |
| Qwen4 35B compact | 27 GB | less memory |
| MiniCPM5 15B | 9 GB | a 12 GB graphics card, or no graphics card |
| Ornith 1.5 9B | 6 GB | an 8 GB graphics card |

- An interrupted download resumes where it left off; the window can be closed meanwhile.
- The model loads at the first question. It stops with DollyDbg, or after 15 minutes without a question, to free the
  graphics card's memory.
- It listens on your computer only, and nothing is sent elsewhere.
- **Run on** picks the engine: Vulkan suits every card; CUDA is faster on an NVIDIA card but weighs about 670 MB; the
  processor alone is slow.
- **Folder…** stores the models elsewhere, for example on another disk. **Delete** frees the space.

### Another server

The **Server…** button accepts an Ollama server or an OpenAI-compatible one (llama.cpp `llama-server`, detected
automatically): `http://host:port`, or `unix:/path/to/socket` for a local socket (Qt 6.8 or later).

The same dialog takes an **API key**, for a `llama-server` started with `--api-key` or an OpenAI-compatible online
service: `https://openrouter.ai/api`, `https://api.openai.com`, `https://api.anthropic.com` or
`https://api.deepseek.com`. The key is stored for that address only, in a separate file readable only by you
(`DollyDbg-keys.ini` next to the settings), and is sent to no other server. The `DOLLYDBG_API_KEY` environment
variable, when set, replaces it. With an online service, the disassembly, bytes and memory the assistant reads are
sent to that service.

### Following a session

- **Model reasoning**: each reasoning phase is a folded bullet, "▸ model reasoning (312 words)", in its place in the
  conversation. A click unfolds it just below, even while it is being written; a second click folds it. The link of
  the tool result open in the lower pane is highlighted.
- **Models**: with an online service, the model list is grouped by provider, with your recent choices first; type a
  fragment ("sonnet", "free") to filter it.
- **Copy**: the button next to **Clear** copies the whole conversation, with the contents of tool results and of the
  reasoning.
- **Cost**: with an online service, the conversation shows its cost (OpenRouter reports it), otherwise the tokens
  used. With Claude models, the start of the conversation is cached, which greatly lowers the cost of long sessions.
- **Observation log**: the checkbox of that name writes, as it goes, to `~/.local/share/DollyDbg/assistant-session.log`
  the questions, the reasoning, every tool call with its result, and the answers (emptied past 50 MB). It holds
  everything the assistant reads: leave it unchecked for a confidential program. `DOLLYDBG_AI_LOG=file` picks another
  file and takes precedence over the checkbox.

An online model gets 48 tool round trips per question, a local model 16; **Server…** changes this number ("Tool calls per question"). Once the budget is used up, the model answers with what it found: writing "continue" gives it a fresh budget, without losing what it already read.

### Working in a folder

Type "open the folder /home/me/project" or click **Folder…**, then ask: "what does this project do?", "where is the
configuration read?", "write a Python script that sorts these files". No program needs to be open.

- **Reading**: the assistant lists, reads and searches the text files of that folder without asking.
- **Writing**: it creates or changes a file once you agree, with the differences shown. The **Allow writes (session)**
  box removes these requests for that folder; it is cleared when the folder changes or closes. In the conversation, a
  click on the tool call shows what was written.
- **Cancel** restores the file as it was before the last write, unless it has changed since. Previous versions of changed
  files stay in `~/.local/share/DollyDbg/assistant-backups`.
- **Limits**: nothing outside the folder, even through `..` or a symbolic link. Secret files (`.env`, keys, passwords)
  recognized by their name and the `.git` folder are neither read nor written. The whole home folder cannot be opened.
  The assistant deletes no file and runs no command: it gives you the one to type.

With an online service, the files the assistant reads are sent to that service.

### Computations and challenges

For a challenge (crackme, virtual machine, key chained from one character to the next), the assistant does not compute
in its head: it writes a short Lua script that reads the program's memory and does the exact computation (the
`run_script` tool). The script can only read memory and compute: no files, no system, no debugger, no writing,
3 seconds at most.

Two tools help it read an interpreter or a `switch`: `jump_table` gives every case of a jump table, with the address
and code of its handler; `memory_uses` tells which instructions of a function write, read or follow a buffer (stack
slot or global address), to know which loop really uses which data.

The assistant also reads the decompiler's C (`decompile`), with the address of each line: clicking an address goes to it
in the CPU view. In the function list, it sees the program's own functions first, and how many come from a recognized
library.

If the program tries to detect a debugger (`ptrace`, `TracerPid`, `IsDebuggerPresent`…), the assistant is told so:
under DollyDbg, a correct answer may be refused on purpose. Turn on **Debug › Hide the debugger** to hide `ptrace`
and `TracerPid` from the program; on Windows, `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`,
`NtQueryInformationProcess` and `ThreadHideFromDebugger`.

### Patching

Once the bug or the check is found, just ask "patch it" or "fix the bug": the assistant proposes the new code (as
instructions or bytes) and DollyDbg shows the code before and after. The patch is written only once you agree; it goes
to the **Patches** tab like a manual patch (can be disabled, restored, exported) and stays in the session. An
instruction cut by the new code is filled with `nop`, and a comment at the address recalls why it was patched.

### Automatic stop report

In the Assistant panel, turn on **Automatic stop report** to see the thread, instruction and
available source line at each stop, including after a single step or a pause. The report
is hidden while the program runs. A watchpoint also shows the watched range.
If you edit or restore the instruction while paused, the report updates immediately. It also
decodes the original instruction when its bytes are fully recorded. For a partial record it
shows the address and the bytes known to have changed. This works without a model.

### Breakpoints, patches and packed programs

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
UPX 4 puts the unpacked code in shared memory without write permission (`/memfd:upx`): DollyDbg
still sets software breakpoints, patches and the temporary stops of step over (F8) and run to return
(Ctrl+F9) there, by allowing writes while it writes them, with the program stopped. If writing is still
impossible, the message suggests a hardware breakpoint, and F8 becomes a step into instead of letting
the program run to the end.

### Stepping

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

### Process changes and Lua scripts

On Linux, if a paused process is killed externally, DollyDbg closes the session and cancels
pending confirmations. If the process reloads its ELF or runs another program under the same PID, DollyDbg
cancels the pending confirmation and discards breakpoints from the previous image. When the
same ELF reloads, edits saved in its session remain available to reapply manually.

When the program ends, the log gives its exit code, or the signal that killed it. For a Lua script,
the `exited` event carries this text in `ev.message`, the code in `ev.code` (absent if the program was
killed) and the signal in `ev.signal`. A refused launch gives its reason: file not found, missing
execute permission (`chmod +x`), unrecognized format.
Programs launched from a `--headless` DollyDbg do not get the `QT_QPA_PLATFORM=offscreen` it sets
for itself (a value already present in the environment is passed on).

A Lua script can launch the next program from `dbg.onStop` when it receives
`exited`. The new program stops at its own entry point. The assistant can then
read its PID, stop address and registers with `debug_state`.
A condition callback passed to `dbg.breakpoint` belongs to that breakpoint.
When a later session restores the breakpoint, the script can assign it a new callback.

### Ghidra: signatures and program overview

On Linux with `libdw` and Ghidra (tested with 12.2), ask the assistant “What is the declared
signature of the stopped function?” DollyDbg runs `analyzeHeadless` in the background to read
the DWARF declaration for the requested frame. It finds Ghidra on `PATH` or under `/opt/ghidra`.
For another installation, set `GHIDRA_INSTALL_DIR` to its root. Set `DOLLYDBG_AI_NOGHIDRA=1`
to disable this tool.

On Linux, open **Analysis › Ghidra study** and click **Analyze** to inspect the main program file.
The panel shows the file format, architecture, a sample of libraries and imports, and up to 8,192 functions.
Sort by size in bytes or filter by name, ID (`#12`) or prototype. Double-click or press **Enter** to open the code
in the CPU view if its address is executable. A warning identifies partial results when analysis times out.
**Restart** runs a new analysis. **Cancel** keeps the last displayed result. The assistant and the panel share the
report while the same program is open and its file has not changed.

For an overview, open the target in DollyDbg and ask **“Study dollytest01”**, substituting your
program’s name. Ghidra analyzes the main module file and reports its format, architecture, libraries,
imports and functions. You can then ask **“How big is `entry`?”** and **“What about `main`?”**.
DollyDbg reads the size from the target’s index and reports missing names. If several functions
share a name, reply with one of the suggested IDs, such as `#12`. Stripped binaries can have automatically named functions.
The lists in the overview are samples.

### Core files

To examine a crash after the process has exited, click **Open core…** in the Assistant panel
and select an uncompressed x86 Linux ELF core. DollyDbg uses GDB with Python to read the
recorded signal, PID, selected Linux TID and thread count. **Close core** returns the assistant
to the debugger. In Lua, use `ai.core(path)`, `ai.tool("gdb_core_summary")` and `ai.core(nil)`.

### Programmer’s calculator

Open **View › Plugins › Calculator**. You can calculate without opening a program. Choose **8, 16, 32 or 64 bits**
and an input base. Only numbers without a prefix use that base. The same number can be written as `0x10`, `#16`,
`0b10000` or `0o20`. Each operation keeps the low bits of the selected word size. In 8-bit mode, `0xFF + 1` is zero.

- In **HEX, 8-bit** mode, type `80`, click **XOR** and type `A`. Leave the count at **1 b** and click **ROL**.
  The result changes from `0x8A` to `0x15`. **ROR** reverses the rotation. The count to the left of **ROL** is
  always decimal. These buttons apply to the selection or to the entire expression.
- You can also type `rol(0x80 ^ 0xA, #1)`. **SHL** and **SHR** shift in zeros. **SAR** preserves the sign.
  Rotations wrap bits around to the other end of the word. Use `& | ^ ~ << >>`, parentheses, `+ - * / %`,
  `bswap(x)` and `popcnt(x)` in expressions. Division and remainder use unsigned values.
- **BIN** shows the most significant bits first. Click a bit to replace the expression with the edited value.
  **Ctrl+Z** restores the expression. The icon on the right of each row copies the value.
- **Enter** or **=** saves a calculation to **History**. Recall the last 30 calculations in this window with
  their base and word size. The calculator evaluates recalled expressions using the current register values.
- When paused, use **Registers** to insert a register name. Address expressions such as `[rsp + 8]` are also
  available. **CPU** and **Hex** open the result in the corresponding view.

## Lua, plugins and interface

In the **Lua console** editor, **Open** (Ctrl+O) loads a file without running it.
**Save** (Ctrl+S) writes the script as UTF-8. Use the arrow next to **Save** for **Save as…**.
Enter your code in the upper pane and click **Run** just below the editor (Ctrl+Enter).
The code stays editable. Results and errors appear in the lower pane. **Clear** clears only the output.

- **Lua** console: memory, symbols, disassembly, cheat table, debugger, analysis; Tab completion, startup scripts
  (`autorun` folder, `--script`). The `ui` table drives the interface: `ui.page("analysis")`, `ui.show("functions")`,
  `ui.code(a)`, `ui.graph(a)`, `ui.resize(w, h)` and `ui.screenshot(file[, panel])`, which saves a capture of the
  window or of a panel (also with `--headless`). The tutorial screenshots are made this way:
  `scripts/tutorial-captures.sh`. `hexTemplate(a, template)` applies a hex editor template to the process memory,
  with `a` as its base, even when a file is open in the hex editor.
  `help()` in the console lists the whole API.
- **Addresses**: an integer or an expression (`chenille-neon+13EE78`, `[pgame]+18C`, `main+10`). The full names of the
  Functions panel are accepted as they are: `address("<chenille_neon::game::Game>::update")`,
  `"takeDamage(Player*, int)"+4` (in quotes if the name contains `+` or `-`).
- **Patches**: `patch(a, "nop; nop")` (instructions), `patch(a, {0x90, 0x90})` or `patch(a, {bytes = "90 90"})`
  changes the code like <kbd>F2</kbd>: the patch appears in the Patches tab and in the session. `unpatch(a)` disables
  it (it stays in the list), `repatch(a)` reapplies it, `unpatch(a, true)` forgets it; `patches()` returns the list
  (`address`, `size`, `original`, `patched`, `active`).
- **Debugger**: besides stepping and breakpoints, `dbg.restart()` restarts the last launched program (same
  arguments) and `dbg.terminate()` terminates it, like the Debug menu.
- **Cheats**: `loadTable(file)` opens a table (`.cmt` or `.ct`), `saveTable(file)` saves it,
  `addScript(description, script)` adds a script row (inactive; `setActive` enables it). The `scan` table drives the
  Value search panel: `scan.first({value = 100, type = "int32"})` (or `scan.first(100)`) then
  `scan.next({compare = "decreased"})` return the number of results, `scan.results([max])` their addresses and
  values, `scan.reset()` starts over. Types: `byte`, `int16`, `int32`, `int64`, `float`, `double`, `string`,
  `string16`, `bytes`; comparisons: `exact`, `greater`, `less`, `between` (with `value2`), `unknown`, `increased`,
  `increasedBy`, `decreased`, `decreasedBy`, `changed`, `unchanged`.
- **Results and filters**: `ui.references(a)` fills the Results panel with the references to `a` (like <kbd>X</kbd>),
  `ui.fieldAccesses(offset[, a[, size]])` with the accesses to the same field, `ui.results(title, list)` with your own
  addresses; `ui.filter("functions", "update")` sets the filter of the Functions, Strings and Results panels.
- **Assistant**: `ai.ask(question, function(answer, error) … end)` asks the model of the server chosen in the panel.
  With nobody to confirm, actions that move the program are refused to the model (it says so in its answer);
  `ai.allowActions(true)` allows them without confirmation. With `ai.ask(question, function, {panel = true})`, the
  question is asked **in the Assistant panel**: reasoning, tools and approval requests are visible there;
  `onAction = function(description) return true end` answers the requests (false: refuse, nil: leave the request
  open, `ai.confirm(true | false)` answers it later; without a window, the request is written to the log).
  `timeout = seconds` abandons a question that takes too long. `ai.server([address])` and `ai.model([name])` read or
  choose the server and the model.
  `ai.folder(path[, {write = true}])` opens a working folder for `ai.ask` (read-only without `write`).
- The `.lua` scripts of the **autorun** folder run at every start (Console › Startup › Open the startup scripts
  folder): `~/.local/share/DollyDbg/autorun` on Linux, `%LOCALAPPDATA%\DollyDbg\autorun` on Windows. Scripts in the
  former folder (`~/.local/share/DollyDbg/DollyDbg/autorun`, or `%APPDATA%\DollyDbg\DollyDbg\autorun`) are moved
  there on the first start.
- Qt **plugins** that add their own panels. The bundled plugins depend on the build options.
  - **Calculator** — bit operations and conversions when the example plugin is enabled.
  - **UPX Unpack** — choose a UPX-packed executable to write a decompressed copy next to it
    (for example, `game.unpacked.exe`). Uses the bundled, downloaded or installed UPX (see above).
    A modified (ELF, PE) or erased (PE) UPX signature and renamed `UPX0` / `UPX1` sections (PE), which `upx -d`
    rejects, are repaired on a copy.
  - **Call tracer** — use **Debug → Call tracer** or `Ctrl+Shift+T`. In **Functions**, right-click a function
    and choose **Add to call tracer** to insert its address. The first selection replaces the default list
    and keeps any names you entered. Click **Trace** to record calls, arguments, return values and callers.
  - **Binary security** — a module's protections (PIE, NX, RELRO, canary, FORTIFY, CET; ASLR, DEP, CFG, SafeSEH),
    plus its segments with permissions and entropy.
  - **ROP gadgets** — finds ROP gadgets in executable code, with a filter, bad-byte exclusion and Python export.
- Debug, Memory, Cheat, Analysis, Hex and Lab pages, each with its own layout; every tool is a panel that can be
  placed on any page.
- **English** or **French** interface (View › Language, or `--lang en`).

## Installation notes

**Windows: installer.** It installs DollyDbg for you only, without administrator rights, and offers a Start menu
entry and a desktop shortcut. The updates keep these choices.

**Windows: updates.** At startup (at most once a day), DollyDbg asks GitHub for the latest release; when a newer
one exists, **Install** downloads it and checks its SHA-256 checksum. The installed version runs the new installer
silently, which replaces DollyDbg and restarts it; the portable version replaces its own files (its folder must be
writable). Help menu: *Check for updates…*, and an option to turn off the startup check.

**Linux: debugging permissions.** Launching a program from DollyDbg (Ctrl+L) works out of the box.
Attaching to a process that is already running requires `kernel.yama.ptrace_scope = 0`
(`sudo sysctl kernel.yama.ptrace_scope=0`) or the `CAP_SYS_PTRACE` capability.

> The software was previously named *Dollydebug*: on first launch, its settings and sessions
> (`~/.config/Dollydebug`, `~/.local/share/Dollydebug`) are migrated to the new name.

## Conditional execution

Besides the usual steps, the Debug › Stepping menu offers:

- **Run to ret** (Ctrl+F9): calls are executed whole, and the program stops **on** the `ret` of the current function,
  before it executes. The return value (`rax`) can still be changed.
- **Run to the next jump** (Ctrl+F8): stops on the next `jmp`, conditional jump or `ret`, before it executes. The
  flags tell whether it will jump; you can still change them.
- **Run to user code** (Alt+F9): stopped in a library (libc, Wine DLL), DollyDbg finds the return address into the
  main module on the stack and runs until it.
- **Run until a condition…** (Shift+F4): steps one instruction at a time until an expression is true (`rax == 5`,
  `[rbp-0x14] == 1`, `rip == 0x401234`), up to the chosen number of instructions, executing calls whole or not.
  It is slower than a conditional breakpoint, but the condition is checked after every instruction, wherever it is.

Lua scripts have `dbg.runToRet()`, `dbg.runToBranch()`, `dbg.runToUser()` and
`dbg.runUntil(condition[, max[, overCalls]])`. The assistant uses them through the `step` action (`to_ret`,
`to_branch`, `to_user_code`, `until`), always with your consent.

**Program output** (Linux): what a program launched by DollyDbg writes to its standard output and error is shown
in the panel of that name, cleared at each launch (terminal colours removed, Wine debug messages left out). The
program writes to a pseudo-terminal: it sees a terminal, and its output arrives line by line. In Lua,
`dbg.output()` returns that text.

## Shortcuts and command line

| Action | Shortcut |
|---|---|
| Next or previous visible panel | Ctrl+Tab / Ctrl+Shift+Tab |
| Next or previous open tab in the current panel | Alt+Page Down / Alt+Page Up |
| Command palette / panel help | Ctrl+K / F1 |
| Open a process (a script in the Lua editor) / launch a program | Ctrl+O / Ctrl+L |
| Continue / continue without the signal / pause | F9 / Shift+F9 / F12 |
| Step into / step over / step out | F7 / F8 / Shift+F8 |
| Next source line / step into the line | F10 / F11 |
| Run to cursor / toggle breakpoint | F4 / F5 |
| Run to ret / to the next jump / to user code | Ctrl+F9 / Ctrl+F8 / Alt+F9 |
| Run until a condition… | Shift+F4 |
| Cross-references / graph / comment / label (in the CPU view) | X / G / ; / N |
| Decompile the function | F6 |
| Back / forward in the CPU view | Backspace or Alt+Left / Alt+Right |
| References to the selected row (Functions and Strings panels) | X |
| Analyze the CPU's module (Analysis) | Ctrl+Shift+A |
| Open a file in the hex editor / run a template | Ctrl+Shift+H / F5 |
| Save the script in the Lua editor, the file in the hex editor or the cheat table elsewhere | Ctrl+S |

Command line: `dollydbg --run <program>`, `--attach <pid>`, `--table <file.cmt>`, `--script <file.lua>`,
`--lang en|fr|auto`, `--no-plugins`, `--hex <file>` (or just the file names).

`--headless` runs the scripts without a window (`print()` and the log go to standard output; the script ends with
`quit([code])`). Repeated calls keep the first exit code. It reads the user's settings (assistant server and key…) but what the script changes goes to a
temporary folder. `--clean-settings` starts from blank settings (no layout, log, assistant server or key, nor the
user's autorun scripts or plugins), in a temporary folder deleted at the end: useful for reproducible screenshots or
tests. `--ai-url <address>` and `--ai-model <name>` choose the assistant's server and model (with `--headless` or
`--clean-settings`, for this run only).

The [tutorials](https://antidote1911.github.io/dollydbg/tutorials/), installed with DollyDbg
(**Help › Tutorials…**), walk step by step, with screenshots, through common tasks: first steps, crackme, patch and
patcher, cheat table, static analysis, packed program, assistant, Lua, hex editor and Wine. <kbd>F1</kbd> in a panel
opens its help (`docs/aide.html`).
