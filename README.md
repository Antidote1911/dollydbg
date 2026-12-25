<p align="center">
  <img src="https://raw.githubusercontent.com/Antidote1911/dollydbg/main/resources/icons/dollydbg.svg" width="96" alt="DollyDbg icon">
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
  <a href="https://antidote1911.github.io/dollydbg/"><img src="https://img.shields.io/badge/documentation-site-2ea44f" alt="Documentation"></a>
  <img src="https://img.shields.io/badge/C%2B%2B20-Qt%206-blue" alt="C++20 / Qt 6">
</p>

![DollyDbg stopped on a breakpoint](https://antidote1911.github.io/dollydbg/screenshot-debugger.webp)

DollyDbg lets you look inside a running program: stop it where you want, see what it does, change it, and keep
what you learned for next time. It works with Linux and Windows programs, with or without their source code.

## What you can do

**Debug a program.** Launch a program or attach to one that is already running, then pause it, step through its
code and stop on breakpoints. Registers, stack, memory and threads stay in view. Your comments, labels and patches
are saved with the program.

**Understand code without its source.** DollyDbg finds functions, strings and cross-references in a fraction of a
second, and draws the graph of each function. It reads debug symbols (DWARF, PDB) when they exist, recovers
classes from Delphi and C++Builder programs, and recognizes the library functions of Visual C++ and Rust programs
shipped without symbols.

**Find and change values in memory.** Track down a value such as a score or a number of lives, freeze it in a
cheat table, follow pointers, then turn your changes into a standalone trainer or patcher for Linux or Windows.

**Edit binary files.** The hex editor opens files of any size and the memory of the debugged program. It decodes
file formats with templates, inspects data, searches and replaces, compares two or three files side by side, and
carries the changes made to one file over into another version, even when the addresses have moved.

**Debug Windows programs on Linux.** Open a `.exe` directly: DollyDbg runs it through Wine and stops at its entry
point. On Windows, debugging is native.

**Ask the assistant.** Install a free model that runs on your machine (Qwen4…) in one click, or connect your own
(Ollama, llama.cpp), to explain an instruction, step through code, set breakpoints or summarize a program. Every action that changes the program is confirmed
first.

**Automate and extend.** A Lua console and scripts drive the debugger. Plugins add their own panels: a UPX
unpacker, a call tracer, a security report and a ROP gadget finder are included.

Every tool is a panel you can place anywhere, on six pages: Debug, Memory, Cheat, Analysis, Hex and Lab. The interface
is in English or French.

<p align="center">
  <img src="https://antidote1911.github.io/dollydbg/screenshot-analysis.webp" width="49%" alt="Analysis page: function list and a function graph">
  <img src="https://antidote1911.github.io/dollydbg/screenshot-hex.webp" width="49%" alt="Hex editor: ELF template, data inspector and search">
</p>

## Download

Get the latest version from the [Releases](https://github.com/Antidote1911/dollydbg/releases) page:

| System | File | Usage |
|---|---|---|
| Linux x86-64 | `DollyDbg-<version>-x86_64.AppImage` | `chmod +x DollyDbg-*.AppImage`, then run it |
| Windows x64 | `DollyDbg-<version>-windows-x64-setup.exe` | Installer (no administrator rights needed) |
| Windows x64 | `DollyDbg-<version>-windows-x64.zip` | Portable version: unzip, then run `dollydbg.exe` |

On Windows, DollyDbg checks for updates at startup and installs them in one click. On Linux, attaching to a program that is already running needs one
system setting: see the [installation notes](https://github.com/Antidote1911/dollydbg/blob/main/docs/user-guide.md#installation-notes).

## Getting started

1. Press **Ctrl+L** to launch a program, or **Ctrl+O** to pick a running process.
2. Set a breakpoint with **F5**, continue with **F9**, step with **F7** and **F8**.
3. Press **F1** to open the guide at the panel you are working in.

Ten step-by-step [tutorials](https://antidote1911.github.io/dollydbg/tutorials/), with screenshots: first
steps, crackme, patch and standalone patcher, cheat table, static analysis, packed program, assistant, Lua, hex editor
and Windows programs under Wine. They use the example programs of the [`examples`](examples) folder, including the
game Chenille Néon.

## Learn more

- **[Documentation website](https://antidote1911.github.io/dollydbg/)**: features, downloads, first steps and tutorials.
- [User guide](https://github.com/Antidote1911/dollydbg/blob/main/docs/user-guide.md): every feature in detail, the assistant, shortcuts and command line.
- [Building from source](https://github.com/Antidote1911/dollydbg/blob/main/docs/building.md): Linux and Windows builds, CMake options, architecture and plugins.

## License and credits

DollyDbg is free software under the [GPL-3.0](LICENSE) license, developed by
[Antidote1911](https://github.com/Antidote1911).

The theme comes from [Hydra64](https://github.com/Antidote1911/Hydra64).
DollyDbg uses Qt, Qt Advanced Docking System, Capstone, Lua, elfutils, raw_pdb and libxm: see
[THIRD-PARTY.md](THIRD-PARTY.md). edb-debugger, ImHex and 010 Editor served as references only; no code was taken from them.
