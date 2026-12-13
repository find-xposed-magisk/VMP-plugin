<div align="center">

<img src="assets/kozcrc-32.png" width="32" height="32" alt="KozCRC icon">

# KozCRC

**VMProtect memory and disk CRC handling for x64dbg and x32dbg**

Separate version profiles for x64 and x32. No kernel driver required.

![Architecture](https://img.shields.io/badge/architecture-x64%20%7C%20x32-546e7a?style=flat-square)
![VMProtect](https://img.shields.io/badge/VMProtect-3.3.1%E2%80%933.10.1-425d8c?style=flat-square)
![Driver](https://img.shields.io/badge/kernel%20driver-not%20required-477459?style=flat-square)

[**Download**](#download) · [Demo](#demo) · [Setup](#setup) · [Tested versions](#tested-versions) · [Disk CRC](#disk-crc) · [Virtualization and packing](#virtualization-and-packing) · [TLS](#tls-support) · [Settings](#settings) · [Build](#building-from-source) · [Research](#research)

[Source](https://github.com/ivanpotatoes/KozCRC) · [Report an issue](https://github.com/ivanpotatoes/KozCRC/issues)

<br>

<img src="media/screenshots/settings-x64.png" width="527" alt="KozCRC x64 settings with the version selector and startup options">

</div>

<br>

KozCRC grew out of my research into VMProtect's Memory Protection checks. It handles memory and disk CRC checks in the debugger, with a separate profile for each tested version.

The version table below records tests with my own protected programs. It does not establish compatibility with every protection configuration.

**Works with virtualized targets and packed x64 and x32 executables.** Table locations and native CRC routines are discovered in the current process. KozCRC checks the mapped file's identity before handling a disk CRC result. It does not repair modified bytes or write a new executable.

**v1.1.2 fixes startup discovery for packed x32 files**, including automatic memory CRC table discovery after unpacking.

## Download

[**KozCRC v1.1.2**](https://github.com/ivanpotatoes/KozCRC/releases/tag/v1.1.2). Choose the package that matches your debugger and target architecture.

| Debugger | Download | Included files |
| :--- | :--- | :--- |
| x64dbg · x64 | [KozCRC-v1.1.2-x64.zip](https://github.com/ivanpotatoes/KozCRC/releases/download/v1.1.2/KozCRC-v1.1.2-x64.zip) | `KozCRC.dp64` + `KozCRC.dp64.ini` |
| x32dbg · x32 | [KozCRC-v1.1.2-x32.zip](https://github.com/ivanpotatoes/KozCRC/releases/download/v1.1.2/KozCRC-v1.1.2-x32.zip) | `KozCRC.dp32` + `KozCRC.dp32.ini` |

## Demo

<p align="center">
  <a href="https://ivankozlovsky.com/uploads/videos/KozCRC-x64-x32-dbg.mp4">
    <img src="media/demo-preview.jpg" width="720" alt="Watch the KozCRC x64 and x32 demo">
  </a>
  <br>
  <a href="https://ivankozlovsky.com/uploads/videos/KozCRC-x64-x32-dbg.mp4">Watch the x64 and x32 demo</a>
</p>

## Setup

1. Close the debugger and extract the matching ZIP into its `plugins` directory, beside the debugger executable. Keep your existing INI file when updating. To compile the plugin yourself, see [Building from source](#building-from-source).
2. Open the debugger. Select the VMProtect version under **Plugins → KozCRC** on x64, or **Plugins → KozCRC x32** on x32.
3. Open **Settings**, check **Enable KozCRC** and **Auto-enable on start**, then save. Select the profile before loading the program; settings take effect in the next debugging session.
4. Load the program. At the system breakpoint, check the log for successful startup discovery, then continue with **F9**.
5. Use **Status** to check whether the CRC handler is armed. If your debugger is configured to pause at TLS callbacks or the entry point, those pauses still occur; continue them normally.

**When updating, replace only the plugin binary and keep your existing INI file.** Each architecture stores its settings separately.

Default INI templates are available in [config](config). They are optional for a new installation; the plugin uses the same defaults when no settings file exists.

<p align="center">
  <img src="media/screenshots/profiles-x64.png" width="206" alt="KozCRC profile menu with seven individual VMProtect versions">
</p>

## Tested versions

Memory and disk CRC handling have been tested on all seven profiles in both debuggers, using my protected programs and modified copies.

| VMProtect | Profile | x64 | x32 |
| :--- | :---: | :---: | :---: |
| 3.3.1 | `331` | Verified | Verified |
| 3.4.0 | `340` | Verified | Verified |
| 3.5.0 | `350` | Verified | Verified |
| 3.6.0 | `360` | Verified | Verified |
| 3.8.0 | `380` | Verified | Verified |
| 3.9.4 | `394` | Verified | Verified |
| 3.10.1 | `3101` | Verified | Verified |

## Disk CRC

| VMProtect | x64 | x32 |
| :--- | :--- | :--- |
| 3.3.1 | Verified with original and modified files | Verified with original and modified files |
| 3.4.0 | Verified with original and modified files | Verified with original and modified files |
| 3.5.0 | Verified with original and modified files | Verified with original and modified files |
| 3.6.0 | Verified with original and modified files | Verified with original and modified files |
| 3.8.0 | Verified with original and modified files | Verified with original and modified files |
| 3.9.4 | Verified with original and modified files | Verified with original and modified files |
| 3.10.1 | Verified with original and modified files | Verified with original and modified files |

The disk tests use original protected files and copies with one changed read-only data byte. The originals pass disk checks without corrections. The modified copies reach the original program entry; their own data check still reports the changed byte.

**Four free hardware breakpoint slots are required.** KozCRC keeps user breakpoints intact. If the slots are occupied or a native CRC flow cannot be validated, setup stops with a log message.

## Virtualization and packing

VMProtect code virtualization is supported. KozCRC handles the surrounding CRC checks while the virtualized application code continues to run. It does not devirtualize that code.

Packed x64 and x32 executables are supported too. If the memory CRC table is compressed, KozCRC starts with the validated loader and disk tables, then finds and validates the missing table in the live image after unpacking. This happens automatically, without sample-specific addresses.

Status shows `awaiting unpacking` during this stage and `armed` after the memory table is ready. If setup never completes, the log reports it.

The x32 path also observes unpacking writes so discovery can continue after the loader's CRC calls have finished. The version tables above describe the recorded CRC tests, not every possible combination of VMProtect settings.

## TLS support

A TLS directory alone does not make a program unsupported. KozCRC distinguishes TLS data from a callback list and handles startup accordingly.

| Case | x64 | x32 |
| :--- | :---: | :---: |
| TLS data with no callbacks | Verified on 3.10.1 | Verified on 3.10.1 |
| Multiple startup callbacks, in order | Verified on 3.10.1 | Verified on 3.10.1 |
| Worker-thread attach and detach callbacks | Verified on 3.10.1 | Verified on 3.10.1 |
| Debugger TLS/entry pauses enabled or disabled | Verified on 3.10.1 | Verified on 3.10.1 |

The seven-version regression programs have no TLS. Live TLS coverage currently comes from separate 3.10.1 programs; it has not been established for the six earlier versions.

## Settings

The menu provides quick profile selection, startup control and status. The settings window has the same options, with a short explanation beside the profile selector.

| Option | What it does |
| :--- | :--- |
| **Profile** | Selects one of the seven built-in version profiles. |
| **Enable KozCRC** | Enables handling in the next session. |
| **Auto-enable on start** | Arms startup handling automatically when a target is loaded. |
| **Profiles INI** | Opens the plugin's settings file. |
| **Status** | Prints the selected profile, session state, handler state and counters to the debugger log. |

New installations default to **3.3.1**, with both startup options enabled. Saving settings does not change an already running session.

<details>
<summary><strong>INI format and commands</strong></summary>

The settings file sits beside the plugin and uses its full filename with `.ini` appended:

```ini
[Settings]
Profile=331
Enabled=1
AutoEnable=1
```

`Profile` accepts the IDs in the version table. The INI stores preferences; it does not define new version handlers.

| Command | Action |
| :--- | :--- |
| `kcrc_settings` | Open settings. |
| `kcrc_status` | Print the current status to the log. |
| `kcrc_profile 340` | Select the next session's profile between sessions, without changing the saved INI. |

Startup discovery and an armed CRC handler are separate states. Use the handler field in Status to distinguish them. If setup fails, read the accompanying log message before continuing.

</details>

## Scope

- **Runtime handling, not file restoration.** KozCRC handles memory and disk CRC results in the running process. It does not repair or rebuild the executable on disk, or save a patched or unpacked copy. The application's own validation remains active.
- **Start from program load.** The verified workflow uses EXEs launched in the debugger. Late attachment and DLL startup are outside the tested scope.
- **File size limit: 64 MiB.** Larger files are rejected when reading the loaded executable.
- **Four hardware slots are required.** Existing user breakpoints are preserved; a conflict can prevent installation.
- **TLS callback lists are validated.** Callbacks must resolve to executable regions of the main image. Malformed, unbounded or unsupported lists are rejected.
- **Custom startup breakpoints are preserved.** Conflicting conditional, disabled or fast-resume definitions can cause setup to stop instead of changing your configuration.

KozCRC handles Memory Protection. The separate [KozDbg](https://github.com/ivanpotatoes/KozDbg) and [KozVM](https://github.com/ivanpotatoes/KozVM) projects cover anti-debug and anti-VM research.

## Building from source

<details>
<summary><strong>Visual Studio tools, SDK and build commands</strong></summary>

You need Visual Studio 2022 C++ build tools, the Windows SDK and the [x64dbg plugin SDK](https://github.com/x64dbg/x64dbg/tree/development/pluginsdk).

From an **x64 Native Tools Command Prompt**, run:

```bat
build.cmd "C:\path\to\pluginsdk"
```

For x32, use an **x86 Native Tools Command Prompt** or initialize the `amd64_x86` toolchain, then run:

```bat
build-x32.cmd "C:\path\to\pluginsdk"
```

| Build | Output |
| :--- | :--- |
| x64 | `build\KozCRC.dp64` |
| x32 | `build\x32\KozCRC.dp32` |

The SDK directory must contain `_plugins.h` and the matching debugger and bridge import libraries. Both scripts build optimized C++17 DLLs and treat compiler warnings as errors.

</details>

<details>
<summary><strong>Verification coverage</strong></summary>

Both plugin architectures build successfully from the current source. The current startup-layout tests pass **18/18 on x64** and **18/18 on x32**. These checks do not run protected programs in the debugger.

The disk CRC tests cover original and modified files for all seven versions on x64 and x32. The x32 regression ran all fourteen files with the same final plugin build. Its 3.10.1 disk path also checks constant byte and word register operations when validating a native CRC loop. The 3.3.1 x32 original has one pre-existing memory-range checksum mismatch; its disk checks need no corrections.

The packed x64 path was verified in v1.1.1. The x32 fix was checked with an original packed file and a copy with disk-only padding damage: both reached the original program entry and exited with code 0, with one disk CRC correction needed by the modified copy. The existing unpacked 3.3.1 and 3.10.1 x32 regression results were unchanged. `tests/packed_layout_test.cpp` covers both architectures, including deferred-table completion and rejection of wrong-size or ambiguous images.

Separate 3.10.1 TLS programs were used to check callback order, TLS initialization, worker-thread notifications and normal debugger pauses. Process-detach callback behavior was not separately asserted. Temporary startup breakpoints were checked for cleanup after the baseline runs.

To rebuild the TLS test programs and run the layout checks, use the matching Visual Studio Native Tools prompt:

```bat
tests\build-tls.cmd x64
```

Use `x32` in an x86 tools prompt for the 32-bit checks. Protected test executables and local debugger logs are not included in this repository.

With the original and modified research fixtures available locally, the disk-layout and native-flow helper tests can be run from the matching tools prompt:

```bat
tests\build-disk.cmd x64 "C:\path\to\pluginsdk" "C:\fixtures\protected" "C:\fixtures\crc-error"
```

Use `x32` for the 32-bit build. The fixture roots follow `version\architecture\MemorySample-architecture.exe`, with `-crc-error` appended to the modified file's name. These checks verify the serialized disk tables and helper logic; they do not replace live debugger tests.

</details>

## Research

[**VMProtect 3.3.x–3.10.x Memory Protection Analysis**](https://ivankozlovsky.com/blog/vmprotect-33x-310x-memory-protection-analysis) — the CRC checks, protected ranges, version differences and table generation behind this project.

## Educational use

This project is intended for education and authorized research only. Use it only with your own software or with the owner's explicit permission. It is not intended for cracking or redistributing third-party software, bypassing licenses, DRM or anti-cheat systems, or gaining unauthorized access.

---

**Ivan Kozlovsky**<br>
[Website](https://ivankozlovsky.com) · [Email](mailto:contact@ivankozlovsky.com) · [PGP](https://ivankozlovsky.com/pgp.asc)

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=ivanpotatoes/KozCRC&type=Date)](https://www.star-history.com/#ivanpotatoes/KozCRC&Date)
