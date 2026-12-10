---
title: "Win32 loader with an XOR-encrypted, self-hollowed downloader"
description: A 32-bit Windows GUI executable of 86016 bytes, Microsoft linker 9.0, header timestamp 2016-08-11 14:13:45 UTC (a value that can be altered). Version information names SynSoft, Corporation. and the original file name WDlÌDgYmZNwgKt.exe. The embedded second stage is a 20480-byte PE32 file dated 2016-08-10 17:22:42 UTC. No relation to earlier builds or families was established.
authors: [Y2GX64]
category: Malware Analysis
date: 2026-12-04
---

*Analysis dated 2026-12-04, from static analysis of both binaries and three instrumented runs.*

## Summary

`WinHost32.exe` is a 32-bit loader that carries one XOR-encrypted PE file in its resources. It decrypts the file and runs it by replacing the image of a suspended copy of itself. The second stage installs an autostart value, reports host details to a web server and carries out commands from the reply.

**The second stage is a downloader: on command it fetched an executable and ran it, and a delete command removed its file but left the autostart value in place.** The runs used a simulated server with harmless stand-in files, so the files an operator would deliver are not known. Loading a downloaded DLL in memory was not observed to completion.

| | |
|---|---|
| Sample | `WinHost32.exe`, 86016 bytes, PE32 i386 GUI |
| SHA-256 | `3cb694866d37274dcc0e46aaa20a45d55f4c8de6798e1226898776ea202162bf` |
| Detection-style name | None. No Microsoft detection or family name was checked, so a descriptive title is used |
| Header timestamp | 2016-08-11 14:13:45 UTC (can be altered) |
| Environment | Windows 10 build 19045 virtual machine, isolated network, Intel Pin tracer, simulated web server inside the guest |
| Evidence | Both analyses: static analysis (Ghidra, disassembly, capa) and three runs, one of the loader and two of the decrypted second stage on its own |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **Process hollowing.** A program is started suspended, its code is replaced in memory, and it is then resumed.
- **Resource payload.** Data stored in the resource section of a PE file, here an encrypted second program.
- **Run key.** A registry key whose values name programs started at logon.
- **Gate URL.** A web address to which the program posts host details and from which it reads commands.
- **Reflective loading.** Mapping and starting a PE image from memory without the Windows loader.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">Execution chain at a glance</div><div class="fig-sub">Solid marker: observed at runtime. Dashed marker: not fully observed</div></div><div class="fig-draw" role="img" aria-label="Delay, decrypt the payload, hollow a copy of itself, install and delete the original, report to the C2 server, run commands, and an in-memory DLL load that was not fully observed."><svg viewBox="0 0 560 436" width="560" height="436" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg" style="font-family:var(--sans);max-width:100%;height:auto"><path d="M11 26 L11 374" fill="none" stroke-width="1" style="stroke:var(--line)"/><circle cx="11" cy="26" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="26" r="3" style="fill:var(--accent)"/><text x="34" y="24" font-size="15" style="fill:var(--ink)">Delay in the loader</text><text x="34" y="42" font-size="13" style="fill:var(--ink-3)">150000 DefineDosDeviceA calls, then a timing loop</text><circle cx="11" cy="84" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="84" r="3" style="fill:var(--accent)"/><text x="34" y="82" font-size="15" style="fill:var(--ink)">Decrypt the payload</text><text x="34" y="100" font-size="13" style="fill:var(--ink-3)">RCDATA 33307, XOR key HEWRTWEWET</text><circle cx="11" cy="142" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="142" r="3" style="fill:var(--accent)"/><text x="34" y="140" font-size="15" style="fill:var(--ink)">Hollow a copy of itself</text><text x="34" y="158" font-size="13" style="fill:var(--ink-3)">Suspended child, image replaced, thread resumed</text><circle cx="11" cy="200" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="200" r="3" style="fill:var(--accent)"/><text x="34" y="198" font-size="15" style="fill:var(--ink)">Install and delete the original</text><text x="34" y="216" font-size="13" style="fill:var(--ink-3)">System32\WinHost32.exe, Run value, cmd.exe /c del</text><circle cx="11" cy="258" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="258" r="3" style="fill:var(--accent)"/><text x="34" y="256" font-size="15" style="fill:var(--ink)">Report to the C2 server</text><text x="34" y="274" font-size="13" style="fill:var(--ink-3)">google.com check, api.ipify.org, POST /ls/gate.php</text><circle cx="11" cy="316" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="316" r="3" style="fill:var(--accent)"/><text x="34" y="314" font-size="15" style="fill:var(--ink)">Run commands</text><text x="34" y="332" font-size="13" style="fill:var(--ink-3)">r: run an EXE. d: delete itself</text><circle cx="11" cy="374" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2" stroke-dasharray="3 3"/><text x="34" y="372" font-size="15" style="fill:var(--ink)">Load a DLL in memory (l)</text><text x="34" y="390" font-size="13" style="fill:var(--ink-3)">Download and allocation seen; loading not seen</text></svg></div></figure>

## Indicators of compromise

### Files

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\Users\<user>\AppData\Local\Temp\BN<random>.tmp` | Downloaded | Depends on the server | File fetched by command `r` and started. The observed content was a lab stand-in and is not an indicator |
| `C:\Windows\System32\WinHost32.exe` (written to `C:\Windows\SysWOW64\WinHost32.exe` on 64-bit Windows) | Dropped | SHA-256 `3cb694866d37274dcc0e46aaa20a45d55f4c8de6798e1226898776ea202162bf` | Copy of the host executable. In the loader run it was the loader |
| `%USERPROFILE%\WinHost32.exe` | Dropped | Same as the host file | Fallback location, read from the code; not observed |
| The file first executed | Modified | SHA-256 `3cb694866d37274dcc0e46aaa20a45d55f4c8de6798e1226898776ea202162bf` | Deleted after installation |
| `C:\Windows\SysWOW64\cmd.exe` | Pre-existing | Ships with Windows | Used to delete files |

Loader MD5 `4638f93edb90307229c50529549cc6d9`, SHA-1 `958412189b7ea926390281d2bf813285e22599aa`. Second stage MD5 `e84a1e415d68158ce708bad64c8c6d57`, SHA-1 `be802b97764b9dd46002f5b5bb6929ef385cd5fb`. The second stage (SHA-256 `e4e19dba74029856f2d2239c36361a8d4d0819e41fafaeac0e0da03586736cc6`) exists only in memory when run by the loader. No exfiltration bundle observed; the data sent is the form body described below.

### Registry

| Key | Value | Purpose |
|---|---|---|
| `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` | `WinHost32` = `C:\Windows\System32\WinHost32.exe` | Autostart. Observed |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | `WinHost32` = `%USERPROFILE%\WinHost32.exe` | Fallback, read from the code |

The value names `System32`, while the file lands in `SysWOW64` on 64-bit Windows. Whether the copy starts at logon was not tested.

### Mutexes

None observed. No mutex call by the sample appeared in the runs, and no reachable function reviewed creates one.

### Command lines

```text
C:\Windows\system32\cmd.exe  /c del <path of the first file> >> NUL
C:\Windows\system32\cmd.exe  /c del C:\Windows\SysWOW64\WinHost32.exe >> NUL
C:\Windows\System32\WinHost32.exe
C:\Users\<user>\AppData\Local\Temp\BN<random>.tmp
```

The first column of the two `cmd.exe` lines is the application path and the rest is the command line passed with it. `<path of the first file>` was a lab path.

### Network

| Indicator | Role |
|---|---|
| `http://callereb.com/ls/gate.php` | C2 gate, first in the list. Code and runtime: the sample's own code posted host data to it and acted on the simulated reply |
| `http://supketwron.ru/ls/gate.php` | C2 gate, from the code only (same list and send path); not contacted |
| `http://witjono.ru/ls/gate.php` | C2 gate, from the code only (same list and send path); not contacted |
| `Mozilla/5.0 (Windows NT 6.1; rv:24.0) Gecko/20100101 Firefox/24.0` | User-Agent. Observed |
| `Content-Type: application/x-www-form-urlencoded` | Sent on GET and POST requests. Observed |
| `GUID=%I64u&BUILD=%s&INFO=%s&IP=%s&TYPE=1&WIN=%d.%d(%s)` | POST body format. Observed |
| `http://google.com` | Legitimate site used as a connectivity check; not an indicator by itself |
| `http://api.ipify.org` | Legitimate service used to learn the external address; not an indicator by itself |

#### C2 server verification

A name lookup or a simulated server's log does not show that a host is a C2 server: the simulated internet answered the names it had been given. Each role below rests on the code of the second stage and on calls made by the sample's own code.

| Host | Evidence in the code | Evidence at runtime | Verdict |
|---|---|---|---|
| `callereb.com` | Plain-text URL list at `0x40505c` with one reference (`0x40110c`, in `0x401100`). The beacon `0x401c80` takes a URL (`0x401dd9`), POSTs host data (`0x401e01`), tests the reply (`0x401e11`); the reply reaches the command dispatcher | `InternetConnectA` from `WinHost32.exe+0x12fb`, POST with host data, and actions following the `r` and `d` replies (second-stage run 2, events 11003, 11030, 11746, 12736) | **Confirmed C2** |
| `supketwron.ru` | Same list and send path, used when an earlier URL fails | Not contacted | C2, from the code only |
| `witjono.ru` | Same list and send path, used when an earlier URL fails | Not contacted | C2, from the code only |
| `google.com` | `0x401a90`: the reply is only tested for a body starting `<!do` | Called from `WinHost32.exe+0x1676` | Not C2: connectivity check |
| `api.ipify.org` | `0x401a00`: the reply is only copied into the beacon | Called from `WinHost32.exe+0x12fb` | Not C2: external address lookup |

No other host was passed to a connect call by the sample's code in the second-stage runs, and none of these strings is present in the loader on disk. In the loader run the child process was not traced, so its contact rests on the server log; the link to the code is that the injected program is the decrypted second stage. Whether the three C2 servers are live, and who operates them, is not established.

The server answers, the external address returned to the sample and all downloaded content were produced by the lab and are not indicators.

### Cross-run consistency

Installation, the connectivity check, the address lookup and the form of the POST body were the same in all three runs. The `GUID` value was identical across runs of the same virtual machine, which agrees with its derivation from adapter addresses and the volume serial number. The temporary file name is generated at run time. Commands differed by design between the runs.

### Other indicators

- Device name `Gf34gvdfgsdf` passed to `DefineDosDeviceA`.
- Key string `HEWRTWEWETHGSER`; resource `RT_RCDATA` 33307.

## Execution flow

### 1. Delivery

Not established. The file was supplied for analysis without delivery evidence. Network activity: Not established.

### 2. Delay loops in the loader

WinMain `0x402440` calls `DefineDosDeviceA` with the name `Gf34gvdfgsdf` 150000 times (observed; 149992 calls returned 0 with error `0x57`; loader run, event 5224 onward). Function `0x4010b0` then times `0x0fffffff` calls to `IsBadCodePtr`; both results lead to the same path (read from the code). No network activity was observed in this window.

### 3. Resource decryption

Function `0x401000` copies `RT_RCDATA` 33307 into read-write-execute memory (observed: `FindResourceA`, `VirtualAlloc` of 0x5000 bytes; events 305249 and 305269), and WinMain XORs it with `HEWRTWEWET` (read from the code, confirmed by comparing the later write with an offline decryption). No network activity was observed.

### 4. Process hollowing

Function `0x402130` starts a suspended copy of the loader, unmaps `0x400000`, allocates 0x9000 bytes there, writes the headers and six sections, sets the thread context and resumes (observed; loader run, events 305314 to 305444). The first 64 bytes of every write match the decrypted file, and the whole `.text` write matches it. No network activity was observed before the resume.

### 5. Second-stage start and installation gate

The second stage calls `Sleep(0)` 1000000 times at `0x4024c0` (read from the code), then compares its host file name with `WinHost32.exe` at `0x403500`. Under any other name it installs; the installed copy did not install again (observed). No network activity in this window was observed.

### 6. Installation and self-deletion

Function `0x403570` terminates a process named `WinHost32.exe` if one exists (read from the code; none existed), copies the host file to `System32` (`0x402b10`), writes the Run value (`0x403480`) and starts the copy (`0x402960`). Function `0x403360` then deletes the first file through `cmd.exe` and exits. Copy, registry value, process start and deletion were observed (second-stage run 2, first process, events 4639 to 4803). No network activity occurred in the first process.

### 7. Connectivity check, host data and beacon

The installed copy requests `http://google.com` (`0x401a90`) and requires a body starting `<!do`; it gathers an identifier (`0x4018f0`), computer name and account (`0x4028c0`) and the external address (`0x401a00`), then POSTs them (`0x401c80`). Observed, with network activity. A second beacon followed 120 s later (second-stage run 2, installed copy, events 7951 to 11030 and 12066 to 12572). The `WIN` field read `6.2` on a Windows 10 guest.

### 8. Command `r`: download and run

On a reply of the form `{r:URL}`, `0x401e60` downloads the URL to a `BN*.tmp` file in the temporary directory and starts it. Observed, with network activity (same process, events 11746 to 11956); the downloaded file was a stand-in.

### 9. Command `l`: download and load in memory

On `{l:URL}`, `0x401f50` downloads a PE and `0x403870` maps it and calls its entry point. Observed (second-stage run 1, events 11878 to 12065): the download, then an allocation of 0x4000 bytes at `0x10000000`, the stand-in DLL's size and preferred base. The log of that process ends during the allocation, the DLL's entry point did not run and the process was no longer present. The cause is not established. The mapping, import resolution and entry call are read from the code.

### 10. Command `d`: remove the file

On `{d:}`, `0x403470` calls the self-deletion function `0x403360`. Observed: `cmd.exe /c del` of the installed copy, and process exit (second-stage run 2, events 12736 to 12763). The Run value remained. No further network activity was observed.

### 11. Commands and code not exercised

`n` has no action. `u` passes the filter and has no handler. Function `0x401ff0` (`b`, hollowing of `svchost.exe`) cannot be reached because the filter rejects `b`. All read from the code; network activity: Not established.

### Sandbox tags and heuristics reviewed

No sandbox report was used. Static rule hits and strings that can mislead:

- A capa rule reports disk information discovery in the loader: it is a `GetDriveTypeA(NULL)` call with no use of the result.
- A capa rule reports IPv4 address collection: the code copies adapter physical (MAC) addresses.
- A Base64 alphabet string exists in the second stage with no reference found.
- Loader imports such as `IsDebuggerPresent`, `RegSetValueExW` or `ControlService` do not by themselves show behaviour; many imports are never reached.
- The PureBasic verdict from a signature scanner was not confirmed; the start-up code is the Microsoft C runtime.

## Reverse engineering notes

### Image layout and decryption

The loader's second stage is `RT_RCDATA` 33307 (RVA `0x11598`, 20480 bytes, SHA-256 `9674e52d120f1c8a7b0dbe799b5044ec7cdfedf398bfeac9b75a3365e41788a6`). Each byte `i` is XORed with `key[i % 10]`, the first ten bytes of `HEWRTWEWETHGSER`, that is `HEWRTWEWET`. The result is a PE of SHA-256 `e4e19dba74029856f2d2239c36361a8d4d0819e41fafaeac0e0da03586736cc6`. An offline re-implementation reproduces it, and its `.text` section equals the memory written into the child at run time. The payload's strings are plain text; no further encoding is applied to them or to C2 replies.

More than half of the loader's imports (88 of 163) are referenced only by calls between `0x402448` and `0x402636` that `jmp 0x402637` skips. Version information names `SynSoft, Corporation.` and original file name `WDlÌDgYmZNwgKt.exe`.

YARA-relevant features: the strings `Gf34gvdfgsdf`, `HEWRTWEWETHGSER` and `NtUnmapViewOfSection` in the loader on disk; in the decrypted payload, the POST format string, `/ls/gate.php`, `WinHost32` and `/c del `.

### Loader: start-up, delays, decryption and hollowing

**L01 `0x404467`** `___tmainCRTStartup` / CRT startup (310 bytes)

- Actions: Microsoft C runtime start-up. Initialises the runtime, then calls WinMain (L02) at `0x404575`. Static initialisers run from here were not reviewed.
- Callers: `0x4045e5`. Callees: L02 `0x402440`. Gate: entry point.
- Runtime: Read from the code only.

**L02 `0x402440`** `FUN_00402440` / WinMain (237 bytes)

- Actions: (1) Loops `i` = 0..149999: `GetACP`; `DefineDosDeviceA(i, "Gf34gvdfgsdf", NULL)`; `DebugSetProcessKillOnExit(0)` if the call returns non-zero. (2) Calls L03 and branches at `0x40266b`. (3) Both branches call L04, then XOR byte `i` of the buffer with `key[i % 10]`, key string `HEWRTWEWETHGSER` (`0x40b348` in one branch, `0x40b358` in the other). (4) Calls L05. (5) `ExitProcess(0)`.
- Callers: L01 `0x404467`. Callees: L03 `0x4010b0`, L04 `0x401000`, L05 `0x402130`. Gate: none.
- Runtime: 150000 calls observed; 149992 returned 0 with error 0x57.

**L03 `0x4010b0`** `FUN_004010b0` / timing_check (504 bytes)

- Actions: Builds `QueryPerformanceFrequency`, `QueryPerformanceCounter` and `IsBadCodePtr` byte by byte on the stack; `LoadLibraryW(L"kernel32")`; `GetProcAddress` for each. Reads the frequency and counter, calls `IsBadCodePtr(0)` `0x0fffffff` times, reads the counter again, counts elapsed whole seconds (calling `GetLastError` inside the subtraction loop) and returns true if the count exceeds 1. Both outcomes lead to the same decryption, so the effect is delay.
- Callers: L02 `0x402440`. Callees: none listed. Gate: none; result has no effect.
- Runtime: Read from the code only.

**L04 `0x401000`** `FUN_00401000` / load_resource (174 bytes)

- Actions: `GetModuleHandleA(NULL)`; `FindResourceA(module, 0x821b, RT_RCDATA)`; `LoadResource`; `LockResource`; resolves `SizeofResource` by name and calls it; `VirtualAlloc(NULL, size, 0x3000, PAGE_EXECUTE_READWRITE)`; resolves `RtlMoveMemory` and copies the resource. Pointers and size are kept in globals `0x40ec80`-`0x40ec94`.
- Callers: L02 `0x402440`. Callees: none listed. Gate: none.
- Runtime: `FindResourceA` and the RWX `VirtualAlloc` of 0x5000 bytes observed.

**L05 `0x402130`** `FUN_00402130` / hollow_self (426 bytes)

- Actions: Resolves `NtUnmapViewOfSection` from `ntdll.dll`; `GetModuleFileNameA(NULL)`; `CreateProcessA(NULL, own path, ..., flags 4 (suspended))`; checks `MZ` and `PE`; `NtUnmapViewOfSection(child, image base)`; `VirtualAllocEx(child, image base, SizeOfImage, 0x3000, 0x40)`; `WriteProcessMemory` once for the headers and once per section; resolves and calls `GetThreadContext` (`CONTEXT_FULL`); sets `Eax` = base + entry; `SetThreadContext`; `ResumeThread`. Calls to `FindResourceExW`, `FlushViewOfFile`, `VirtualUnlock` and `GetDriveTypeA` with null arguments have no use of their result. The child's PEB image base is not rewritten and no relocations are applied.
- Callers: L02 `0x402440`. Callees: none listed. Gate: `MZ` and `PE` signatures.
- Runtime: Observed: suspended `CreateProcessA`, unmap, `VirtualAllocEx` of 0x9000 bytes at `0x400000`, 7 writes, context change, resume.

### Loader: unreached arithmetic functions

**L06 `0x403e90`** `FUN_00403e90` / junk_1 (1442 bytes)

- Actions: Arithmetic on globals only. No instruction or data pointer references the function, so it is not reached.
- Callers: none. Callees: L07 `0x403740`. Gate: unreferenced.
- Runtime: Read from the code only.

**L07 `0x403740`** `FUN_00403740` / junk_2 (1841 bytes)

- Actions: Arithmetic on globals only. Reached only from the unreferenced L06.
- Callers: L06 `0x403e90`. Callees: L08 `0x403070`. Gate: dead (only junk_1).
- Runtime: Read from the code only.

**L08 `0x403070`** `FUN_00403070` / junk_3 (1723 bytes)

- Actions: Arithmetic on globals only. Reached only through L07.
- Callers: L07 `0x403740`. Callees: L09 `0x402720`. Gate: dead.
- Runtime: Read from the code only.

**L09 `0x402720`** `FUN_00402720` / junk_4 (2357 bytes)

- Actions: Arithmetic on globals only. Reached only through L08.
- Callers: L08 `0x403070`. Callees: L10 `0x4022e0`. Gate: dead.
- Runtime: Read from the code only.

**L10 `0x4022e0`** `FUN_004022e0` / junk_5 (344 bytes)

- Actions: Arithmetic. Reached only through L09.
- Callers: L09 `0x402720`. Callees: L11 `0x4012b0`. Gate: dead.
- Runtime: Read from the code only.

**L11 `0x4012b0`** `FUN_004012b0` / junk_6 (3691 bytes)

- Actions: Arithmetic without calls. Reached only through L10.
- Callers: L10 `0x4022e0`. Callees: none listed. Gate: dead.
- Runtime: Read from the code only.

### Payload: start and installation

**S01 `0x4024c0`** `entry` / entry (84 bytes)

- Actions: Calls `Sleep(0)` 1000000 times. If S02 returns 1, calls S03 with argument 1; if that returns 1, calls S10. Then enters S11. `ExitProcess(0)` follows and is not reached while S11 loops.
- Callers: none. Callees: S02 `0x403500`, S03 `0x403570`, S10 `0x403360`, S11 `0x402390`. Gate: none.
- Runtime: Read from the code only.

**S02 `0x403500`** `FUN_00403500` / name_gate (103 bytes)

- Actions: `GetModuleFileNameA(NULL)`; `PathFindFileNameA`; `lstrcmpiA` with `WinHost32.exe`. Returns 1 when the names differ.
- Callers: S01 `0x4024c0`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S03 `0x403570`** `FUN_00403570` / install (379 bytes)

- Actions: Calls S04 with `WinHost32`. Builds `%SystemRoot%` + `\System32\` + `WinHost32` + `.exe`; S06 copies the host file there; S09 writes the value under `HKEY_LOCAL_MACHINE`. If either step fails, builds `%USERPROFILE%\WinHost32.exe`, copies again and writes under `HKEY_CURRENT_USER`. On success, with argument 1, S57 starts the copy.
- Callers: S01 `0x4024c0`. Callees: S04 `0x402c60`, S06 `0x402b10`, S09 `0x403480`, S57 `0x402960`. Gate: name_gate = 1.
- Runtime: Observed through S06, S09 and S57.

**S04 `0x402c60`** `FUN_00402c60` / kill_by_name (104 bytes)

- Actions: Appends `.exe` to the name, obtains a PID from S48 and passes it to S05.
- Callers: S03 `0x403570`. Callees: S05 `0x402c10`, S48 `0x402730`. Gate: install.
- Runtime: Read from the code only.

**S05 `0x402c10`** `FUN_00402c10` / kill_pid (71 bytes)

- Actions: If the PID is not -1: `OpenProcess(PROCESS_TERMINATE)`, `TerminateProcess(h, 0)`, `CloseHandle`.
- Callers: S04 `0x402c60`. Callees: none listed. Gate: install.
- Runtime: Read from the code only.

**S06 `0x402b10`** `FUN_00402b10` / copy_self (243 bytes)

- Actions: `GetModuleFileNameA(NULL)`; S07 reads that file; S08 writes it to the target, retrying up to 20 times at 200 ms intervals while `GetLastError` is `0x20` (sharing violation); frees the buffer.
- Callers: S03 `0x403570`. Callees: S07 `0x4029e0`, S08 `0x402aa0`, S54 `0x401040`. Gate: install.
- Runtime: Own file read and `System32\WinHost32.exe` written.

**S07 `0x4029e0`** `FUN_004029e0` / read_file (182 bytes)

- Actions: `CreateFileA(GENERIC_READ, share 7, OPEN_EXISTING)`; `GetFileSize`; S53 allocation; `ReadFile`; `CloseHandle`. Returns buffer and byte count.
- Callers: S06 `0x402b10`. Callees: S53 `0x401000`, S54 `0x401040`. Gate: none.
- Runtime: Read from the code only.

**S08 `0x402aa0`** `FUN_00402aa0` / write_file (100 bytes)

- Actions: Rejects a null buffer or zero length. `CreateFileA(GENERIC_WRITE, CREATE_ALWAYS)`, `WriteFile`, `CloseHandle`. Returns 1 on a successful open.
- Callers: S24 `0x401e60`, S06 `0x402b10`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S09 `0x403480`** `FUN_00403480` / set_run_value (124 bytes)

- Actions: `RegOpenKeyExA(root, "Software\Microsoft\Windows\CurrentVersion\Run", 0, 3)`; `RegSetValueExA(name, REG_SZ, path)`; `RegCloseKey`.
- Callers: S03 `0x403570`. Callees: none listed. Gate: install.
- Runtime: `RegSetValueExA` of value `WinHost32` observed.

**S10 `0x403360`** `FUN_00403360` / self_delete (255 bytes)

- Actions: `GetModuleFileNameA(NULL)`; builds `/c del <path> >> NUL`; `GetWindowsDirectoryA` + `\system32\cmd.exe`; `CreateProcessA` with `CREATE_NO_WINDOW` (`0x8000000`); `ExitProcess(0)` whether or not the call succeeds.
- Callers: S01 `0x4024c0`, S32 `0x403470`. Callees: S55 `0x401070`. Gate: install = 1, or command `d`.
- Runtime: `cmd.exe /c del` and exit observed.

### Payload: C2 loop and HTTP

**S11 `0x402390`** `FUN_00402390` / c2_loop (298 bytes)

- Actions: Endless loop. While S12 returns 0, `Sleep(60000)`. Calls S13 with a 1024-byte reply buffer. On success, repeats S21, S22 and S23 over the reply; a command whose handler reports 0 is stored by S38. Then `Sleep(30000)`, S41, `Sleep(30000)`, S41, `Sleep(60000)`.
- Callers: S01 `0x4024c0`. Callees: S12 `0x401a90`, S13 `0x401c80`, S21 `0x402250`, S22 `0x401bf0`, S23 `0x402090`, S38 `0x402190`, S41 `0x402310`. Gate: none.
- Runtime: A second beacon followed 120 s after the first.

**S12 `0x401a90`** `FUN_00401a90` / check_online (191 bytes)

- Actions: S20 downloads `http://google.com` into a 0x100-byte buffer. Returns true when the body starts with `<!do` (case-sensitive; checked in disassembly).
- Callers: S11 `0x402390`. Callees: S20 `0x401550`. Gate: none.
- Runtime: GET of `google.com` observed before each beacon.

**S13 `0x401c80`** `FUN_00401c80` / beacon (472 bytes)

- Actions: `GetVersion`; S43 (ID); S46 (host string); S51 (external IP); S52 (architecture). `wsprintfA` with `GUID=%I64u&BUILD=%s&INFO=%s&IP=%s&TYPE=1&WIN=%d.%d(%s)`; `BUILD` is an empty string at `0x40504c`. S14 supplies a URL, S18 POSTs; on failure `Sleep(10000)` and the next URL; a reply accepted by S15 ends the loop.
- Callers: S11 `0x402390`. Callees: S14 `0x401100`, S15 `0x401b50`, S18 `0x4014f0`, S43 `0x4019d0`, S46 `0x4028c0`, S51 `0x401a00`, S52 `0x403920`, S53 `0x401000`. Gate: check_online = 1.
- Runtime: `wsprintfA` format and POST body observed.

**S14 `0x401100`** `FUN_00401100` / next_url (167 bytes)

- Actions: Copies characters from the URL list at `0x40505c` up to `|` or the end, keeping the position in a global. Returns false and rewinds after the last entry.
- Callers: S13 `0x401c80`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S15 `0x401b50`** `FUN_00401b50` / response_ok (153 bytes)

- Actions: Returns 1 when the reply begins `{x:` with `x` one of `r`, `u`, `d`, `l`, `n`.
- Callers: S13 `0x401c80`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S16 `0x4011b0`** `FUN_004011b0` / open_internet (43 bytes)

- Actions: `InternetOpenA` with the User-Agent `Mozilla/5.0 (Windows NT 6.1; rv:24.0) Gecko/20100101 Firefox/24.0`, once; the handle is cached.
- Callers: S17 `0x4011e0`, S20 `0x401550`. Callees: none listed. Gate: none.
- Runtime: User-Agent observed.

**S17 `0x4011e0`** `FUN_004011e0` / http_request (771 bytes)

- Actions: `InternetCrackUrlA`; accepts HTTP and HTTPS; `InternetConnectA` with the URL's port; `HttpOpenRequestA` `POST` or `GET` (flags `0x84088100`, or `0x8488b100` for HTTPS); for HTTPS ORs `0x1100` into the security flags (unknown authority and host-name mismatch ignored); `HttpSendRequestA` with `Content-Type: application/x-www-form-urlencoded` and the body; `HttpQueryInfoA` status; on status 200 one `InternetReadFile` of at most buffer size - 1 bytes. The reply is not decoded.
- Callers: S18 `0x4014f0`, S19 `0x401520`. Callees: S16 `0x4011b0`, S55 `0x401070`. Gate: none.
- Runtime: GET and POST requests observed.

**S18 `0x4014f0`** `FUN_004014f0` / http_post (35 bytes)

- Actions: Calls S17 with method POST.
- Callers: S13 `0x401c80`. Callees: S17 `0x4011e0`. Gate: none.
- Runtime: Read from the code only.

**S19 `0x401520`** `FUN_00401520` / http_get (35 bytes)

- Actions: Calls S17 with method GET.
- Callers: S51 `0x401a00`. Callees: S17 `0x4011e0`. Gate: none.
- Runtime: Read from the code only.

**S20 `0x401550`** `FUN_00401550` / http_download (766 bytes)

- Actions: As S17 for a GET with no body, but the port is fixed at 80 or 443; on status 200 calls `InternetReadFile` repeatedly until it returns 0 bytes, accumulating the length.
- Callers: S12 `0x401a90`, S24 `0x401e60`, S25 `0x401f50`, S33 `0x401ff0`. Callees: S16 `0x4011b0`, S55 `0x401070`. Gate: none.
- Runtime: Read from the code only.

**S51 `0x401a00`** `FUN_00401a00` / get_external_ip (141 bytes)

- Actions: Returns the cached address, or GETs `http://api.ipify.org` with S19; `0.0.0.0` on failure.
- Callers: S13 `0x401c80`. Callees: S19 `0x401520`. Gate: none.
- Runtime: Request observed; returned address present in the POST body.

### Payload: command parsing and execution

**S21 `0x402250`** `FUN_00402250` / next_command (182 bytes)

- Actions: Finds the next `{`, copies up to `}` into the output and returns the position; returns null when none is left.
- Callers: S11 `0x402390`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S22 `0x401bf0`** `FUN_00401bf0` / command_filter (134 bytes)

- Actions: Returns 1 when the block is `x:` with `x` one of `r`, `u`, `d`, `l`, `n`.
- Callers: S11 `0x402390`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S23 `0x402090`** `FUN_00402090` / dispatch (205 bytes)

- Actions: Requires `:` as the second character, then switches (table `0x402160`): `r` S24, `l` S25, `d` S32, `b` S33, `n` sets success with no action. `u` has no case.
- Callers: S41 `0x402310`, S11 `0x402390`. Callees: S24 `0x401e60`, S25 `0x401f50`, S32 `0x403470`, S33 `0x401ff0`. Gate: command_filter or queue.
- Runtime: `r`, `d`, `l` handlers observed to act.

**S24 `0x401e60`** `FUN_00401e60` / cmd_run_file (237 bytes)

- Actions: Allocates 5 MiB; `GetTempPathA`; `GetTempFileNameA(prefix "BN")`; S20 downloads the URL; if S42 finds `MZ`, S08 writes the file and S57 starts it. The buffer is not freed.
- Callers: S23 `0x402090`. Callees: S08 `0x402aa0`, S20 `0x401550`, S42 `0x402f60`, S53 `0x401000`, S57 `0x402960`. Gate: reply `{r:URL}`.
- Runtime: Download, temporary file and process start observed.

**S25 `0x401f50`** `FUN_00401f50` / cmd_load_pe (145 bytes)

- Actions: Allocates 5 MiB; S20 downloads; if `MZ`, S26 with thread flag 0; frees the buffer.
- Callers: S23 `0x402090`. Callees: S20 `0x401550`, S26 `0x403870`, S42 `0x402f60`, S53 `0x401000`, S54 `0x401040`. Gate: reply `{l:URL}`.
- Runtime: Download observed; the run's log ends during S27's allocation.

**S26 `0x403870`** `FUN_00403870` / reflective_load (161 bytes)

- Actions: Checks `MZ`; S27 maps; S30 resolves imports; with flag 1 starts S31 in a thread, otherwise calls the entry point with `(base, 1, 0)` on the current thread.
- Callers: S25 `0x401f50`. Callees: S27 `0x4030f0`, S30 `0x4036f0`, S31 `0x403830`, S42 `0x402f60`. Gate: cmd_load_pe.
- Runtime: Read from the code only.

**S27 `0x4030f0`** `FUN_004030f0` / map_local (236 bytes)

- Actions: `VirtualAlloc(preferred base, SizeOfImage, 0x3000, 0x40)`, then at any address if that fails; S28 maps; returns base and entry point; frees on failure.
- Callers: S26 `0x403870`. Callees: S28 `0x402ea0`. Gate: none.
- Runtime: `VirtualAlloc(0x10000000, 0x4000)` called; no return recorded.

**S28 `0x402ea0`** `FUN_00402ea0` / map_image (184 bytes)

- Actions: Copies the headers and each section; if the base differs from the preferred base, calls S29.
- Callers: S36 `0x402fa0`, S27 `0x4030f0`. Callees: S29 `0x402d90`, S56 `0x4010b0`. Gate: none.
- Runtime: Read from the code only.

**S29 `0x402d90`** `FUN_00402d90` / relocate (266 bytes)

- Actions: Walks the base relocation directory and adjusts type 3 (HIGHLOW) entries; updates the header image base. Returns 0 without a relocation directory.
- Callers: S28 `0x402ea0`. Callees: none listed. Gate: base differs.
- Runtime: Read from the code only.

**S30 `0x4036f0`** `FUN_004036f0` / resolve_imports (309 bytes)

- Actions: For each import descriptor: `GetModuleHandleA`, else `LoadLibraryA`; `GetProcAddress` by name or ordinal; writes the import address table.
- Callers: S26 `0x403870`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S31 `0x403830`** `FUN_00403830` / thread_start (55 bytes)

- Actions: Calls the mapped image's entry point with `(base, 1, 0)`.
- Callers: S26 `0x403870`. Callees: none listed. Gate: never selected.
- Runtime: Read from the code only.

**S32 `0x403470`** `FUN_00403470` / cmd_delete (15 bytes)

- Actions: Calls S10 and returns 1.
- Callers: S23 `0x402090`. Callees: S10 `0x403360`. Gate: reply `{d:}`.
- Runtime: Observed.

**S38 `0x402190`** `FUN_00402190` / queue_add (100 bytes)

- Actions: Stores a copy of the command in the first free of 32 slots (512 bytes each).
- Callers: S11 `0x402390`. Callees: S53 `0x401000`. Gate: handler result 0.
- Runtime: Read from the code only.

**S39 `0x402200`** `FUN_00402200` / queue_get (15 bytes)

- Actions: Returns the pointer in a slot.
- Callers: S41 `0x402310`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S40 `0x402210`** `FUN_00402210` / queue_free (60 bytes)

- Actions: Frees a slot and clears it.
- Callers: S41 `0x402310`. Callees: S54 `0x401040`. Gate: none.
- Runtime: Read from the code only.

**S41 `0x402310`** `FUN_00402310` / queue_retry (118 bytes)

- Actions: For all 32 slots, runs S23 again; frees the slot when the handler reports success.
- Callers: S11 `0x402390`. Callees: S23 `0x402090`, S39 `0x402200`, S40 `0x402210`. Gate: none.
- Runtime: Read from the code only.

**S42 `0x402f60`** `FUN_00402f60` / is_mz (63 bytes)

- Actions: Returns 1 when the buffer starts with `MZ`.
- Callers: S24 `0x401e60`, S25 `0x401f50`, S33 `0x401ff0`, S34 `0x403290`, S26 `0x403870`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

### Payload: svchost hollowing (not reachable)

**S33 `0x401ff0`** `FUN_00401ff0` / cmd_hollow_svchost (146 bytes)

- Actions: As S25, but passes the image to S34.
- Callers: S23 `0x402090`. Callees: S20 `0x401550`, S34 `0x403290`, S42 `0x402f60`, S53 `0x401000`, S54 `0x401040`. Gate: **unreachable**: filter rejects `b`.
- Runtime: Read from the code only.

**S34 `0x403290`** `FUN_00403290` / hollow_svchost (201 bytes)

- Actions: Checks `MZ`; S35 starts `svchost.exe` suspended; S36 writes the image; S37 sets the entry and resumes; `TerminateProcess` on the child on failure.
- Callers: S33 `0x401ff0`. Callees: S35 `0x402cd0`, S36 `0x402fa0`, S37 `0x4031e0`, S42 `0x402f60`. Gate: cmd_hollow_svchost.
- Runtime: Read from the code only.

**S35 `0x402cd0`** `FUN_00402cd0` / start_svchost (182 bytes)

- Actions: `%SystemRoot%` + `\System32\svchost.exe`; `CreateProcessA` with flags `0x424`; returns process and thread handles.
- Callers: S34 `0x403290`. Callees: S55 `0x401070`. Gate: none.
- Runtime: Read from the code only.

**S36 `0x402fa0`** `FUN_00402fa0` / write_remote_image (328 bytes)

- Actions: `VirtualAllocEx` at the preferred base (or any), maps the image locally with S28, `WriteProcessMemory` of the whole image; `VirtualFreeEx` on failure.
- Callers: S34 `0x403290`. Callees: S28 `0x402ea0`, S53 `0x401000`, S54 `0x401040`. Gate: none.
- Runtime: Read from the code only.

**S37 `0x4031e0`** `FUN_004031e0` / set_entry_resume (175 bytes)

- Actions: `GetThreadContext`; `WriteProcessMemory` of the image base to `Ebx + 8`; sets `Eax` to the entry; `SetThreadContext`; `ResumeThread`.
- Callers: S34 `0x403290`. Callees: S55 `0x401070`. Gate: none.
- Runtime: Read from the code only.

### Payload: host information

**S43 `0x4019d0`** `FUN_004019d0` / bot_id_cached (45 bytes)

- Actions: Returns the cached 64-bit ID, computing it with S44 on first use.
- Callers: S13 `0x401c80`. Callees: S44 `0x4018f0`. Gate: none.
- Runtime: Read from the code only.

**S44 `0x4018f0`** `FUN_004018f0` / bot_id (216 bytes)

- Actions: `GetAdaptersAddresses(AF_INET)` into 0x8000 bytes; XORs each adapter's physical address; XORs in the volume serial from S45 shifted left by 32 bits.
- Callers: S43 `0x4019d0`. Callees: S45 `0x401850`, S53 `0x401000`, S54 `0x401040`, S55 `0x401070`, S56 `0x4010b0`. Gate: none.
- Runtime: `GetAdaptersAddresses` observed.

**S45 `0x401850`** `FUN_00401850` / volume_serial (159 bytes)

- Actions: `GetWindowsDirectoryA`; truncates to the drive root; `GetVolumeInformationA` for the serial number.
- Callers: S44 `0x4018f0`. Callees: none listed. Gate: none.
- Runtime: `GetVolumeInformationA("C:\")` observed.

**S46 `0x4028c0`** `FUN_004028c0` / host_info (155 bytes)

- Actions: `GetComputerNameA`; appends ` @ `; appends the account from S47.
- Callers: S13 `0x401c80`. Callees: S47 `0x402800`. Gate: none.
- Runtime: `GetComputerNameA` observed; string present in the POST body.

**S47 `0x402800`** `FUN_00402800` / explorer_account (192 bytes)

- Actions: S48 finds `explorer.exe`; S50 reads its token's account; returns `<domain>\<user>`.
- Callers: S46 `0x4028c0`. Callees: S48 `0x402730`, S50 `0x402520`. Gate: none.
- Runtime: Read from the code only.

**S48 `0x402730`** `FUN_00402730` / pid_by_name (204 bytes)

- Actions: `EnumProcesses` (1024 entries); S49 and `lstrcmpiA` per PID; returns the first match.
- Callers: S47 `0x402800`, S04 `0x402c60`. Callees: S49 `0x402620`. Gate: none.
- Runtime: Read from the code only.

**S49 `0x402620`** `FUN_00402620` / image_name (272 bytes)

- Actions: `OpenProcess(0x400)`; `GetProcessImageFileNameA`; returns the part after the last backslash.
- Callers: S48 `0x402730`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S50 `0x402520`** `FUN_00402520` / token_account (255 bytes)

- Actions: `OpenProcess(0x400)`; `OpenProcessToken`; `GetTokenInformation(TokenUser)`; `LookupAccountSidA`.
- Callers: S47 `0x402800`. Callees: S53 `0x401000`, S54 `0x401040`. Gate: none.
- Runtime: `OpenProcessToken` and `LookupAccountSidA` observed.

**S52 `0x403920`** `FUN_00403920` / is_x64 (115 bytes)

- Actions: Resolves `GetNativeSystemInfo` (else `GetSystemInfo`); returns whether the native architecture is AMD64.
- Callers: S13 `0x401c80`. Callees: S55 `0x401070`. Gate: none.
- Runtime: `GetNativeSystemInfo` resolution observed.

### Payload: helpers

**S53 `0x401000`** `FUN_00401000` / heap_alloc (57 bytes)

- Actions: `GetProcessHeap` once; `HeapAlloc`.
- Callers: S44 `0x4018f0`, S13 `0x401c80`, S24 `0x401e60`, S25 `0x401f50`, S33 `0x401ff0`, S38 `0x402190`, S50 `0x402520`, S07 `0x4029e0`, S36 `0x402fa0`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S54 `0x401040`** `FUN_00401040` / heap_free (33 bytes)

- Actions: `HeapFree`.
- Callers: S44 `0x4018f0`, S25 `0x401f50`, S33 `0x401ff0`, S40 `0x402210`, S50 `0x402520`, S07 `0x4029e0`, S06 `0x402b10`, S36 `0x402fa0`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S55 `0x401070`** `FUN_00401070` / memset (59 bytes)

- Actions: Byte-wise memory fill.
- Callers: S17 `0x4011e0`, S20 `0x401550`, S44 `0x4018f0`, S57 `0x402960`, S35 `0x402cd0`, S37 `0x4031e0`, S10 `0x403360`, S52 `0x403920`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S56 `0x4010b0`** `FUN_004010b0` / memcpy (70 bytes)

- Actions: Byte-wise memory copy.
- Callers: S44 `0x4018f0`, S28 `0x402ea0`. Callees: none listed. Gate: none.
- Runtime: Read from the code only.

**S57 `0x402960`** `FUN_00402960` / run_process (118 bytes)

- Actions: `CreateProcessA(NULL, command line)`; closes both handles.
- Callers: S24 `0x401e60`, S03 `0x403570`. Callees: S55 `0x401070`. Gate: install and `r`.
- Runtime: Process starts observed.

### Functions and regions not analysed

Ghidra lists 181 functions in the loader; the 11 above are covered. L06-L11 were checked for calls and references and only partly read. The remaining functions were identified as C runtime by name and position and were not reviewed, including static initialisers that run before WinMain. Menus, dialogs, string tables and accelerators in the resources were not examined.

Ghidra lists 66 functions in the payload; the 57 above are all functions below the compiler's support code. Gates, dispatcher, filters and return values were checked in disassembly; the bodies of the HTTP, mapping and hollowing helpers rest mainly on the decompiler. Compiler support functions were not reviewed.


## Detection

- **File:** `WinHost32.exe` in `System32`/`SysWOW64` or in the user profile root that is not part of Windows; `BN*.tmp` files in the temporary directory that start with `MZ`.
- **Registry:** a Run value named `WinHost32`.
- **Process:** a process that starts a suspended copy of its own image and writes to it; `cmd.exe /c del ... >> NUL` started by `WinHost32.exe`; execution of a `.tmp` file.
- **Network:** HTTP POST to `/ls/gate.php` with the fields `GUID`, `BUILD`, `INFO`, `IP`, `TYPE`, `WIN`; requests to `api.ipify.org` with the User-Agent above.

```yara
rule WinHost32_loader_xor_hollow
{
    strings:
        $dev = "Gf34gvdfgsdf" ascii
        $key = "HEWRTWEWETHGSER" ascii
        $api = "NtUnmapViewOfSection" ascii
    condition:
        uint16(0) == 0x5A4D and $dev and $key and $api
}

rule WinHost32_payload_gate_downloader
{
    strings:
        $fmt = "GUID=%I64u&BUILD=%s&INFO=%s&IP=%s&TYPE=1&WIN=%d.%d(%s)" ascii
        $gate = "/ls/gate.php" ascii
        $name = "WinHost32" ascii
        $del = "/c del " ascii
    condition:
        $fmt and 2 of ($gate, $name, $del)
}
```

## MITRE ATT&CK

All entries are this analysis's own mapping; no sandbox matrix was used.

| Tactic | Technique | Evidence |
|---|---|---|
| Defense Evasion | T1055.012 Process Hollowing | `0x402130`, observed |
| Defense Evasion | T1027.009 Embedded Payloads | XOR-encrypted resource, `0x401000` |
| Defense Evasion | T1497.003 Time Based Evasion | Delay loops `0x402440`, `0x4024c0` |
| Persistence | T1547.001 Registry Run Keys | `0x403480`, observed |
| Defense Evasion | T1070.004 File Deletion | `0x403360`, observed |
| Discovery | T1016 System Network Configuration Discovery | Adapter addresses, external IP |
| Discovery | T1016.001 Internet Connection Discovery | `google.com` check |
| Discovery | T1082 System Information Discovery | Computer name, version, architecture, volume serial |
| Discovery | T1033 System Owner/User Discovery | Account of `explorer.exe` |
| Discovery | T1057 Process Discovery | `0x402730` |
| Command and Control | T1071.001 Web Protocols | HTTP beacon, observed |
| Command and Control | T1105 Ingress Tool Transfer | Command `r`, observed; `l`, download observed |
| Defense Evasion | T1620 Reflective Code Loading | `0x403870`, read from the code |

Deliberately not tagged: process injection into `svchost.exe` (the code cannot be reached); credential access, collection, encryption for impact and lateral movement (no code or behaviour found in the functions reviewed); T1041 Exfiltration Over C2 Channel (the data sent is host identification only).

## Confidence and limits

**Observed.** Delay calls, resource lookup and allocation, process hollowing, installation under a Run value, self-deletion, connectivity check, address lookup, POST beacon and its 120 s repeat, command `r`, command `d`, and the download and first allocation of command `l`.

**From the code only.** The timing loop, the start-up sleep, the `HKCU` fallback, the two further gate URLs, termination of an existing `WinHost32.exe`, mapping and entry call of command `l`, commands `n` and `u`, the unreachable `svchost.exe` path and HTTPS certificate handling.

**Inferred.** `supketwron.ru` and `witjono.ru` serve as C2 servers in the same way as `callereb.com`, since they share its list and send path. The loader copies itself rather than the second stage during installation because the second stage runs inside it; the loader run's installed file had the loader's hash.

**Not established.** Delivery; the operator and family; whether the three C2 servers are live or ever returned commands; what files a server delivers; why the process stopped during command `l` (the tracer, the sample and the stand-in DLL are all possible causes); whether the autostart value works at logon on 64-bit Windows; behaviour without administrator rights; HTTPS behaviour. The loader and the second stage were traced in separate runs, so no single log links the hollowing to the network traffic. The loader run's child was observed through the server log and guest state only. In the second-stage runs a copy with the debug data directory zeroed was used (3 bytes differ, SHA-256 `6818347e61bc7d93660209cf127defbe5e2a7a478b6c56c40723008d0b46ecd1`). No packet capture was made.

## Glossary

| Term | Meaning |
|---|---|
| Base64 | A way of writing binary data with printable characters. It is not encryption. |
| C2 | Command and control: a server that receives data from malware or tells it what to do. |
| DLL | A Windows library of code that programs load. |
| Import table | The list in a program file of the library functions it needs. |
| IOC | Indicator of compromise: a file, name or address that shows the activity on a system. |
| Mutex | A named lock. Malware often creates one so that only one copy runs. |
| PE | Portable Executable: the Windows format for programs and libraries. |
| PEB | Process Environment Block: a per-process structure listing, among other things, loaded modules and the debugger flag. |
| Process hollowing | Starting a legitimate program suspended and replacing its code before it runs. |
| Reflective loading | Loading a program from memory without the Windows loader or a file on disk. |
| RVA | Relative virtual address: an address counted from the start of the loaded program. |
| SHA-256 | A hash that identifies a file by its contents. |
| Stage | One program in a chain where each unpacks, downloads or starts the next. |
| User-Agent | The text a web client sends to say what it is. A program can set any value. |
| YARA | A rule language for finding files or memory that contain given bytes or text. |

## References

- MITRE ATT&CK, https://attack.mitre.org/
- capa, https://github.com/mandiant/capa
