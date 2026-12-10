---
title: "Ransom:Win32/Wannacry!exe_wannacry(wannacry)"
description: "`24d004a1…b1022c.exe` is a 3,723,264-byte 32-bit PE executable with a header timestamp of 2010-11-20 09:03:08 UTC (can be altered). It carries a 3,514,368-byte resource that is a second-stage executable, which in turn holds an encrypted ZIP and an RSA-protected DLL. Static analysis was combined with one local Procmon capture, two Triage sandbox runs and two packet captures."
authors: [Y2GX64]
category: Malware Analysis
date: 2026-10-25
---

*Analysis date: 9 December 2026. Static analysis of the binaries (Ghidra, radare2, Python); runtime evidence is one Procmon capture from a local Windows 10 run, two Triage runs (sample 261025-nq1n3ag14l) and two packet captures. No binary or extracted component was executed for this write-up.*

## Summary

`wannacry.exe` is a dropper with a worm component. When started, it queries a fixed domain name, then writes a second-stage executable from its resource section to `C:\WINDOWS\tasksche.exe`. That executable creates a work folder named after a generated identifier, unpacks a password-protected archive, decrypts and loads an encryption DLL in memory, encrypts user files with the extension `.WNCRY`, drops a ransom note, sets the wallpaper, and starts a Tor client. The worm component is a service named `mssecsvc2.0` that scans TCP port 445.

**The kill-switch query did not succeed in any capture, and the sample continued.** Both packet captures show ten DNS queries for the kill-switch name with no response. Both also show thousands of TCP SYN packets to port 445 with no SYN-ACK. The evidence does not show a successful SMB session, an upload to another host, or the creation of the `mssecsvc2.0` service in the runs examined.

| | |
|---|---|
| Sample | `wannacry.exe`, 3,723,264 bytes, PE32 x86 |
| SHA-256 | `24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c` |
| Detection-style name | `Ransom:Win32/Wannacry!exe(wannacry)`, converted from the case label `RansomwareWin32Wannacry!exe_wannacry` (type `Ransomware` written as the Microsoft type `Ransom`); the sandbox signature also names the family `Wannacry`. Not verified against a vendor detection feed. |
| Header timestamp | 2010-11-20 09:03:08 UTC (header field, can be altered) |
| Environment | Local Windows 10 run with Procmon (user `w10analysis`); Triage Windows 10 and Windows 11 runs (user `Admin`) |
| Evidence | Binaries and extracted components; `procmon_wannacry.PML` (2,399,701 events); Triage report 261025-nq1n3ag14l; `win10.pcapng`, `win11.pcapng` |

A standalone execution-chain report accompanies this post.

## Concepts used in this sample

- **Kill switch.** A check that ends or continues a sample depending on whether an outside request succeeds. Here, the sample continues when the request to the fixed domain fails.
- **Resource section.** A PE section that can hold arbitrary data. `wannacry.exe` stores its second stage there (type R, name 1831).
- **XIA ZIP.** A self-extracting archive format; the archive in `tasksche.exe` is opened with a password stored in the code.
- **Reflective (in-memory) load.** A PE file is mapped and started from memory without being written as a DLL on disk. `tasksche.exe` does this for the decrypted `t.wnry`.
- **Hybrid encryption.** Each file receives its own AES key, wrapped with an RSA public key. The decryption key stays with the party that holds the matching RSA private key.
- **Service-based worm.** The worm path runs as a Windows service and tries TCP port 445 on random and local addresses.

## High-level overview

<figure class="art-fig art-diagram"><div class="fig-head"><div class="fig-title">WannaCry execution chain at a glance</div><div class="fig-sub">Solid markers: observed at runtime. Dashed markers: recovered from the code or not observed</div></div><div class="fig-draw" role="img" aria-label="Eight stages: run wannacry.exe, query the kill-switch URL, drop tasksche.exe, copy to the work folder and set permissions, extract the archive and decrypt t.wnry, encrypt files and drop the note, start Tor and run shadow-copy commands, then the service and SMB propagation. The in-memory DLL load and the SMB propagation are drawn dashed because they were not observed at runtime."><svg viewBox="0 0 640 468" width="640" height="468" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg" style="font-family:var(--sans);max-width:100%;height:auto"><path d="M11 26 L11 432" fill="none" stroke-width="1" style="stroke:var(--line)"/><circle cx="11" cy="26" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="26" r="3" style="fill:var(--accent)"/><text x="34" y="24" font-size="15" style="fill:var(--ink)">Run wannacry.exe</text><text x="34" y="42" font-size="13" style="fill:var(--ink-3)">32-bit executable started from %TEMP% (Triage) or by the analyst (local run)</text><circle cx="11" cy="84" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="84" r="3" style="fill:var(--accent)"/><text x="34" y="82" font-size="15" style="fill:var(--ink)">Query the kill-switch URL</text><text x="34" y="100" font-size="13" style="fill:var(--ink-3)">10 DNS queries per run, no response in either capture; the sample continues</text><circle cx="11" cy="142" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="142" r="3" style="fill:var(--accent)"/><text x="34" y="140" font-size="15" style="fill:var(--ink)">Drop C:\WINDOWS\tasksche.exe /i</text><text x="34" y="158" font-size="13" style="fill:var(--ink-3)">Resource R/1831 written and started</text><circle cx="11" cy="200" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="200" r="3" style="fill:var(--accent)"/><text x="34" y="198" font-size="15" style="fill:var(--ink)">Copy to C:\ProgramData\&lt;id&gt;, hide, grant Everyone:F</text><text x="34" y="216" font-size="13" style="fill:var(--ink-3)">attrib +h . and icacls . /grant Everyone:F /T /C /Q</text><circle cx="11" cy="258" r="7" style="fill:var(--bg);stroke:var(--ink-3)" stroke-width="1.2" stroke-dasharray="3 2"/><text x="34" y="256" font-size="15" style="fill:var(--ink)">Extract ZIP, decrypt t.wnry, load the DLL in memory</text><text x="34" y="274" font-size="13" style="fill:var(--ink-3)">Files observed; the in-memory load was recovered statically only</text><circle cx="11" cy="316" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="316" r="3" style="fill:var(--accent)"/><text x="34" y="314" font-size="15" style="fill:var(--ink)">Encrypt files, drop note, wallpaper, decryptor</text><text x="34" y="332" font-size="13" style="fill:var(--ink-3)">*.WNCRY files, @Please_Read_Me@.txt, Run value, wallpaper value</text><circle cx="11" cy="374" r="7" style="fill:var(--bg);stroke:var(--accent)" stroke-width="1.2"/><circle cx="11" cy="374" r="3" style="fill:var(--accent)"/><text x="34" y="372" font-size="15" style="fill:var(--ink)">Tor client and shadow-copy commands</text><text x="34" y="390" font-size="13" style="fill:var(--ink-3)">taskhsvc.exe created; vssadmin and wmic child processes</text><circle cx="11" cy="432" r="7" style="fill:var(--bg);stroke:var(--ink-3)" stroke-width="1.2" stroke-dasharray="3 2"/><text x="34" y="430" font-size="15" style="fill:var(--ink)">Service mssecsvc2.0 and SMB propagation</text><text x="34" y="448" font-size="13" style="fill:var(--ink-3)">SYNs to TCP/445 observed; service, SMB sessions and uploads not observed</text></svg></div></figure>

The chain has four binaries and one in-memory DLL:

1. `wannacry.exe` (dropper and worm): kill-switch query, resource drop, service creation, SMB scanner.
2. `tasksche.exe` (second stage): identifier, work folder, ZIP extraction, `t.wnry` decryption, in-memory load.
3. `t.wnry` (DLL, export `TaskStart`): note, decryptor, shortcut, Run value, file encryption, free-space wipe.
4. Helpers: `u.wnry` (`@WanaDecryptor@.exe`), `taskdl.exe`, `taskse.exe`.

## Indicators of compromise

### Files

| Path | Status | Hash | Role |
|---|---|---|---|
| `C:\WINDOWS\tasksche.exe` | Dropped | `ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa` | Second stage written from resource R/1831; started with `/i` |
| `C:\ProgramData\utuksgkdlqz386\tasksche.exe` | Dropped | same as above | Copy run from the work folder (local run; the identifier differs per computer name) |
| `C:\ProgramData\utuksgkdlqz386\t.wnry` | Dropped | `97ebce49b14c46bebc9ec2448d00e1e397123b256e2be9eba5140688e7bc0ae6` | Encrypted payload DLL |
| `C:\ProgramData\utuksgkdlqz386\u.wnry` | Dropped | `b9c5d4339809e0ad9a00d4d3dd26fdf44a32819a54abf846bb9b560d81391c25` | Decryptor executable |
| `C:\ProgramData\utuksgkdlqz386\@WanaDecryptor@.exe` | Dropped | `b9c5d4339809e0ad9a00d4d3dd26fdf44a32819a54abf846bb9b560d81391c25` | Copy of `u.wnry` |
| `C:\ProgramData\utuksgkdlqz386\taskdl.exe` | Dropped | `4a468603fdcb7a2eb5770705898cf9ef37aade532a7964642ecd705a74794b79` | Deletes `.WNCRYT` temporary files |
| `C:\ProgramData\utuksgkdlqz386\taskse.exe` | Dropped | `2ca2d550e603d74dedda03156023135b38da3630cb014e3d00b1263358c5f00d` | Starts a command in each user session |
| `C:\ProgramData\utuksgkdlqz386\b.wnry` | Dropped | `d5e0e8694ddc0548d8e6b87c83d50f4ab85c1debadb106d6a6a794c3e746f4fa` | Bitmap data used for the wallpaper |
| `C:\ProgramData\utuksgkdlqz386\c.wnry` | Dropped | `b5a73c81d5f0a4206e7f7ee91378ec94b3f41063272882173e47337aad0bb8c6` | Configuration with onion addresses, Tor download URL and the chosen Bitcoin address (archive copy: `055c7760512c98c8d51e4427227fe2a7ea3b34ee63178fe78631fa8aa6d15622`) |
| `C:\ProgramData\utuksgkdlqz386\r.wnry` | Dropped | `402751fa49e0cb68fe052cb3db87b05e71c1d950984d339940cf6b29409f2a7c` | Note template |
| `C:\ProgramData\utuksgkdlqz386\s.wnry` | Dropped | `e18fdd912dfe5b45776e68d578c3af3547886cf1353d7086c8bee037436dff4b` | Tor package archive |
| `C:\ProgramData\utuksgkdlqz386\msg\m_*.wnry` | Dropped | 28 files, not individually hashed | Ransom-note text per language |
| `C:\ProgramData\utuksgkdlqz386\TaskData\Tor\taskhsvc.exe` | Dropped | `e48673680746fbe027e8982f62a83c298d6fb46ad9243de8e79b7e5a24dcd4eb` | Tor client launched by `@WanaDecryptor@.exe` |
| `C:\ProgramData\utuksgkdlqz386\00000000.pky` | Dropped | `7d308d5c01349009b35c2a3a1af0a032f86a4f9231726f0a9b8b672a2c19b3e0` | Key file |
| `C:\ProgramData\utuksgkdlqz386\00000000.eky` | Dropped | `ad31d8ec4f2efb6ed5b4b467da981f980f376e0478a132060c52a9a1640d17b3` | Key file |
| `C:\ProgramData\utuksgkdlqz386\00000000.res` | Dropped | `92c6d29acfaecc311fe1e9647a97dc24378ad841c4d670c0a03069a360d8d991` | Result file (136 bytes) |
| `C:\ProgramData\utuksgkdlqz386\f.wnry` | Dropped | `c4ca8edaeb093208ffac3cf5faeef6536f0e13d5df6f306dcdd70bee18a5d76c` | List of processed file names |
| `C:\ProgramData\utuksgkdlqz386\@WanaDecryptor@.exe.lnk` | Dropped | `9396eb924b1d737ab6da86988f16fd920d174da2f7c7899a341c4fd2e5ee0550` | Shortcut created through `m.vbs` |
| `C:\ProgramData\utuksgkdlqz386\@Please_Read_Me@.txt` | Dropped | `840ab19c411c918ea3e7526d0df4b9cb002de5ea15e854389285df0d1ea9a8e5` | Ransom note |
| `C:\ProgramData\utuksgkdlqz386\248961786343179.bat` | Dropped | not hashed | Batch file that runs `cscript.exe //nologo m.vbs` |
| `C:\ProgramData\utuksgkdlqz386\m.vbs` | Dropped | not hashed | Script that creates the shortcut |
| `<user files>.WNCRY` (for example `C:\Users\Admin\Desktop\FindWait.jpeg.WNCRY`) | Modified | not hashed | User documents replaced by encrypted copies (Triage run) |
| `C:\WINDOWS\mssecsvc.exe` | Dropped | not observed | Written by the embedded stub DLL on a target; code only |
| `C:\Users\Admin\AppData\Local\Temp\wannacry.exe` | Pre-existing | `24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c` | Sample location in the Triage run (placed by the sandbox) |

### Registry

| Key | Value | Purpose |
|---|---|---|
| `HKLM\SOFTWARE\WOW6432Node\WanaCrypt0r` | `wd` = `C:\ProgramData\utuksgkdlqz386` | Work-folder path, written by `tasksche.exe` (observed, Procmon) |
| `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run` | `utuksgkdlqz386` = `"C:\ProgramData\utuksgkdlqz386\tasksche.exe"` | Persistence, written by `reg.exe` started from `cmd.exe` (observed) |
| `HKCU\Control Panel\Desktop` | `Wallpaper` = `C:\Users\w10analysis\Desktop\@WanaDecryptor@.bmp` | Wallpaper, written by `@WanaDecryptor@.exe` (observed) |

### Mutexes

Not recorded by the runtime evidence (Procmon and the Triage export do not list mutexes). From the code only: `Global\MsWinZonesCacheCounterMutexA0` (format string `Global\MsWinZonesCacheCounterMutexA%d`, `tasksche.exe` and the DLL), `MsWinZonesCacheCounterMutexA` (DLL, 0x10004690).

### Command lines

```text
C:\WINDOWS\tasksche.exe /i
C:\ProgramData\utuksgkdlqz386\tasksche.exe
attrib +h .
icacls . /grant Everyone:F /T /C /Q
C:\Windows\system32\cmd.exe /c 248961786343179.bat
cscript.exe  //nologo m.vbs
cmd.exe /c start /b @WanaDecryptor@.exe vs
cmd.exe /c reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run /v "utuksgkdlqz386" /t REG_SZ /d "\"C:\ProgramData\utuksgkdlqz386\tasksche.exe\" ..." (Procmon column truncated)
cmd.exe /c vssadmin delete shadows /all /quiet & wmic shadowcopy delete & bcdedit /set {default} bootstatuspolicy ignoreallfailures & bcdedit /set {default} recoveryenabled no & wbadmin delete catalog -quiet
wmic  shadowcopy delete
```

From the code only: service command `"<module path> -m security"` for the service `mssecsvc2.0`, display name "Microsoft Security Center (2.0) Service".

### Network

| Indicator | Role |
|---|---|
| `www.iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com` | Kill-switch name opened with `InternetOpenUrlA` (`http://` URL at 0x4313d0) |
| TCP port 445, random public addresses | SYN packets from the worm scanner (3,081 distinct targets in `win10.pcapng`, 3,394 in `win11.pcapng`) |
| `gx7ekbenv2riucmf.onion`, `57g7spgrzlojinas.onion`, `xxlvbrloxvriy2c5.onion`, `76jdd2ir2embyv47.onion`, `cwwnhwhlz52maqm7.onion` | Onion addresses stored in `c.wnry` (not contacted by the analysis) |
| `https://dist.torproject.org/torbrowser/6.5.1/tor-win32-0.2.9.10.zip` | Tor download URL stored in `c.wnry` |
| `http://www.btcfrog.com/qr/bitcoinPNG.php?address=%s` | URL template in `@WanaDecryptor@.exe` |
| `115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn`, `12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw`, `13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94` | Bitcoin addresses in `tasksche.exe`; one is chosen with `rand() % 3` |

### Packet correlation

| Frames | Endpoint | Bytes | Step |
|---|---|---|---|
| 5 to 28 (`win10.pcapng`), 6 to 20 (`win11.pcapng`) | DNS queries for the kill-switch name to the lab resolver | not summed | Step 2; 10 queries per capture, 0 responses |
| 33 to 9679 (`win10.pcapng`), 22 to 10054 (`win11.pcapng`) | TCP/445 on 3,081 / 3,394 distinct addresses | SYN only | Step 8; 5,303 / 5,414 SYN packets including retransmissions; 0 SYN-ACK in either file |
| 256 (first), `win10.pcapng` | `51.254.101.242:9001`, `86.59.21.38:443`, `198.50.191.95:443` and eight further endpoints | SYN only | Step 7; Tor-style ports, 5 SYN packets per endpoint, no reply |
| 485 (first), `win11.pcapng` | `185.100.84.212:443`, `199.254.238.52:443` and six further endpoints | SYN only | Step 7; same pattern |

### Cross-run consistency

The kill-switch query, the TCP/445 scan and the Tor-port SYN packets occur in both Triage runs. The work-folder names differ per run (`hiahnvaqd300` in the Windows 10 run, `siflatfmsonert539` in the Windows 11 run, `utuksgkdlqz386` in the local run), consistent with an identifier derived from the computer name.

### Other indicators

- Header timestamps (all can be altered): `tasksche.exe` 2010-11-20 09:05:05 UTC; `taskdl.exe` 2009-07-14 00:12:07 UTC; `taskse.exe` 2009-07-13 23:15:28 UTC; `u.wnry` 2009-07-13 23:19:35 UTC; payload DLL 2009-07-14 01:12:55 UTC; stub DLLs 2017-05-11 UTC.
- `t.wnry` payload DLL version resource claims "Latvia Keyboard Layout" (`kbdlv.dll`); `taskdl.exe` claims `cliconfg.exe`, "SQL Client Configuration Utility EXE". Neither matches the behaviour.
- ZIP password in `tasksche.exe` (0x40f52c): `WNcry@2ol7`.
- Encrypted file header: the 8 bytes `WANACRY!` followed by the length 0x100 of the wrapped key.

## Execution flow

### 1. Delivery

**Runtime.** In the Triage runs the sample sat at `C:\Users\Admin\AppData\Local\Temp\wannacry.exe`; the delivery path before that is not part of the evidence. **Not established** for how it reached a host. No network activity at this step.

### 2. Kill-switch query

**Runtime and code.** `entry` (0x409a16) calls 0x408140, which opens the `http://` URL at 0x4313d0 with `InternetOpenUrlA`. A successful open ends the function; a failed open calls 0x408090 and the chain continues. Both captures show ten DNS queries for the name, with no response. Network activity occurred (queries only).

### 3. Resource drop and `/i`

**Runtime and code.** 0x408090 → 0x407f20 → 0x407ce0 writes resource R/1831 to `C:\WINDOWS\tasksche.exe`; Procmon shows `wannacry.exe` (PID 7036) creating `C:\WINDOWS\tasksche.exe /i` (PID 7504). The same function path also calls 0x407c40, which creates the service `mssecsvc2.0`; no service creation was found in the Procmon extract or in the Triage text. No network activity.

### 4. Work folder, hiding and permissions

**Runtime.** `tasksche.exe` (0x401225) builds the identifier from the computer name, creates `C:\ProgramData\<id>` (0x401b5f), stores the path in `HKLM\SOFTWARE\WOW6432Node\WanaCrypt0r\wd`, and starts `attrib +h .` and `icacls . /grant Everyone:F /T /C /Q`. No network activity.

### 5. Archive extraction and payload decryption

**Runtime for the files, code for the decryption.** The files listed above appear in the work folder. `t.wnry` was decrypted statically: the RSA private key blob at 0x40ebf8 (RSA-2048) wraps a 16-byte AES key; AES-128-CBC with a zero IV gives a 65,536-byte DLL that starts with `MZ` (SHA-256 `1be0b96d502c268cb40da97a16952d89674a9329cb60bac81a96e01cf7356830`). The in-memory load (0x4021bd) and the call to `TaskStart` were not observed. No network activity.

### 6. File encryption, note, shortcut, wallpaper

**Runtime and code.** The DLL copies `u.wnry` to `@WanaDecryptor@.exe`, writes `@Please_Read_Me@.txt` from `r.wnry`, and creates the shortcut through `cmd.exe /c 248961786343179.bat` and `cscript.exe //nologo m.vbs`. The per-file routine (DLL 0x10001960) writes the `WANACRY!` header and an AES-encrypted body. In the Triage runs, user documents appear with the extension `.WNCRY` (907 report-text lines contain `WNCRY`). `@WanaDecryptor@.exe` sets the wallpaper value. No network activity in this step.

### 7. Tor client and shadow-copy commands

**Runtime and code.** `@WanaDecryptor@.exe` creates `TaskData\Tor\taskhsvc.exe` (Procmon) and runs `cmd.exe /c vssadmin delete shadows /all /quiet & wmic shadowcopy delete & bcdedit … & wbadmin delete catalog -quiet` (observed; the string sits at 0x420fd8 of `u.wnry`). Both captures show SYN packets to Tor-style endpoints (ports 9001, 443, 80, 9101) with no reply. Network activity: connection attempts only.

### 8. Persistence

**Runtime and code.** The DLL's launcher thread (0x10004990, 30-second loop) runs `taskse.exe @WanaDecryptor@.exe` and `cmd.exe /c reg add … Run /v "<id>" /t REG_SZ /d "<tasksche path>" /f`. Procmon shows `reg.exe` writing the Run value under `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`. No network activity.

### 9. Service and SMB propagation

**From the code only for the mechanism; runtime for the SYN traffic.** `ServiceMain` (0x408000) starts a LAN thread and 128 random-address threads, each connecting to TCP/445. The captures show only SYN packets, with no SYN-ACK. Whether SMB packets, the embedded stub DLLs and the appended module would be sent after a successful connection is **Not established** at runtime.

### Sandbox tags and heuristics reviewed

- **"Contacts a large (3069) amount of remote hosts" and "Creates a large amount of network flows".** Supported: the TCP/445 scan. Attributed to `wannacry.exe`.
- **"Reads user/profile data of web browsers" (spyware, stealer).** Not supported as theft. The code path 0x10004a40/0x10005480 walks profile folders for the encryptor, and the encrypted files in the Triage run include Edge extension files. No code was found that reads credentials or sends data. The tag is treated as a false positive for this family.
- **"Creates a file in the Startup directory".** The paths are `~SDF032.tmp` and `~SDF039.tmp` in the `Startup` and `Word\STARTUP` folders, opened for modification by `tasksche.exe`. These match the temporary naming of the encryptor and no persistence use was found. Treated as a false positive.
- **"Drops file in System32 directory".** The files are `state.tmp` and `lock` under `C:\Windows\SysWOW64\config\systemprofile\AppData\Roaming\tor`, attributed to `taskhsvc.exe`, not to the sample. They are the Tor client's own state files.
- **"Drops file in Windows directory".** Supported: `C:\WINDOWS\tasksche.exe`.
- **"Adds Run key", "Deletes shadow copies", "Sets desktop wallpaper using registry", "Modifies file permissions", "Executes VBScript".** Supported by Procmon and the code. Process attribution: Run key `reg.exe`, shadow-copy commands `@WanaDecryptor@.exe`, wallpaper `@WanaDecryptor@.exe`, permissions `icacls.exe`, VBScript `cscript.exe`.
- **Lab artifacts.** The user names `w10analysis` and `Admin`, the BAM registry writes (`HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\...`), ZoneMap values and the encrypted browser-profile files belong to the environment, not to the sample's own logic.
- **`SetWindowsHookEx` and NLS\Language reads.** Consistent with the MFC interface of `@WanaDecryptor@.exe` and with locale selection (`GetLocaleInfo`); not treated as separate behaviours.

## Reverse engineering notes

Function-level notes are grouped by binary and stage. Complete per-function records are in the accompanying analysis files; each address is a virtual address in the named image.

### wannacry.exe

**Stage: start and kill switch.**

| Address | Function | Evidence |
|---|---|---|
| 0x409a16 | `entry` → 0x408140 | Code |
| 0x408140 | `InternetOpenA`, `InternetOpenUrlA`, `InternetCloseHandle`; calls 0x408090 only after a failed open | Code |
| 0x408090 | Reads `__p___argc`, `OpenSCManagerA`, `OpenServiceA`, `StartServiceCtrlDispatcherA`; calls 0x407f20 and 0x407fa0 | Code |

**Stage: drop and service.**

| Address | Function | Evidence |
|---|---|---|
| 0x407f20 | Calls 0x407ce0 and 0x407c40 | Code |
| 0x407ce0 | Resource load, `C:\%s\%s` (0x431358) and `C:\%s\qeriuwjhrf` (0x431344) formats, `MoveFileExA` | Code; write and start observed |
| 0x407c40 | `CreateServiceA` with `mssecsvc2.0` and `"%s -m security"` | Code only |

**Stage: scanner (service mode).**

| Address | Function | Evidence |
|---|---|---|
| 0x408000, 0x407bd0, 0x407b90 | `ServiceMain` chain | Code |
| 0x407620 | `CryptAcquireContextA`, critical section | Code |
| 0x407720 | LAN thread with `GetAdaptersInfo` through 0x409160 | Code |
| 0x4076b0, 0x407480 | Connect test with timeout thread | Code; consistent with the SYN traffic |
| 0x4072a0 | Chunked send of the embedded stub (x86 0x40b020, x64 0x40f080) | Code from the first pass |

### tasksche.exe

| Address | Function | Evidence |
|---|---|---|
| 0x401fe7 | `main` | Code |
| 0x401225 | Identifier from computer name (`GetComputerNameW`, `srand`, `rand`) | Code; identifiers observed |
| 0x401b5f, 0x401af6 | Work-folder creation | Code; observed |
| 0x401f5d, 0x401ce8, 0x401eff | Service named after the identifier, mutex wait | Code only |
| 0x4010fd | `WanaCrypt0r\wd` value | Code; observed |
| 0x401dab | ZIP extraction with `WNcry@2ol7` | Code; files observed |
| 0x401e9e | Bitcoin address choice written to `c.wnry` | Code |
| 0x4014a6, 0x402a76, 0x403a77 | `t.wnry` decryption | Code; reproduced statically |
| 0x4021bd, 0x4021e9, 0x402924 | Memory PE loader and export lookup | Code only |

### t.wnry payload DLL

| Address | Function | Evidence |
|---|---|---|
| 0x10005ae0 | `TaskStart` | Code only |
| 0x10004cd0 | `u.wnry` copy and shortcut script | Code; observed |
| 0x10004df0 | Note writer | Code; observed |
| 0x10001960 | Per-file encryption: `WANACRY!` header, wrapped key, modes (`.WNCRYT` temporary file or in-place), file-time restore | Code; `.WNCRY` files observed |
| 0x10003010 | File overwrite helper | Code only |
| 0x10005190 | Free-space filler (0xa00000-byte writes) | Code only |
| 0x10004990, 0x10004890, 0x100047f0 | 30-second launcher loop, decryptor launch, Run value | Code; Run value observed |
| 0x10005300 | `taskdl.exe` loop | Code only |

### Helpers and stubs

| Binary | Notes |
|---|---|
| `u.wnry` | MFC GUI; `Software\WanaCrypt0r\wd`; `runas`; Tor launch (0x40b840); clipboard; crypto API. Only about 25 of 661 functions were mapped by string and API references |
| `taskdl.exe` | Deletes `*.WNCRYT` per drive (0x401080) |
| `taskse.exe` | Enumerates sessions and starts a process through `CreateProcessAsUserA` with `SeTcbPrivilege` and `winsta0\default` |
| Stub DLL x86 | `PlayGame` writes a resource to `C:\WINDOWS\mssecsvc.exe` and starts it hidden; x64 stub not read |

## Detection

- **File:** `*.WNCRY` extension on user files; `@Please_Read_Me@.txt`, `@WanaDecryptor@.exe`, `@WanaDecryptor@.exe.lnk`; the file names `b.wnry`, `c.wnry`, `r.wnry`, `s.wnry`, `t.wnry`, `u.wnry`, `taskdl.exe`, `taskse.exe`, `f.wnry`; `C:\WINDOWS\tasksche.exe`; the header `WANACRY!` at the start of encrypted files; hashes above.
- **Registry:** `HKLM\SOFTWARE\WOW6432Node\WanaCrypt0r\wd`; a Run value named like the work folder pointing at `C:\ProgramData\<id>\tasksche.exe`.
- **Process:** `tasksche.exe /i` from `C:\WINDOWS`; `attrib +h .` and `icacls . /grant Everyone:F /T /C /Q` from `tasksche.exe`; `cmd.exe /c vssadmin delete shadows /all /quiet & wmic shadowcopy delete …` from `@WanaDecryptor@.exe`; `cscript.exe //nologo m.vbs`.
- **Network:** DNS queries for the kill-switch name; bursts of TCP/445 SYN packets to many addresses from one host; connection attempts to Tor ports from a `taskhsvc.exe` in a `TaskData\Tor` folder.

```yara
rule WannaCry_tasksche_strings
{
    meta:
        description = "Strings of the second-stage executable"
    strings:
        $pw  = "WNcry@2ol7" ascii
        $mtx = "MsWinZonesCacheCounterMutexA" ascii
        $exp = "TaskStart" ascii
        $btc1 = "115p7UMMngoj1pMvkpHijcRdfJNXj6LrLn" ascii
        $btc2 = "12t9YDPgwueZ9NyMgw519p7AA8isjr6SMw" ascii
        $btc3 = "13AM4VW2dhxYgXeQepoHkHSQuy6NgaEb94" ascii
    condition:
        uint16(0) == 0x5A4D and $pw and $mtx and 2 of ($exp, $btc1, $btc2, $btc3)
}

rule WannaCry_dropper_strings
{
    meta:
        description = "Strings of the dropper"
    strings:
        $url = "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea" ascii
        $svc = "mssecsvc2.0" ascii
        $cmd = "%s -m security" ascii
    condition:
        uint16(0) == 0x5A4D and $url and $svc and $cmd
}
```

The rules were written from the strings listed in this post and were not run against a corpus.

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1059.003 Windows Command Shell | `cmd.exe /c` chains for the batch file, Run value and shadow-copy commands (observed) |
| Execution | T1059.005 Visual Basic | `cscript.exe //nologo m.vbs` (observed) |
| Execution | T1569.002 Service Execution | `mssecsvc2.0` and the identifier-named service (code only) |
| Persistence | T1547.001 Registry Run Keys | `reg add … Run /v "<id>"` (observed) |
| Persistence | T1543.003 Windows Service | `CreateServiceA` in `wannacry.exe` and `tasksche.exe` (code only) |
| Defense Evasion | T1222.001 File and Directory Permissions Modification | `icacls . /grant Everyone:F /T /C /Q` (observed) |
| Defense Evasion | T1564.001 Hidden Files and Directories | `attrib +h .` (observed) |
| Defense Evasion | T1620 Reflective Code Loading | In-memory PE loader (code only) |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information | Password-protected ZIP and RSA/AES-protected DLL (code and static reproduction) |
| Discovery | T1082 System Information Discovery | `GetComputerNameW` for the identifier (code) |
| Discovery | T1046 Network Service Discovery | TCP/445 SYN scan (observed) |
| Lateral Movement | T1210 Exploitation of Remote Services | SMB packet replay and stub upload (code only; not observed) |
| Command and Control | T1090.003 Multi-hop Proxy | Tor client started; connection attempts only (observed SYN) |
| Impact | T1486 Data Encrypted for Impact | `.WNCRY` files, `WANACRY!` header (observed) |
| Impact | T1490 Inhibit System Recovery | `vssadmin`, `wmic`, `bcdedit`, `wbadmin` command (observed) |
| Impact | T1491.001 Internal Defacement | Wallpaper value (observed) |
| Impact | T1485 Data Destruction | Free-space filler and overwrite helper (code only) |

Mappings marked as observed and code-only are the author's own. Techniques deliberately not tagged: T1555.003 Credentials from Web Browsers (no code reading credentials was found; the sandbox tag is treated as a false positive), T1547.001 for the Startup-folder `~SDF*.tmp` files (temporary encryptor files, not persistence), T1071 Application Layer Protocol and T1573 Encrypted Channel (no completed C2 session), T1041 Exfiltration over C2 (no data sent).

## Confidence and limits

**Observed.** Process tree, command lines, registry writes and file creation from the Procmon capture; `.WNCRY` files, the Tor files, sandbox signatures and the packet-level facts from the Triage runs and captures: ten kill-switch DNS queries without response, SYN-only TCP/445 traffic (0 SYN-ACK), SYN-only attempts to Tor-style endpoints.

**From the code only.** The kill-switch logic, the `mssecsvc2.0` service, the mutex names, the SMB scanner threads and stub upload, the in-memory load of the DLL, the file-encryption format and the free-space filler. The static decryption of `t.wnry` is a reproduction of the code path with the key from the same executable.

**Inferred.** The roles of unread helper functions, the identification of the SMB packet template and of the response check as a backdoor-presence test, and the purpose of the per-file `rand() % n` branch in 0x10001960 (possibly a free-decryption sample; not verified).

**Not established.** How the sample reached the hosts; whether `mssecsvc2.0` was created in any run; any completed SMB session or upload; any completed Tor circuit; the behaviour of the x64 stub; the dispatcher for the `@WanaDecryptor@.exe` command-line modes; the extension list used for file selection; the timer constants of the DLL. The 28-file `msg` folder and the Tor package (`s.wnry`) were not unpacked. No screenshots are included.

## References

- Microsoft Threat Encyclopedia, WannaCrypt family descriptions (detection-style names are not verified here).
- MITRE ATT&CK Enterprise matrix, technique pages cited above.
