# Patchwork Sideloading Chains: LNK Downloaders, Decoy PDFs and Six Loader Families

In June 2026, Anna Širokova of Rapid7 published a detailed write-up on Dropping Elephant (also known as Patchwork). The day after, we [shared on X](https://x.com/nextronresearch/status/2067511175533776976) that our rules already caught 44 shortcut files from the same tradecraft, the oldest dating back to May 2023.

Since then we have kept following the activity. This report covers a set of 26 files we collected later:
- shortcut downloaders,
- the sideloading DLLs they install,
- backdoor payloads.

None of the hashes, domains or paths overlap with Rapid7's IOCs, but the way the operators work is clearly the same. We hope this report adds to Rapid7's work and helps defenders who are hunting for this group.

## Background: What Rapid7 Found

Rapid7's report, [Malware à la Mode: Tracking Dropping Elephant Tradecraft Through a China-Themed Loader Chain](https://www.rapid7.com/blog/post/tr-malware-tracking-dropping-elephant-tradecraft-china-themed-loader-chain), describes this chain:

1. A shortcut file, `GRES3001.lnk`, downloads a legitimate program (`Fondue.exe`) and a malicious `APPWIZ.cpl` that it sideloads.
2. The loader decrypts `C:\Windows\Tasks\editor.dat` with AES-256-CBC.
3. The decrypted data is Donut shellcode, which starts a RAT in memory.
4. Persistence is a scheduled task called `GoogleErrorReport`.
5. The RAT talks to `gcl-power[.]org`. Staging ran through `chinagreenenergy[.]org`.

Much of this shows up in our set too: shortcut downloaders, sideloading through legitimate programs, encrypted payload files in `C:\Windows\Tasks\`, and scheduled tasks named after Google updaters. One of our chains uses the very same `editor.dat` path and `GoogleErrorReport` task name.

Where our set differs is variety. We found six loader families, each disguised as a different legitimate DLL, and lures aimed at Pakistani government, defence and education organisations rather than the China-themed lure Rapid7 saw.

## Attribution

We attribute the set to **Patchwork (Dropping Elephant, APT-Q-36) with moderate confidence**, for three reasons:
- Three of the payloads hidden inside the loaders match our existing Patchwork RAT rules.
- The delivery and persistence techniques match those Rapid7 documented.
- The decoy documents and lure domains fit Patchwork's long-standing focus on targets in Pakistan.

We call the confidence moderate rather than high for two reasons. First, sideloading and updater-named tasks are common techniques. Second, we found no infrastructure shared with earlier reporting.

## Infection Chain

Every chain we looked at starts with a Windows shortcut (`.lnk`), most likely delivered inside an archive. When the victim opens it, PowerShell starts, either directly or through `conhost.exe`. The operators hide the commands by breaking up cmdlet names with empty quotes, such as `iw''r` and `g''cm sch*`. This is a small trick, but it is enough to slip past simple string matching. The script then:

1. Downloads a decoy PDF from a lure domain and opens it.
2. Downloads a legitimate, signed host executable, a malicious DLL named after one of the host's imports, and in most chains an encrypted payload file. It also fetches `msvcp140.dll` and `vcruntime140.dll` so the host can run. Files go to `C:\Users\Public\` or `C:\Windows\Tasks\`.
3. Registers a scheduled task with a Google or Microsoft Edge updater name that starts the host executable every minute.
4. Deletes the shortcut.

From then on, the legitimate program starts every minute and loads the malicious DLL. The DLL stays quiet at load time. Its code only runs when the program calls one specific function. That function reads the encrypted payload (from disk, or from inside the DLL), decrypts it, and runs it in memory. The real malware never has to touch the disk unencrypted.

The table below shows the nine chains we reconstructed:

| Lure domain | Decoy | Host + sideloaded DLL | Payload file | Scheduled task |
|---|---|---|---|---|
| `ncciapk[.]org` | `Bank_Requisition.pdf` | `cef_demo.exe` + `cef_frame.dll` | embedded | `MicrosoftEdgeUpdateTask` |
| `pakonline[.]org` | `Suspention.pdf` | `cef_demo.exe` + `cef_frame.dll` | embedded | `MicrosoftEdgeUpdateTask` |
| `fysat[.]org` | `AIRMed26.pdf` | `cef_demo.exe` + `cef_frame.dll` | embedded | `GoogleUpdateTaskMachineBA` |
| `peeca[.]site` | `Application_Form.pdf` | `dpapimig.exe` + `SAMLIB.dll` | `C:\Users\Public\Cisco.lib` | `GoogleReport` |
| `psca-gop[.]org` | `Report_2026.pdf` | `SystemSettings.exe` + `SystemSettings.dll` | `C:\Users\Public\readme.DAT` | `GoogleReport` |
| `paksecurity[.]org` | `FAKE_CAPTCHA.pdf` | `SystemSettings.exe` + `SystemSettings.dll` | `C:\Users\Public\readme.DAT` | `GoogleReport` |
| `navalinfo[.]org` | `84578.pdf` | `vlc.exe` + `libvlc.dll` | `C:\Users\Public\sys.ini` | `GoogleUpdateTask` |
| `cas-edu[.]org` | `ICASSE2026.pdf` | `msdtc32.exe` + `msdtctm.dll` | `C:\Windows\Tasks\editor.dat` | `GoogleErrorReport` |
| `webrobt[.]org` | `P26SPF211985.pdf` | `java.exe` + `jli.dll` | `C:\Windows\Tasks\Update.dat` | `GoogleUpdateTaskMachineBA` |

The `navalinfo[.]org` shortcut points to `Pester.bat` rather than PowerShell, and it registers its task with `Register-ScheduledTask` instead of `schtasks`. Rapid7's chain uses the same `C:\Windows\Tasks\editor.dat` path and the same `GoogleErrorReport` task name.

## Loader Families

The ten malicious DLLs fall into six families. All of them are 32-bit. Each one copies the exported function names of the DLL it pretends to be, so the legitimate program loads it without complaint. Only one of those functions does anything malicious. Using six different loaders with different encryption suggests the operators rotate tooling often, which makes hash-based blocking alone a weak defence here.

| Family | Impersonates | Trigger export | Payload source | Decryption | Execution |
|---|---|---|---|---|---|
| A | `libvlc.dll` | `libvlc_new` | `C:\Users\Public\sys.ini` (fallback `sysupdate.dat`) | Base64 + ChaCha20; newer build reads key and nonce from the file | Nt* APIs, new thread or direct call |
| B | `jli.dll` (Java) | `JLI_InitArgProcessing` | `C:\Windows\Tasks\Update.dat` | RC4 | Manual-mapped PE |
| C | `SystemSettings.dll` | `StartApplication` | `C:\Users\Public\readme.DAT` | RC4, or AES-256-CBC in a sibling build | Manual-mapped PE, `NtCreateThreadEx` |
| D | `msdtctm.dll` | `DtcMainExt` | `C:\Windows\Tasks\editor.dat` | Base64 + XOR | `RtlCreateUserThread` |
| E | `cef_frame.dll` (CEF) | `TbsAppInstance` | AES-256-CBC blob embedded in the DLL | AES-256-CBC (CryptoAPI) | Manual-mapped PE |
| F | `SAMLIB.dll` | `SamConnect` | `C:\Users\Public\Cisco.lib` | Base64 + AES-128-CBC + Base64 | Reflective PE load or shellcode |

### Family F: SamConnect loader

Family F is a good example of how these loaders work. The fake `SAMLIB.dll` (PDB project name `P_80Hawk`) is loaded by the legitimate `dpapimig.exe`. Its `DllMain` only initialises the C runtime. When the host calls `SamConnect`, the loader takes these steps:

1. Reads `C:\Users\Public\Cisco.lib` and Base64-decodes it.
2. Decrypts the result with AES-128-CBC (PKCS#7 padding) using a static key and IV, then Base64-decodes it a second time.
3. If the plaintext starts with an `MZ` header, maps it into RWX memory, applies relocations, resolves imports and calls its entry point.
4. Otherwise, copies the plaintext to executable memory and calls it as shellcode.

### Family E: embedded Patchwork RAT

The fake CEF DLLs need no second file on disk. Each carries an AES-256-CBC encrypted PE in `.rdata`, with a per-sample key. We decrypted all three. Each payload is a 32-bit backdoor matching our Patchwork RAT rules. The payloads share these traits:
- WinINet HTTP C2 with paths of the form `/<12 chars>/<12 chars>.php`.
- Custom delimited request formats.
- Screenshot capture, system and process inventory, and public IP lookup.
- Checks for VirtualBox, VMware, Hyper-V and sandbox artefacts.
- Process injection in two of the three samples.

One payload contains its C2 host, `techmomentum[.]org`, in clear text.

## Nextron Rule Coverage

| YARA Rule | Stage |
|---|---|
| [SUSP_OBFUSC_PS1_Quote_IWR_Jan26](https://valhalla.nextron-systems.com/info/rule/SUSP_OBFUSC_PS1_Quote_IWR_Jan26) | LNK downloader |
| [SUSP_OBFUSC_LNK_PS1_Indicators_Nov25](https://valhalla.nextron-systems.com/info/rule/SUSP_OBFUSC_LNK_PS1_Indicators_Nov25) | LNK downloader |
| [SUSP_LNK_PS1_URL_Aug23](https://valhalla.nextron-systems.com/info/rule/SUSP_LNK_PS1_URL_Aug23) | LNK downloader |
| [SUSP_LNK_ScriptContent_Apr21_1](https://valhalla.nextron-systems.com/info/rule/SUSP_LNK_ScriptContent_Apr21_1) | LNK downloader |
| [SUSP_LNK_File_PS1_Command_Dec24_1](https://valhalla.nextron-systems.com/info/rule/SUSP_LNK_File_PS1_Command_Dec24_1) | LNK downloader |
| [SUSP_LNK_Conhost_May24_1](https://valhalla.nextron-systems.com/info/rule/SUSP_LNK_Conhost_May24_1) | LNK downloader |
| [SUSP_LNK_PowerShell_Jun23](https://valhalla.nextron-systems.com/info/rule/SUSP_LNK_PowerShell_Jun23) | LNK downloader |
| [SUSP_Cloaked_RAR_Archive](https://valhalla.nextron-systems.com/info/rule/SUSP_Cloaked_RAR_Archive) | Delivery archive |
| [SUSP_Tiny_RAR_Mar21_1](https://valhalla.nextron-systems.com/info/rule/SUSP_Tiny_RAR_Mar21_1) | Delivery archive |
| [SUSP_Encrypted_RAR_Sep24](https://valhalla.nextron-systems.com/info/rule/SUSP_Encrypted_RAR_Sep24) | Delivery archive |
| [MAL_Shellcode_Loader_Jan26_1](https://valhalla.nextron-systems.com/info/rule/MAL_Shellcode_Loader_Jan26_1) | Loader |
| [SUSP_Stack_String_Jan26](https://valhalla.nextron-systems.com/info/rule/SUSP_Stack_String_Jan26) | Loader |
| [SUSP_DLL_Single_Export_Base64_Jul23](https://valhalla.nextron-systems.com/info/rule/SUSP_DLL_Single_Export_Base64_Jul23) | Loader |
| [SUSP_Python_Sideloading_DLL_Apr25](https://valhalla.nextron-systems.com/info/rule/SUSP_Python_Sideloading_DLL_Apr25) | Loader |
| [APT_MAL_Patchwork_RAT_Apr23](https://valhalla.nextron-systems.com/info/rule/APT_MAL_Patchwork_RAT_Apr23) | Backdoor |
| [MAL_APT_Patchwork_RAT_Dec24](https://valhalla.nextron-systems.com/info/rule/MAL_APT_Patchwork_RAT_Dec24) | Backdoor (decrypted family E payloads) |
| [APT_MAL_Patchwork_Loader_Feb25](https://valhalla.nextron-systems.com/info/rule/APT_MAL_Patchwork_Loader_Feb25) | Loader (wider LNK set from the post) |

### Timeline

Compile timestamps of the loaders and backdoors range from **January 2026 to September 2026**:

| Date (PE timestamp) | Sample |
|---|---|
| 2026-01-13 | Shellcode loader `1d534cc1…` |
| 2026-01-22 | Sideloading DLL `9a895caa…` |
| 2026-04-13 / 2026-04-18 | Family C (`readme.DAT`) loaders |
| 2026-05-13 / 2026-05-14 | Family A (`libvlc`) loaders |
| 2026-07-02 | Family D (`msdtc`) loader |
| 2026-07-21 | Patchwork RAT `7fca230e…`, `6e4c0305…` |
| 2026-07-28 | Loader `7fae4743…` |
| 2026-08-28 | Family B (`jli`) loader |
| 2026-09-09 – 2026-09-19 | Family E (CEF) loaders |

The shortcut metadata timestamps (2019–2024) are inherited from reused LNK templates and do not date the campaign.

## Indicators of Compromise

### Files

#### LNK Downloaders

| SHA-256 | Description |
|---|---|
| `49b36ccf7d44f039aad0f69068362586485a1f5c0f22ffb217f075306514420d` | LNK, PowerShell, `ncciapk[.]org`, CEF sideload |
| `ca5609a6ff44092131e5da8425b2d0c5152ac5e7adc42231aa4d2dc36d529559` | LNK, PowerShell, `pakonline[.]org`, CEF sideload |
| `660ad610b7ab9d090274cea9cc5f149c665d7343dad8c133ae559b2321a14244` | LNK, PowerShell, `peeca[.]site`, SAMLIB sideload |
| `045d995dee9b3fba080415be55c932f245582c44d70243fc3fbf0174fd3495bd` | LNK, PowerShell, `psca-gop[.]org`, SystemSettings sideload |
| `9b2637b8fefeedf8dca8a0ace491de05b6d937ea7463b48562cd1a0f25abb9f5` | LNK, PowerShell, `paksecurity[.]org`, SystemSettings sideload |
| `68345507d531ab2126baad7a71b8a729f0dfc993044b2c4575f4a1c000c22572` | LNK, conhost proxy, `fysat[.]org`, CEF sideload |
| `dbcf827b33a29d4911b08e4f380e65b1495ff97d6893e4ce568c67cd1a8bbc7d` | LNK, `Pester.bat` proxy, `navalinfo[.]org`, libvlc sideload |
| `d1ae51e18644263c9fdf618b285c978edb46507295faaf60062794011afb31b9` | LNK, conhost proxy, `cas-edu[.]org`, msdtc sideload |
| `2d3f634deb8247eb2b7b0f0e6d3b62d2d955d42924b72a6b61701d0c7a3a0173` | LNK, conhost proxy, `webrobt[.]org`, jli sideload |

#### Archives

| SHA-256 | Description |
|---|---|
| `9039b411d9ca8139efcad5718343f718e6664855ab699e9766e0d455e5031a73` | Encrypted RAR delivery archive |
| `fcd60ef9517fe156aa5abc13997740df871c27ae9798731740fa77138ff297af` | Encrypted RAR delivery archive |

#### Loaders

| SHA-256 | Description |
|---|---|
| `2febda7866434f87543d51c891c4fd0c43497945f639ae7b218d36ced31cbf4f` | Family F, fake `SAMLIB.dll`, `SamConnect`, reads `Cisco.lib` |
| `45ea0fa2f42936ae8888676cd153473a602cc3b1b4755d910fea737971a35f4f` | Family E, fake CEF DLL, embedded Patchwork RAT |
| `612e8059cc45737f4db8de60a717385f76d8360e430b51cc4c4144dadecb36c8` | Family E, fake CEF DLL, embedded Patchwork RAT |
| `b77054c1ad7c086bb8eae2628d7a97f8b7c2cdccbcc7bc2e3edc9d07ecdee663` | Family E, fake CEF DLL, embedded Patchwork RAT |
| `5d04a83ff52ce417bd2b206499f5632d134d7d1c3a5bcc6bd75cfcb171f2874d` | Family A, fake `libvlc.dll`, ChaCha20 shellcode loader |
| `c687a6ef531f51b47f16cf1b9f4ecebc8966aed5a378bbff5ef019a87f99f969` | Family A, fake `libvlc.dll`, ChaCha20 shellcode loader (v2) |
| `b0c3359d9341430714fa6f8a3589e247daa962458869acf738f2eac3e320efc7` | Family B, fake `jli.dll`, RC4 PE loader |
| `607f36ac0cef9c4dcc39b28237db3ccbc254827de7ea3a35b09ddefa267f0e4c` | Family C, `StartApplication` RC4 PE loader |
| `e9c0b441ba560883a941134fc3828f784fff6d25d50673dccda30f38f6c0ffc7` | Family C, `StartApplication` AES PE loader |
| `6d142127e10dc9bd88e804d0f71278540fa4278c85e6eac6bd6480151e9486a8` | Family D, fake `msdtctm.dll`, XOR shellcode loader |
| `1d534cc1f1bf100c5e55161302921335a0390ddb1614d17934d65a9d4741ce5c` | Shellcode loader |
| `7fae4743b98b05358de2610289622a7249951b7689890259ed6302d2329bd477` | Single-export Base64 loader DLL |
| `9a895caa1df13b16f263d296e18201cf65c87ad32d89d50260c199f66814c638` | Sideloading DLL |

#### Backdoors

| SHA-256 | Description |
|---|---|
| `7fca230e435ce866f06bda07b7fc62e2fcf5e5a73c85da4fa873c19ac846c97f` | Patchwork RAT |
| `6e4c0305c98e2d7296fd35a5e7fbc847e7bece3aae64937c90b3555a2c10db07` | Patchwork RAT |
| `5424b1ef2c2e86923bf13bbc580ac4b96fbc2e246422d6af40ccf573f0ececdb` | Patchwork RAT, decrypted from `45ea0fa2…` |
| `f8a24a5a304689636bc265f31ac2e0499111192776aed05ce7d6f2c883c6a2e0` | Patchwork RAT, decrypted from `612e8059…` |
| `3d463d1714edc6a0e8fb8146b931ac68ebaebd2356afd5c27b6bdf19774d7e58` | Patchwork RAT, decrypted from `b77054c1…` |

The host executables (`dpapimig.exe`, `cef_demo.exe`, `SystemSettings.exe`, `vlc.exe`, `java.exe`, `msdtc32.exe`) and the Visual C++ runtimes (`msvcp140.dll`, `vcruntime140.dll`) are legitimate files abused for sideloading. Do not use them as IOCs. Instead, flag them when they appear in `C:\Users\Public\` or `C:\Windows\Tasks\`.

### Network

| Indicator | Description |
|---|---|
| `ncciapk[.]org` | Lure and staging domain |
| `pakonline[.]org` | Lure and staging domain |
| `peeca[.]site` | Lure and staging domain |
| `psca-gop[.]org` | Lure and staging domain |
| `paksecurity[.]org` | Lure and staging domain |
| `fysat[.]org` | Lure and staging domain |
| `navalinfo[.]org` | Lure and staging domain |
| `cas-edu[.]org` | Lure and staging domain |
| `webrobt[.]org` | Lure and staging domain |
| `techmomentum[.]org` | Patchwork RAT C2 |

### Host

| Indicator | Description |
|---|---|
| `C:\Users\Public\Cisco.lib` | Encrypted payload, family F |
| `C:\Users\Public\readme.DAT` | Encrypted payload, family C |
| `C:\Users\Public\sys.ini` | Encrypted payload, family A |
| `C:\Windows\Tasks\editor.dat` | Encrypted payload, family D |
| `C:\Windows\Tasks\Update.dat` | Encrypted payload, family B |
| `C:\Users\Public\SAMLIB.dll` | Sideloaded DLL next to `dpapimig.exe` |
| `C:\Users\Public\cef_frame.dll` | Sideloaded DLL next to `cef_demo.exe` |
| `C:\Users\Public\SystemSettings.dll` | Sideloaded DLL next to `SystemSettings.exe` |
| `C:\Users\Public\libvlc.dll` | Sideloaded DLL next to `vlc.exe` |
| `C:\Windows\Tasks\msdtctm.dll` | Sideloaded DLL next to `msdtc32.exe` |
| `C:\Windows\Tasks\jli.dll` | Sideloaded DLL next to `java.exe` |
| Scheduled task `GoogleReport` | Persistence, runs every minute |
| Scheduled task `GoogleErrorReport` | Persistence, runs every minute |
| Scheduled task `GoogleUpdateTaskMachineBA` | Persistence, runs every minute |
| Scheduled task `GoogleUpdateTask` | Persistence |
| Scheduled task `MicrosoftEdgeUpdateTask` | Persistence, runs every minute |

The task names copy real Google and Microsoft updater tasks. They are suspicious only when the task action points to `C:\Users\Public\` or `C:\Windows\Tasks\`.

## MITRE ATT&CK Mapping

| Technique | ID | Description |
|---|---|---|
| Phishing: Spearphishing Attachment | T1566.001 | Archives containing LNK files |
| User Execution: Malicious File | T1204.002 | Victim opens the shortcut |
| Command and Scripting Interpreter: PowerShell | T1059.001 | LNK runs a PowerShell downloader |
| Obfuscated Files or Information | T1027 | Quote-split cmdlets, encrypted payload files |
| Ingress Tool Transfer | T1105 | Host EXE, DLL and payload downloaded |
| Scheduled Task/Job: Scheduled Task | T1053.005 | Minute-interval updater-named tasks |
| Masquerading: Match Legitimate Name or Location | T1036.005 | Google/Edge task names, DLL names |
| Hijack Execution Flow: DLL Side-Loading | T1574.002 | Signed hosts load malicious DLLs |
| Deobfuscate/Decode Files or Information | T1140 | Base64, RC4, ChaCha20, AES, XOR |
| Reflective Code Loading | T1620 | Manual-mapped PE payloads |
| Indicator Removal: File Deletion | T1070.004 | LNK deletes itself |
| Virtualization/Sandbox Evasion: System Checks | T1497.001 | Patchwork RAT VM checks |
| Screen Capture | T1113 | Patchwork RAT screenshots |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTP(S) C2 over WinINet |

## References

- Nextron Research on X: <https://x.com/nextronresearch/status/2067511175533776976>
- Anna Širokova, Rapid7, *Malware à la Mode: Tracking Dropping Elephant Tradecraft Through a China-Themed Loader Chain*: <https://www.rapid7.com/blog/post/tr-malware-tracking-dropping-elephant-tradecraft-china-themed-loader-chain>
- Rapid7 Dropping Elephant IOCs: <https://github.com/rapid7/Rapid7-Labs/blob/main/IOCs/Dropping%20Elephant/dropping-elephant-iocs.md>
- https://www.group-ib.com/blog/patchwork-exposed/
