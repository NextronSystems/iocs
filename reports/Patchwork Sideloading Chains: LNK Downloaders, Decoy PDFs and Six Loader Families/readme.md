# Patchwork BADNEWS Campaigns: Nextron Detection Coverage

On 3 December 2026, the Group-IB Threat Intelligence team published [Patchwork Exposed: Revealing the Tradecraft and Operations](https://www.group-ib.com/blog/patchwork-exposed/). The report documents a series of 2026 Patchwork phishing campaigns against government, telecommunications and internet service provider organisations in Pakistan and neighbouring countries. Group-IB found two exposed operator workspaces and tied them to these phishing operations, which deliver the BADNEWS backdoor through LNK files and DLL sideloading.

We thank Group-IB for their detailed research and for publishing their indicators. We ran the samples from their report that we could obtain through THOR. This page shows which of our existing rules detect them. Most of these rules were written well before the report came out.

Earlier in 2026, Rapid7 described a closely related chain in [Malware à la Mode: Tracking Dropping Elephant Tradecraft Through a China-Themed Loader Chain](https://www.rapid7.com/blog/post/tr-malware-tracking-dropping-elephant-tradecraft-china-themed-loader-chain). In June we [noted on X](https://x.com/nextronresearch/status/2067511175533776976) that our rules already covered 44 LNK files from this tradecraft, the oldest from May 2023.

## About Patchwork

Patchwork is an India-nexus threat actor. Other vendors track it as Dropping Elephant and APT-Q-36.

- **Activity:** at least since 2015.
- **Targets:** espionage against government, defence, diplomatic and research organisations across South Asia and China, with a long-standing focus on Pakistan.
- **Name:** the group is known for patching together code copied from public sources, which gave it its name.
- **Signature backdoor:** BADNEWS, in use since 2016. It is still the final payload in the 2026 campaigns Group-IB describes.

Patchwork changes its loaders and infrastructure often, but its delivery tradecraft has stayed stable for years. That tradecraft is LNK files with obfuscated PowerShell, decoy documents, DLL sideloading and updater-named scheduled tasks. This is why rules written for the technique keep catching new campaigns.

## Summary

- We obtained 26 of the 36 files listed in Group-IB's IOC section.
- Our existing rules detect 16 of these 26 files:
  - all 9 LNK downloaders;
  - both password-protected RAR archives;
  - the 2 BADNEWS backdoor payloads;
  - 3 of the loaders.
- The LNK rules detect the obfuscated PowerShell technique itself, not specific hashes or domains. They have caught this tradecraft for years before these campaigns.
- Group-IB calls the final payload BADNEWS. Our `Patchwork_RAT` rules detect it.

## Attack Chain in Brief

Group-IB describes the full chain in detail. In short:

1. A phishing email delivers a password-protected RAR archive that contains an LNK file.
2. The LNK file runs obfuscated PowerShell. The script opens a decoy document, downloads a legitimate executable together with a malicious DLL, and registers a scheduled task named after a Google or Microsoft Edge updater.
3. The task runs the executable every minute. The executable sideloads the DLL, which decrypts BADNEWS and runs it in memory.

Our rules cover three stages of this chain: the delivery archive, the LNK downloader, and the BADNEWS payload. Detection at the LNK stage stops the chain before any payload is downloaded.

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
| [APT_MAL_Patchwork_RAT_Apr23](https://valhalla.nextron-systems.com/info/rule/APT_MAL_Patchwork_RAT_Apr23) | BADNEWS backdoor |
| [MAL_APT_Patchwork_RAT_Dec24](https://valhalla.nextron-systems.com/info/rule/MAL_APT_Patchwork_RAT_Dec24) | BADNEWS backdoor (embedded in loaders) |

### Rule Age

Most of the LNK and archive rules date from 2021 to 2024, and the Patchwork RAT rule from April 2023. These rules detected the 2026 samples without any update, because they target techniques and code that Patchwork keeps reusing, not campaign-specific hashes or infrastructure.

## Detected Samples

Filenames are as listed in Group-IB's report.

| SHA-256 | Filename | Stage |
|---|---|---|
| `49b36ccf7d44f039aad0f69068362586485a1f5c0f22ffb217f075306514420d` | `Bank_Requisition.lnk` | LNK downloader |
| `ca5609a6ff44092131e5da8425b2d0c5152ac5e7adc42231aa4d2dc36d529559` | `Suspention.lnk` | LNK downloader |
| `660ad610b7ab9d090274cea9cc5f149c665d7343dad8c133ae559b2321a14244` | `Application_Form.lnk` | LNK downloader |
| `045d995dee9b3fba080415be55c932f245582c44d70243fc3fbf0174fd3495bd` | `Report_2026.lnk` | LNK downloader |
| `9b2637b8fefeedf8dca8a0ace491de05b6d937ea7463b48562cd1a0f25abb9f5` | `FAKE_CAPTCHA.lnk` | LNK downloader |
| `68345507d531ab2126baad7a71b8a729f0dfc993044b2c4575f4a1c000c22572` | `AIRMed26.lnk` | LNK downloader |
| `dbcf827b33a29d4911b08e4f380e65b1495ff97d6893e4ce568c67cd1a8bbc7d` | `84578.lnk` | LNK downloader |
| `d1ae51e18644263c9fdf618b285c978edb46507295faaf60062794011afb31b9` | `ICASSE2026.lnk` | LNK downloader |
| `2d3f634deb8247eb2b7b0f0e6d3b62d2d955d42924b72a6b61701d0c7a3a0173` | `P26SPF211985.lnk` | LNK downloader |
| `9039b411d9ca8139efcad5718343f718e6664855ab699e9766e0d455e5031a73` | `Advisory_2026.rar` | Delivery archive |
| `fcd60ef9517fe156aa5abc13997740df871c27ae9798731740fa77138ff297af` | `PICT.rar` | Delivery archive |
| `1d534cc1f1bf100c5e55161302921335a0390ddb1614d17934d65a9d4741ce5c` | `SAMLIB.dll` | Loader |
| `7fae4743b98b05358de2610289622a7249951b7689890259ed6302d2329bd477` | `tdc4ro4c1.exe` | Loader |
| `9a895caa1df13b16f263d296e18201cf65c87ad32d89d50260c199f66814c638` | `xzn7v8.exe` | Loader |
| `7fca230e435ce866f06bda07b7fc62e2fcf5e5a73c85da4fa873c19ac846c97f` | `stage2.dll` | BADNEWS backdoor |
| `6e4c0305c98e2d7296fd35a5e7fbc847e7bece3aae64937c90b3555a2c10db07` | `stb7cn3q.exe` | BADNEWS backdoor |

Several of the sideloading DLLs (`cef_frame.dll`) carry BADNEWS encrypted inside them. We decrypted three of these embedded payloads. Our BADNEWS rules detect all three once they are decrypted:

| SHA-256 | Description |
|---|---|
| `5424b1ef2c2e86923bf13bbc580ac4b96fbc2e246422d6af40ccf573f0ececdb` | BADNEWS, decrypted from `cef_frame.dll` (`45ea0fa2…`) |
| `f8a24a5a304689636bc265f31ac2e0499111192776aed05ce7d6f2c883c6a2e0` | BADNEWS, decrypted from `cef_frame.dll` (`612e8059…`) |
| `3d463d1714edc6a0e8fb8146b931ac68ebaebd2356afd5c27b6bdf19774d7e58` | BADNEWS, decrypted from `cef_frame.dll` (`b77054c1…`) |

## Hunting Tips

- LNK files that start `powershell.exe` or `conhost.exe` with cmdlet names split by quotes, such as `iw''r`.
- Signed or well-known executables running from `C:\Users\Public\` or `C:\Windows\Tasks\` with a DLL of the same name next to them (`SAMLIB.dll`, `jli.dll`, `libvlc.dll`, `cef_frame.dll`, `SystemSettings.dll`, `msdtctm.dll`).
- Scheduled tasks named `GoogleReport`, `GoogleErrorReport`, `GoogleUpdateTaskMachineBA`, `GoogleUpdateTask` or `MicrosoftEdgeUpdateTask` whose action points into either of those folders.
- Data files in those folders that the sideloaded DLLs read, such as `Cisco.lib`, `readme.DAT`, `sys.ini`, `Update.dat` and `editor.dat`.

The full list of domains, URLs and IP addresses is in Group-IB's report.

## References

- Group-IB Threat Intelligence, *Patchwork Exposed: Revealing the Tradecraft and Operations*, 3 December 2026: <https://www.group-ib.com/blog/patchwork-exposed/>
- Anna Širokova, Rapid7, *Malware à la Mode: Tracking Dropping Elephant Tradecraft Through a China-Themed Loader Chain*: <https://www.rapid7.com/blog/post/tr-malware-tracking-dropping-elephant-tradecraft-china-themed-loader-chain>
- Nextron Research on X: <https://x.com/nextronresearch/status/2067511175533776976>
