# Phoenix Stereo: extended static decompilation review

## Finding

The identified malicious behavior is Discord credential gathering and data exfiltration in `phoenix_stereo_hook.dll`. The watcher EXE injects this sibling DLL into selected Discord Phoenix processes. This review did not identify Roblox session-cookie theft, browser password-database collection, a remote-command handler, or a separate RAT payload in the code paths examined. That is not a proof that every possible malicious behavior is absent.

The reconstruction is incomplete. The accompanying export and retry status files identify functions that did not decompile. Generated C is approximate pseudocode with inferred types and warnings, not recovered original source or a buildable replacement.

## Artifact identity and method

| Artifact | SHA-256 |
|---|---|
| phoenix_stereo_hook.dll | f21cdf46710ac5e10e93697dfb6fa1796ea743f062f4357ef9dc8855de82d030 |
| phoenix-stereo.exe | fbf201316f8a2293535dfd9052ead6e2ffecf8cbbb131e7a112f7ae68bf4868b |

Both match the previously installed files and the publisher's v1.4.0 release. Release identity does not establish safety. The suspect programs were not executed or loaded into Discord during this investigation. No connection was made to the collection endpoint.

The review used PE metadata/import inspection, ASCII/UTF-16 string inspection, annotated x64 disassembly, Ghidra 12.2 automatic analysis and function decompilation, source comparisons, and bounded retries of failed functions. The Ghidra archive's SHA-256 matched the digest published in the official NationalSecurityAgency/ghidra GitHub release metadata.

## Additional sensitive access confirmed

At DLL RVA `0x39cb0`, the collector calls `CredEnumerateW(NULL, 0, ...)`. This enumerates the current logon session's stored credential set; it is not restricted by an operating-system filter to Discord. Microsoft documents that a NULL filter returns all credentials: https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credenumeratew .

In the traced loop, the code converts/lowercases each target name and checks it against the 17-byte string `token.com.discord`. Only after the check passes does it read the credential-blob pointer and size. On x64 these correspond to the CREDENTIALW fields at offsets 0x28 and 0x20. The structure is documented at https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw .

Therefore, this component does access Windows Credential Manager, but the identified secret-consumption path selects Discord credentials. No sending path for all enumerated non-Discord credential records was identified. The distinction matters: enumeration alone is not proof that every credential was transmitted, and administrator privileges were not a boundary limiting it to Discord.

The collector also references local storage for Discord stable/PTB/Canary/development and Phoenix variants. Its scope can include locally saved Discord accounts, not only the currently active account. If multiple Discord accounts were saved, secure each potentially affected account.

## Identified behavior

| Area | What was found |
|---|---|
| DLL initialization | DllMain starts a worker thread; the same DLL performs real audio-hook and overlay work. |
| Credential gathering | Discord request-header/plaintext interception, Discord-specific local storage, and the Credential Manager loop described above. |
| Snapshot building | Discord profile and contact details, friends/relationships, guilds, saved payment-method metadata, and payment history. |
| Account-change interception | Separate update payload fields for captured Discord old/new passwords and TOTP setup secret. Presence of fields is not proof that values were captured for the user. |
| Exfiltration | Encrypted payload submitted to the default receiver `hsw[.]uncablevga[.]workers[.]dev`, path `/siteverify`, port 443, using POST. Environment variables can override destination settings. |
| Receiver response | The traced sender checks delivery/storage acknowledgment strings. No shell-command dispatcher was identified in that response path. |
| Dynamic APIs | Identified lookups concern overlay DPI, temporary paths, thread names, and Rust stack-trace/error support. |
| Screen-related API | The BitBlt call examined is in the overlay's paint path, followed by EndPaint. Its presence is not evidence of screenshot theft. |
| Software updates | Can download a release archive, stage replacement EXE/DLL files, launch hidden PowerShell for extraction/swapping, and restart the watcher. This is a real capability to install replacement code; it does not by itself identify an additional RAT. |
| Persistence in scripts | The reviewed installer registers the watcher in the current user's Run key. No separate service or scheduled-task installation was identified in the paths reviewed. |

The earlier runtime log reported captured Discord tokens and successful snapshot sends of about 41 KB. Exact outbound plaintext was not retained. Static payload fields establish capability; they do not prove every field was populated or reveal all data actually stored by the receiver.

## Non-Discord theft checks

The review checked both artifacts for Roblox/ROBLOSECURITY markers, browser profile and cookie/password database names, DPAPI/browser-decryption calls, SQLite/browser-store access, clipboard/keylogging APIs, credential-store access, process injection/launch calls, downloaded payload paths, and network send/response handling. It also examined indirect API resolution and functions referencing sensitive imported APIs.

No Roblox-cookie collection or browser-wide password theft implementation was identified. No separate remote-desktop/shell controller or distinct RAT installation path was identified. Absence of familiar strings or imports is not sufficient proof by itself, which is why the review also traced control flow and sensitive API callers.

## Decompilation limits

Initial Ghidra export:

- DLL: 1,729 non-external functions attempted; 1,718 produced C-like output and 11 failed.
- EXE: 862 non-external functions attempted; 857 produced C-like output and 5 failed.

The DLL retry recovered one failed function, RVA 0x20220: a four-way audio-profile settings switch matching the published Clean/Vocal/Music/Boost profiles. Ten DLL functions remained unresolved after bounded retries. All five initially failed EXE functions remained unresolved on retry, including the large main function at RVA 0x3cd0, retried with a 120-second decompilation limit. Effective output counts are 1,719/1,729 DLL functions and 857/862 EXE functions; these counts are not completeness guarantees. The failed areas are material limits, particularly the EXE's main function. Assembly-level examination of that function is available, but it is not a substitute for a complete source reconstruction.

Remaining DLL RVAs: `0x8820`, `0xa340`, `0xa9d0`, `0x1cd40`, `0x1e760`, `0x3df30`, `0x5e420`, `0x68690`, `0x728a0`, `0x73a60`.

Remaining EXE RVAs: `0x3cd0`, `0x2e310`, `0x2e660`, `0x2ea30`, `0x34f20`.

The retry status files and `coverage.json` preserve these limits. Failures were caused by decompiler instruction/flow errors and a main-function timeout; they do not themselves prove that the failed functions contain additional malicious behavior.

Function counts include runtime/helper functions and do not measure how much malicious behavior has been excluded. Even output marked OK may contain decompiler warnings or inaccurate inferred types. Functions without recognized boundaries and runtime-dependent/indirect behavior may not be fully represented. Disassembly of the originally failed functions is included as a cross-check.

This review cannot establish what the remote receiver did with the data, identify every historical action on the PC, verify all installed software, or certify that the restored PC is clean. A complete malware investigation would need additional host/network evidence and potentially controlled isolated analysis. No claim of a fully recovered source tree or an exhaustive proof of safety is made.

## Files in the analysis bundle

- Full initial Ghidra C-like exports for the EXE and DLL.
- Initial per-function success/failure tables.
- Supplemental bounded-retry output and status files.
- Annotated assembly for originally unresolved functions.
- Sensitive function/API indexes and coverage summary.
- This findings report.

The bundle contains text analysis only, not the suspect EXE or DLL. Pseudocode is provided as evidence for review and must not be treated as safe software to compile or run.
