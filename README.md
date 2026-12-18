# InferenceDoctor

InferenceDoctor explains what a supplied llama.cpp capture can establish about CPU execution or GPU offload. It is a passive Windows 11 x64 command-line tool: it does not run inference, find logs on its own, scan for models, or send reports anywhere.

## Run from the portable ZIP

Extract the **entire** Windows x64 ZIP to an ordinary local folder. Keep the executable, runtime files, and license notices together; do not copy out just the EXE. The ZIP is designed to run offline without installing .NET. Check its SHA-256 against the producer's digest received separately before using it.

```powershell
& 'C:\Tools\InferenceDoctor\InferenceDoctor.exe'
& 'C:\Tools\InferenceDoctor\InferenceDoctor.exe' --log 'C:\Logs\one-capture.txt'
```

No arguments reports DXGI adapter inventory and an inconclusive runtime verdict. `--log` reads only the named local regular file. Network paths, reparse points, and alternate data streams are not supported. The redacted Markdown goes to stdout; the app does not create a report file.

- `0`: the diagnostic report was produced, even if inconclusive because the capture was empty, malformed UTF-8, unfinished, unsupported, or contradictory.
- `2`: invalid arguments or file admission/read failure (for example not found, unsafe path, busy, changed, or over the input limits).
- `3`: the report could not be finished; a fixed diagnostic goes to stderr where available.
- `130`: cancelled before report publication.

### Supported capture profile

Supply an existing logger-only JSONL capture from one direct non-interactive `llama-completion` run at llama.cpp source revision `1579b02545274244eb159d204218d8dfab37baf0`. The source profile is one non-sharded decoder-only model and context on the CPU or CUDA route, with no replay, warmup, fit, draft, RPC, custom backend, or tensor overrides. The capture needs JSONL logger framing (`--log-jsonl`), the logger-only file sink (`--log-file`), verbosity 5, timestamps disabled, and perf diagnostics enabled. These are capture characteristics, not a launch command. Each entry is one JSON object with `type:"log"`, integer `time:0`, a `level`, and `msg`; generated text inside a `none` event is not diagnostic evidence. Ordinary text, mixed stdout, and unsupported or missing startup, assignment, work, or teardown records stay inconclusive.

The optional envelope starts with `InferenceDoctor-Capture/1`, then `gpu_intent=…` and `exit_code=…` on separate lines in that order, then exactly one logger-only JSONL body between `BEGIN LLAMA DIAGNOSTICS` and `END LLAMA DIAGNOSTICS`. Accepted intent values are `unknown`, `auto`, `cpu-none`, `cpu-layers-0`, `gpu-all`, and `gpu-layers:N` with a canonical decimal count from 1 to 4096. Exit is `unknown` or a canonical signed 32-bit decimal integer (no `+`, leading zeros, or `-0`); only `0` claims success. These fields are caller claims, not authenticated measurements.

A preferred CUDA layer assignment count is not actual GPU layer residency or proof that GPU kernels ran. Adapter inventory alone does not establish how a run executed. Review the report before sharing, and keep source captures private.

## Build and verification

Use the installed .NET SDK, PowerShell **7.4 or newer** (`pwsh`) on Windows, a new absolute output path under a private local parent directory, and an existing, explicitly approved Microsoft-feed NuGet config. The publisher creates the output directory as a unit and refuses any existing destination. Passing a config is the operator's attestation that the exact file and enabled feeds are approved; the presence of a default feed or a cached pack is not approval. The selected SDK's NuGet resolver consumes the checked restore graph, verifies the effective requests before resolving packages, and refuses sources, config files, cache paths or fallback folders outside the approved inputs. It does not create a feed config or fall back to another source.

```powershell
./scripts/Publish-Portable.ps1 -OutputRoot $privateOutput -NuGetConfig $approvedConfig
./scripts/Publish-Portable.ps1 -VerifyOnly -OutputRoot $privateOutput -ExpectedSha256 $producerSha
```

The producer emits a JSON receipt with `ZipPath` and `ZipSha256`; separately transfer that digest by a trusted local means. The ZIP includes the project MIT license and notices from the exact bundled .NET runtime pack. The checksum sidecar and inventory are kept outside the ZIP.

Archive, Native, CleanRuntime and Passivity are separate verification results. A fixture or developer run, success on Windows Arm64, or an archive marked x64 is not evidence that the program ran natively on x64, ran on a clean offline machine, or passed calibrated monitoring. Only an explicit `Pass` tied to the expected producer hash counts. `Unverified` indicates missing or unusable evidence; `Adverse` indicates an observed violation. Exit 0 alone is not acceptance. Tests, private captures, monitoring tools and raw traces do not ship in the ZIP.

### Developer self-tests and native ABI check

Run each script with `-SelfTest` to test the software without a real ZIP or host evidence:

```powershell
./scripts/Publish-Portable.ps1 -SelfTest
./tests/Test-WindowsNative.ps1 -SelfTest
./tests/Test-Portable.ps1 -SelfTest
```

For Native, build the neutral DXGI reference with an approved absolute path to the x64 Windows SDK compiler, from its approved developer environment. Set `$referenceSource` to the absolute `tests/DxgiReference.cpp` path. Put `$referenceExe` alone in its own fresh private directory and `$referenceObj` in separate private scratch. Do not copy the resulting tools into the package.

```powershell
& $approvedCl /nologo /EHsc /W4 /WX /MT $referenceSource "/Fo:$referenceObj" "/Fe:$referenceExe" /link dxgi.lib /MACHINE:X64
# Only proceed with the reference if the compiler exited 0.
$referenceSha = (Get-FileHash -LiteralPath $referenceExe -Algorithm SHA256).Hash.ToLowerInvariant()
./tests/Test-WindowsNative.ps1 -Stage BuildRunner -Zip $zip -ExpectedSha256 $producerSha -RunnerRoot $runnerRoot -NuGetConfig $approvedConfig
# Save RunnerInventorySha256 from the successful BuildRunner receipt as $runnerInventorySha.
./tests/Test-WindowsNative.ps1 -Stage Check -Zip $zip -ExpectedSha256 $producerSha -RunnerRoot $runnerRoot -ReferenceExe $referenceExe -EvidenceRoot $nativeRoot -RunnerInventorySha256 $runnerInventorySha -ReferenceSha256 $referenceSha
```

Keep the reference build and runner receipt digests separately from the tools; do not generate replacement digests from supplied binaries at check time. Use a genuine Windows 11 x64 target for `Check`. Do not elevate the harness or enable developer features to turn missing evidence into a pass. The checker verifies and holds the tool files during launch, records tool roles and digests separately from the product ZIP and payload, compares SDK and managed layout, brackets repeated app inventory with reference enumerations, and exercises local input protections through the DLL supplied by the producer ZIP. A VM can test interop, not physical GPU behavior.

### Clean and monitored sessions

Start a fresh private evidence directory outside the package, fixture directory and harness for each session. Run the tests on an approved, already isolated Windows 11 x64 test machine as an unprivileged user. For CleanRuntime use an approved portable self-contained `pwsh` outside the ZIP; do not install .NET or make the harness runtime discoverable. The child receives only a minimal environment, with `%SystemRoot%\System32` on `PATH`. Use the unchanged checked-in synthetic `01-cuda-partial.txt` fixture (LF and CRLF checkouts both work). Do not use actual logs.

```powershell
./tests/Test-Portable.ps1 -Stage RunCases -Gate CleanRuntime -Zip $zip -ExpectedSha256 $producerSha -Fixture $fixture -EvidenceRoot $cleanRoot
./tests/Test-Portable.ps1 -Stage VerifyEvidence -Gate CleanRuntime -Zip $zip -ExpectedSha256 $producerSha -Fixture $fixture -EvidenceRoot $cleanRoot
```

For the monitored session, use `-Gate Passivity` and a separate `$monitorRoot` in both commands. Start approved Process Monitor file/process capture and approved ETW/WFP network attribution **before** the harness launches the cases; capture through their exit. Network coverage must include attempted and failed or blocked access, DNS, IPv4/IPv6, TCP/UDP and loopback. Packet silence is not enough. Calibrate with a separately approved local control outside all app PID windows: confirm file/process visibility, including a decoy open, a missed open, a write and a child launch, as well as blocked and loopback connection attempts. Do not use an external endpoint. A human must review the private traces. Attribute to the exact app PID and UTC window, count attempts (including extra log-like opens that miss), and distinguish ordinary runtime/OS reads and named-input/ancestor metadata from unintended file reads or writes. `RunCases` never awards Passivity.

#### Private evidence records

Use JSON objects, UTC timestamps ending in `Z`, and lowercase SHA-256 values. A session is local operator evidence, not a signed attestation. Do not reuse baseline, cases, or traces across sessions. VerifyEvidence can run separately and needs no SDK/feed.

| File in the evidence directory | What it records |
|---|---|
| `isolation.json` (both) | `Version: 1`, `Source: "Observed"`, random 32-hex `SessionId` and `HostId`, `ZipSha256`, `WindowsBuild`, `WindowsClient`, `NativeMachine` (numeric AMD64 = 34404), `StartedUtc`, `EndsUtc`, and independently confirmed `OfflineConfirmed`, `Unprivileged`, `HarnessSeparated` booleans. |
| `clean-baseline.json` (CleanRuntime only) | Same version, source, session, host, ZIP and Windows build. Add `CheckedUtc` before the cases and `Checks` with individually confirmed `SystemRuntimeDirs`, `UserRuntimeDirs`, `SystemSdkDirs`, `UserSdkDirs`, `Registry32And64`, `NoDiscoverableModernDotnet`, `HarnessRuntimeSeparate`, `ChildPathSystem32Only`. Unknown is not clean. |
| `cases.json`, `cases.sha256` | Created by RunCases. Keep them unchanged. They bind the isolation (and baseline when present) to the exact ZIP, extracted EXE and payload, fixture, case IDs, PIDs, windows and integrity assertions. |
| `file-process.pml`, `network.etl`, `review.json` (Passivity only) | Private traces plus the human review below. Do not put traces in Git or paste them into reports. |

For `review.json`, use the same common binding fields as `clean-baseline.json`. Add `HumanReviewed`, `IsolationSha256`, `CaseManifestSha256`, and `FileProcessTrace` / `NetworkTrace` objects. For each trace record the `Role` (`FileProcess` or `Network`), `Sha256`, `StartedUtc`, `EndedUtc`, `DroppedEvents`, and boolean `Coverage` and `Controls` maps:

| Trace | `Coverage` keys | `Controls` keys |
|---|---|---|
| File/process | `ProcessCreate`, `FileRead`, `FileWrite`, `FailedFileOpen` | `ChildProcess`, `DecoyRead`, `FileWrite`, `MissingFileOpen` |
| Network | `Dns`, `IPv4`, `IPv6`, `Tcp`, `Udp`, `Loopback`, `FailedOrBlocked` | `LoopbackAttempt`, `BlockedAttempt` |

Record a `Calibration` object with the `Pid`, `StartedUtc`, `EndedUtc` and `ApprovedLocalOnly` of the separate control. In the `Observations` array, record one entry per case with `CaseId`, `Pid`, matching `StartedUtc` and `EndedUtc`, and booleans `ChildProcess`, `UnexpectedRead`, `UnexpectedWrite`, `UnexpectedOpenAttempt`, `NetworkAttempt`. These describe what was observed, not whether the session passed. Missing coverage cannot establish absence; a corroborated violation still counts when other evidence is missing. In addition to the case digest (`EvidenceSha256`), a CleanRuntime pass includes `BaselineSha256`; a Passivity pass includes `ReviewSha256`, `FileProcessTraceSha256`, and `NetworkTraceSha256`.
