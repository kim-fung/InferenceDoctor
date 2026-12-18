# Verification supervisor (test harness only)

This harness does not run inference and is not part of the portable ZIP. A software
test pass is not Archive, Native, CleanRuntime, Passivity, custody, monitors, or
physical GPU acceptance. Keep these decisions separate. The current Arm64
developer caller has already been found to be in an ambient Job Object. Do not
repeat the probe or try a live mode in that session.

**Live entry is fail-closed in this revision (`HarnessUnavailable`).** The
current staged-byte check does not establish exact NTFS source and ancestor
identity before all custody-critical imports and compilation. Do not remove
the refusal, use another entry point, or treat byte hashing alone as bootstrap
qualification. The live procedures below describe the checked design for a
future revision with an independently trusted first loader. Archive and the
no-launch software controls are separate.

## Order of operations

1. Obtain separate approval for an isolated, offline, unprivileged native Windows
   11 x64 environment with an independent operator stop/reset route. The operator
   supplies the approved tools, source revision, exact digests, private storage,
   and any required baseline or monitors. The harness does not change policy,
   token, network access, package sources, or monitor settings.
2. On that exact future host, provision the protected stage and ledger below.
   From the staged `tests` directory, use installed native x64 PowerShell 7.5 or
   later, without a profile or preloaded verifier types. Run `EligibilityOnly`
   only after separate authorization. Membership in **any** ambient job, failure
   to determine membership, unsupported console images, and elevated sessions
   are not eligible. Never retry under weaker flags.
3. In separately approved fixture sessions, run the real custody control, then
   the real pending-receipt control with independently calibrated Process Monitor.
   Review the exact bytes loaded, checked receipts, sharing denials, observation
   mappings and reconciliation. Record the qualification summaries independently;
   the harness does not self-issue them.
4. Only then authorize the appropriate ordinary Native or Portable lane with its
   own inputs. Native does not need Passivity monitors or the CleanRuntime
   baseline. A Passivity observation does not establish a clean runtime.
   Archive is still separately verified by the unchanged publisher.

```powershell
# Software: safe without eligibility or an operator root; starts no worker or measured process.
pwsh -NoLogo -NoProfile -File .\VerificationSupervisor.SelfTest.ps1 -Mode Software
pwsh -NoLogo -NoProfile -File .\Test-WindowsNative.ps1 -SelfTest
pwsh -NoLogo -NoProfile -File .\Test-Portable.ps1 -SelfTest

# Unavailable in this revision. Future independently approved eligible-host commands only.
pwsh -NoLogo -NoProfile -File .\VerificationSupervisor.SelfTest.ps1 -Mode EligibilityOnly
pwsh -NoLogo -NoProfile -File .\VerificationSupervisor.SelfTest.ps1 -Mode LiveCustody -EvidenceRoot <private-root>
pwsh -NoLogo -NoProfile -File .\VerificationSupervisor.SelfTest.ps1 -Mode LivePendingReceipt -EvidenceRoot <private-root>

# After independent review of the real pending capture, use the same fixture root.
# This starts only a fresh pinned receipt reader; it does not rerun custody.
pwsh -NoLogo -NoProfile -File .\VerificationSupervisor.SelfTest.ps1 -Mode LivePendingReceipt -ReviewPending -EvidenceRoot <private-root>
```

`LiveCustody` uses a fixed synthetic sentinel and an ordinary, bounded descendant
inside the same Job. While `fixture-pending.json` records root signal, live
descendant identity and nonempty accounting, independently verify that write and
rename of the pinned sentinel are denied and equivalent operations on the unpinned
control succeed. Release the descendant using create-new `release-descendant`
inside the positively owned scratch directory, or let its fixed bound expire.
Verify held recheck, root and empty-job proof, scratch cleanup and the terminal
record after the caller disconnects. The short fixture stop delay is bounded;
it never changes Windows signal, wait, membership or sharing results.

Run the competing-caller control with two independently approved fixture
sessions, distinct roots, and one registered environment. For the pre-START
control, the first session can set `HoldReservedForObserver: true`: the worker
writes `fixture-reserved.json` after the durable reservation. The first caller
waits at most 30 seconds for a create-new `fixture-start.json` with that exact
`RunId`. The second caller must not obtain START authority. For the accepted
control, `WithholdAckForObserver: true` suppresses only the fixture ACK. Observe
the durable disposition and actual pending/terminal records; also test caller
disconnect and expiry. Loss of the exclusive handle alone never clears a
reservation. Independent confirmation/reset is required for lost-owner cases;
do not deliberately kill only an owner with a potentially active child. A
model-only missing-ACK/lock-loss schedule is not qualification.

`LivePendingReceipt` runs a fixed benign open of the synthetic sentinel,
exceeds the capture cap, and briefly remains alive. Obtain the actual covered PML
birth and actor event. The worker must publish an authenticated pending snapshot
with unknown `EndedUtc` and a usable handle-derived `AliveThroughUtc`; otherwise
the positive control remains Unverified. Produce `review.json` and
`review-ambiguous.json` for the *same* manifest hash, run, case, source hash, birth
and event. Omit only the continuous lifecycle proof from the ambiguous mapping.
The fresh reader must return attributed fixture `Adverse` and then `Unverified`,
with no gate credit. Preserve a separate terminal reconciliation record. Never
amend the selected pending receipt with an end time.

## Operator provisioning

The fixed machine registry is `%ProgramData%\InferenceDoctorVerification` on
ordinary local NTFS. It contains `stages\<harness-digest>\tests`,
`stages\<harness-digest>\scripts`, and one environment-wide `ledger.bin`.
There is no per-session or per-output ledger. The registry and sources must have
trusted OS/administrator ownership and no untrusted write, delete, rename,
ownership or ACL capability. Use a fresh, create-new stage for reviewed bytes.
Do not install from a request, reuse a stage, or fall back to a checkout.

The exact source set is `scripts/PayloadLease.cs`, `scripts/Publish-Portable.ps1`,
`tests/Test-Portable.ps1`, `tests/Test-Portable.SelfTest.ps1`,
`tests/Test-WindowsNative.ps1`, `tests/VerificationCommon.ps1`,
`tests/VerificationProcess.cs`, `tests/VerificationSupervisor.ps1` and
`tests/VerificationSupervisor.SelfTest.ps1`. Compute SHA-256 from the exact
bytes and hash ordinal-sorted UTF-8 `relative/path<TAB>lowercase-sha256<LF>`
rows without BOM. Paths use forward slashes in these rows. The stage binding also
hashes the kernel volume/file IDs of the same files and the three stage
directories. The caller checks the worker's independent binding, not merely its
reported digest. Source and ancestry handles deny replacement throughout launch
and custody. The worker loads only the pinned entries, including the publisher
in library mode and the publisher's lazy, pinned lease helper. Loaded source
proof is checked on the actual staged run by the reviewer.

`ledger.bin` is pre-existing, administrator/OS-owned, and grants the harness
identity the read/write rights it needs, not delete or ACL/owner changes. Provision
it **only** before use or following the independent fencing procedure below. The
record is 512 bytes: the first 480 bytes are a UTF-8 `IDVR1` tab-separated row
zero-filled after its final field. The initial row fields in order are `IDVR1`,
environment ID, `0`, `Free`, `-`, `0`, `-`; there is no newline. The final 32 bytes
are the binary SHA-256 of the entire 480-byte body. The operator is responsible
for storage that honors flushes and forbids snapshot rollback while an old owner
could execute. Missing, unreadable, torn, mismatched and unresolved records are
not auto-created or reset.

The private evidence root is a dedicated pre-existing directory with a DACL
restricted to the operator/harness identity and trusted OS principals. The
harness checks ancestry, local file identity, ordinary file type and sharing.
The authority here is the approved isolated same-user harness boundary, not a
defense against an administrator, the OS, or malicious harness-equivalent code.
Keep raw captures and private marker values out of the repo and console receipts.

`supervisor-session.json` uses `Schema: InferenceDoctor.SupervisorSession/1` and
`Source: OperatorApproved`. It carries the approved `Lane`, `StartedUtc` and
`EndsUtc`, the lowercase 32-hex `EnvironmentId`, `HostId`, `SessionId`, the
`EnvironmentBinding` and `EvidenceBinding` (volume ID plus 128-bit file ID, in
lowercase hex), and the SHA-256 `HarnessDigest`, `StageBinding`, `PowerShellSha256`
and `ZipSha256`. Set `Offline`, `Isolated`, `Exclusive`, `IndependentlyResettable`
true only after checking those operator facts. The retained-handle probe needs
an approved conservative `ClockErrorMilliseconds` in the range 0–1000; the
harness does not calibrate it. Fixture sessions bind `ZipSha256` to the SHA-256
of UTF-8 `InferenceDoctor benign supervisor fixture/1` (no newline); that is a
fixture identifier, not a publisher ZIP digest. The pending fixture also binds
`IsolationSha256` to the exact approved isolation document. Portable binds the
approved `FixtureSha256` and the same approved host/session/ZIP as `isolation.json`.

Ordinary sessions also carry `LiveCustodySha256` and `LivePendingReceiptSha256`
of the fixed `live-custody.json` and `live-pending-receipt.json`. Those operator
records use `InferenceDoctor.Qualification/1`, `IndependentlyReviewed`, `Pass`,
the qualifying lane, `HarnessDigest`, `StageBinding`, `RunHeaderSha256`, `RunId`,
`HostId`, `EnvironmentId`, native machine 34404, `ReviewedUtc`, and true
`PublisherLoaded` and `LeaseCompiled`. Their `Controls` enumerate:

- Custody: `LoadedSources`, `RootSignal`, `DescendantInJob`, `PinnedWriteRenameDenied`,
  `UnpinnedControl`, `CallerDisconnected`, `TreeEmpty`, `ExactlyOnceCleanup`,
  `CompetingReservations`, `FenceBeforeReuse`.
- Pending receipt: `LoadedSources`, `FailedCapture`, `HandleAliveThrough`,
  `UnknownExit`, `SeparateReader`, `ActualCalibratedPml`, `CorroboratedAdverse`,
  `AmbiguousUnverified`, `NoGateCredit`, `TerminalReconciled`.

These are reviewed facts, not fields to populate simply because the executable
returned exit 0. Check the underlying protected run, hashes, role, time and host.

## Wire and custody states

The windowless worker uses inherited private stdin/stdout pipes and a separate
stderr handle. The measured console child receives only dedicated stdio and
EOF on stdin, not protocol, Job, process or lease handles. An explicit inherited
list and `CREATE_NO_WINDOW` avoid dependence on an inherited console or
pseudoconsole. No breakaway, elevation, service or network endpoint is used.

The wire uses a little-endian 32-bit length followed by at most 64 KiB of strict
UTF-8 JSON. The caller sends `CHALLENGE`, checks `HELLO` against its retained
kernel worker PID/birth and source identity, and sends `PREPARE`. The worker
writes, flushes and rereads `Reserved` on the exclusively held ledger before
`RESERVED`. Only a complete matching `START` commits the same generation,
before any measured launch. `ACK` follows commitment and is not proof of
cleanup. Each frame has the fixed version/sequence, role, run ID and nonce;
reservation messages also bind the generation. The nonce never enters evidence.
`PROGRESS`, `PENDING` and `TERMINAL` use the same channel and binding.

The caller's cutoff is monotonic (240 seconds, startup at most 10 seconds) and
does not extend if I/O stalls. Each measured process gets at most 30 seconds,
clipped to the lane, session approval and applicable isolation cutoffs and
measured from before creation. Cancellation, EOF and expiry seal dispatch or
request stop; closing the channel is not revocation
of accepted custody. Pending remains pending even if the caller or lock goes
away and the previous owner cannot be reconciled.

Each child is created suspended with the explicit Job-list attribute, in a new
kill-on-close Job. Before resume the worker records handle-derived birth, PID,
machine and suspended state. Capture drains the two capped 1 MiB streams with
strict UTF-8 independently from the lifecycle control. Failed capture, a
termination request or an exit-code query is not exit. Only checked root signal
and empty Job accounting permit recheck and release. A separate bounded
nonsignaled check on the retained process object can provide conservative
`AliveThroughUtc`, never an exit. The early wire notice and the one immutable
pending evidence snapshot are separate; stop is not delayed for the probe.
A crash or loss of the owner is a quarantine
incident, not proof of teardown.

## Evidence and reviews

`run-<run-id>/run.json` binds owner birth, registration/session, approval and
source stage. `launch-<case-id>.json` and `exit-<case-id>.json` bind the same child
instance, independently of stdout. A missing terminal exit does not replace a
valid launch identity, but no unbound exit or live prefix grants credit.
`teardown.json` records durable pre-reconciliation teardown without a Pass.
`terminal.json` records loaded sources, cleanup and disposition; a credit-bearing
receipt binds the teardown hash and exact generation only after confirmed Free.
Use only these fixed names and the documented fixture
records and markers. Raw diagnostic output is not written to these receipts.

`cases-pending.json` and `cases-pending.sha256` are immutable, partial, adverse-only.
`cases.json` and `cases.sha256` are the separate terminal pair, produced after
scratch cleanup. Both manifests use `InferenceDoctor.SupervisedCases/2` and bind
the run header hash, exact artifact, fixture, approval/session and per-case
instance. CleanRuntime selects a valid terminal pair first. Passivity selects
the exact manifest hash named in `review.json`, never an arbitrary path or a
newer manifest by inference. A torn pair is unavailable. Files are pinned to
one local handle for exact-byte hashing; typed input is capped at 256 KiB,
sidecars at 128 bytes and assessments at 32 typed inputs. A review has at most
256 events. Raw `file-process.pml`, `network.etl`, and optional
`network-birth.etl` are hashed, not parsed, with 256 MiB/source and 768 MiB total
caps. Per-file and shared cutoffs are 15 and 60 seconds respectively. Missing
or unbounded trace input cannot establish a finding, and cannot erase a finding
independently corroborated by its eligible sibling.

Review envelope `InferenceDoctor.SupervisedReview/2` preserves the
`isolation.json` host, session, ZIP and Windows binding, and adds `RunId`,
`IsolationSha256`, `CaseManifestSha256`, `HumanReviewed`, `FileProcessTrace`,
`NetworkTrace` and a bounded `Events` array. Each branch states `Role`, `Profile`,
`CaptureId`, `BootId`, `Sha256`, calibrated `StartedUtc`/`EndedUtc`, `DroppedEvents`,
`ClockCalibrated`, `Coverage`, `Controls`, and its independently reviewed
`Calibration` and `CaseCoverage` for complete absence evidence. Each event
carries its `RunId`, `CaseId`, `Role`, `SourceSha256`, `CaptureId` and `BootId`.
Its `Birth` and `Event` records carry original `Row`, source hash, normalized
`Utc`, bounded `ErrorTicks`, and subject/actor PID. Reviewers retain raw details.
An event also carries `Operation`, `Outcome` (Attempted, Allowed, Blocked or
Failed), neutral `Classification`, and checked `NoConflictingExitOrReuse`.
Birth carries independently substantiated `UniqueBirth` and `OrderReviewed`.

- `ProcmonPml/1`: source process-start/lifetime records map the subject birth;
  file operations map the actor, including failed opens. A process-create row
  maps the creator as actor and the spawned instance separately. Do not use a
  list index, path, process name, or spawned PID as an instance key. Calibrate
  date, timezone offset, clock and precision against the actual PML records.
  A `Child` classification requires a `ProcessCreate` and a separate `Spawned`
  birth row (source hash, capture/boot IDs, subject PID, UTC/error interval,
  `UniqueBirth` and `CreatorLinkReviewed`). An unmapped creation or unsupported
  role/classification prevents absence credit.
- `EtwKernelNetwork/1`: use the documented kernel payload subject PID and creation
  time, never the ETW emitter PID. Keyed attribution needs a matching documented
  `KernelProcessStartKey` on both original source rows, in the same capture/boot;
  the event asserts `KeyOnSourceRow` only when independently seen. Never add keys
  via a PID join or substitute flow IDs for process keys.
- `WfpAudit/1`: validate operation timing, not just audit delivery time. Keyless
  WFP evidence uses a separately hash-linked actual birth stream
  (`BirthSha256`, `BirthStartedUtc`, `BirthEndedUtc`, `BirthClockAligned`,
  `OperationTimeCalibrated`), same capture and
  boot. Review direction, protocol, address family, DNS and loopback as
  applicable; allow/block and attempts both count. Unsubstantiated provider
  versions or ambiguous clock conversions don't establish an event.

A keyless observation needs `Lifecycle` with the original source hash,
continuous/loss-free/unfiltered/order-reviewed coverage and start/end. Its
entire event interval must be after the latest plausible birth and inside the
worker's conservative live prefix, continuous capture/lifecycle coverage and
isolation. No competing birth or conflicting exit can be ignored. A valid keyed
event still needs exact birth correlation and coverage of the specific event
with no contradictory reuse. No positive-only path establishes absence.
The entire birth uncertainty interval and any claimed lifecycle coverage must
fit inside the calibrated bounds of the source cited for that evidence.
Pass needs complete cases, timed root exit, empty Job, integrity and cleanup;
Passivity also needs both independent calibrated reviewed branches. An
attributable Adverse can survive an unavailable branch or a capture fault.

## Recovery

After a pending or lost-owner receipt, quarantine the environment and retain
the durable reservation and journal. Identify the exact run from the protected
journal. If the owner remains reachable, create a fixed `stop` file under that
run directory containing only the matching run ID (no newline). This asks for
stop; it is not proof of exit or authority to release pins.

If durable disarm or authenticated reconciliation is not observed within two
additional minutes, or if the owner crashed, the responsible operator stops
and resets that isolated environment out-of-band. Never force-kill only the
custodian, kill by a reused PID, delete around locks, bypass the ledger, or
assume a missing ACK or process means exit. Only independent confirmation that
the exact previous environment/session is shut down and unable to run permits
manual reconciliation of the held record and removal of positively owned
scratch after revalidation. Keep the prior journal, mark recovery Unverified,
preserve measured Adverse, and use a fresh separately approved session and
evidence root for any later run.
