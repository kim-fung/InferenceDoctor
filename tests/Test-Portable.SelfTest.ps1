function Test-PendingReceiptSoftware {
    if (!(Get-Command Select-SupervisedManifest -ErrorAction SilentlyContinue)) {
        throw 'Expected an immutable hash-selected pending snapshot; no supervised selector was found.'
    }
    function Assert-PendingModel($Condition, [string]$Label) { if (!$Condition) { throw $Label } }
    function Convert-ModelDocument($Doc, [string]$Name) {
        Convert-PortableEvidenceBytes ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Doc -Depth 21 -Compress))) $Name
    }
    $run = '1' * 32
    $id = '2' * 32
    $identity = @{ RunId = $run; RunHeaderSha256 = 'f' * 64; ZipSha256 = 'b' * 64; PayloadDigest = 'c' * 64
        FixtureSha256 = 'd' * 64; ExeSha256 = 'e' * 64; IsolationSha256 = 'a' * 64 }
    $binding = @{ Version = 1; Source = 'Fixture'; SessionId = ('3' * 32); HostId = ('4' * 32)
        ZipSha256 = $identity.ZipSha256; WindowsBuild = 26100 }
    $isolation = $binding.Clone()
    $isolation.StartedUtc = '2026-01-01T10:00:00Z'; $isolation.EndsUtc = '2026-01-01T11:00:00Z'
    $isolation.WindowsClient = $true; $isolation.NativeMachine = 0x8664
    $isolation.OfflineConfirmed = $true; $isolation.Unprivileged = $true; $isolation.HarnessSeparated = $true
    $born = '2026-01-01T10:01:00Z'
    $child = @{ CaseId = $id; Role = 'Product'; Pid = 43; StartedUtc = $born; EndedUtc = $null
        AliveThroughUtc = '2026-01-01T10:01:02Z'; AliveThroughSource = 'RetainedHandle'; RootSignaled = $false; TreeEmpty = $false
        WindowsBuild = 26100; WindowsClient = $true; NativeMachine = 0x8664; ProcessMachine = 0
        Resume = 'Resumed'; Capture = 'Overflow'; Stop = 'StopRequested'; Protection = 'Held'; PinnedAtLaunch = $true
        ZipSha256 = $identity.ZipSha256; PayloadDigest = $identity.PayloadDigest; ExeSha256 = $identity.ExeSha256 }
    $case = @{ Id = $id; Kind = 'NoLog'; RunId = $run; Process = $child; Integrity = 'Held'
        ExeSha256 = $identity.ExeSha256; FixtureSha256 = $identity.FixtureSha256 }
    $manifest = $binding + @{
        Schema = 'InferenceDoctor.SupervisedCases/2'; State = 'Pending'; Provenance = 'Software'; RunId = $run
        RunHeaderSha256 = $identity.RunHeaderSha256; PayloadDigest = $identity.PayloadDigest; ExeSha256 = $identity.ExeSha256
        FixtureSha256 = $identity.FixtureSha256; IsolationSha256 = $identity.IsolationSha256; Cases = @($case)
    }
    $pending = Convert-ModelDocument $manifest 'cases-pending.json'
    $sidecar = Convert-PortableEvidenceBytes ([Text.Encoding]::UTF8.GetBytes($pending.Sha + "`n")) 'cases-pending.sha256'
    $identity.CaseManifestSha256 = $pending.Sha
    $terminal = $manifest.Clone()
    $terminal.State = 'Terminal'
    $later = Convert-ModelDocument $terminal 'cases.json'
    $laterSha = Convert-PortableEvidenceBytes ([Text.Encoding]::UTF8.GetBytes($later.Sha + "`n")) 'cases.sha256'
    $selected = Select-SupervisedManifest $later $laterSha $pending $sidecar $pending.Sha -Passivity -Provenance Software
    Assert-PendingModel ($selected.Sha -ceq $pending.Sha -and $selected.Value.State -ceq 'Pending' -and
        $selected.Value.Cases[0].Process.Pid -eq 43 -and $null -eq $selected.Value.Cases[0].Process.EndedUtc) 'Pending identity was changed.'
    Assert-PendingModel (!(Select-SupervisedManifest $later $laterSha $pending $laterSha $pending.Sha -Passivity -Provenance Software)) 'Torn pair was selected.'
    Assert-PendingModel (!(Select-SupervisedManifest $null $null $pending $sidecar $pending.Sha -Passivity)) 'Model evidence entered a live reader.'
    Assert-PendingModel ((Select-SupervisedManifest $later $laterSha $pending $sidecar '' -Provenance Software).Sha -ceq $later.Sha) 'Terminal should be preferred without an explicit review selector.'
    $source = '5' * 64
    $trace = @{ Role = 'FileProcess'; Sha256 = $source; Profile = 'ProcmonPml/1'
        CaptureId = '6' * 32; BootId = '7' * 32; StartedUtc = '2026-01-01T10:00:30Z'; EndedUtc = '2026-01-01T10:05:00Z'
        ClockCalibrated = $true; Coverage = @{ FailedFileOpen = $true } }
    $event = @{ CaseId = $id; RunId = $run; Role = 'FileProcess'; SourceSha256 = $source
        CaptureId = $trace.CaptureId; BootId = $trace.BootId
        Birth = @{ SourceSha256 = $source; Row = 'birth:1'; SubjectPid = 43; Utc = $born; ErrorTicks = 0
            CaptureId = $trace.CaptureId; BootId = $trace.BootId; UniqueBirth = $true; OrderReviewed = $true }
        Event = @{ Row = 'event:2'; SourceSha256 = $source; Utc = '2026-01-01T10:01:01Z'; ErrorTicks = 1
            ActorPid = 43; NoConflictingExitOrReuse = $true; Outcome = 'Blocked'; Operation = 'FailedFileOpen'; Classification = 'UnexpectedFile' }
        Lifecycle = @{ SourceSha256 = $source; StartedUtc = $trace.StartedUtc; EndedUtc = $trace.EndedUtc
            Continuous = $true; LossFree = $true; Unfiltered = $true; OrderReviewed = $true } }
    $review = $binding + @{ Schema = 'InferenceDoctor.SupervisedReview/2'; HumanReviewed = $true
        RunId = $run; CaseManifestSha256 = $pending.Sha; IsolationSha256 = $identity.IsolationSha256
        FileProcessTrace = $trace; Events = @($event) }
    $cases = Get-SupervisedCaseAssessment $selected.Value $isolation $identity
    $selected.Value.Cases[0].Assertions = Get-CaseAssertions NoLog @{
        CaptureStatus = 'Overflow'; Stop = 'StopRequested'; Stdout = $null; Stderr = 'ID_PRIVATE_MODEL'; ExitCode = $null
    } ''
    $partial = Get-SupervisedCaseAssessment $selected.Value $isolation $identity
    Assert-PendingModel ($partial.PrivacyLeak -and !$partial.RuntimeFailure -and !$partial.Complete) 'A validated sibling privacy signal was lost or missing fields fabricated a smoke failure.'
    $selected.Value.Cases[0].Remove('Assertions')
    $later.Value.Cases[0].Process.EndedUtc = '2026-01-01T10:01:03Z'
    $later.Value.Cases[0].Process.RootSignaled = $true
    $bound = $identity + @{ CheckedCases = [Collections.Generic.HashSet[string]]::new()
        CheckedLifecycle = [Collections.Generic.HashSet[string]]::new() }
    $null = $bound.CheckedCases.Add($id)
    $open = Get-SupervisedCaseAssessment $later.Value $isolation $bound
    Assert-PendingModel (!$open.Complete -and $open.Cases.ContainsKey($id) -and !$open.Cases[$id].Process.EndedUtc -and
        !$open.Cases[$id].Process.AliveThroughUtc -and $later.Value.Cases[0].Process.EndedUtc) 'Missing exit did not preserve an independent launch with unknown lifecycle.'
    $raw = @{ FileProcess = $source; Network = $null }
    $actual = Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw
    Assert-PendingModel (!$cases.Complete -and !$actual.Complete -and $actual.Violation -ceq 'UnexpectedFileActivity') 'Keyless live prefix did not preserve the file signal independently.'
    $trace.Coverage.ProcessCreate = $true
    $event.Event.Operation = 'ProcessCreate'
    $event.Event.Classification = 'Child'
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw).Violation) 'An unbound spawned instance was accepted.'
    $event.Spawned = @{ SourceSha256 = $source; Row = 'birth:3'; SubjectPid = 44; Utc = $event.Event.Utc; ErrorTicks = 1
        CaptureId = $trace.CaptureId; BootId = $trace.BootId; UniqueBirth = $true; CreatorLinkReviewed = $true }
    Assert-PendingModel ((Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw).Violation -ceq 'ChildProcessObserved') 'A corroborated child was ignored.'
    $event.Event.Operation = 'FailedFileOpen'
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw).Violation) 'A file open was classified as child creation.'
    $event.Event.Classification = 'UnexpectedFile'
    $event.Remove('Spawned')
    $trace.StartedUtc = '2026-01-01T10:01:00.5Z'
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw).Violation) 'A capture starting after birth proved a keyless prefix.'
    $trace.StartedUtc = $event.Lifecycle.StartedUtc
    $event.Lifecycle.Continuous = $false
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw).Violation) 'A keyless PID-only event was accepted.'
    $event.Lifecycle.Continuous = $true
    $event.Event.Utc = $child.AliveThroughUtc
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw).Violation) 'An event extending past the live prefix was accepted.'
    $event.Event.Utc = '2026-01-01T10:01:01Z'
    $event.Birth.SubjectPid = 44
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $raw).Violation) 'Another process birth was accepted.'
    $event.Birth.SubjectPid = 43
    $previousRole = $event.Role
    $event.Role = 'Network'
    $event.Event.Operation = 'Tcp'
    $event.Event.Classification = 'NetworkAttempt'
    $event.Event.KeyNamespace = 'KernelProcessStartKey'
    $event.Event.InstanceKey = '1' * 16
    $event.Event.KeyOnSourceRow = $true
    $event.Birth.KeyNamespace = 'KernelProcessStartKey'
    $event.Birth.InstanceKey = '1' * 16
    $event.Lifecycle = $null
    $review.NetworkTrace = $trace.Clone()
    $review.NetworkTrace.Role = 'Network'
    $review.NetworkTrace.Profile = 'EtwKernelNetwork/1'
    $review.NetworkTrace.Coverage = @{ Tcp = $true }
    $networkOnly = Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases @{ FileProcess = $null; Network = $source }
    Assert-PendingModel (!$networkOnly.Complete -and $networkOnly.Violation -ceq 'NetworkAttemptObserved') 'Keyed ETW event lost with unavailable file sibling.'
    $review.NetworkTrace.StartedUtc = '2026-01-01T10:01:00.5Z'
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases @{ Network = $source }).Violation) 'An out-of-capture keyed birth was accepted.'
    $review.NetworkTrace.StartedUtc = $trace.StartedUtc
    $event.Event.KeyOnSourceRow = $false
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases @{ Network = $source }).Violation) 'A join-injected key was accepted.'
    $event.Event.KeyOnSourceRow = $true
    $event.Birth.KeyNamespace = 'ProviderLocalPidKey'
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases @{ Network = $source }).Violation) 'Different key namespaces were conflated.'
    $event.Event.Remove('InstanceKey')
    $event.Birth.Remove('InstanceKey')
    $birthSource = '8' * 64
    $review.NetworkTrace.Profile = 'WfpAudit/1'
    $review.NetworkTrace.BirthSha256 = $birthSource
    $review.NetworkTrace.BirthClockAligned = $true
    $review.NetworkTrace.OperationTimeCalibrated = $true
    $review.NetworkTrace.BirthStartedUtc = $trace.StartedUtc
    $review.NetworkTrace.BirthEndedUtc = $trace.EndedUtc
    $event.Birth.SourceSha256 = $birthSource
    $event.Lifecycle = @{ SourceSha256 = $birthSource; StartedUtc = $trace.StartedUtc; EndedUtc = $trace.EndedUtc
        Continuous = $true; LossFree = $true; Unfiltered = $true; OrderReviewed = $true }
    $wfp = @{ Network = $source; NetworkBirth = $birthSource }
    Assert-PendingModel ((Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $wfp).Violation -ceq 'NetworkAttemptObserved') 'A separately bounded birth stream was ignored.'
    $review.NetworkTrace.BirthEndedUtc = $born
    Assert-PendingModel (!(Get-SupervisedTraceAssessment $review $isolation $identity $cases.Cases $wfp).Violation) 'An incomplete WFP birth stream borrowed the event capture bounds.'
    $event.Role = $previousRole
    $selected.Value.Cases += @{} + $selected.Value.Cases[0]
    Assert-PendingModel (!(Get-SupervisedCaseAssessment $selected.Value $isolation $identity).Cases.Count) 'A duplicated case instance was credited.'
    $claim = Resolve-PortableEvidence @('Passivity') $isolation $null $selected.Value $review $identity $raw
    Assert-PendingModel ($claim.Status -ceq 'Unverified') 'A software model was granted live credit.'
    $text = '{"Data":""}'
    $cap = [Text.Encoding]::UTF8.GetBytes($text.PadRight(262144))
    Assert-PendingModel ((Convert-PortableEvidenceBytes $cap 'review.json').Sha) 'Exact typed-byte cap not accepted.'
    Assert-PendingModel (!(Convert-PortableEvidenceBytes ([byte[]]($cap + 32)) 'review.json')) 'Typed cap plus one byte accepted.'
}

if ($MyInvocation.InvocationName -ne '.') {
    . (Join-Path $PSScriptRoot 'Test-Portable.ps1')
    . Import-VerificationPublisher
    'TAP version 13'
    '1..1'
    try {
        Test-PendingReceiptSoftware
        'ok 1 - Pending snapshot selected by exact manifest checksum'
    } catch {
        'not ok 1 - Pending snapshot selected by exact manifest checksum'
        "# $($_.Exception.Message)"
        exit 1
    }
    return
}

function Invoke-PortableSelfTest {
    function Assert-PortableTest([bool]$Assertion, [string]$Name) {
        if (!$Assertion) { throw "Portable software assertion failed: $Name" }
    }
    & {
        function Publish-SupervisedManifest { throw 'Synthetic publication refusal' }
        $outcomes = @(Complete-SupervisedPortableCases @{ Manifest = @{}; CaseCleanup = $false; PayloadCleanup = $true
            Gates = @('Passivity','CleanRuntime'); Measure = @{ Passivity = New-PortableResult Passivity Adverse FixtureReason ('a' * 64) } } $true)
        Assert-PortableTest ($outcomes.Count -eq 2 -and $outcomes[0].Status -ceq 'Adverse' -and
            $outcomes[1].Status -ceq 'Unverified' -and @($outcomes | Where-Object Cleanup -ceq 'CleanupFailed').Count -eq 2) 'failed pair publication preserves cleanup and adverse'
    }
    foreach ($fast in 'Network','FileProcess') {
        $time = @{ Now = 1L }
        $slow = if ($fast -ceq 'Network') { 'FileProcess' } else { 'Network' }
        $jobs = @{}
        $jobs[$fast] = [Threading.Tasks.Task]::FromResult(@{ Sha = 'a' * 64 })
        $jobs[$slow] = [Threading.Tasks.TaskCompletionSource[object]]::new().Task
        $measured = @{}
        $seen = [Collections.Generic.List[long]]::new()
        $null = Complete-PortableTraceDigests $jobs 4 {
            param($digests)
            if ($digests[$fast]) {
                $seen.Add($time.Now)
                $measured.Passivity = New-PortableResult Passivity Adverse FixtureReason ('b' * 64)
            }
        } { $time.Now } { $time.Now++ }
        $merged = @(Merge-PortableAssessment @('CleanRuntime','Passivity') @{} $measured ('b' * 64))
        Assert-PortableTest ($time.Now -eq 4 -and $seen.Count -eq 1 -and $seen[0] -eq 1 -and $merged.Count -eq 2 -and
            $merged[0].Status -ceq 'Unverified' -and $merged[1].Status -ceq 'Adverse') "early $fast measurement survives sibling cutoff"
    }
    # Real CLI missing-prerequisite branch, not just the decision function.
    $missing = @(Invoke-PortableGate @('CleanRuntime','Passivity') VerifyEvidence)
    foreach ($record in $missing) {
        Assert-PortableTest ($record.Status -ceq 'Unverified' -and $record.Reason -ceq 'ArtifactUnavailable' -and
            !(Assert-GateResult $record $record.Gate '' 0)) 'missing artifact'
    }
    Assert-PortableTest ($missing.Count -eq 2) 'both requested gates returned'
    function Invoke-VerificationSupervisor { throw 'Software route touched the live launch adapter.' }
    $Zip = 'synthetic.zip'
    $ExpectedSha256 = '2' * 64
    $refused = @(Invoke-PortableGate @('CleanRuntime','Passivity') RunCases {
        param($request)
        Assert-PortableTest ($request.Lane -ceq 'PortableRunCases' -and $request.Gates.Count -eq 2) 'run cases route'
        New-SupervisorOutcome $request.Gates (Get-SupervisorRefusal Eligible $false)
    })
    Assert-PortableTest ($refused.Count -eq 2 -and @($refused | Where-Object Reason -cne 'CustodyQualificationUnavailable').Count -eq 0) 'no fallback on missing qualification'
    $cleanupEvents = [Collections.Generic.List[string]]::new()
    $cleaned = Invoke-VerificationCleanup @(
        { throw 'synthetic cleanup error' }
        { $cleanupEvents.Add('sibling cleanup ran') }
    )
    Assert-PortableTest (!$cleaned -and $cleanupEvents.Count -eq 1) 'cleanup errors do not stop sibling cleanup'
    foreach ($gateName in @('Archive','Native','CleanRuntime','Passivity')) {
        foreach ($status in @('Adverse','Unverified','Pass')) {
            $reason = if ($status -ceq 'Pass') { 'Verified' } else { 'FixtureReason' }
            $digest = 'a' * 64
            $receipt = Set-VerificationCleanupFailure (New-PortableResult $gateName $status $reason $digest)
            $expectedStatus = if ($status -ceq 'Pass') { 'Unverified' } else { $status }
            Assert-PortableTest ($receipt.Status -ceq $expectedStatus -and $receipt.ZipSha256 -ceq $digest -and
                $receipt.Cleanup -ceq 'CleanupFailed' -and !(Assert-GateResult $receipt $gateName $digest 1)) 'fixed cleanup diagnostic preserves measured result'
        }
    }

    $identity = @{ ZipSha256 = 'a' * 64; PayloadDigest = 'b' * 64; ExeSha256 = 'c' * 64; FixtureSha256 = 'd' * 64
        CaseManifestSha256 = 'e' * 64; BaselineSha256 = 'f' * 64; IsolationSha256 = '1' * 64; ReviewSha256 = '0' * 64 }
    $bind = @{ Version = 1; Source = 'Fixture'; WindowsBuild = 26100
        SessionId = 'c' * 32; HostId = 'd' * 32; ZipSha256 = $identity.ZipSha256 }
    $isolation = $bind.Clone()
    $isolation.WindowsClient = $true
    $isolation.NativeMachine = 0x8664
    $isolation.OfflineConfirmed = $true
    $isolation.Unprivileged = $true
    $isolation.HarnessSeparated = $true
    $isolation.StartedUtc = '2026-01-01T10:00:00Z'
    $isolation.EndsUtc = '2026-01-01T11:00:00Z'
    $baseline = $bind.Clone()
    $baseline.CheckedUtc = '2026-01-01T10:02:00Z'
    $baseline.Checks = @{}
    foreach ($check in $cleanChecks) { $baseline.Checks[$check] = $true }
    $manifest = $bind.Clone()
    foreach ($field in @('ExeSha256','FixtureSha256','BaselineSha256','IsolationSha256','PayloadDigest')) { $manifest[$field] = $identity[$field] }
    $manifest.Cases = @()
    $review = $bind.Clone()
    $review.HumanReviewed = $true
    $review.CaseManifestSha256 = $identity.CaseManifestSha256
    $review.IsolationSha256 = $identity.IsolationSha256
    $review.Observations = @()
    $traces = @{ FileProcess = '2' * 64; Network = '3' * 64 }
    foreach ($role in @('FileProcess','Network')) {
        $evidence = @{ Role = $role; Sha256 = $traces[$role]; StartedUtc = '2026-01-01T10:01:00Z'
            EndedUtc = '2026-01-01T10:59:00Z'; DroppedEvents = 0; Coverage = @{}; Controls = @{} }
        $signals = if ($role -ceq 'Network') { $networkSignals } else { $fileSignals }
        $controls = if ($role -ceq 'Network') { $networkControls } else { $fileControls }
        foreach ($signal in $signals) { $evidence.Coverage[$signal] = $true }
        foreach ($control in $controls) { $evidence.Controls[$control] = $true }
        $review[$role + 'Trace'] = $evidence
    }
    $review.Calibration = @{ Pid = 100; StartedUtc = '2026-01-01T10:03:00Z'
        EndedUtc = '2026-01-01T10:04:00Z'; ApprovedLocalOnly = $true }
    for ($i = 0; $i -lt $caseKinds.Count; $i++) {
        $id = [guid]::NewGuid().ToString('N')
        $process = @{ Pid = 200 + $i; StartedUtc = "2026-01-01T10:1${i}:00Z"; EndedUtc = "2026-01-01T10:1${i}:01Z"
            WindowsBuild = 26100; WindowsClient = $true; NativeMachine = 0x8664; ProcessMachine = 0;
            ZipSha256 = $identity.ZipSha256; PayloadDigest = $identity.PayloadDigest; Protection = 'HeldAndRechecked' }
        $manifest.Cases += @{ Id = $id; Kind = $caseKinds[$i]; Process = $process; Integrity = 'HeldAndRechecked'
            ExeSha256 = $identity.ExeSha256; FixtureSha256 = $identity.FixtureSha256
            Assertions = @{ ExpectedExit = $true; FullReport = $true; ExpectedDiagnosis = $true; QuietStderr = $true;
                Private = $true; Consistent = $true } }
        $review.Observations += @{ CaseId = $id; Pid = $process.Pid; StartedUtc = $process.StartedUtc; EndedUtc = $process.EndedUtc
            ChildProcess = $false; UnexpectedRead = $false; UnexpectedWrite = $false;
            UnexpectedOpenAttempt = $false; NetworkAttempt = $false }
    }
    # Verify the same shape read from the evidence files (e.g. JSON Int64 and UTC timestamps).
    $isolation = ConvertFrom-Json -AsHashtable -InputObject (ConvertTo-Json -Depth 12 -InputObject $isolation)
    $baseline = ConvertFrom-Json -AsHashtable -InputObject (ConvertTo-Json -Depth 12 -InputObject $baseline)
    $manifest = ConvertFrom-Json -AsHashtable -InputObject (ConvertTo-Json -Depth 12 -InputObject $manifest)
    $review = ConvertFrom-Json -AsHashtable -InputObject (ConvertTo-Json -Depth 12 -InputObject $review)
    $both = @('CleanRuntime','Passivity')
    $clean = Resolve-PortableEvidence @('CleanRuntime') $isolation $baseline $manifest $null $identity $null -Simulation
    Assert-PortableTest (Assert-GateResult $clean CleanRuntime $identity.ZipSha256 0) 'clean gate without traces'
    $passive = Resolve-PortableEvidence @('Passivity') $isolation $null $manifest $review $identity $traces -Simulation
    Assert-PortableTest (Assert-GateResult $passive Passivity $identity.ZipSha256 0) 'passivity gate without clean baseline'
    Assert-PortableTest ($passive.ReviewSha256 -ceq $identity.ReviewSha256 -and
        $passive.FileProcessTraceSha256 -ceq $traces.FileProcess -and $passive.NetworkTraceSha256 -ceq $traces.Network -and
        $clean.BaselineSha256 -ceq $identity.BaselineSha256) 'receipts preserve lane-specific reviewed digests'
    $together = @(Resolve-PortableEvidence $both $isolation $null $manifest $review $identity $traces -Simulation)
    Assert-PortableTest ($together[0].Status -ceq 'Unverified' -and $together[1].Status -ceq 'Pass') 'independent results'
    $duringRun = Resolve-PortableEvidence @('Passivity') $isolation $null $manifest $review $identity $traces -Simulation -CasesOnly
    Assert-PortableTest ($duringRun.Status -ceq 'Unverified') 'case run cannot award passivity'
    $nonObserved = @(Resolve-PortableEvidence $both $isolation $baseline $manifest $review $identity $traces)
    Assert-PortableTest (@($nonObserved | Where-Object Status -ne 'Unverified').Count -eq 0) 'synthetic cannot become live evidence'

    $otherHash = '4' * 64
    try { $null = Assert-GateResult $clean CleanRuntime $otherHash 0; throw 'Unexpected acceptance' }
    catch { Assert-PortableTest ((Get-PortableReason $_) -ceq 'InvalidEvidence') 'wrong hash on Pass' }
    try { $null = Assert-GateResult $clean CleanRuntime '' 0; throw 'Unexpected acceptance' }
    catch { Assert-PortableTest ((Get-PortableReason $_) -ceq 'InvalidEvidence') 'missing producer hash on Pass' }
    $actualDigest = $manifest.PayloadDigest
    $manifest.PayloadDigest = $otherHash
    $unbound = @(Resolve-PortableEvidence $both $isolation $baseline $manifest $review $identity $traces -Simulation)
    Assert-PortableTest (@($unbound | Where-Object Status -ne 'Unverified').Count -eq 0) 'wrong payload digest on case manifest'
    $manifest.PayloadDigest = $actualDigest
    $originalObs = @{} + $review.Observations[0]
    foreach ($field in @('Pid','StartedUtc')) {
        $review.Observations[0][$field] = if ($field -ceq 'Pid') { 100000 } else { '2026-01-01T09:00:00Z' }
        $review.Observations[0].NetworkAttempt = $true
        $passive = Resolve-PortableEvidence @('Passivity') $isolation $null $manifest $review $identity $traces -Simulation
        Assert-PortableTest ($passive.Status -ceq 'Unverified') "misattributed $field does not corroborate a violation"
        $review.Observations[0] = $originalObs.Clone()
    }
    $review.NetworkTrace.Coverage.Dns = $false
    $passive = Resolve-PortableEvidence @('Passivity') $isolation $null $manifest $review $identity $traces -Simulation
    Assert-PortableTest ($passive.Status -ceq 'Unverified') 'missing network coverage'
    $review.Observations[0].NetworkAttempt = $true
    $passive = Resolve-PortableEvidence @('Passivity') $isolation $null $manifest $review $identity $traces -Simulation
    Assert-PortableTest ($passive.Status -ceq 'Adverse' -and $passive.Reason -ceq 'NetworkAttemptObserved' -and
        !(Assert-GateResult $passive Passivity $identity.ZipSha256 1)) 'observed attempts dominate incomplete coverage'
    $review.Observations[0] = $originalObs.Clone()
    $review.NetworkTrace.Coverage.Dns = $true
    $review.Observations[0].Remove('ChildProcess')
    $review.Observations[0].UnexpectedOpenAttempt = $true
    $passive = Resolve-PortableEvidence @('Passivity') $isolation $null $manifest $review $identity $traces -Simulation
    Assert-PortableTest ($passive.Status -ceq 'Adverse' -and $passive.Reason -ceq 'UnexpectedFileActivity') 'a linked file signal survives absent sibling'
    $review.Observations[0] = $originalObs.Clone()
    foreach ($sameInstance in @($true, $false)) {
        $next = @{} + $manifest
        $next.Cases = @($manifest.Cases.Clone())
        $next.Cases[1] = @{} + $manifest.Cases[1]
        $next.Cases[1].Process = @{} + $manifest.Cases[0].Process
        if (!$sameInstance) { $next.Cases[1].Process.Pid = $manifest.Cases[1].Process.Pid }
        $review.Observations[0].NetworkAttempt = $true
        $outcomes = @(Resolve-PortableEvidence $both $isolation $baseline $next $review $identity $traces -Simulation)
        Assert-PortableTest (@($outcomes | Where-Object Status -cne 'Unverified').Count -eq 0) 'ambiguous launches cannot corroborate either lane'
        $review.Observations[0] = $originalObs.Clone()
    }
    foreach ($case in @('duplicate','privacy','drift','runtime')) {
        $next = @{} + $manifest
        $next.Cases = @($manifest.Cases.Clone())
        $next.Cases[0] = @{} + $manifest.Cases[0]
        $next.Cases[0].Assertions = @{} + $manifest.Cases[0].Assertions
        switch ($case) {
            'duplicate' { $next.Cases += $next.Cases[0] }
            'privacy' {
                $next.Cases[0].Assertions.Private = $false
                $next.Cases[0].Assertions.Remove('ExpectedExit')
            }
            'drift' { $next.Cases[0].Integrity = 'PayloadDrift' }
            'runtime' { $next.Cases[0].Assertions.ExpectedExit = $false }
        }
        $outcomes = @(Resolve-PortableEvidence $both $isolation $baseline $next $null $identity $null -Simulation)
        switch ($case) {
            'duplicate' { Assert-PortableTest ($outcomes[0].Status -ceq 'Unverified' -and $outcomes[1].Status -ceq 'Unverified') 'duplicate cases' }
            'privacy' { Assert-PortableTest ($outcomes[0].Reason -ceq 'PrivacyLeak' -and $outcomes[1].Reason -ceq 'PrivacyLeak') 'privacy breach dominates missing traces' }
            'drift' { Assert-PortableTest ($outcomes[0].Reason -ceq 'PayloadDrift' -and $outcomes[1].Reason -ceq 'PayloadDrift') 'both gates invalidate drift' }
            'runtime' { Assert-PortableTest ($outcomes[0].Status -ceq 'Adverse' -and $outcomes[1].Status -ceq 'Unverified') 'eligible runtime violation does not suppress passivity' }
        }
    }
    $valid = @(
        '# InferenceDoctor report', '', '## Verdict', 'Inconclusive', '', '## Requested behavior', 'Unknown', '',
        '## Observed behavior', 'Unknown', '', '## Inventory', 'Source: Windows DXGI', 'Inventory unavailable', '',
        '## Limitations', 'No llama.cpp log was supplied.', 'Adapter inventory does not establish how inference ran.', '',
        '## Next step', 'Supply one explicitly named capture (see Supported capture profile in README.md).', ''
    ) -join "`n"
    $assertions = Get-CaseAssertions NoLog @{ CaptureStatus = 'Complete'; Stop = 'None'; ExitCode = 0; Stdout = $valid; Stderr = '' } ''
    Assert-PortableTest ($assertions.FullReport -and $assertions.Private -and $assertions.QuietStderr) 'valid fixed smoke report'
    $added = $valid.Replace('Inventory unavailable', "Inventory unavailable`nUnapproved field: synthetic-value")
    $assertions = Get-CaseAssertions NoLog @{ CaptureStatus = 'Complete'; Stop = 'None'; ExitCode = 0; Stdout = $added; Stderr = '' } ''
    Assert-PortableTest (!$assertions.FullReport) 'complete report with unsolicited data'
    $stdoutLeak = $valid.Replace('Inventory unavailable', "Inventory unavailable`nID_PRIVATE_STDOUT_ONLY")
    $assertions = Get-CaseAssertions NoLog @{ CaptureStatus = 'Complete'; Stop = 'None'; ExitCode = 0; Stdout = $stdoutLeak; Stderr = '' } ''
    Assert-PortableTest (!$assertions.FullReport -and !$assertions.Private) 'distinct stdout privacy marker'
    $assertions = Get-CaseAssertions NoLog @{ CaptureStatus = 'Complete'; Stop = 'None'; ExitCode = 0; Stdout = $valid; Stderr = 'ID_PRIVATE_STDERR_ONLY' } ''
    Assert-PortableTest ($assertions.FullReport -and !$assertions.Private -and !$assertions.QuietStderr) 'distinct stderr privacy marker'
    $launch = @{} + $manifest
    $launch.Cases = @(@{} + $manifest.Cases[0])
    $launch.Cases[0].LaunchFailure = 'RuntimeLaunchFailed'
    $launch.Cases[0].AttemptedUtc = '2026-01-01T10:09:00Z'
    $launch.Cases[0].WindowsBuild = 26100
    $launch.Cases[0].NativeMachine = [uint16]0x8664
    $outcomes = @(Resolve-PortableEvidence $both $isolation $baseline $launch $null $identity $null -Simulation)
    Assert-PortableTest ($outcomes[0].Reason -ceq 'SmokeContractFailed' -and $outcomes[1].Status -ceq 'Unverified') 'eligible measured loader error'
    [ordered]@{ Check = 'SelfTest'; Suite = 'Portable'; Software = 'Passed' }
}
