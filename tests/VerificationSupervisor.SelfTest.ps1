#requires -Version 7.4
[CmdletBinding()]
param(
    [ValidateSet('Software','EligibilityOnly','LiveCustody','LivePendingReceipt','FixtureRoot','FixtureDescendant')]
    [string]$Mode = 'Software',
    [string]$EvidenceRoot,
    [switch]$ReviewPending,
    [ValidateSet('LiveCustody','LivePendingReceipt')][string]$FixtureKind = 'LiveCustody'
)
$ErrorActionPreference = 'Stop'

function Get-BenignFixtureDigest {
    [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData(
        [Text.Encoding]::UTF8.GetBytes('InferenceDoctor benign supervisor fixture/1')))
}

function Test-PendingFixtureReply($Reply,[string]$Run,[string]$ManifestSha,[string]$TraceSha) {
    if ($Reply -isnot [Collections.IDictionary] -or $Reply.Count -ne 8) { return $false }
    foreach ($key in 'Schema','RunId','ManifestSha256','FileProcessTraceSha256','EndedUtc','Corroborated','Ambiguous','LiveGateCredit') {
        if ($key -cnotin $Reply.Keys) { return $false }
    }
    $Reply.Schema -ceq 'InferenceDoctor.PendingFixtureAssessment/1' -and
        (Test-SupervisorId $Run) -and $Reply.RunId -ceq $Run -and
        (Test-SupervisorSha $ManifestSha) -and $Reply.ManifestSha256 -ceq $ManifestSha -and
        (Test-SupervisorSha $TraceSha) -and $Reply.FileProcessTraceSha256 -ceq $TraceSha -and
        $Reply.Corroborated -ceq 'Adverse' -and $Reply.Ambiguous -ceq 'Unverified' -and $null -eq $Reply.EndedUtc -and
        $Reply.LiveGateCredit -is [bool] -and !$Reply.LiveGateCredit
}

function Invoke-SupervisorFixture($Request,$Context) {
    if ($Context.Header.Source -cne 'LiveFixture' -or $Request.Lane -cnotin @('LiveCustody','LivePendingReceipt') -or
        $Request.ZipSha256 -cne (Get-BenignFixtureDigest)) { throw 'InvalidEvidence' }
    if ($Request.Lane -ceq 'LivePendingReceipt') {
        . (Join-Path $PSScriptRoot 'Test-Portable.ps1')
        $Context.Loaded += 'tests/Test-Portable.ps1'
    }
    $hostInfo = Get-VerificationHost
    if (!(Test-NativeHost $hostInfo)) { throw 'WrongArchitecture' }
    $scratch = $Context.Scratch
    $sentinel = 'synthetic-sentinel'
    $sentinelText = "synthetic custody control`n"
    Write-NewFile (Join-Path $scratch $sentinel) $sentinelText
    Write-NewFile (Join-Path $scratch 'unpinned-control') $sentinelText
    $inventory = New-Inventory
    $inventory.Add($sentinel,(Get-TextSha $sentinelText))
    $exe = Join-Path $PSHOME 'pwsh.exe'
    if (!(Test-SupervisorSha $Context.Session.PowerShellSha256)) { throw 'HarnessUnavailable' }
    $tools = New-Inventory
    $tools.Add('pwsh.exe',$Context.Session.PowerShellSha256)
    $payload = $null; $toolLease = $null
    $run = $Context.Header.RunId
    $case = [ordered]@{ Id = [guid]::NewGuid().ToString('N'); Kind = 'NoLog'; RunId = $run
        ExeSha256 = $Context.Session.PowerShellSha256; FixtureSha256 = $inventory[$sentinel]; Integrity = 'Held' }
    $seenPending = $false
    try {
        $payload = [pscustomobject]@{ Lease = (Open-StagedPayloadLease $scratch $inventory -ListedOnly)
            Sha = $Request.ZipSha256; InventoryDigest = (Get-InventoryDigest $inventory) }
        $toolLease = Open-StagedPayloadLease $PSHOME $tools -ListedOnly
        $argsForFixture = @('-NoLogo','-NoProfile','-NonInteractive','-File',
            (Join-Path $PSScriptRoot 'VerificationSupervisor.SelfTest.ps1'),'-Mode','FixtureRoot','-EvidenceRoot',$scratch,
            '-FixtureKind',$Request.Lane)
        $capture = Invoke-LeasedProcess $payload $exe $argsForFixture $scratch @($toolLease) $Context $case.Id Fixture {
            param($observation)
            $receipt = [ordered]@{ Schema = 'InferenceDoctor.FixturePending/1'; RunId = $run; HeaderSha256 = $Context.HeaderSha
                CaseId = $case.Id; Launch = $observation.Launch; Resume = $observation.Resume; RootSignaled = $observation.RootSignaled
                TreeEmpty = $observation.TreeEmpty; ActiveJobMembers = $observation.ActiveJobMembers; EndedUtc = $observation.EndedUtc
                Capture = $observation.Capture.Status; AliveThroughUtc = $observation.AliveThroughUtc
                Descendant = $observation.Descendant }
            if ($Request.Lane -ceq 'LivePendingReceipt') {
                if ($observation.EndedUtc -or !$observation.AliveThroughUtc -or
                    $observation.Capture.Status -cne 'Overflow' -or $observation.Resume -cne 'Resumed') { return }
                $case.Process = New-PortablePendingProcess $observation $case $payload $hostInfo
                $case.Process.Role = 'Fixture'
                $manifest = [ordered]@{ Schema = 'InferenceDoctor.SupervisedCases/2'; Provenance = 'LiveFixture'; State = 'Pending'
                    Version = 1; Source = 'Observed'; WindowsBuild = $hostInfo.Build; SessionId = $Context.Header.SessionId
                    HostId = $Context.Header.HostId; ZipSha256 = $payload.Sha; PayloadDigest = $payload.InventoryDigest
                    FixtureSha256 = $case.FixtureSha256; ExeSha256 = $case.ExeSha256; RunId = $run
                    RunHeaderSha256 = $Context.HeaderSha; IsolationSha256 = $Context.Session.IsolationSha256; Cases = @($case) }
                $receipt.ManifestSha256 = Publish-SupervisedManifest $Context.EvidenceRoot $manifest Pending
            }
            $null = Write-SupervisorRecord $Context.Journal 'fixture-pending.json' $receipt
            $Context.FixturePendingObserved = $true
        }
        $seenPending = [bool]$Context.FixturePendingObserved
    } finally {
        if ($Context.Active) { Wait-SupervisorChildProof $Context.Active }
        if ($toolLease) { $toolLease.Dispose() }
        if ($payload) { $payload.Lease.Dispose() }
    }
    $null = Write-SupervisorRecord $Context.Journal 'fixture-result.json' ([ordered]@{
        Schema = 'InferenceDoctor.FixtureResult/1'; RunId = $run; HeaderSha256 = $Context.HeaderSha
        PendingObserved = $seenPending; RootSignaled = $capture.RootSignaled; TreeEmpty = $capture.TreeEmpty
        HeldPostcheck = $capture.Protection -ceq 'HeldAndRechecked'; Status = 'Unverified'
    })
    New-SupervisorOutcome @($Request.Lane) IndependentReviewRequired $run $payload.Sha
}

function Invoke-BenignFixtureBody([long]$ApprovedTick,[datetime]$ApprovedUntil) {
    # These are fixed synthetic controls, not options for an ordinary request or product process.
    # The fixture has no access to the private protocol or ledger.
    . (Join-Path $PSScriptRoot 'VerificationSupervisor.ps1')
    $stage = Split-Path -Parent $PSScriptRoot
    $registered = Get-RegisteredVerificationRoot
    if ((Split-Path (Split-Path $stage)) -ine $registered -or (Split-Path -Leaf $stage) -cnotmatch '\A[0-9a-f]{64}\z' -or
        (Split-Path -Leaf $EvidenceRoot) -cnotmatch '\Ascratch-[0-9a-f]{32}\z' -or
        $EvidenceRoot -cne [IO.Path]::GetFullPath($EvidenceRoot) -or $EvidenceRoot -notmatch '\A[A-Za-z]:\\') { exit 1 }
    $sentinel = Join-Path $EvidenceRoot 'synthetic-sentinel'
    if ($Mode -ceq 'FixtureDescendant') {
        # A separate, real descendant remains in the same inherited Job. An
        # operator may release it earlier; it cannot wait indefinitely.
        $ready = [IO.File]::Open((Join-Path $EvidenceRoot 'descendant-ready'),'CreateNew','Write','None')
        $ready.Dispose()
        $end = [Environment]::TickCount64 + 15000L
        while ([Environment]::TickCount64 -lt $end -and ![IO.File]::Exists((Join-Path $EvidenceRoot 'release-descendant'))) {
            Start-Sleep -Milliseconds 50
        }
        return
    }
    if ($FixtureKind -ceq 'LivePendingReceipt') {
        $handle = [IO.File]::Open($sentinel,'Open','Read','Read')
        $handle.Dispose()
        $raw = [Console]::OpenStandardOutput()
        $block = [byte[]]::new(8192)
        for ($i = 0; $i -lt 128; $i++) { $raw.Write($block) }
        $raw.WriteByte(0)
        $raw.Flush()
        Start-Sleep -Seconds 14
        return
    }
    $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    foreach ($arg in @('-NoLogo','-NoProfile','-NonInteractive','-File',$PSCommandPath,
        '-Mode','FixtureDescendant','-EvidenceRoot',$EvidenceRoot)) { $start.ArgumentList.Add($arg) }
    if ([InferenceDoctor.Verification.VerificationProcess]::Eligibility() -cne 'AmbientJobUnsupported' -or
        [Environment]::TickCount64 -ge $ApprovedTick -or [datetime]::UtcNow -ge $ApprovedUntil) { exit 1 }
    $descendant = [Diagnostics.Process]::Start($start)
    try {
        $end = [Environment]::TickCount64 + 5000L
        while ([Environment]::TickCount64 -lt $end -and ![IO.File]::Exists((Join-Path $EvidenceRoot 'descendant-ready'))) {
            if ($descendant.HasExited) { exit 1 }
            Start-Sleep -Milliseconds 25
        }
    } finally { $descendant.Dispose() }
}

if ($MyInvocation.InvocationName -eq '.') { return }

if ($Mode -cne 'Software') {
    if ($Mode -cnotin @('FixtureRoot','FixtureDescendant')) {
        [ordered]@{ Outcome = 'Unverified'; Reason = 'HarnessUnavailable' } | ConvertTo-Json -Compress
    }
    exit 1
}

if ($Mode -eq 'Software') {
    Add-Type -Path (Join-Path $PSScriptRoot 'VerificationProcess.cs')
    . (Join-Path $PSScriptRoot 'VerificationSupervisor.ps1')
    $checks = [ordered]@{
        'Unanchored source bootstrap is refused before platform effects' = {
            try { Assert-VerificationSourceBootstrap; throw 'Missing source admission refusal.' }
            catch { if ($_.Exception.Message -cne 'HarnessUnavailable') { throw } }
        }
        'Pending capture retains kernel custody until checked root and tree exit' = {
            [InferenceDoctor.Verification.Custody]::CheckSoftware()
        }
        'A durable reservation fences a competing or late START' = {
            [InferenceDoctor.Verification.Reservation]::CheckSoftware()
        }
        'Evidence limits reject growth, truncation, and late completion' = {
            [InferenceDoctor.Verification.LocalPins]::CheckSoftware()
        }
        'Pending reader reply has the exact source digest and explicitly grants no gate credit' = {
            $run = '1' * 32; $manifest = '2' * 64; $trace = '3' * 64
            $reply = @{ Schema = 'InferenceDoctor.PendingFixtureAssessment/1'; RunId = $run; ManifestSha256 = $manifest
                FileProcessTraceSha256 = $trace; EndedUtc = $null; Corroborated = 'Adverse'; Ambiguous = 'Unverified'; LiveGateCredit = $false }
            if (!(Test-PendingFixtureReply $reply $run $manifest $trace)) { throw 'Bound no-credit reply rejected.' }
            foreach ($value in $true,'false',$null) {
                $reply.LiveGateCredit = $value
                if (Test-PendingFixtureReply $reply $run $manifest $trace) { throw 'Invalid credit accepted.' }
            }
            $reply.LiveGateCredit = $false
            if (Test-PendingFixtureReply $reply $run $manifest ('4' * 64)) { throw 'Unreviewed digest accepted.' }
            $reply.Remove('EndedUtc')
            if (Test-PendingFixtureReply $reply $run $manifest $trace) { throw 'Omitted exit field accepted.' }
        }
        'Only the current challenge and reservation may authorize START' = {
            $binding = @{ Lane = 'NativeCheck'; RunId = ('b' * 32); Nonce = ('c' * 64); Deadline = [Environment]::TickCount64 + 60000L }
            $frame = New-SupervisorFrame $binding HELLO 2 @{ Generation = 1 }
            $parsed = ConvertFrom-Json -AsHashtable -InputObject (ConvertTo-Json -InputObject $frame -Compress)
            if (!(Test-SupervisorFrame $parsed $binding HELLO 2 $binding.Deadline)) { throw 'Valid frame rejected.' }
            foreach ($variant in @(
                @{ Lane = 'PortableRunCases' }; @{ RunId = ('a' * 32) }; @{ Nonce = ('0' * 64) }
                @{ Version = 2L }; @{ Sequence = 1L }; @{ Kind = 'ACK' }; @{ Deadline = 1L }
            )) {
                $altered = @{} + $parsed
                foreach ($entry in $variant.GetEnumerator()) { $altered[$entry.Key] = $entry.Value }
                if (Test-SupervisorFrame $altered $binding HELLO 2 $binding.Deadline) { throw 'Invalid frame accepted.' }
            }
            if (Test-SupervisorFrame $parsed $binding HELLO 2 0L) { throw 'Late HELLO accepted.' }
            foreach ($eligibility in 'AmbientJobUnsupported','Unknown') {
                if (!(Get-SupervisorRefusal $eligibility $true)) { throw 'Unsupported host allowed.' }
            }
            if (!(Get-SupervisorRefusal Eligible $false) -or (Get-SupervisorRefusal Eligible $true)) { throw 'Bad qualification decision.' }
            $clock = [datetime]::Parse('2026-01-01T10:00:00Z').ToUniversalTime()
            if ((Get-SupervisorApprovalDeadline 3000 ($clock.AddMilliseconds(10)) 100 $clock) -ne 110 -or
                (Get-SupervisorApprovalDeadline 105 ($clock.AddMilliseconds(10)) 100 $clock) -ne 105 -or
                (Get-SupervisorApprovalDeadline 3000 $clock 100 $clock) -ne 100) { throw 'Approval cutoff was extended.' }
        }
        'Caller reducer preserves framed progress when ACK is missing and terminal misses cutoff' = {
            $binding = @{ Lane = 'NativeCheck'; RunId = '1' * 32; Nonce = '2' * 64; Deadline = 5L }
            $sha = '3' * 64
            $ticks = @{ Tick = 1L }
            $frames = [Collections.Queue]::new()
            $measure = @{}
            $frames.Enqueue((New-SupervisorFrame $binding PROGRESS 6 @{ Generation = 7L
                Results = @(@{ Gate = 'Native'; Status = 'Adverse'; Reason = 'FixtureViolation'; ZipSha256 = $sha }) }))
            $frames.Enqueue((New-SupervisorFrame $binding TERMINAL 7 @{ Generation = 7L
                Results = @(@{ Gate = 'Native'; Status = 'Pass'; Reason = 'Verified'; ZipSha256 = $sha }) }))
            try {
                $null = Receive-SupervisorResults $binding 7 @('Native') $sha 5 $measure {
                    if ($frames.Count -eq 1) { $ticks.Tick = 5L }
                    $text = ConvertTo-Json -InputObject ($frames.Dequeue()) -Depth 10 -Compress
                    $bytes = [InferenceDoctor.Verification.Custody]::Frame($text)
                    $stream = [IO.MemoryStream]::new($bytes)
                    try {
                        [InferenceDoctor.Verification.Custody]::ReadFrame($stream) |
                            ConvertFrom-Json -AsHashtable -DateKind String
                    } finally { $stream.Dispose() }
                } { $ticks.Tick }
                throw 'Accepted a terminal result at cutoff.'
            } catch { if ($_.Exception.Message -cne 'CustodyPending') { throw } }
            if ($measure.Native.Status -cne 'Adverse' -or $measure.Native.ZipSha256 -cne $sha) {
                throw 'Missing ACK or late terminal erased prior progress.'
            }
            $ticks.Tick = 1L
            $result = Receive-SupervisorResults $binding 7 @('Native') $sha 5 $measure {
                $frame = New-SupervisorFrame $binding TERMINAL 6 @{ Generation = 7L
                    Results = @(@{ Gate = 'Native'; Status = 'Unverified'; Reason = 'CleanupFailed'; Cleanup = 'CleanupFailed' }) }
                $frame | ConvertTo-Json -Depth 10 -Compress | ConvertFrom-Json -AsHashtable
            } { $ticks.Tick }
            if ($result.Cleanup -cne 'CleanupFailed' -or $result.Status -cne 'Adverse' -or $result.ZipSha256 -cne $sha) {
                throw 'Merging terminal cleanup erased the adverse or the cleanup failure.'
            }
        }
    }
    'TAP version 13'
    "1..$($checks.Count)"
    $n = 0
    $failed = $false
    foreach ($check in $checks.GetEnumerator()) {
        $n++
        try { & $check.Value; "ok $n - $($check.Key)" }
        catch { $failed = $true; "not ok $n - $($check.Key)"; "# $($_.Exception.Message)" }
    }
    if ($failed) { exit 1 }
    return
}
if ($Mode -cin @('FixtureRoot','FixtureDescendant')) {
    . (Join-Path $PSScriptRoot 'VerificationSupervisor.ps1')
    $cutoff = [Environment]::TickCount64 + 7500L
    $stage = $null
    try {
        $stage = Open-VerificationHarness $cutoff -ReadOnly
        if ([InferenceDoctor.Verification.VerificationProcess]::Eligibility() -cne 'AmbientJobUnsupported') { exit 1 }
        $leaf = Split-Path -Leaf $EvidenceRoot
        if ($leaf -cnotmatch '\Ascratch-([0-9a-f]{32})\z') { exit 1 }
        $run = $Matches[1]
        $root = Split-Path -Parent $EvidenceRoot
        $approval = Get-SupervisorSession $stage $root @{ Lane = $FixtureKind; ZipSha256 = (Get-BenignFixtureDigest) } $cutoff
        $header = Read-SupervisorDocument (Join-Path (Join-Path $root "run-$run") 'run.json') $cutoff
        if ($header.Value.Schema -cne 'InferenceDoctor.SupervisorRun/1' -or $header.Value.Source -cne 'LiveFixture' -or
            $header.Value.RunId -cne $run -or $header.Value.Lane -cne $FixtureKind -or
            $header.Value.SessionSha256 -cne $approval.Sha -or $header.Value.StageBinding -cne $stage.Binding.Binding) { exit 1 }
        if ($header.Value.DeadlineTick -isnot [long] -or $header.Value.DeadlineTick -le [Environment]::TickCount64) { exit 1 }
        Invoke-BenignFixtureBody $header.Value.DeadlineTick (Get-SupervisorUtc $approval.Value.EndsUtc)
    } catch { exit 1 }
    finally { if ($stage) { $stage.Pins.Dispose() } }
    return
}
. (Join-Path $PSScriptRoot 'VerificationSupervisor.ps1')
if ($Mode -ceq 'EligibilityOnly') {
    Add-Type -Path (Join-Path $PSScriptRoot 'VerificationProcess.cs')
    $eligibility = [InferenceDoctor.Verification.VerificationProcess]::LaunchEligibility()
    $architecture = [InferenceDoctor.Verification.VerificationProcess]::CurrentIdentity()
    [ordered]@{ Eligibility = $eligibility; NativeMachine = $architecture.NativeMachine
        ProcessMachine = $architecture.ProcessMachine } | ConvertTo-Json -Compress
    if ($eligibility -cne 'Eligible') { exit 1 }
    return
}
if ($ReviewPending) {
    if ($Mode -cne 'LivePendingReceipt') { exit 1 }
    $deadline = [Environment]::TickCount64 + 60000L
    $harness = $null; $pipe = $null
    $cancel = [Threading.CancellationTokenSource]::new()
    try {
        $harness = Open-VerificationHarness $deadline
        $session = Get-SupervisorSession $harness $EvidenceRoot @{ Lane = $Mode; ZipSha256 = (Get-BenignFixtureDigest) } $deadline
        $until = Get-SupervisorUtc $session.Value.EndsUtc
        $deadline = Get-SupervisorApprovalDeadline $deadline $until
        . (Join-Path $PSScriptRoot 'Test-Portable.ps1') -EvidenceRoot $EvidenceRoot
        $pending = Read-EvidenceFile $EvidenceRoot 'cases-pending.json' $deadline
        $checksum = Read-EvidenceFile $EvidenceRoot 'cases-pending.sha256' $deadline
        $selected = Select-SupervisedManifest $null $null $pending $checksum '' -Provenance LiveFixture
        if (!$selected -or $selected.Value.Cases.Count -ne 1 -or $null -ne $selected.Value.Cases[0].Process.EndedUtc) {
            throw 'IndependentReviewUnavailable'
        }
        $run = $selected.Value.RunId
        $journal = Join-Path $EvidenceRoot "run-$run"
        $header = Read-SupervisorDocument (Join-Path $journal 'run.json') $deadline
        $proof = Read-SupervisorDocument (Join-Path $journal 'fixture-pending.json') $deadline
        if ($header.Sha -cne $selected.Value.RunHeaderSha256 -or $header.Value.RunId -cne $run -or
            $header.Value.SessionSha256 -cne $session.Sha -or $header.Value.Source -cne 'LiveFixture' -or
            $header.Value.Lane -cne $Mode -or $header.Value.StageBinding -cne $harness.Binding.Binding -or
            $proof.Value.RunId -cne $run -or $proof.Value.HeaderSha256 -cne $header.Sha -or
            $proof.Value.CaseId -cne $selected.Value.Cases[0].Id -or $null -ne $proof.Value.EndedUtc -or
            $proof.Value.ManifestSha256 -cne $selected.Sha -or
            $proof.Value.Capture -cne 'Overflow' -or !(Get-SupervisorUtc $proof.Value.AliveThroughUtc)) {
            throw 'IndependentReviewUnavailable'
        }
        $review = Read-EvidenceFile $EvidenceRoot 'review.json' $deadline
        $digests = Read-PortableTraceDigests $EvidenceRoot $deadline -FileProcessOnly
        if ($review.Value.CaseManifestSha256 -cne $selected.Sha -or !(Test-SupervisorSha $digests.FileProcess) -or
            $review.Value.FileProcessTrace.Sha256 -cne $digests.FileProcess) { throw 'IndependentReviewUnavailable' }
        $exe = Join-Path $PSHOME 'pwsh.exe'
        $harness.Pins.PinFile($exe)
        [InferenceDoctor.Verification.LocalPins]::ProtectAcl($exe,$false,$true)
        if ($harness.Pins.Read($exe,67108864L,$deadline,$false).Sha -cne $session.Value.PowerShellSha256) { throw 'HarnessUnavailable' }
        $pipe = Wait-VerificationTask ([InferenceDoctor.Verification.VerificationProcess]::SpawnReceiptReader(
            $exe,(Join-Path $PSScriptRoot 'Test-Portable.ps1'),$PSHOME,$EvidenceRoot,$deadline,$until,$cancel.Token)) $deadline
        $reply = Read-SupervisorFrame $pipe.Read $deadline
        if (!(Test-PendingFixtureReply $reply $run $selected.Sha $digests.FileProcess)) { throw 'IndependentReviewUnavailable' }
        $reply | ConvertTo-Json -Compress
    } catch {
        [ordered]@{ Outcome = 'Unverified'; Reason = 'IndependentReviewUnavailable' } | ConvertTo-Json -Compress
        exit 1
    } finally {
        $cancel.Cancel()
        if ($pipe) { $pipe.Dispose() }
        if ($harness) { $harness.Pins.Dispose() }
        $cancel.Dispose()
    }
    return
}
$result = Invoke-VerificationSupervisor @{ Lane = $Mode; ZipSha256 = (Get-BenignFixtureDigest); EvidenceRoot = $EvidenceRoot } @($Mode)
$result | ConvertTo-Json -Depth 10 -Compress
