#requires -Version 7.4
. (Join-Path $PSScriptRoot 'VerificationSupervisor.ps1')
$script:VerificationToolRoot = $PSScriptRoot

function Import-VerificationPublisher {
    . (Join-Path $script:VerificationToolRoot '../scripts/Publish-Portable.ps1') -Library -SelfTest:$SelfTest `
        -ExpectedSha256 $ExpectedSha256 -NuGetConfig $NuGetConfig
}

function Initialize-VerificationProcess {
    if (!('InferenceDoctor.Verification.VerificationProcess' -as [type])) {
        Add-Type -Path (Join-Path $script:VerificationToolRoot 'VerificationProcess.cs') -ErrorAction Stop
    }
}
function Get-VerificationHost {
    Initialize-VerificationProcess
    [InferenceDoctor.Verification.VerificationProcess]::GetHost()
}
function Test-NativeArchitecture($HostInfo, $ProcessInfo) {
    $HostInfo.Client -eq $true -and $HostInfo.Build -ge 22000 -and $HostInfo.NativeMachine -eq 0x8664 -and
        $null -ne $ProcessInfo.ProcessMachine -and $ProcessInfo.ProcessMachine -eq 0 -and $ProcessInfo.NativeMachine -eq 0x8664
}
function Test-NativeHost($HostInfo) {
    $HostInfo.Client -eq $true -and $HostInfo.Build -ge 22000 -and $HostInfo.NativeMachine -eq 0x8664
}
function Get-OutcomeExitCode($Results) {
    if (@($Results | Where-Object { $_.Status -eq 'Adverse' -or $_.Reason -eq 'VerifierError' -or $_.Cleanup }).Count) { 1 } else { 0 }
}
function Assert-GateResult($Result, [string]$Gate, [string]$ExpectedSha, [int]$ExitCode) {
    if ($Result -isnot [Collections.IDictionary] -or $Gate -cnotin @('Archive','Native','CleanRuntime','Passivity') -or
        $Result.Gate -cne $Gate -or $Result.Status -cnotin @('Adverse','Unverified','Pass') -or
        $Result.Reason -isnot [string] -or $Result.Reason -cnotmatch '\A[A-Z][A-Za-z0-9]{0,63}\z' -or
        !$Result.Contains('ZipSha256') -or
        ($null -ne $Result.ZipSha256 -and !(Test-SupervisorSha $Result.ZipSha256)) -or
        ($Result.Contains('EvidenceSha256') -and !(Test-SupervisorSha $Result.EvidenceSha256)) -or
        ($Result.Contains('Cleanup') -and ($Result.Cleanup -cne 'CleanupFailed' -or $Result.Status -ceq 'Pass')) -or
        $ExitCode -ne (Get-OutcomeExitCode @($Result))) { throw 'InvalidEvidence' }
    if ($Result.Status -ceq 'Pass') {
        if ($Result.Reason -cne 'Verified' -or !(Test-SupervisorSha $ExpectedSha) -or $Result.ZipSha256 -cne $ExpectedSha) {
            throw 'InvalidEvidence'
        }
        $required = switch -CaseSensitive ($Gate) {
            'CleanRuntime' { 'EvidenceSha256'; 'BaselineSha256' }
            'Passivity' { 'EvidenceSha256'; 'ReviewSha256'; 'FileProcessTraceSha256'; 'NetworkTraceSha256' }
        }
        foreach ($field in $required) { if (!(Test-SupervisorSha $Result[$field])) { throw 'InvalidEvidence' } }
        return $true
    }
    if ($Result.Reason -ceq 'Verified') { throw 'InvalidEvidence' }
    $false
}

function New-VerificationFailure([string]$Gate, $Failure, [string]$Sha) {
    $reason = Get-PortableReason $Failure
    $status = if ($reason -in @('ArchiveMismatch','UnsafeArchive','InvalidPayload','PayloadDrift')) { 'Adverse' } else { 'Unverified' }
    $result = New-PortableResult $Gate $status $reason $Sha
    if ($Failure.Exception.Data['Cleanup'] -or $reason -ceq 'CleanupFailed') { Set-VerificationCleanupFailure $result }
    else { $result }
}
function Get-LeasedProcessFailure($Failure) {
    for ($ex = $Failure.Exception; $null -ne $ex; $ex = $ex.InnerException) {
        if ($ex.Message -cin @('RuntimeLaunchFailed','AmbientJobUnsupported','EligibilityUnavailable','WrongArchitecture','SessionUnavailable')) {
            return $ex.Message
        }
    }
    Get-PortableReason $Failure
}

function Wait-SupervisorChildProof($Child) {
    $Child.RequestStop()
    # This is the independent owner, not the caller. An unconfirmed wait or job query
    # is intentionally not an escape from custody. Never Dispose from this loop.
    while (!$Child.Completion.IsCompletedSuccessfully) { Start-Sleep -Milliseconds 50 }
}

function Send-CustodyUpdate($Context, [string]$Kind, $Results) {
    try {
        Send-SupervisorFrame $Context.Write (New-SupervisorFrame $Context.Binding $Kind $Context.Sequence @{
            Generation = $Context.Header.Generation; Results = @($Results)
        }) ([Math]::Min($Context.Deadline,[Environment]::TickCount64 + 250L))
        $Context.Sequence++
    } catch { $Context.Stop.Cancel() }
}

function Send-MeasuredProgress($Context, [string[]]$Gates) {
    if ($Context.ProgressSent -or $Context.Pending -or !$Context.Measure.Count) { return }
    $Context.ProgressSent = $true
    $result = @(foreach ($g in $Gates) {
        if ($Context.Measure.ContainsKey($g)) { $Context.Measure[$g] }
        else { New-SupervisorOutcome @($g) CustodyPending $Context.Header.RunId $Context.CheckedSha }
    })
    Send-CustodyUpdate $Context PROGRESS $result
}

function Test-OwnerStopMarker($Context) {
    $Context.Stop.IsCancellationRequested -or [Environment]::TickCount64 -ge $Context.Deadline -or
        [datetime]::UtcNow -ge $Context.ApprovedUntil
}

function Invoke-LeasedProcess($Payload, [string]$Exe, [string[]]$Arguments, [string]$WorkingDirectory,
    [object[]]$AdditionalLeases = @(), $Context, [string]$CaseId, [string]$Role,
    [scriptblock]$OnPending,[scriptblock]$OnObserved) {
    if (!$Context -or $Context.Active -or $Context.Pending -or !$Context.Header -or
        $Role -cnotin @('Reference','Runner','Product','Fixture') -or !(Test-SupervisorId $CaseId) -or
        (Test-OwnerStopMarker $Context)) { throw 'ProcessUnavailable' }
    $child = $null
    $leases = @($Payload.Lease) + @($AdditionalLeases)
    $limit = [Math]::Min($Context.Deadline,[Environment]::TickCount64 + 30000L)
    $failure = $null
    $snapshot = $null
    $integrity = 'HeldAndRechecked'
    try {
        $Context.Harness.Pins.Check()
        foreach ($lease in $leases) { $lease.Check() }
        if (Test-OwnerStopMarker $Context) { throw 'ProcessUnavailable' }
        $uncertainty = $Context.Session.ClockErrorMilliseconds
        $clockError = if (($uncertainty -is [int] -or $uncertainty -is [long]) -and $uncertainty -ge 0 -and $uncertainty -le 1000) {
            [int]$uncertainty
        } else { -1 }
        $imageSha = switch -CaseSensitive ($Role) {
            'Product' { $Payload.Inventory['InferenceDoctor.exe'] }
            'Fixture' { $Context.Session.PowerShellSha256 }
            default { $Context.ImageApprovals[$Role] }
        }
        if (!(Test-SupervisorSha $imageSha)) { throw 'PayloadProtectionUnavailable' }
        $child = [InferenceDoctor.Verification.VerificationProcess]::StartContained($Exe,$Arguments,$WorkingDirectory,
            $limit,$Context.ApprovedUntil,$Context.Stop.Token,$clockError,($Role -ceq 'Fixture' -and $Context.Header.Source -ceq 'LiveFixture'))
        $Context.Active = $child
        $null = Write-SupervisorRecord $Context.Journal ("launch-$CaseId.json") ([ordered]@{
            RunId = $Context.Header.RunId; HeaderSha256 = $Context.HeaderSha; CaseId = $CaseId
            Role = $Role; Launch = $child.Launch; Resume = 'Suspended'; ZipSha256 = $Payload.Sha
            ExeSha256 = $imageSha; FixtureSha256 = $Context.CaseIdentity.FixtureSha256; PayloadDigest = $Payload.InventoryDigest
        })
        if (!$child.ResumeAfterJournal()) { $child.RequestStop() }
        while (!$child.Completion.IsCompletedSuccessfully) {
            if (Test-OwnerStopMarker $Context) { $child.RequestStop() }
            $observation = $child.Snapshot
            if (!$Context.Pending -and ($observation.Stop -ne 'None' -or
                ($observation.Capture -and $observation.Capture.Status -cne 'Complete' -and
                    ($observation.AliveThroughUtc -or $observation.RootSignaled -or
                        [Environment]::TickCount64 -ge $limit - 50L)))) {
                $Context.Pending = $true
                $gates = if ($Role -ceq 'Fixture') { @($Context.Header.Lane) }
                    elseif ($Role -ceq 'Product' -and $Context.Header.Lane -ceq 'PortableRunCases') { @($Context.Gates) }
                    else { @('Native') }
                $results = @(foreach ($g in $gates) {
                    if ($Context.Measure.ContainsKey($g)) { $Context.Measure[$g] }
                    else { New-SupervisorOutcome @($g) CustodyPending $Context.Header.RunId $Payload.Sha }
                })
                Send-CustodyUpdate $Context PENDING $results
            }
            if ($OnPending -and $child.PendingEvidence.IsCompletedSuccessfully) {
                $pendingObservation = $child.PendingEvidence.Result
                $publishPending = $OnPending
                $OnPending = $null
                if ($pendingObservation) { try { & $publishPending $pendingObservation } catch { } }
            }
            Start-Sleep -Milliseconds 20
        }
        $snapshot = $child.Completion.Result
    } catch { $failure = $_ }
    finally {
        if ($child) {
            if (!$child.Completion.IsCompletedSuccessfully) { Wait-SupervisorChildProof $child }
            $snapshot = $child.Completion.Result
            $Context.Active = $null
            if ($OnPending) {
                try {
                    $saved = Wait-VerificationTask $child.PendingEvidence ([Environment]::TickCount64 + 300L)
                    if ($saved) { & $OnPending $saved }
                } catch { }
            }
        }
        # A tooling fault is independent of the retained process observation.
        foreach ($lease in $leases) {
            try { $lease.Check() } catch {
                $reason = Get-PortableReason $_
                if ($reason -ceq 'PayloadDrift' -or $integrity -cne 'PayloadDrift') { $integrity = $reason }
            }
        }
        try { $Context.Harness.Pins.Check() } catch {
            if ($integrity -cne 'PayloadDrift') { $integrity = 'PayloadProtectionUnavailable' }
        }
    }
    $capture = $snapshot.Capture
    $record = [pscustomobject]@{
        Pid = $snapshot.Launch.Pid; StartedUtc = $snapshot.Launch.StartedUtc; EndedUtc = $snapshot.EndedUtc
        AliveThroughUtc = $snapshot.AliveThroughUtc; ProcessMachine = $snapshot.Launch.ProcessMachine
        NativeMachine = $snapshot.Launch.NativeMachine; ExitCode = $capture.ExitCode; Stdout = $capture.Stdout; Stderr = $capture.Stderr
        CaptureStatus = $capture.Status; Resume = $snapshot.Resume; RootSignaled = $snapshot.RootSignaled
        TreeEmpty = $snapshot.TreeEmpty; Stop = $snapshot.Stop; Protection = $integrity; Failure = $null
    }
    if ($failure) { $record.Failure = Get-LeasedProcessFailure $failure }
    if ($OnObserved) { & $OnObserved $record }
    if ($snapshot) {
        try {
            $null = Write-SupervisorRecord $Context.Journal ("exit-$CaseId.json") ([ordered]@{
                RunId = $Context.Header.RunId; HeaderSha256 = $Context.HeaderSha; CaseId = $CaseId; Role = $Role
                Launch = $snapshot.Launch; Resume = $record.Resume; RootSignaled = $record.RootSignaled
                TreeEmpty = $record.TreeEmpty; EndedUtc = $record.EndedUtc; AliveThroughUtc = $record.AliveThroughUtc
                Capture = $record.CaptureStatus; Protection = $record.Protection; Stop = $record.Stop
            })
        } catch { $record.Failure = 'InvalidEvidence' }
    }
    $record
}

function Assert-SupervisedCapture($Record) {
    if ($Record.Protection -cne 'HeldAndRechecked') { throw $Record.Protection }
    if ($Record.Failure) { throw $Record.Failure }
    if ($Record.CaptureStatus -cne 'Complete' -or $Record.Resume -cne 'Resumed' -or !$Record.RootSignaled -or
        !$Record.TreeEmpty -or !$Record.EndedUtc -or $null -eq $Record.ExitCode -or $Record.Stop -cne 'None') {
        throw 'ProcessUnavailable'
    }
}

function Get-FixedLinePattern([string[]]$Lines) {
    '(?:' + (($Lines | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\n'
}
$script:FullReportPattern = (
    '\A# InferenceDoctor report\n\n## Verdict\n' +
    '(?:Inconclusive|Intentional CPU mode|Unexpected CPU execution with GPU intent|Observed GPU offload)\n' +
    '\n## Requested behavior\n(?:CPU|GPU|Unknown)\n' +
    '(?:Source: caller-supplied metadata \(not authenticated\)\nCaller-reported exit: (?:Success|Non-success|Unknown)\n)?' +
    '\n## Observed behavior\n(?:Unknown\n|(?:CPU|GPU model weights)\nSource: same-run llama\.cpp diagnostics\n)' +
    '(?:Preferred CUDA layer assignments \(llama\.cpp load_tensors summary, checked against debug assignment rows\): [1-9][0-9]{0,3}/[1-9][0-9]{0,3}\n)?' +
    '\n## Inventory\nSource: Windows DXGI\n' +
    '(?:Inventory unavailable|Inventory incomplete|No adapters enumerated|Software adapters only|Inventory complete)\n' +
    '(?:- Adapter [1-9][0-9]{0,9}: (?:software|hardware-class \(DXGI-reported\)); dedicated video capacity: (?:unknown|(?:0|[1-9][0-9]{0,19}) bytes); shared system capacity: (?:unknown|(?:0|[1-9][0-9]{0,19}) bytes)\n)*' +
    '\n## Limitations\n' +
    (Get-FixedLinePattern @(
        'Unsupported arguments. Use no arguments or --log PATH.'
        'No llama.cpp log was supplied.'
        'An explicit llama.cpp log was read; its format does not establish a supported run.'
        'The log contains conflicting, failed, interrupted or out-of-profile diagnostic evidence.'
        'The log does not establish a supported route, completed work and matching teardown.'
        'Same-run CPU execution was observed, but effective intent was not supplied.'
        'The caller-supplied intent conflicts with the native CUDA preferred assignments.'
        'Caller metadata does not report successful process exit.'
        'This verdict describes evidence in the supplied capture, not an independent hardware test.'
        'An explicit llama.cpp log was read; no supported run evidence was established.'
        'The supplied log is empty.'
        'The supplied log is not a complete UTF-8 capture.'
        'The supplied log exceeds an input limit.'
        'The supplied log was not found.'
        'Read access to the supplied log was denied.'
        'The supplied log is in use.'
        'The supplied path is not a supported local regular file.'
        'The supplied log changed while being read.'
        'Reading the supplied log was cancelled.'
        'The supplied log could not be read.'
    )) +
    '(?:Exact GPU layer residency and GPU kernel execution are not established\.\n)?' +
    'Adapter inventory does not establish how inference ran\.\n\n## Next step\n' +
    (Get-FixedLinePattern @(
        'Supply one complete logger-only JSONL capture (see Supported capture profile in README.md).'
        "Supply effective GPU intent and process exit status with the same run's native diagnostics."
        'Verify the effective GPU request against one complete capture from the same run.'
        "Supply a complete capture with the same run's successful exit status."
        'Compare the requested behavior and observed route before changing the run configuration.'
        'Supply a copy in an ordinary local folder.'
        'Supply one readable local copy of the complete capture.'
        'Supply one complete capture within the input limits.'
        'Supply one explicitly named capture (see Supported capture profile in README.md).'
    )) + '\z'
)
function Test-FullReport([string]$Report) {
    $Report.Replace("`r`n","`n") -cmatch $script:FullReportPattern
}
function Get-ProcessEvidence($Capture, $HostInfo, $Payload) {
    [ordered]@{
        Pid = $Capture.Pid; StartedUtc = $Capture.StartedUtc; EndedUtc = $Capture.EndedUtc
        WindowsBuild = $HostInfo.Build; WindowsClient = $HostInfo.Client; NativeMachine = $Capture.NativeMachine
        ProcessMachine = $Capture.ProcessMachine; ZipSha256 = $Payload.Sha; PayloadDigest = $Payload.InventoryDigest
        Protection = $Capture.Protection; Resume = $Capture.Resume; Capture = $Capture.CaptureStatus
        RootSignaled = $Capture.RootSignaled; TreeEmpty = $Capture.TreeEmpty; AliveThroughUtc = $Capture.AliveThroughUtc
        Stop = $Capture.Stop
    }
}
function Write-VerificationEvidence([string]$Root, [string]$Name, $Document) {
    $path = Join-Path (Get-LocalPath $Root) $Name
    Write-NewFile $path ((ConvertTo-Json -InputObject $Document -Depth 15 -Compress) + "`n")
    Get-FileSha $path
}
