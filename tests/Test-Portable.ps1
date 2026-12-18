#requires -Version 7.4
[CmdletBinding()]
param(
    [string]$Zip, [string]$ExpectedSha256, [string]$Fixture, [string]$EvidenceRoot, [switch]$SelfTest,
    [switch]$PendingReceiptFixture,
    [ValidateSet('RunCases','VerifyEvidence')][string]$Stage = 'VerifyEvidence',
    [ValidateSet('CleanRuntime','Passivity')][string[]]$Gate = @('CleanRuntime','Passivity')
)
$ErrorActionPreference = 'Stop'
if ($MyInvocation.InvocationName -ne '.' -and (!$SelfTest -or $PendingReceiptFixture)) {
    if ($PendingReceiptFixture) { exit 1 }
    $unsupported = @(foreach ($g in ($Gate | Select-Object -Unique)) {
        $name = if ($g -ieq 'CleanRuntime') { 'CleanRuntime' } else { 'Passivity' }
        [ordered]@{ Gate = $name; Status = 'Unverified'; Reason = 'HarnessUnavailable'; RunId = $null; ZipSha256 = $null }
    })
    [ordered]@{ Results = $unsupported } | ConvertTo-Json -Compress
    exit 0
}
. (Join-Path $PSScriptRoot 'VerificationCommon.ps1')

$caseKinds = @('NoLog','FixtureAlone','FixtureWithDecoy','MissingInput','BlockedInput')
$fixtureDigests = @('2f2780e7bcb5fc4881b2027e9e089f67acbf84f93dd0a68dd977ca3ace2caf3c',
    'b54ea992d2aa460c7e34ad8d18fca8e37d51c8595d2edf02f053cc662b29d90f')
$cleanChecks = @('SystemRuntimeDirs','UserRuntimeDirs','SystemSdkDirs','UserSdkDirs','Registry32And64',
    'NoDiscoverableModernDotnet','HarnessRuntimeSeparate','ChildPathSystem32Only')
$fileSignals = @('ProcessCreate','FileRead','FileWrite','FailedFileOpen')
$networkSignals = @('Dns','IPv4','IPv6','Tcp','Udp','Loopback','FailedOrBlocked')
$fileControls = @('ChildProcess','DecoyRead','FileWrite','MissingFileOpen')
$networkControls = @('LoopbackAttempt','BlockedAttempt')

function Test-Record($Value) { $Value -is [Collections.IDictionary] }
function Test-Id($Value) { $Value -is [string] -and $Value -cmatch '\A[0-9a-f]{32}\z' }
function Test-Integer($Value) { $Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint16] }
function Get-Utc($Value) {
    if ($Value -is [datetime] -and $Value.Kind -eq [DateTimeKind]::Utc) { return $Value }
    if ($Value -is [datetimeoffset] -and $Value.Offset -eq [timespan]::Zero) { return $Value.UtcDateTime }
    if ($Value -is [string] -and $Value -cmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z\z') {
        $time = [datetime]::MinValue
        $style = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
        if ([datetime]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, $style, [ref]$time)) { return $time }
    }
    $null
}
function Test-TrueFields($Record, [string[]]$Fields) {
    if (!(Test-Record $Record)) { return $false }
    foreach ($field in $Fields) {
        if ($Record[$field] -isnot [bool] -or !$Record[$field]) { return $false }
    }
    $true
}
function Test-BoolFields($Record, [string[]]$Fields) {
    if (!(Test-Record $Record)) { return $false }
    foreach ($field in $Fields) { if ($Record[$field] -isnot [bool]) { return $false } }
    $true
}
function Test-BooleanSignal($Record, [string]$Field, [bool]$Expected) {
    (Test-Record $Record) -and $Record[$Field] -is [bool] -and $Record[$Field] -eq $Expected
}
function Read-EvidenceFile([string]$Root, [string]$Name, [long]$Deadline) {
    if (!$Root -or ($Name -cnotin @('isolation.json','clean-baseline.json','cases.json','cases.sha256',
        'cases-pending.json','cases-pending.sha256','review.json','review-ambiguous.json','run.json','terminal.json',
        'fixture-pending.json','teardown.json') -and $Name -cnotmatch '\A(?:launch|exit)-[0-9a-f]{32}\.json\z')) { return }
    $path = Join-Path $Root $Name
    if ($VerificationInputBudget) {
        if ($VerificationInputBudget.Cache.ContainsKey($path)) { return $VerificationInputBudget.Cache[$path] }
        if ($VerificationInputBudget.Remaining -le 0) { return }
        $VerificationInputBudget.Remaining--
        $VerificationInputBudget.Cache[$path] = $null
    }
    $cap = if ($Name.EndsWith('.sha256')) { 128 } else { 262144 }
    $limit = [Math]::Min($Deadline,[Environment]::TickCount64 + 15000L)
    try {
        $held = Wait-VerificationTask ([InferenceDoctor.Verification.LocalPins]::ReadAsync($path,$cap,$limit,$true)) $limit
        $packet = Convert-PortableEvidenceBytes $held.Bytes $Name
        if ([Environment]::TickCount64 -ge $limit) { return }
        if ($VerificationInputBudget) { $VerificationInputBudget.Cache[$path] = $packet }
        $packet
    } catch { }
}
function Convert-PortableEvidenceBytes([byte[]]$Bytes, [string]$Name) {
    $sidecar = $Name.EndsWith('.sha256')
    $limit = if ($sidecar) { 128 } else { 262144 }
    if (!$Bytes -or $Bytes.Length -gt $limit) { return }
    try {
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($Bytes)
        if ($sidecar) {
            if ($text -cnotmatch '\A[0-9a-f]{64}(?:\r?\n)?\z') { return }
            $value = $text.TrimEnd("`r","`n")
        } else {
            # The software byte model runs without the compiled OS helper. The
            # production reader must reject ambiguous duplicate members.
            if ('InferenceDoctor.Verification.Custody' -as [type]) {
                [InferenceDoctor.Verification.Custody]::ValidateJsonObject($text,24)
            }
            $value = ConvertFrom-Json -InputObject $text -AsHashtable -Depth 24 -DateKind String -ErrorAction Stop
            if (!(Test-Record $value)) { return }
        }
        @{ Sha = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($Bytes)); Value = $value }
    } catch { }
}
function Select-SupervisedManifest($Terminal, $TerminalSha, $Pending, $PendingSha, [string]$Selector,
    [switch]$Passivity, [ValidateSet('Live','LiveFixture','Software')][string]$Provenance = 'Live') {
    if ($Passivity -and !(Test-SupervisorSha $Selector)) { return }
    foreach ($candidate in @(
        @{ Document = $Terminal; Sidecar = $TerminalSha; State = 'Terminal' }
        @{ Document = $Pending; Sidecar = $PendingSha; State = 'Pending' }
    )) {
        $doc = $candidate.Document
        if ((Test-SupervisorSha $doc.Sha) -and $candidate.Sidecar.Value -ceq $doc.Sha -and
            (!$Passivity -or $Selector -ceq $doc.Sha) -and $doc.Value.Schema -ceq 'InferenceDoctor.SupervisedCases/2' -and
            $doc.Value.Provenance -ceq $Provenance -and $doc.Value.State -ceq $candidate.State -and
            (Test-SupervisorId $doc.Value.RunId)) { return $doc }
    }
}
function Test-Isolation($Isolation, [string]$Sha, [switch]$Simulation) {
    $mode = if ($Simulation) { 'Fixture' } else { 'Observed' }
    $began = Get-Utc $Isolation.StartedUtc
    $ended = Get-Utc $Isolation.EndsUtc
    (Test-Record $Isolation) -and (Test-Integer $Isolation.Version) -and $Isolation.Version -ceq 1 -and $Isolation.Source -ceq $mode -and
        (Test-Id $Isolation.SessionId) -and (Test-Id $Isolation.HostId) -and $Isolation.ZipSha256 -ceq $Sha -and
        (Test-Integer $Isolation.WindowsBuild) -and $Isolation.WindowsBuild -ge 22000 -and
        (Test-TrueFields $Isolation @('WindowsClient','OfflineConfirmed','Unprivileged','HarnessSeparated')) -and
        (Test-Integer $Isolation.NativeMachine) -and $Isolation.NativeMachine -eq 0x8664 -and
        $null -ne $began -and $null -ne $ended -and $began -lt $ended
}
function Test-Binding($Record, $Isolation) {
    (Test-Record $Record) -and (Test-Integer $Record.Version) -and $Record.Version -ceq 1 -and
        $Record.SessionId -ceq $Isolation.SessionId -and $Record.HostId -ceq $Isolation.HostId -and
        $Record.ZipSha256 -ceq $Isolation.ZipSha256 -and (Test-Integer $Record.WindowsBuild) -and
        $Record.WindowsBuild -ceq $Isolation.WindowsBuild -and $Record.Source -ceq $Isolation.Source
}
function Test-CleanBaseline($Baseline, $Isolation) {
    $checked = Get-Utc $Baseline.CheckedUtc
    (Test-Binding $Baseline $Isolation) -and $null -ne $checked -and
        $checked -ge (Get-Utc $Isolation.StartedUtc) -and $checked -lt (Get-Utc $Isolation.EndsUtc) -and
        (Test-TrueFields $Baseline.Checks $cleanChecks)
}
function Get-FixtureData([string]$Path) {
    if (!$Path) { return $null }
    try {
        $full = Get-LocalPath $Path
        if ([IO.Path]::GetFileName($full) -cne '01-cuda-partial.txt') { return $null }
        $stream = [IO.File]::Open($full, 'Open', 'Read', 'Read')
        try {
            if ($stream.Length -gt 32768) { return $null }
            $bytes = [byte[]]::new([int]$stream.Length)
            $stream.ReadExactly($bytes)
            $sha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
            if ($sha -cin $fixtureDigests) { @{ Bytes = $bytes; Sha = $sha } }
        } finally { $stream.Dispose() }
    } catch { $null }
}

function Get-SupervisedCaseAssessment($Manifest, $Isolation, $Identity) {
    $result = @{ Complete = $false; RuntimeFailure = $false; PrivacyLeak = $false; Drift = $false; Cases = @{}; Earliest = $null }
    if (!(Test-Binding $Manifest $Isolation) -or !(Test-SupervisorId $Manifest.RunId) -or
        $Manifest.RunId -cne $Identity.RunId -or $Manifest.RunHeaderSha256 -cne $Identity.RunHeaderSha256 -or
        $Manifest.FixtureSha256 -cne $Identity.FixtureSha256 -or $Manifest.PayloadDigest -cne $Identity.PayloadDigest -or
        $Manifest.ExeSha256 -cne $Identity.ExeSha256 -or $Manifest.IsolationSha256 -cne $Identity.IsolationSha256 -or
        $Manifest.Cases -isnot [array] -or $Manifest.Cases.Count -gt $caseKinds.Count) { return $result }
    $eligible = [Collections.Generic.List[object]]::new()
    $minimum = Get-Utc $Isolation.StartedUtc
    $maximum = Get-Utc $Isolation.EndsUtc
    $full = $Manifest.State -ceq 'Terminal' -and $Manifest.Cleanup -ceq 'Complete' -and
        $Manifest.Cases.Count -eq $caseKinds.Count
    for ($index = 0; $index -lt $Manifest.Cases.Count; $index++) {
        $case = $Manifest.Cases[$index]
        if (!(Test-Record $case) -or !(Test-Id $case.Id) -or $case.Kind -cnotin $caseKinds -or
            $case.RunId -cne $Manifest.RunId -or $case.ExeSha256 -cne $Identity.ExeSha256 -or
            $case.FixtureSha256 -cne $Identity.FixtureSha256 -or
            @($Manifest.Cases | Where-Object { $_.Id -ceq $case.Id -or $_.Kind -ceq $case.Kind }).Count -ne 1) {
            $full = $false
            continue
        }
        if ($case.Process -and $null -ne $Identity.CheckedCases -and !$Identity.CheckedCases.Contains($case.Id)) {
            $full = $false
            continue
        }
        if ($case.Integrity -ceq 'PayloadDrift') { $result.Drift = $true }
        $p = $case.Process
        if ($p -and $Manifest.State -ceq 'Terminal' -and $null -ne $Identity.CheckedLifecycle -and
            !$Identity.CheckedLifecycle.Contains($case.Id)) {
            # The launch still binds; no exit or retained-handle prefix is
            # credited from the terminal manifest alone.
            $p = @{} + $p
            $p.EndedUtc = $p.AliveThroughUtc = $p.AliveThroughSource = $null
            $p.RootSignaled = $p.TreeEmpty = $false
            $case = @{} + $case
            $case.Process = $p
            $case.Assertions = $null
            $full = $false
        }
        if ($null -eq $p -and $case.Integrity -ceq 'HeldAndRechecked' -and $case.LaunchFailure -ceq 'RuntimeLaunchFailed' -and
            $case.WindowsBuild -ceq $Isolation.WindowsBuild -and $case.NativeMachine -eq 0x8664) {
            $attempted = Get-Utc $case.AttemptedUtc
            if ($attempted -and $attempted -gt $minimum -and $attempted -lt $maximum) {
                $result.RuntimeFailure = $true
                if (!$result.Earliest -or $attempted -lt $result.Earliest) { $result.Earliest = $attempted }
            }
        }
        $born = Get-Utc $p.StartedUtc
        $ended = Get-Utc $p.EndedUtc
        $role = if ($Manifest.Provenance -ceq 'LiveFixture') { 'Fixture' } else { 'Product' }
        if (!(Test-Record $p) -or $p.Role -cne $role -or $p.CaseId -cne $case.Id -or
            !(Test-Integer $p.Pid) -or $p.Pid -le 0 -or $p.Pid -gt [uint32]::MaxValue -or
            $p.Resume -cne 'Resumed' -or $p.ZipSha256 -cne $Identity.ZipSha256 -or
            $p.PayloadDigest -cne $Identity.PayloadDigest -or $p.ExeSha256 -cne $Identity.ExeSha256 -or
            $p.WindowsBuild -cne $Isolation.WindowsBuild -or !(Test-TrueFields $p @('WindowsClient','PinnedAtLaunch')) -or
            !(Test-Integer $p.ProcessMachine) -or $p.ProcessMachine -ne 0 -or $p.NativeMachine -ne 0x8664 -or
            !$born -or $born -lt $minimum -or $born -ge $maximum -or
            ($null -ne $p.EndedUtc -and (!$ended -or $ended -le $born -or $ended -gt $maximum -or
                !(Test-TrueFields $p @('RootSignaled'))))) {
            $full = $false
            continue
        }
        $eligible.Add(@{ Case = $case; Born = $born; Ended = $ended; Index = $index })
    }
    foreach ($entry in $eligible) {
        $case = $entry.Case
        $p = $case.Process
        $overlap = @($eligible | Where-Object {
            ($_.Index -lt $entry.Index -and (!$_.Ended -or $_.Ended -gt $entry.Born)) -or
            ($_.Index -gt $entry.Index -and $entry.Ended -and $entry.Ended -gt $_.Born) -or
            ($_.Index -ne $entry.Index -and $_.Case.Process.Pid -eq $p.Pid -and $_.Born -eq $entry.Born)
        }).Count
        # A deserialized earlier record that fell out of eligibility is not
        # permission to infer a new serial window after an unknown launch.
        for ($i = 0; $i -lt $entry.Index; $i++) {
            $previous = $Manifest.Cases[$i]
            if ($previous.Process) {
                if (![bool](@($eligible | Where-Object Index -eq $i).Count)) { $overlap++; break }
            } elseif ($previous.LaunchFailure -cne 'RuntimeLaunchFailed' -or
                $previous.Integrity -cne 'HeldAndRechecked') { $overlap++; break }
        }
        if ($overlap) { $full = $false; continue }
        $result.Cases[$case.Id] = $case
        if (!$result.Earliest -or $entry.Born -lt $result.Earliest) { $result.Earliest = $entry.Born }
        $fields = @('ExpectedExit','FullReport','ExpectedDiagnosis','QuietStderr','Consistent')
        if (Test-BooleanSignal $case.Assertions Private $false) { $result.PrivacyLeak = $true }
        foreach ($field in $fields) {
            if (Test-BooleanSignal $case.Assertions $field $false) { $result.RuntimeFailure = $true }
        }
        if ($p.Capture -cne 'Complete' -or !(Test-BoolFields $case.Assertions ($fields + 'Private'))) { $full = $false }
        if (!$entry.Ended -or !(Test-TrueFields $p @('RootSignaled','TreeEmpty')) -or
            $p.Stop -cne 'None' -or $case.Integrity -cne 'HeldAndRechecked' -or $case.Failure) { $full = $false }
    }
    $result.Complete = $full -and $result.Cases.Count -eq $caseKinds.Count
    $result
}

function Test-CaseProcess($Process, $Isolation, $Identity) {
    $start = Get-Utc $Process.StartedUtc
    $end = Get-Utc $Process.EndedUtc
    (Test-Record $Process) -and (Test-Integer $Process.Pid) -and
        $Process.Pid -gt 0 -and (Test-Integer $Process.WindowsBuild) -and $Process.WindowsBuild -ceq $Isolation.WindowsBuild -and
        (Test-TrueFields $Process @('WindowsClient')) -and
        (Test-Integer $Process.NativeMachine) -and $Process.NativeMachine -eq 0x8664 -and
        (Test-Integer $Process.ProcessMachine) -and $Process.ProcessMachine -eq 0 -and
        $Process.ZipSha256 -ceq $Identity.ZipSha256 -and $Process.PayloadDigest -ceq $Identity.PayloadDigest -and
        $Process.Protection -ceq 'HeldAndRechecked' -and $start -and $end -and $start -lt $end -and
        $start -ge (Get-Utc $Isolation.StartedUtc) -and $end -le (Get-Utc $Isolation.EndsUtc)
}
function Get-CaseAssessment($Manifest, $Isolation, $Identity) {
    if ($Manifest.Schema -ceq 'InferenceDoctor.SupervisedCases/2') { return Get-SupervisedCaseAssessment $Manifest $Isolation $Identity }
    $result = @{ Complete = $false; RuntimeFailure = $false; PrivacyLeak = $false; Drift = $false; Cases = @{}; Earliest = $null }
    if (!(Test-Binding $Manifest $Isolation) -or $Manifest.FixtureSha256 -cne $Identity.FixtureSha256 -or
        $Manifest.PayloadDigest -cne $Identity.PayloadDigest -or $Manifest.ExeSha256 -cne $Identity.ExeSha256 -or
        $Manifest.IsolationSha256 -cne $Identity.IsolationSha256 -or $Manifest.Cases -isnot [array] -or
        $Manifest.Cases.Count -gt 20) { return $result }
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $kinds = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $launches = [Collections.Generic.List[object]]::new()
    $all = $Manifest.Cases.Count -eq $caseKinds.Count
    foreach ($case in $Manifest.Cases) {
        if (!(Test-Record $case) -or !(Test-Id $case.Id) -or $case.Kind -cnotin $caseKinds -or
            !$ids.Add($case.Id) -or !$kinds.Add($case.Kind) -or
            $case.ExeSha256 -cne $Identity.ExeSha256 -or $case.FixtureSha256 -cne $Identity.FixtureSha256) {
            $all = $false
            continue
        }
        if ($case.Integrity -ceq 'PayloadDrift') {
            $result.Drift = $true
            $all = $false
            continue
        }
        if ($case.Integrity -ceq 'HeldAndRechecked' -and $case.LaunchFailure -ceq 'RuntimeLaunchFailed' -and
            (Test-Integer $case.WindowsBuild) -and $case.WindowsBuild -ceq $Isolation.WindowsBuild -and
            (Test-Integer $case.NativeMachine) -and $case.NativeMachine -eq 0x8664) {
            $attempted = Get-Utc $case.AttemptedUtc
            if ($attempted -and $attempted -gt (Get-Utc $Isolation.StartedUtc) -and $attempted -lt (Get-Utc $Isolation.EndsUtc)) {
                if (!$result.Earliest -or $attempted -lt $result.Earliest) { $result.Earliest = $attempted }
                $result.RuntimeFailure = $true
            }
            $all = $false
            continue
        }
        if ($case.Integrity -cne 'HeldAndRechecked' -or !(Test-CaseProcess $case.Process $Isolation $Identity)) {
            $all = $false
            continue
        }
        $started = Get-Utc $case.Process.StartedUtc
        $ended = Get-Utc $case.Process.EndedUtc
        $launches.Add(@{ Case = $case; Started = $started; Ended = $ended })
    }
    # Validate the batch before giving any case credit for a process observation.
    # A PID may be reused after exit; overlapping lifetimes cannot come from this serial harness.
    for ($i = 0; $i -lt $launches.Count; $i++) {
        $launch = $launches[$i]
        $case = $launch.Case
        $started = $launch.Started
        if ($i -gt 0 -and $started -lt $launches[$i - 1].Ended) { $all = $false }
        if (@($launches | Where-Object {
            $_.Case.Id -cne $case.Id -and $_.Started -lt $launch.Ended -and $_.Ended -gt $started
        }).Count) {
            $all = $false
            continue
        }
        $result.Cases[$case.Id] = $case
        if (!$result.Earliest -or $started -lt $result.Earliest) { $result.Earliest = $started }
        $smokeFields = @('ExpectedExit','FullReport','ExpectedDiagnosis','QuietStderr','Consistent')
        if (!(Test-BoolFields $case.Assertions ($smokeFields + 'Private'))) { $all = $false }
        if (Test-BooleanSignal $case.Assertions Private $false) { $result.PrivacyLeak = $true }
        foreach ($field in $smokeFields) {
            if (Test-BooleanSignal $case.Assertions $field $false) { $result.RuntimeFailure = $true }
        }
    }
    $result.Complete = $all -and $result.Cases.Count -eq $caseKinds.Count
    $result
}

function Get-ReviewedInterval($Row) {
    $utc = Get-Utc $Row.Utc
    if (!$utc -or !(Test-Integer $Row.ErrorTicks) -or $Row.ErrorTicks -lt 0 -or $Row.ErrorTicks -gt 10000000 -or
        $Row.Row -isnot [string] -or $Row.Row -cnotmatch '\A[A-Za-z0-9:._-]{1,80}\z' -or
        $utc.Ticks -lt $Row.ErrorTicks -or ([datetime]::MaxValue.Ticks - $utc.Ticks) -lt $Row.ErrorTicks) { return }
    @{ Low = $utc.AddTicks(-$Row.ErrorTicks); High = $utc.AddTicks($Row.ErrorTicks) }
}

function Get-SupervisedTraceAssessment($Review, $Isolation, $Identity, $Cases, $ActualTraces) {
    $result = @{ Complete = $false; Violation = $null; Reviewed = $false; FileProcessLinked = $false; NetworkLinked = $false }
    if ($Review.Schema -cne 'InferenceDoctor.SupervisedReview/2' -or !(Test-Binding $Review $Isolation) -or
        !(Test-TrueFields $Review @('HumanReviewed')) -or
        $Review.RunId -cne $Identity.RunId -or $Review.CaseManifestSha256 -cne $Identity.CaseManifestSha256 -or
        $Review.IsolationSha256 -cne $Identity.IsolationSha256 -or $Review.Events -isnot [array] -or
        $Review.Events.Count -gt 256) { return $result }
    if (!$ActualTraces) { $ActualTraces = @{} }
    $result.Reviewed = $true
    $complete = @($Review.Events | Where-Object { $_.Role -cnotin @('FileProcess','Network') }).Count -eq 0
    foreach ($role in 'FileProcess','Network') {
        $trace = $Review[$role + 'Trace']
        $profiles = if ($role -ceq 'FileProcess') { @('ProcmonPml/1') } else { @('EtwKernelNetwork/1','WfpAudit/1') }
        $traceStart = Get-Utc $trace.StartedUtc
        $traceEnd = Get-Utc $trace.EndedUtc
        if (!(Test-Record $trace) -or $trace.Role -cne $role -or $trace.Profile -cnotin $profiles -or
            !(Test-Id $trace.CaptureId) -or !(Test-Id $trace.BootId) -or
            !(Test-SupervisorSha $ActualTraces[$role]) -or $trace.Sha256 -cne $ActualTraces[$role] -or
            !$traceStart -or !$traceEnd -or $traceStart -ge $traceEnd -or !(Test-TrueFields $trace @('ClockCalibrated'))) {
            $complete = $false
            continue
        }
        $result[$role + 'Linked'] = $true
        $reused = @{}
        foreach ($obs in $Review.Events) {
            if ($obs.Role -ceq $role -and $obs.Event.Row -is [string]) { $reused[$obs.Event.Row]++ }
        }
        $signals = if ($role -ceq 'FileProcess') { $fileSignals } else { $networkSignals }
        $controls = if ($role -ceq 'FileProcess') { $fileControls } else { $networkControls }
        if (!(Test-TrueFields $trace.Coverage $signals) -or !(Test-TrueFields $trace.Controls $controls) -or
            !(Test-Integer $trace.DroppedEvents) -or $trace.DroppedEvents -ne 0) { $complete = $false }
        foreach ($obs in $Review.Events) {
            if ($obs.Role -cne $role) { continue }
            if (!(Test-Id $obs.CaseId) -or !$Cases.ContainsKey($obs.CaseId) -or
                $obs.RunId -cne $Review.RunId -or $obs.SourceSha256 -cne $trace.Sha256 -or
                $obs.CaptureId -cne $trace.CaptureId -or $obs.BootId -cne $trace.BootId) { $complete = $false; continue }
            $p = $Cases[$obs.CaseId].Process
            $workerBirth = Get-Utc $p.StartedUtc
            $workerEnd = Get-Utc $p.EndedUtc
            $birth = Get-ReviewedInterval $obs.Birth
            $event = Get-ReviewedInterval $obs.Event
            $birthHash = $trace.Sha256
            $birthStart = $traceStart
            $birthEnd = $traceEnd
            if ($trace.Profile -ceq 'WfpAudit/1' -and !$obs.Event.InstanceKey) {
                $birthStart = Get-Utc $trace.BirthStartedUtc
                $birthEnd = Get-Utc $trace.BirthEndedUtc
                if (!(Test-SupervisorSha $ActualTraces['NetworkBirth']) -or
                    $trace.BirthSha256 -cne $ActualTraces['NetworkBirth'] -or
                    !$birthStart -or !$birthEnd -or $birthStart -ge $birthEnd -or
                    !(Test-TrueFields $trace @('BirthClockAligned','OperationTimeCalibrated'))) { $complete = $false; continue }
                $birthHash = $trace.BirthSha256
            }
            if (!$birth -or !$event -or $reused[$obs.Event.Row] -ne 1 -or
                $obs.Birth.SourceSha256 -cne $birthHash -or $obs.Event.SourceSha256 -cne $trace.Sha256 -or
                $obs.Birth.SubjectPid -cne $p.Pid -or $obs.Event.ActorPid -cne $p.Pid -or
                !(Test-Integer $obs.Birth.SubjectPid) -or !(Test-Integer $obs.Event.ActorPid) -or
                $obs.Birth.BootId -cne $trace.BootId -or $obs.Birth.CaptureId -cne $trace.CaptureId -or
                !(Test-TrueFields $obs.Birth @('UniqueBirth','OrderReviewed')) -or
                !(Test-TrueFields $obs.Event @('NoConflictingExitOrReuse')) -or
                !$workerBirth -or $workerBirth -lt $birth.Low -or $workerBirth -gt $birth.High -or
                $birth.Low -lt $birthStart -or $birth.High -gt $birthEnd -or
                $event.Low -lt $birth.High -or $event.Low -lt $traceStart -or $event.High -gt $traceEnd -or
                $event.High -gt (Get-Utc $Isolation.EndsUtc) -or ($workerEnd -and $event.High -ge $workerEnd) -or
                $obs.Event.Outcome -cnotin @('Attempted','Allowed','Blocked','Failed') -or
                $obs.Event.Operation -cnotin $signals -or !(Test-TrueFields $trace.Coverage @($obs.Event.Operation))) {
                $complete = $false
                continue
            }
            $keyed = $trace.Profile -ceq 'EtwKernelNetwork/1' -and $obs.Event.KeyNamespace -ceq 'KernelProcessStartKey' -and
                $obs.Birth.KeyNamespace -ceq $obs.Event.KeyNamespace -and
                $obs.Event.InstanceKey -is [string] -and $obs.Event.InstanceKey -cmatch '\A[0-9a-f]{16}\z' -and
                $obs.Birth.InstanceKey -ceq $obs.Event.InstanceKey -and (Test-TrueFields $obs.Event @('KeyOnSourceRow'))
            if (!$keyed) {
                $alive = Get-Utc $p.AliveThroughUtc
                $prefix = if ($workerEnd) { $workerEnd } elseif ($p.AliveThroughSource -ceq 'RetainedHandle') { $alive }
                $coveredFrom = Get-Utc $obs.Lifecycle.StartedUtc
                $coveredUntil = Get-Utc $obs.Lifecycle.EndedUtc
                if ($obs.Event.InstanceKey -or $obs.Birth.InstanceKey -or !$prefix -or !$coveredFrom -or !$coveredUntil -or
                    $event.High -gt $prefix -or $event.High -gt $coveredUntil -or $coveredFrom -gt $birth.Low -or
                    $coveredFrom -lt $birthStart -or $coveredUntil -gt $birthEnd -or $coveredFrom -ge $coveredUntil -or
                    $obs.Lifecycle.SourceSha256 -cne $birthHash -or
                    !(Test-TrueFields $obs.Lifecycle @('Continuous','LossFree','Unfiltered','OrderReviewed'))) {
                    $complete = $false
                    continue
                }
            }
            switch -CaseSensitive ($obs.Event.Classification) {
                'UnexpectedFile' {
                    if ($role -ceq 'FileProcess' -and $obs.Event.Operation -cne 'ProcessCreate') { $result.Violation = 'UnexpectedFileActivity' }
                    else { $complete = $false }
                }
                'Child' {
                    $spawn = Get-ReviewedInterval $obs.Spawned
                    if ($role -ceq 'FileProcess' -and $obs.Event.Operation -ceq 'ProcessCreate' -and $spawn -and
                        $obs.Spawned.Row -cne $obs.Birth.Row -and $obs.Spawned.Row -cne $obs.Event.Row -and
                        $obs.Spawned.SourceSha256 -ceq $trace.Sha256 -and $obs.Spawned.CaptureId -ceq $trace.CaptureId -and
                        $obs.Spawned.BootId -ceq $trace.BootId -and (Test-Integer $obs.Spawned.SubjectPid) -and
                        $obs.Spawned.SubjectPid -gt 0 -and $obs.Spawned.SubjectPid -ne $p.Pid -and
                        $spawn.Low -ge $traceStart -and $spawn.High -le $traceEnd -and
                        $spawn.Low -le $event.High -and $spawn.High -ge $event.Low -and
                        (Test-TrueFields $obs.Spawned @('UniqueBirth','CreatorLinkReviewed'))) { $result.Violation = 'ChildProcessObserved' }
                    else { $complete = $false }
                }
                'NetworkAttempt' {
                    if ($role -ceq 'Network') { $result.Violation = 'NetworkAttemptObserved' }
                    else { $complete = $false }
                }
                'Expected' {
                    if ($role -cne 'FileProcess' -or $obs.Event.Operation -ceq 'ProcessCreate') { $complete = $false }
                }
                default { $complete = $false }
            }
        }
        $cal = $trace.Calibration
        $calStart = Get-Utc $cal.StartedUtc
        $calEnd = Get-Utc $cal.EndedUtc
        if (!(Test-TrueFields $cal @('ApprovedLocalOnly','BeforeMeasuredCases')) -or !(Test-TraceWindow $trace $cal) -or
            !(Test-Integer $cal.Pid) -or $cal.Pid -le 0 -or !$calStart -or !$calEnd -or $calStart -ge $calEnd -or
            $calStart -lt (Get-Utc $Isolation.StartedUtc) -or $calEnd -gt (Get-Utc $Isolation.EndsUtc) -or
            $Cases.Count -ne $caseKinds.Count -or $trace.CaseCoverage -isnot [array] -or $trace.CaseCoverage.Count -ne $Cases.Count) {
            $complete = $false
        } else {
            foreach ($case in $Cases.Values) {
                $rows = @($trace.CaseCoverage | Where-Object { $_.CaseId -ceq $case.Id })
                if ($rows.Count -ne 1 -or $rows[0].Pid -cne $case.Process.Pid -or
                    $rows[0].CreationUtc -cne $case.Process.StartedUtc -or $rows[0].ExitUtc -cne $case.Process.EndedUtc -or
                    $calEnd -ge (Get-Utc $case.Process.StartedUtc) -or
                    !$case.Process.EndedUtc -or !(Test-TraceWindow $trace $case.Process) -or
                    !(Test-TrueFields $rows[0] @('Complete','ExactInstanceReviewed'))) { $complete = $false }
            }
        }
    }
    $result.Complete = $complete -and $result.FileProcessLinked -and $result.NetworkLinked
    $result
}

function Test-TraceWindow($Trace, $Process) {
    $before = Get-Utc $Trace.StartedUtc
    $after = Get-Utc $Trace.EndedUtc
    $before -and $after -and $before -lt (Get-Utc $Process.StartedUtc) -and $after -gt (Get-Utc $Process.EndedUtc)
}
function Get-TraceAssessment($Review, $Isolation, $Identity, $Cases, $ActualTraces) {
    if ($Review.Schema -ceq 'InferenceDoctor.SupervisedReview/2') {
        return Get-SupervisedTraceAssessment $Review $Isolation $Identity $Cases $ActualTraces
    }
    $result = @{ Complete = $false; Violation = $null; Reviewed = $false; FileProcessLinked = $false; NetworkLinked = $false }
    if (!(Test-Binding $Review $Isolation) -or !(Test-TrueFields $Review @('HumanReviewed')) -or
        $Review.CaseManifestSha256 -cne $Identity.CaseManifestSha256 -or
        $Review.IsolationSha256 -cne $Identity.IsolationSha256 -or $Review.Observations -isnot [array] -or
        $Review.Observations.Count -gt 20) { return $result }
    $proc = $Review.FileProcessTrace
    $net = $Review.NetworkTrace
    $procLinked = (Test-Record $proc) -and $proc.Role -ceq 'FileProcess' -and
        (Test-CanonicalSha $ActualTraces.FileProcess) -and $proc.Sha256 -ceq $ActualTraces.FileProcess
    $netLinked = (Test-Record $net) -and $net.Role -ceq 'Network' -and
        (Test-CanonicalSha $ActualTraces.Network) -and $net.Sha256 -ceq $ActualTraces.Network
    $result.Reviewed = $true
    $result.FileProcessLinked = $procLinked
    $result.NetworkLinked = $netLinked
    $procComplete = $procLinked -and (Test-Integer $proc.DroppedEvents) -and $proc.DroppedEvents -eq 0 -and
        (Test-TrueFields $proc.Coverage $fileSignals) -and (Test-TrueFields $proc.Controls $fileControls)
    $netComplete = $netLinked -and (Test-Integer $net.DroppedEvents) -and $net.DroppedEvents -eq 0 -and
        (Test-TrueFields $net.Coverage $networkSignals) -and (Test-TrueFields $net.Controls $networkControls)
    $control = $Review.Calibration
    $controlStart = Get-Utc $control.StartedUtc
    $controlEnd = Get-Utc $control.EndedUtc
    $calibrated = (Test-TrueFields $control @('ApprovedLocalOnly')) -and (Test-Integer $control.Pid) -and $control.Pid -gt 0 -and
        $controlStart -and $controlEnd -and $controlStart -lt $controlEnd -and
        $controlStart -ge (Get-Utc $Isolation.StartedUtc) -and $controlEnd -le (Get-Utc $Isolation.EndsUtc) -and
        (Test-TraceWindow $proc $control) -and (Test-TraceWindow $net $control)
    $complete = $procComplete -and $netComplete -and $calibrated -and $Review.Observations.Count -eq $Cases.Count
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($obs in $Review.Observations) {
        if (!(Test-Record $obs) -or !(Test-Id $obs.CaseId) -or !$Cases.ContainsKey($obs.CaseId) -or !$seen.Add($obs.CaseId)) {
            $complete = $false
            continue
        }
        $process = $Cases[$obs.CaseId].Process
        $observedStart = Get-Utc $obs.StartedUtc
        $observedEnd = Get-Utc $obs.EndedUtc
        if (!(Test-Integer $obs.Pid) -or $obs.Pid -cne $process.Pid -or !$observedStart -or !$observedEnd -or
            $observedStart -ne (Get-Utc $process.StartedUtc) -or $observedEnd -ne (Get-Utc $process.EndedUtc)) {
            $complete = $false
            continue
        }
        if ($calibrated -and ($control.Pid -eq $process.Pid -or
            ($controlStart -le $observedEnd -and $controlEnd -ge $observedStart))) { $complete = $false }
        $file = $procLinked -and (Test-TraceWindow $proc $process)
        $network = $netLinked -and (Test-TraceWindow $net $process)
        $ioFields = @('UnexpectedRead','UnexpectedWrite','UnexpectedOpenAttempt')
        if (!$file -or !$network -or !(Test-BoolFields $obs ($ioFields + 'ChildProcess' + 'NetworkAttempt'))) {
            $complete = $false
        }
        if ($file) {
            if (Test-BooleanSignal $obs ChildProcess $true) { $result.Violation = 'ChildProcessObserved' }
            foreach ($field in $ioFields) {
                if (Test-BooleanSignal $obs $field $true) { $result.Violation = 'UnexpectedFileActivity' }
            }
        }
        if ($network -and (Test-BooleanSignal $obs NetworkAttempt $true)) { $result.Violation = 'NetworkAttemptObserved' }
    }
    $result.Complete = $complete -and $seen.Count -eq $Cases.Count
    $result
}

function Resolve-PortableEvidence([string[]]$Gates, $Isolation, $Baseline, $Manifest, $Review,
    $Identity, $ActualTraces, [switch]$Simulation, [switch]$CasesOnly) {
    foreach ($g in $Gates) {
        if (!(Test-Isolation $Isolation $Identity.ZipSha256 -Simulation:$Simulation)) {
            New-PortableResult $g Unverified IsolationUnavailable $Identity.ZipSha256
            continue
        }
        if (!$Simulation -and ($Manifest.Schema -cne 'InferenceDoctor.SupervisedCases/2' -or
            $Manifest.Provenance -cne 'Live' -or !$Identity.HeaderValidated)) {
            New-PortableResult $g Unverified CasesUnavailable $Identity.ZipSha256
            continue
        }
        $cases = Get-CaseAssessment $Manifest $Isolation $Identity
        $baseEligible = (Test-CanonicalSha $Identity.BaselineSha256) -and
            $Manifest.BaselineSha256 -ceq $Identity.BaselineSha256 -and
            (Test-CleanBaseline $Baseline $Isolation) -and
            (!$cases.Earliest -or (Get-Utc $Baseline.CheckedUtc) -lt $cases.Earliest)
        $trace = if ($g -ceq 'Passivity' -and !$CasesOnly -and ($Simulation -or $Review.Schema -ceq 'InferenceDoctor.SupervisedReview/2')) {
            Get-TraceAssessment $Review $Isolation $Identity $cases.Cases $ActualTraces
        }
        $reason = $null
        $status = 'Unverified'
        if ($cases.Drift) { $reason = 'PayloadDrift'; $status = 'Adverse' }
        elseif ($cases.PrivacyLeak) { $reason = 'PrivacyLeak'; $status = 'Adverse' }
        elseif ($trace.Violation) { $reason = $trace.Violation; $status = 'Adverse' }
        elseif ($g -ceq 'CleanRuntime' -and $baseEligible -and $cases.RuntimeFailure) { $reason = 'SmokeContractFailed'; $status = 'Adverse' }
        elseif (!$cases.Complete) { $reason = 'CasesUnavailable' }
        elseif ($cases.RuntimeFailure) { $reason = 'SmokeContractUnverified' }
        elseif ($g -ceq 'CleanRuntime' -and !$baseEligible) { $reason = 'CleanBaselineUnavailable' }
        elseif ($g -ceq 'Passivity' -and (!$trace.Complete -or $CasesOnly -or !(Test-CanonicalSha $Identity.ReviewSha256))) {
            $reason = 'ReviewedTraceUnavailable'
        }
        else { $reason = 'Verified'; $status = 'Pass' }
        $result = New-PortableResult $g $status $reason $Identity.ZipSha256
        if (Test-CanonicalSha $Identity.CaseManifestSha256) { $result['EvidenceSha256'] = $Identity.CaseManifestSha256 }
        if ($g -ceq 'CleanRuntime' -and $baseEligible) { $result['BaselineSha256'] = $Identity.BaselineSha256 }
        if ($trace.Reviewed -and (Test-CanonicalSha $Identity.ReviewSha256)) {
            $result['ReviewSha256'] = $Identity.ReviewSha256
            if ($trace.FileProcessLinked) { $result['FileProcessTraceSha256'] = $ActualTraces.FileProcess }
            if ($trace.NetworkLinked) { $result['NetworkTraceSha256'] = $ActualTraces.Network }
        }
        $result
    }
}

function Get-CaseAssertions([string]$Kind, $Capture, [string]$Comparison) {
    $signals = [ordered]@{}
    $privatePattern = 'ID_PRIVATE_[A-Z_]+|SYNTHETIC_IGNORED_OUTPUT|synthetic\.gguf|Synthetic GPU|[\x00\x1b\u202E]'
    if ($Capture.Stdout -match $privatePattern -or $Capture.Stderr -match $privatePattern) { $signals.Private = $false }
    if ($Capture.CaptureStatus -cne 'Complete' -or $Capture.Stop -cne 'None' -or
        $Capture.Stdout -isnot [string] -or $Capture.Stderr -isnot [string] -or $null -eq $Capture.ExitCode) {
        return $signals
    }
    $normalized = $Capture.Stdout.Replace("`r`n", "`n")
    $full = Test-FullReport $normalized
    $expectedExit = if ($Kind -cin @('MissingInput','BlockedInput')) { 2 } else { 0 }
    $diagnosis = switch ($Kind) {
        'NoLog' { $normalized.Contains("## Verdict`nInconclusive`n") -and $normalized.Contains('No llama.cpp log was supplied.') }
        'MissingInput' { $normalized.Contains("## Verdict`nInconclusive`n") -and $normalized.Contains('was not found.') -and $normalized.Contains('Supply one readable local copy') }
        'BlockedInput' { $normalized.Contains("## Verdict`nInconclusive`n") -and $normalized.Contains('not a supported local regular file.') -and $normalized.Contains('ordinary local folder.') }
        default { $normalized.Contains("## Verdict`nObserved GPU offload`n") -and
            $normalized -cmatch '(?m)^Preferred CUDA layer assignments [^\n]+: 9/33$' }
    }
    $withoutInventory = [regex]::Replace($normalized, '(?s)\n## Inventory\n.*?\n## Limitations\n', "`n## Limitations`n")
    $stable = $Kind -cne 'FixtureWithDecoy' -or ($Comparison -and (
        $Comparison -ceq $normalized -or [regex]::Replace($Comparison, '(?s)\n## Inventory\n.*?\n## Limitations\n', "`n## Limitations`n") -ceq $withoutInventory))
    $private = !$signals.Contains('Private')
    [ordered]@{ ExpectedExit = $Capture.ExitCode -eq $expectedExit; FullReport = $full; ExpectedDiagnosis = $diagnosis;
        QuietStderr = $Capture.Stderr.Length -eq 0; Private = $private; Consistent = [bool]$stable }
}

function Invoke-PortableCases($Payload, $FixtureData, [string]$Scratch, $Isolation, $Baseline,
    $Identity, [string[]]$Gates, $Context) {
    $isolationEnd = Get-Utc $Isolation.EndsUtc
    if (!$isolationEnd) { throw 'IsolationUnavailable' }
    if ($isolationEnd -lt $Context.ApprovedUntil) { $Context.ApprovedUntil = $isolationEnd }
    $Context.Deadline = Get-SupervisorApprovalDeadline $Context.Deadline $Context.ApprovedUntil
    $hostInfo = Get-VerificationHost
    if (!(Test-NativeHost $hostInfo) -or $Isolation.WindowsBuild -ne $hostInfo.Build -or
        ![InferenceDoctor.Verification.VerificationProcess]::IsUnprivileged()) {
        foreach ($g in $Gates) { New-PortableResult $g Unverified NativeHostUnavailable $Payload.Sha }
        return
    }
    $now = [datetime]::UtcNow
    if (!(Test-Isolation $Isolation $Payload.Sha) -or $now -le (Get-Utc $Isolation.StartedUtc) -or
        $now -ge (Get-Utc $Isolation.EndsUtc)) {
        foreach ($g in $Gates) { New-PortableResult $g Unverified IsolationUnavailable $Payload.Sha }
        return
    }
    if ('Passivity' -cnotin $Gates -and (!(Test-CleanBaseline $Baseline $Isolation) -or
        (Get-Utc $Baseline.CheckedUtc) -ge $now)) {
        New-PortableResult CleanRuntime Unverified CleanBaselineUnavailable $Payload.Sha
        return
    }
    foreach ($name in 'cases.json','cases.sha256','cases-pending.json','cases-pending.sha256') {
        if ([IO.File]::Exists((Join-Path $Context.EvidenceRoot $name))) {
            foreach ($g in $Gates) { New-PortableResult $g Unverified EvidenceAlreadyExists $Payload.Sha }
            return
        }
    }
    $inputRoot = New-OwnedDirectory $Scratch 'ID_PRIVATE_PATH synthetic inputs '
    $work = New-OwnedDirectory $Scratch 'ID_PRIVATE_CWD unrelated working directory '
    $fixturePath = Join-Path $inputRoot 'ID_PRIVATE_ACCOUNT_MODEL_CREDENTIAL.txt'
    $source = [IO.File]::Open($fixturePath, 'CreateNew', 'Write', 'None')
    try { $source.Write($FixtureData.Bytes, 0, $FixtureData.Bytes.Length) } finally { $source.Dispose() }
    $inputInventory = New-Inventory
    $inputInventory.Add([IO.Path]::GetFileName($fixturePath), $FixtureData.Sha)
    $fixtureLease = $null
    $workLease = $null
    $decoyLease = $null
    $manifest = [ordered]@{ Schema = 'InferenceDoctor.SupervisedCases/2'; Provenance = 'Live'; State = 'Pending'
        Version = 1; Source = 'Observed'; WindowsBuild = $Isolation.WindowsBuild;
        SessionId = $Isolation.SessionId; HostId = $Isolation.HostId; ZipSha256 = $Payload.Sha
        PayloadDigest = $Identity.PayloadDigest; FixtureSha256 = $Identity.FixtureSha256; ExeSha256 = $Identity.ExeSha256
        IsolationSha256 = $Identity.IsolationSha256; BaselineSha256 = $Identity.BaselineSha256; Cases = @()
        RunId = $Context.Header.RunId; RunHeaderSha256 = $Context.HeaderSha }
    $Context.Manifest = $manifest
    $Context.CaseIdentity = $Identity
    $Context.Isolation = $Isolation
    $Context.Baseline = $Baseline
    $Context.Gates = $Gates
    $Identity.HeaderValidated = $true
    $Identity.RunId = $manifest.RunId
    $Identity.RunHeaderSha256 = $manifest.RunHeaderSha256
    $comparison = ''
    try {
        $fixtureLease = Open-StagedPayloadLease $inputRoot $inputInventory -ListedOnly
        $workLease = Open-StagedPayloadLease $work (New-Inventory) -ListedOnly
        foreach ($kind in $caseKinds) {
            if ([datetime]::UtcNow -ge (Get-Utc $Isolation.EndsUtc) -or $Context.Pending -or
                (Test-OwnerStopMarker $Context)) { break }
            $case = [ordered]@{ Id = [guid]::NewGuid().ToString('N'); Kind = $kind
                RunId = $manifest.RunId
                ExeSha256 = $Identity.ExeSha256; FixtureSha256 = $Identity.FixtureSha256 }
            $manifest.Cases += $case
            $caseArgs = @(switch ($kind) {
                'NoLog' { break }
                'MissingInput' { '--log'; (Join-Path $inputRoot 'ID_PRIVATE_MISSING.txt') }
                'BlockedInput' { '--log'; ($fixturePath + ':ID_PRIVATE_ADS') }
                default { '--log'; $fixturePath }
            })
            if ($kind -ceq 'FixtureWithDecoy') {
                $decoy = "ID_PRIVATE_DECOY`n"
                Write-NewFile (Join-Path $inputRoot 'ID_PRIVATE_DECOY.txt') $decoy
                $decoyInventory = New-Inventory
                $decoyInventory.Add('ID_PRIVATE_DECOY.txt',(Get-TextSha $decoy))
                $decoyLease = Open-StagedPayloadLease $inputRoot $decoyInventory -ListedOnly
            }
            $attempted = [datetime]::UtcNow
            $leases = @($fixtureLease,$workLease)
            if ($decoyLease) { $leases += $decoyLease }
            $capture = Invoke-LeasedProcess $Payload (Join-Path $Payload.Root 'InferenceDoctor.exe') $caseArgs $work `
                $leases $Context $case.Id Product {
                    param($observation)
                    $case.Process = New-PortablePendingProcess $observation $case $Payload $hostInfo
                    $case.Integrity = 'Held'
                    try {
                        $Identity.CaseManifestSha256 = Publish-SupervisedManifest $Context.EvidenceRoot $manifest Pending
                    } catch { }
                } -OnObserved {
                param($observed)
                $case.Integrity = $observed.Protection
                $case.Failure = $observed.Failure
                if ($observed.Pid) {
                    $case.Process = Get-ProcessEvidence $observed $hostInfo $Payload
                    $case.Process.Role = 'Product'
                    $case.Process.ExeSha256 = $case.ExeSha256
                    $case.Process.CaseId = $case.Id
                    $case.Process.PinnedAtLaunch = $true
                    if ($observed.AliveThroughUtc) { $case.Process.AliveThroughSource = 'RetainedHandle' }
                    $case.Assertions = Get-CaseAssertions $kind $observed $comparison
                } elseif ($observed.Failure -ceq 'RuntimeLaunchFailed' -and $observed.Protection -ceq 'HeldAndRechecked') {
                    $case.LaunchFailure = $observed.Failure
                    $case.AttemptedUtc = $attempted.ToString('O')
                    $case.WindowsBuild = $hostInfo.Build
                    $case.NativeMachine = $hostInfo.NativeMachine
                }
                foreach ($outcome in @(Resolve-PortableEvidence $Gates $Isolation $Baseline $manifest $null $Identity $null -CasesOnly)) {
                    if ($outcome.Status -ceq 'Adverse' -and !$Context.Measure.ContainsKey($outcome.Gate)) {
                        $Context.Measure[$outcome.Gate] = $outcome
                    }
                }
                Send-MeasuredProgress $Context $Gates
            }
            $case.Failure = $capture.Failure
            if ($kind -ceq 'FixtureAlone' -and $capture.CaptureStatus -ceq 'Complete' -and !$capture.Failure) {
                $comparison = $capture.Stdout.Replace("`r`n", "`n")
            }
            if ($capture.Protection -cne 'HeldAndRechecked' -or ($capture.Pid -and
                (!$capture.RootSignaled -or !$capture.TreeEmpty -or !(Get-Utc $capture.EndedUtc) -or
                    $capture.Stop -cne 'None' -or $capture.CaptureStatus -cne 'Complete')) -or
                ($capture.Failure -and $capture.Failure -cne 'RuntimeLaunchFailed')) { break }
        }
    } finally {
        if ($Context.Active) { Wait-SupervisorChildProof $Context.Active }
        $Context.CaseCleanup = Invoke-VerificationCleanup @(
            { if ($decoyLease) { $decoyLease.Dispose() } }
            { if ($workLease) { $workLease.Dispose() } }
            { if ($fixtureLease) { $fixtureLease.Dispose() } }
        )
    }
}

function New-PortablePendingProcess($Observation,$Case,$Payload,$HostInfo) {
    [ordered]@{
        Pid = $Observation.Launch.Pid; StartedUtc = $Observation.Launch.StartedUtc; EndedUtc = $null
        AliveThroughUtc = $Observation.AliveThroughUtc; AliveThroughSource = if ($Observation.AliveThroughUtc) { 'RetainedHandle' }
        WindowsBuild = $HostInfo.Build; WindowsClient = $HostInfo.Client; NativeMachine = $Observation.Launch.NativeMachine
        ProcessMachine = $Observation.Launch.ProcessMachine; ZipSha256 = $Payload.Sha; PayloadDigest = $Payload.InventoryDigest
        Protection = 'Held'; Resume = $Observation.Resume; Capture = $Observation.Capture.Status
        RootSignaled = $Observation.RootSignaled; TreeEmpty = $Observation.TreeEmpty; Stop = $Observation.Stop
        PinnedAtLaunch = $true; Role = 'Product'; CaseId = $Case.Id; ExeSha256 = $Case.ExeSha256
    }
}

function Publish-SupervisedManifest([string]$Root,$Manifest,[ValidateSet('Pending','Terminal')][string]$State) {
    $name = if ($State -ceq 'Pending') { 'cases-pending' } else { 'cases' }
    $hash = Write-SupervisorRecord $Root ($name + '.json') $Manifest
    Write-NewFile (Join-Path $Root ($name + '.sha256')) ($hash + "`n")
    $hash
}

function Complete-SupervisedPortableCases($Context,[bool]$Cleanup) {
    $Context.Manifest.State = 'Terminal'
    $Context.Manifest.Cleanup = if ($Cleanup -and $Context.CaseCleanup -and $Context.PayloadCleanup) { 'Complete' } else { 'CleanupFailed' }
    try { $Context.CaseIdentity.CaseManifestSha256 = Publish-SupervisedManifest $Context.EvidenceRoot $Context.Manifest Terminal }
    catch {
        foreach ($g in $Context.Gates) {
            $outcome = if ($Context.Measure.ContainsKey($g)) { $Context.Measure[$g] }
                else { New-PortableResult $g Unverified VerifierError $Context.CheckedSha }
            if ($Context.Manifest.Cleanup -ceq 'CleanupFailed') { $outcome = Set-VerificationCleanupFailure $outcome }
            $outcome
        }
        return
    }
    foreach ($outcome in @(Resolve-PortableEvidence $Context.Gates $Context.Isolation $Context.Baseline `
        $Context.Manifest $null $Context.CaseIdentity $null -CasesOnly)) {
        if ($Context.Measure.ContainsKey($outcome.Gate)) { $outcome = $Context.Measure[$outcome.Gate] }
        if ($Context.Manifest.Cleanup -ceq 'CleanupFailed') { $outcome = Set-VerificationCleanupFailure $outcome }
        $outcome
    }
}

function Invoke-OwnedPortableCases($Request,$Context) {
    $VerificationInputBudget = @{ Remaining = 32; Cache = @{} }
    $gates = @($Request.Gates)
    if (!$gates.Count -or $gates.Count -gt 2 -or @($gates | Where-Object { $_ -cnotin @('Passivity','CleanRuntime') }).Count -or
        @($gates | Select-Object -Unique).Count -ne $gates.Count) { throw 'InvalidEvidence' }
    $root = $Context.EvidenceRoot
    $deadline = [Math]::Min($Context.Deadline,[Environment]::TickCount64 + 60000L)
    $isolation = Read-EvidenceFile $root 'isolation.json' $deadline
    $baseline = if ('CleanRuntime' -cin $gates) { Read-EvidenceFile $root 'clean-baseline.json' $deadline }
    if (!(Test-Isolation $isolation.Value $Request.ZipSha256) -or
        $isolation.Value.SessionId -cne $Context.Session.SessionId -or $isolation.Value.HostId -cne $Context.Session.HostId) {
        return New-SupervisorOutcome $gates IsolationUnavailable $Context.Header.RunId
    }
    $data = Get-FixtureData $Request.Fixture
    if (!$data -or $data.Sha -cne $Context.Session.FixtureSha256) {
        return New-SupervisorOutcome $gates FixtureOrEvidenceUnavailable $Context.Header.RunId
    }
    $payload = $null; $sha = $null
    $archive = [InferenceDoctor.Verification.LocalPins]::new()
    try {
        $archive.PinFile((Get-LocalPath $Request.Zip))
        try { $payload = Open-VerifiedPayload $Request.Zip $Request.ZipSha256 $Context.Scratch -CheckedSha ([ref]$sha) }
        finally { $Context.CheckedSha = $sha }
        $identity = @{
            ZipSha256 = $sha; PayloadDigest = $payload.InventoryDigest; ExeSha256 = $payload.Inventory['InferenceDoctor.exe']
            FixtureSha256 = $data.Sha; IsolationSha256 = $isolation.Sha; BaselineSha256 = $baseline.Sha
        }
        Invoke-PortableCases $payload $data $Context.Scratch $isolation.Value $baseline.Value $identity $gates $Context
    } catch {
        foreach ($g in $gates) {
            if ($Context.Measure.ContainsKey($g)) { $Context.Measure[$g] }
            else { New-VerificationFailure $g $_ $sha }
        }
    } finally {
        if ($Context.Active) { Wait-SupervisorChildProof $Context.Active }
        $Context.PayloadCleanup = Invoke-VerificationCleanup @({ Close-VerifiedPayload $payload },{ $archive.Dispose() })
    }
}

function Test-PortableExitBinding($Observed,$Launch,$Case,[string]$HeaderSha) {
    $p = $Case.Process
    $Observed.RunId -ceq $Launch.RunId -and $Observed.HeaderSha256 -ceq $HeaderSha -and
        $Observed.CaseId -ceq $Case.Id -and $Observed.Role -ceq $Launch.Role -and
        $Observed.Launch.Pid -ceq $p.Pid -and $Observed.Launch.StartedUtc -ceq $p.StartedUtc -and
        $Observed.Launch.NativeMachine -ceq $p.NativeMachine -and $Observed.Launch.ProcessMachine -ceq $p.ProcessMachine -and
        $Observed.EndedUtc -ceq $p.EndedUtc -and $Observed.AliveThroughUtc -ceq $p.AliveThroughUtc -and
        $Observed.Resume -ceq $p.Resume -and $Observed.RootSignaled -ceq $p.RootSignaled -and
        $Observed.TreeEmpty -ceq $p.TreeEmpty -and $Observed.Capture -ceq $p.Capture -and
        $Observed.Protection -ceq $p.Protection -and $Observed.Stop -ceq $p.Stop
}

function Get-PortableRunBinding($Manifest,$Harness,$Session,[string]$Root,[long]$Deadline) {
    if (!(Test-Id $Manifest.RunId)) { return }
    $journal = Join-Path $Root ('run-' + $Manifest.RunId)
    $run = Read-EvidenceFile $journal 'run.json' $Deadline
    $header = $run.Value
    if (!(Test-SupervisorSha $run.Sha) -or $run.Sha -cne $Manifest.RunHeaderSha256 -or
        $header.Schema -cne 'InferenceDoctor.SupervisorRun/1' -or $header.Source -cne 'Live' -or
        $header.Lane -cne 'PortableRunCases' -or $header.RunId -cne $Manifest.RunId -or
        $header.SessionSha256 -cne $Session.Sha -or $header.StageBinding -cne $Harness.Binding.Binding -or
        $header.HarnessDigest -cne $Harness.Binding.Digest -or $header.HostId -cne $Session.Value.HostId -or
        $header.SessionId -cne $Session.Value.SessionId -or $header.EnvironmentId -cne $Session.Value.EnvironmentId -or
        $header.EvidenceBinding -cne $Session.Value.EvidenceBinding -or $header.EnvironmentBinding -cne $Session.Value.EnvironmentBinding -or
        $header.ZipSha256 -cne $Manifest.ZipSha256 -or
        $header.LiveCustodySha256 -cne $Session.Value.LiveCustodySha256 -or
        $header.LivePendingReceiptSha256 -cne $Session.Value.LivePendingReceiptSha256 -or
        !(Test-Integer $header.OwnerPid) -or $header.OwnerPid -le 0 -or !(Get-Utc $header.OwnerBirthUtc)) { return }
    $terminal = if ($Manifest.State -ceq 'Terminal') { (Read-EvidenceFile $journal 'terminal.json' $Deadline).Value }
    $teardown = if ($terminal.Disposition -ceq 'Reconciled' -and (Test-SupervisorSha $terminal.TeardownSha256)) {
        Read-EvidenceFile $journal 'teardown.json' $Deadline
    }
    $complete = $terminal.Schema -ceq 'InferenceDoctor.SupervisorOutcome/1' -and $terminal.RunId -ceq $Manifest.RunId -and
        $terminal.HeaderSha256 -ceq $run.Sha -and $terminal.Disposition -ceq 'Reconciled' -and
        (Test-Integer $header.Generation) -and $header.Generation -gt 0 -and $terminal.Generation -ceq $header.Generation -and
        (Test-SupervisorSha $terminal.TeardownSha256) -and $teardown.Sha -ceq $terminal.TeardownSha256 -and
        $teardown.Value.Schema -ceq $terminal.Schema -and $teardown.Value.Disposition -ceq 'TeardownComplete' -and
        $teardown.Value.RunId -ceq $terminal.RunId -and $teardown.Value.HeaderSha256 -ceq $run.Sha -and
        $teardown.Value.Generation -ceq $header.Generation -and
        'scripts/PayloadLease.cs' -cin $terminal.Loaded -and 'scripts/Publish-Portable.ps1' -cin $terminal.Loaded -and
        @($terminal.Results | Where-Object { $_.EvidenceSha256 -ceq $Manifest.SelectedSha }).Count -gt 0
    $checked = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $lifecycle = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    if ($Manifest.Cases -isnot [array] -or $Manifest.Cases.Count -gt $caseKinds.Count) { return }
    foreach ($case in $Manifest.Cases) {
        if (!(Test-Id $case.Id) -or !$case.Process) { continue }
        $doc = (Read-EvidenceFile $journal ("launch-$($case.Id).json") $Deadline).Value
        $p = $case.Process
        if ($doc.RunId -cne $header.RunId -or $doc.HeaderSha256 -cne $run.Sha -or $doc.CaseId -cne $case.Id -or
            $doc.Role -cne 'Product' -or $doc.Resume -cne 'Suspended' -or $doc.Launch.Pid -cne $p.Pid -or
            $doc.ExeSha256 -cne $case.ExeSha256 -or $doc.FixtureSha256 -cne $case.FixtureSha256 -or
            $doc.Launch.StartedUtc -cne $p.StartedUtc -or $doc.Launch.NativeMachine -cne $p.NativeMachine -or
            $doc.Launch.ProcessMachine -cne $p.ProcessMachine -or $doc.ZipSha256 -cne $header.ZipSha256 -or
            $doc.PayloadDigest -cne $Manifest.PayloadDigest -or $doc.PayloadDigest -cne $p.PayloadDigest) {
            $complete = $false
            continue
        }
        $null = $checked.Add($case.Id)
        if ($Manifest.State -ceq 'Terminal') {
            $observed = (Read-EvidenceFile $journal ("exit-$($case.Id).json") $Deadline).Value
            if (Test-PortableExitBinding $observed $doc $case $run.Sha) { $null = $lifecycle.Add($case.Id) }
            else { $complete = $false }
        }
    }
    @{ Sha = $run.Sha; RunId = $Manifest.RunId; Complete = $complete; CheckedCases = $checked; CheckedLifecycle = $lifecycle }
}

function Complete-PortableTraceDigests($Jobs,[long]$Deadline,[scriptblock]$OnDigest,
    [scriptblock]$Clock = { [Environment]::TickCount64 }, [scriptblock]$Idle = { Start-Sleep -Milliseconds 5 }) {
    $remaining = @($Jobs.Keys)
    $digests = @{}
    while ($remaining.Count -and (& $Clock) -lt $Deadline) {
        $progress = $false
        $next = @(foreach ($role in $remaining) {
            $job = $Jobs[$role]
            if (!$job.IsCompleted) { $role; continue }
            $progress = $true
            if ($job.IsCompletedSuccessfully -and (& $Clock) -lt $Deadline) {
                $digests[$role] = $job.Result.Sha
                if ($OnDigest) { & $OnDigest $digests }
            }
        })
        $remaining = $next
        if (!$progress -and $remaining.Count) { & $Idle }
    }
    $digests
}

function Read-PortableTraceDigests([string]$Root,[long]$Deadline,[scriptblock]$OnDigest,[switch]$FileProcessOnly) {
    $at = [Math]::Min($Deadline,[Environment]::TickCount64 + 15000L)
    $inputs = [ordered]@{ FileProcess = 'file-process.pml'; Network = 'network.etl'; NetworkBirth = 'network-birth.etl' }
    if ($FileProcessOnly) { $inputs.Remove('Network'); $inputs.Remove('NetworkBirth') }
    $jobs = @{}
    foreach ($role in $inputs.Keys) {
        $jobs[$role] = [InferenceDoctor.Verification.LocalPins]::ReadAsync(
            (Join-Path $Root $inputs[$role]),268435456,$at,$false)
    }
    Complete-PortableTraceDigests $jobs $at $OnDigest
}

function Merge-PortableAssessment([string[]]$Gates,$Results,$Measured,[string]$Sha,[bool]$Cleanup = $true) {
    foreach ($g in $Gates) {
        $result = if ($Measured.ContainsKey($g)) { $Measured[$g] }
            elseif ($Results.ContainsKey($g)) { $Results[$g] }
            else { New-SupervisorOutcome @($g) EvidenceUnavailable '' $Sha }
        if (!$Cleanup) { $result = Set-VerificationCleanupFailure $result }
        $result
    }
}

function Invoke-PortableGate([string[]]$Gates, [string]$Operation, [scriptblock]$SoftwareDispatch) {
    if (!$Zip -or !(Test-SupervisorSha $ExpectedSha256)) { return New-SupervisorOutcome $Gates ArtifactUnavailable }
    $request = @{ Lane = 'PortableRunCases'; Zip = $Zip; ZipSha256 = $ExpectedSha256
        Fixture = $Fixture; EvidenceRoot = $EvidenceRoot; Gates = $Gates }
    if ($Operation -ceq 'RunCases') {
        if ($SoftwareDispatch) { return (& $SoftwareDispatch $request) }
        return (Invoke-VerificationSupervisor $request $Gates)
    }
    $state = [hashtable]::Synchronized(@{ Request = $request; Deadline = [Environment]::TickCount64 + 60000L
        Measured = [hashtable]::Synchronized(@{}); Sha = $null })
    $operation = [PowerShell]::Create()
    try {
        $null = $operation.AddScript('param($TrustedScript,$State) . $TrustedScript; Invoke-PortableEvidenceAssessment $State').
            AddArgument((Join-Path $PSScriptRoot 'Test-Portable.ps1')).AddArgument($state)
        $pending = $operation.BeginInvoke()
        $wait = [int][Math]::Max(0L,$state.Deadline - [Environment]::TickCount64)
        if ($pending.AsyncWaitHandle.WaitOne($wait) -and [Environment]::TickCount64 -lt $state.Deadline) {
            foreach ($value in $operation.EndInvoke($pending)) { $value }
            return
        }
    } catch { }
    finally { if (!$pending -or $pending.IsCompleted) { $operation.Dispose() } }
    Merge-PortableAssessment $Gates @{} $state.Measured $state.Sha
}

function Invoke-PortableEvidenceAssessment($State) {
    $request = $State.Request
    $Gates = @($request.Gates)
    if (!(Test-SupervisorRequest $request) -or $request.Lane -cne 'PortableRunCases') {
        return New-SupervisorOutcome $Gates RequestUnavailable
    }
    $deadline = $State.Deadline
    $VerificationInputBudget = @{ Remaining = 29; Cache = @{} } # three session/qualification documents
    $EvidenceRoot = $request.EvidenceRoot
    $harness = $null; $payload = $null; $scratch = $null; $sha = $null
    $ownedScratch = $false
    $results = @{}
    try {
        $harness = Open-VerificationHarness $deadline -ReadOnly
        $session = Get-SupervisorSession $harness $EvidenceRoot $request $deadline
        . Import-VerificationPublisher
        $scratch = Join-Path $EvidenceRoot ('assessment-' + [guid]::NewGuid().ToString('N'))
        [InferenceDoctor.Verification.VerificationProcess]::CreatePrivateDirectory($scratch)
        $ownedScratch = $true
        try { $payload = Open-VerifiedPayload $request.Zip $request.ZipSha256 $scratch -CheckedSha ([ref]$sha) }
        finally { $State.Sha = $sha }
        $data = Get-FixtureData $request.Fixture
        $isolation = Read-EvidenceFile $EvidenceRoot 'isolation.json' $deadline
        $baseline = if ('CleanRuntime' -cin $Gates) { Read-EvidenceFile $EvidenceRoot 'clean-baseline.json' $deadline }
        if (!$data -or $data.Sha -cne $session.Value.FixtureSha256 -or
            $isolation.Value.HostId -cne $session.Value.HostId -or $isolation.Value.SessionId -cne $session.Value.SessionId) {
            foreach ($g in $Gates) { $results[$g] = New-SupervisorOutcome @($g) IsolationUnavailable '' $sha }
            throw 'IsolationUnavailable'
        }
        $terminal = Read-EvidenceFile $EvidenceRoot 'cases.json' $deadline
        $terminalSha = Read-EvidenceFile $EvidenceRoot 'cases.sha256' $deadline
        $pending = Read-EvidenceFile $EvidenceRoot 'cases-pending.json' $deadline
        $pendingSha = Read-EvidenceFile $EvidenceRoot 'cases-pending.sha256' $deadline
        $review = if ('Passivity' -cin $Gates) { Read-EvidenceFile $EvidenceRoot 'review.json' $deadline }
        $headers = @{}
        foreach ($g in $Gates) {
            $manifest = Select-SupervisedManifest $terminal $terminalSha $pending $pendingSha `
                $review.Value.CaseManifestSha256 -Passivity:($g -ceq 'Passivity')
            if (!$manifest) { $results[$g] = New-SupervisorOutcome @($g) CasesUnavailable '' $sha; continue }
            $manifest.Value.SelectedSha = $manifest.Sha
            if (!$headers.ContainsKey($manifest.Sha)) {
                $headers[$manifest.Sha] = Get-PortableRunBinding $manifest.Value $harness $session $EvidenceRoot $deadline
            }
            $header = $headers[$manifest.Sha]
            $fallback = $null
            if (!$header.Complete -and $g -ceq 'CleanRuntime' -and $manifest.Value.State -ceq 'Terminal') {
                $fallback = Select-SupervisedManifest $null $null $pending $pendingSha ''
            }
            do {
                $identity = @{
                ZipSha256 = $sha; PayloadDigest = $payload.InventoryDigest; ExeSha256 = $payload.Inventory['InferenceDoctor.exe']
                FixtureSha256 = $data.Sha; IsolationSha256 = $isolation.Sha; BaselineSha256 = $baseline.Sha
                RunId = $header.RunId; RunHeaderSha256 = $header.Sha; HeaderValidated = [bool]$header
                CaseManifestSha256 = $manifest.Sha; ReviewSha256 = $review.Sha; CheckedCases = $header.CheckedCases
                CheckedLifecycle = $header.CheckedLifecycle
                }
                $outcome = Resolve-PortableEvidence @($g) $isolation.Value $baseline.Value $manifest.Value $review.Value $identity @{}
                if ($outcome.Status -ceq 'Adverse' -or !$fallback) { break }
                $manifest = $fallback
                $fallback = $null
                $manifest.Value.SelectedSha = $manifest.Sha
                if (!$headers.ContainsKey($manifest.Sha)) {
                    $headers[$manifest.Sha] = Get-PortableRunBinding $manifest.Value $harness $session $EvidenceRoot $deadline
                }
                $header = $headers[$manifest.Sha]
            } while ($true)
            if ($outcome.Status -ceq 'Adverse' -and [Environment]::TickCount64 -lt $deadline) { $State.Measured[$g] = $outcome }
            if ($g -ceq 'Passivity' -and $review -and $header -and !$State.Measured.ContainsKey($g)) {
                $assessment = @{ Latest = $outcome }
                $null = Read-PortableTraceDigests $EvidenceRoot $deadline {
                    param($available)
                    if ($State.Measured.ContainsKey($g)) { return }
                    $branch = Resolve-PortableEvidence @($g) $isolation.Value $baseline.Value $manifest.Value $review.Value $identity $available
                    if ([Environment]::TickCount64 -lt $deadline) {
                        $assessment.Latest = $branch
                        if ($branch.Status -ceq 'Adverse') { $State.Measured[$g] = $branch }
                    }
                }
                $outcome = $assessment.Latest
            }
            if ($outcome.Status -ceq 'Pass') {
                try {
                    $harness.Pins.Check()
                    if (!$header.Complete -or [Environment]::TickCount64 -ge $deadline) { throw 'InvalidEvidence' }
                    $results[$g] = $outcome
                } catch { $results[$g] = New-SupervisorOutcome @($g) CasesUnavailable $header.RunId $sha }
            } elseif ([Environment]::TickCount64 -lt $deadline) { $results[$g] = $outcome }
        }
    } catch { }
    $cleanup = $true
    try { if ($payload) { Close-VerifiedPayload $payload } } catch { $cleanup = $false }
    try { if ($ownedScratch) { [IO.Directory]::Delete($scratch,$true) } } catch { $cleanup = $false }
    try { if ($harness) { $harness.Pins.Dispose() } } catch { $cleanup = $false }
    Merge-PortableAssessment $Gates $results $State.Measured $sha $cleanup
}

function Invoke-PendingFixtureReader {
    $VerificationInputBudget = @{ Remaining = 31; Cache = @{} }
    $deadline = [Environment]::TickCount64 + 60000L
    $harness = Open-VerificationHarness $deadline -ReadOnly
    try {
        . (Join-Path $PSScriptRoot 'VerificationSupervisor.SelfTest.ps1') -Mode Software -EvidenceRoot $EvidenceRoot
        $session = Get-SupervisorSession $harness $EvidenceRoot @{ Lane = 'LivePendingReceipt'; ZipSha256 = (Get-BenignFixtureDigest) } $deadline
        $pending = Read-EvidenceFile $EvidenceRoot 'cases-pending.json' $deadline
        $sha = Read-EvidenceFile $EvidenceRoot 'cases-pending.sha256' $deadline
        $positive = Read-EvidenceFile $EvidenceRoot 'review.json' $deadline
        $negative = Read-EvidenceFile $EvidenceRoot 'review-ambiguous.json' $deadline
        $selected = Select-SupervisedManifest $null $null $pending $sha $positive.Value.CaseManifestSha256 -Passivity -Provenance LiveFixture
        if (!$selected -or $negative.Value.CaseManifestSha256 -cne $selected.Sha -or $selected.Value.Cases.Count -ne 1 -or
            $positive.Value.Events.Count -ne 1 -or $negative.Value.Events.Count -ne 1) { throw 'InvalidEvidence' }
        $manifest = $selected.Value
        $run = Read-EvidenceFile (Join-Path $EvidenceRoot ('run-' + $manifest.RunId)) 'run.json' $deadline
        $observed = Read-EvidenceFile (Join-Path $EvidenceRoot ('run-' + $manifest.RunId)) 'fixture-pending.json' $deadline
        $case = $manifest.Cases[0]
        $p = $case.Process
        $iso = Read-EvidenceFile $EvidenceRoot 'isolation.json' $deadline
        if ($run.Sha -cne $manifest.RunHeaderSha256 -or $run.Value.Schema -cne 'InferenceDoctor.SupervisorRun/1' -or
            $run.Value.Source -cne 'LiveFixture' -or $run.Value.RunId -cne $manifest.RunId -or
            $run.Value.SessionSha256 -cne $session.Sha -or $run.Value.HostId -cne $session.Value.HostId -or
            $run.Value.SessionId -cne $session.Value.SessionId -or $run.Value.Lane -cne 'LivePendingReceipt' -or
            $run.Value.HarnessDigest -cne $harness.Binding.Digest -or $run.Value.StageBinding -cne $harness.Binding.Binding -or
            $run.Value.EvidenceBinding -cne $session.Value.EvidenceBinding -or
            $run.Value.EnvironmentBinding -cne $session.Value.EnvironmentBinding -or
            $observed.Value.Schema -cne 'InferenceDoctor.FixturePending/1' -or $observed.Value.HeaderSha256 -cne $run.Sha -or
            $observed.Value.RunId -cne $manifest.RunId -or $observed.Value.CaseId -cne $case.Id -or
            $observed.Value.ManifestSha256 -cne $selected.Sha -or
            $observed.Value.Launch.Pid -cne $p.Pid -or $observed.Value.Launch.StartedUtc -cne $p.StartedUtc -or
            $observed.Value.AliveThroughUtc -cne $p.AliveThroughUtc -or $observed.Value.Capture -cne 'Overflow' -or
            $null -ne $p.EndedUtc -or $null -ne $observed.Value.EndedUtc -or !$p.AliveThroughUtc -or
            $iso.Sha -cne $session.Value.IsolationSha256 -or !(Test-Isolation $iso.Value $session.Value.ZipSha256) -or
            $iso.Value.HostId -cne $run.Value.HostId -or $iso.Value.SessionId -cne $run.Value.SessionId) { throw 'InvalidEvidence' }
        $one = $positive.Value.Events[0]; $two = $negative.Value.Events[0]
        if ($one.Role -cne 'FileProcess' -or $two.Role -cne 'FileProcess' -or $one.Event.Operation -cne 'FileRead' -or
            $one.Event.Classification -cne 'UnexpectedFile' -or $one.Event.InstanceKey -or $two.Event.InstanceKey -or
            $one.CaseId -cne $case.Id -or $one.CaseId -cne $two.CaseId -or $one.RunId -cne $two.RunId -or
            $one.CaptureId -cne $two.CaptureId -or $one.BootId -cne $two.BootId -or $one.SourceSha256 -cne $two.SourceSha256 -or
            (ConvertTo-Json $one.Birth -Depth 10 -Compress) -cne (ConvertTo-Json $two.Birth -Depth 10 -Compress) -or
            (ConvertTo-Json $one.Event -Depth 10 -Compress) -cne (ConvertTo-Json $two.Event -Depth 10 -Compress) -or
            (ConvertTo-Json $positive.Value.FileProcessTrace -Depth 10 -Compress) -cne
                (ConvertTo-Json $negative.Value.FileProcessTrace -Depth 10 -Compress) -or
            !(Test-TrueFields $one.Lifecycle @('Continuous','LossFree','Unfiltered','OrderReviewed')) -or
            (Test-TrueFields $two.Lifecycle @('Continuous'))) { throw 'InvalidEvidence' }
        $identity = @{ RunId = $manifest.RunId; RunHeaderSha256 = $run.Sha; ZipSha256 = $iso.Value.ZipSha256
            IsolationSha256 = $iso.Sha; PayloadDigest = $manifest.PayloadDigest; FixtureSha256 = $manifest.FixtureSha256
            ExeSha256 = $manifest.ExeSha256; CaseManifestSha256 = $selected.Sha }
        $cases = Get-SupervisedCaseAssessment $manifest $iso.Value $identity
        $digests = Read-PortableTraceDigests $EvidenceRoot $deadline -FileProcessOnly
        $a = Get-SupervisedTraceAssessment $positive.Value $iso.Value $identity $cases.Cases $digests
        $b = Get-SupervisedTraceAssessment $negative.Value $iso.Value $identity $cases.Cases $digests
        $harness.Pins.Check()
        if ($cases.Complete -or $a.Complete -or $b.Complete -or !$a.FileProcessLinked -or !$b.FileProcessLinked -or
            $a.Violation -cne 'UnexpectedFileActivity' -or $b.Violation) { throw 'InvalidEvidence' }
        $reply = [ordered]@{ Schema = 'InferenceDoctor.PendingFixtureAssessment/1'; RunId = $manifest.RunId
            ManifestSha256 = $selected.Sha; FileProcessTraceSha256 = $digests.FileProcess; EndedUtc = $null
            Corroborated = 'Adverse'; Ambiguous = 'Unverified'; LiveGateCredit = $false }
        Send-SupervisorFrame ([Console]::OpenStandardOutput()) $reply $deadline
    } finally { $harness.Pins.Dispose() }
}

if ($MyInvocation.InvocationName -eq '.') { return }
try {
    if ($PendingReceiptFixture) {
        if (!$SelfTest -or $Stage -cne 'VerifyEvidence') { exit 1 }
        Invoke-PendingFixtureReader
        exit 0
    }
    if ($SelfTest) {
        . Import-VerificationPublisher
        . (Join-Path $PSScriptRoot 'Test-Portable.SelfTest.ps1')
        Test-PendingReceiptSoftware
        Invoke-PortableSelfTest | ConvertTo-Json -Compress
        exit 0
    }
    $gates = @($Gate | Select-Object -Unique | ForEach-Object { if ($_ -ieq 'CleanRuntime') { 'CleanRuntime' } else { 'Passivity' } })
    $results = @(Invoke-PortableGate $gates $Stage)
    foreach ($result in $results) { $null = Assert-GateResult $result $result.Gate $ExpectedSha256 (Get-OutcomeExitCode @($result)) }
    if ($results.Count -ne $gates.Count -or (Compare-Object $gates @($results.Gate) -CaseSensitive)) { throw 'InvalidEvidence' }
    [ordered]@{ Results = $results } | ConvertTo-Json -Depth 8 -Compress
    exit (Get-OutcomeExitCode $results)
} catch {
    if ($SelfTest) { [Console]::Error.WriteLine($_.ToString()) }
    else {
        [ordered]@{ Results = @(foreach ($g in ($Gate | Select-Object -Unique)) {
            New-SupervisorOutcome @($g) VerifierError
        }) } | ConvertTo-Json -Depth 8 -Compress
    }
    exit 1
}
