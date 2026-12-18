#requires -Version 7.4
[CmdletBinding()]
param([switch]$Worker)

function Get-RegisteredVerificationRoot {
    Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'InferenceDoctorVerification'
}

function Assert-VerificationSourceBootstrap {
    # Fail closed until an independently trusted entry can validate the exact
    # stage and ancestor identities before any custody-critical import/compile.
    # The current in-stage byte check alone cannot establish that trust anchor.
    throw 'HarnessUnavailable'
}

# This bootstrap has no imports. In live use the operator starts it in a
# protected registered stage; it must not compile a helper from a checkout.
function Open-VerificationHarness([long]$Deadline, [switch]$ReadOnly) {
    Assert-VerificationSourceBootstrap
    if (!$IsWindows -or $PSVersionTable.PSVersion -lt [version]'7.5' -or
        ('InferenceDoctor.Verification.VerificationProcess' -as [type]) -or
        ('InferenceDoctor.Verification.PayloadLease' -as [type])) { throw 'HarnessUnavailable' }
    $registered = Get-RegisteredVerificationRoot
    $stage = Split-Path -Parent $PSScriptRoot
    $stages = Join-Path $registered 'stages'
    if ((Split-Path -Leaf $PSScriptRoot) -cne 'tests' -or
        (Split-Path -Parent $stage) -ine $stages -or (Split-Path -Leaf $stage) -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'HarnessUnavailable'
    }
    $source = Join-Path $PSScriptRoot 'VerificationProcess.cs'
    [string[]]$names = @(
        'scripts/PayloadLease.cs','scripts/Publish-Portable.ps1','tests/Test-Portable.ps1',
        'tests/Test-Portable.SelfTest.ps1','tests/Test-WindowsNative.ps1','tests/VerificationCommon.ps1',
        'tests/VerificationProcess.cs','tests/VerificationSupervisor.ps1','tests/VerificationSupervisor.SelfTest.ps1'
    )
    [Array]::Sort($names,[StringComparer]::Ordinal)
    $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($stage))
    if ($volume.DriveType -ne 'Fixed' -or $volume.DriveFormat -cne 'NTFS') { throw 'HarnessUnavailable' }
    for ($cursor = $source; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) { throw 'HarnessUnavailable' }
    }
    $mutation = [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
    $scripts = Join-Path $stage 'scripts'
    $sourcePaths = @($names | ForEach-Object { Join-Path $stage ($_.Replace('/','\')) })
    foreach ($path in (@($registered,$stages,$stage,$PSScriptRoot,$scripts) + $sourcePaths)) {
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'HarnessUnavailable' }
        $acl = if ($path -cin $sourcePaths) {
            [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($path))
        } else {
            [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($path))
        }
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) {
            throw 'HarnessUnavailable'
        }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $mutation) -and
                $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) { throw 'HarnessUnavailable' }
        }
    }
    $bootstrap = [Collections.Generic.List[IO.FileStream]]::new()
    try {
        $table = [Text.StringBuilder]::new()
        for ($i = 0; $i -lt $names.Count; $i++) {
            $handle = [IO.File]::Open($sourcePaths[$i], 'Open', 'Read', 'Read')
            $bootstrap.Add($handle)
            if ($handle.Length -lt 1 -or $handle.Length -gt 1048576 -or
                [Environment]::TickCount64 -ge $Deadline) { throw 'HarnessUnavailable' }
            $hash = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($handle))
            $null = $table.Append($names[$i]).Append("`t").Append($hash).Append("`n")
        }
        $bootstrapDigest = [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData(
            [Text.Encoding]::UTF8.GetBytes($table.ToString())))
        if ($bootstrapDigest -cne (Split-Path -Leaf $stage) -or [Environment]::TickCount64 -ge $Deadline) {
            throw 'HarnessUnavailable'
        }
        # All compiler inputs are now locked and independently byte-checked by
        # platform APIs. Below, the native helper additionally verifies NTFS IDs,
        # exact resolution and link counts on its own lifetime handles.
        Add-Type -Path $source -ErrorAction Stop
        if (![InferenceDoctor.Verification.VerificationProcess]::IsUnprivileged()) { throw 'ElevatedSession' }
        if (!$ReadOnly) {
            $eligibility = [InferenceDoctor.Verification.VerificationProcess]::LaunchEligibility()
            if ($eligibility -cne 'Eligible') { throw $eligibility }
        }
        $pins = [InferenceDoctor.Verification.LocalPins]::new()
        try {
            $binding = $pins.PinStage($stage, $Deadline)
            if (Compare-Object $names ([InferenceDoctor.Verification.LocalPins]::SourceNames()) -CaseSensitive) {
                throw 'HarnessUnavailable'
            }
            [InferenceDoctor.Verification.LocalPins]::ProtectAcl($registered, $true, $true)
            [InferenceDoctor.Verification.LocalPins]::ProtectAcl($stages, $true, $true)
            if ($binding.Digest -cne $bootstrapDigest) { throw 'HarnessUnavailable' }
            return @{ Stage = $stage; Pins = $pins; Binding = $binding; Registered = $registered }
        } catch { $pins.Dispose(); throw }
    } finally {
        for ($i = $bootstrap.Count - 1; $i -ge 0; $i--) { $bootstrap[$i].Dispose() }
    }
}

function Wait-VerificationTask($Task, [long]$Deadline) {
    $budget = $Deadline - [Environment]::TickCount64
    if ($budget -le 0 -or !$Task.Wait([int][Math]::Min($budget,[int]::MaxValue)) -or
        [Environment]::TickCount64 -ge $Deadline) { throw 'VerificationDeadline' }
    $Task.GetAwaiter().GetResult()
}

function Read-SupervisorDocument([string]$Path, [long]$Deadline, [long]$Cap = 262144) {
    $limit = [Math]::Min($Deadline, [Environment]::TickCount64 + 15000L)
    try {
        $data = Wait-VerificationTask ([InferenceDoctor.Verification.LocalPins]::ReadAsync($Path, $Cap, $limit, $true)) $limit
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($data.Bytes)
        [InferenceDoctor.Verification.Custody]::ValidateJsonObject($text,24)
        $value = ConvertFrom-Json -AsHashtable -Depth 24 -DateKind String -InputObject $text
        if ($value -isnot [Collections.IDictionary] -or [Environment]::TickCount64 -ge $limit) { return }
        @{ Value = $value; Sha = $data.Sha }
    } catch { }
}

function Test-SupervisorId($Value) { $Value -is [string] -and $Value -cmatch '\A[0-9a-f]{32}\z' }
function Test-SupervisorSha($Value) { $Value -is [string] -and $Value -cmatch '\A[0-9a-f]{64}\z' }
function Get-SupervisorUtc($Value) {
    if ($Value -isnot [string] -or $Value -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z\z') { return }
    $utc = [datetime]::MinValue
    if ([datetime]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal', [ref]$utc)) { $utc }
}

function Get-SupervisorApprovalDeadline([long]$Deadline, [datetime]$Until,
    [long]$NowTick = [Environment]::TickCount64, [datetime]$NowUtc = [datetime]::UtcNow) {
    [Math]::Min($Deadline, $NowTick + [long][Math]::Floor(($Until - $NowUtc).TotalMilliseconds))
}

function Get-SupervisorSession($Harness, [string]$Root, $Request, [long]$Deadline) {
    $rootPath = [InferenceDoctor.Verification.LocalPins]::Canonical($Root)
    $evidenceId = $Harness.Pins.PinDirectoryIdentity($rootPath)
    $registeredId = $Harness.Pins.PinDirectoryIdentity($Harness.Registered)
    [InferenceDoctor.Verification.LocalPins]::ProtectAcl($rootPath, $true, $false)
    $sessionPath = Join-Path $rootPath 'supervisor-session.json'
    try { $Harness.Pins.PinFile($sessionPath) } catch { throw 'SessionUnavailable' }
    $session = Read-SupervisorDocument $sessionPath $Deadline
    $doc = $session.Value
    $now = [datetime]::UtcNow
    $from = Get-SupervisorUtc $doc.StartedUtc
    $until = Get-SupervisorUtc $doc.EndsUtc
    if ($doc.Schema -cne 'InferenceDoctor.SupervisorSession/1' -or $doc.Source -cne 'OperatorApproved' -or
        !(Test-SupervisorId $doc.HostId) -or !(Test-SupervisorId $doc.SessionId) -or !(Test-SupervisorId $doc.EnvironmentId) -or
        $doc.HarnessDigest -cne $Harness.Binding.Digest -or $doc.StageBinding -cne $Harness.Binding.Binding -or
        $doc.EvidenceBinding -cne $evidenceId -or $doc.EnvironmentBinding -cne $registeredId -or
        $doc.Lane -cne $Request.Lane -or !(Test-SupervisorSha $Request.ZipSha256) -or $doc.ZipSha256 -cne $Request.ZipSha256 -or
        !$from -or !$until -or $from -ge $now -or $now -ge $until -or $until - $from -gt [timespan]::FromDays(1)) {
        throw 'SessionUnavailable'
    }
    foreach ($key in 'Offline','Isolated','Exclusive','IndependentlyResettable') {
        if ($doc[$key] -isnot [bool] -or !$doc[$key]) { throw 'SessionUnavailable' }
    }
    if ($Request.Lane -cin @('NativeCheck','PortableRunCases')) {
        foreach ($qualification in @(
            @{ Name = 'live-custody.json'; Field = 'LiveCustodySha256'; Lane = 'LiveCustody' }
            @{ Name = 'live-pending-receipt.json'; Field = 'LivePendingReceiptSha256'; Lane = 'LivePendingReceipt' }
        )) {
            $approved = $doc[$qualification.Field]
            if (!(Test-SupervisorSha $approved)) { throw 'CustodyQualificationUnavailable' }
            $proofPath = Join-Path $rootPath $qualification.Name
            try { $Harness.Pins.PinFile($proofPath) } catch { throw 'CustodyQualificationUnavailable' }
            $proof = Read-SupervisorDocument $proofPath $Deadline
            $reviewed = Get-SupervisorUtc $proof.Value.ReviewedUtc
            $controls = if ($qualification.Lane -ceq 'LiveCustody') {
                @('LoadedSources','RootSignal','DescendantInJob','PinnedWriteRenameDenied','UnpinnedControl',
                    'CallerDisconnected','TreeEmpty','ExactlyOnceCleanup','CompetingReservations','FenceBeforeReuse')
            } else {
                @('LoadedSources','FailedCapture','HandleAliveThrough','UnknownExit','SeparateReader','ActualCalibratedPml',
                    'CorroboratedAdverse','AmbiguousUnverified','NoGateCredit','TerminalReconciled')
            }
            if ($proof.Sha -cne $approved -or $proof.Value.Schema -cne 'InferenceDoctor.Qualification/1' -or
                $proof.Value.Source -cne 'IndependentlyReviewed' -or $proof.Value.Status -cne 'Pass' -or
                $proof.Value.Lane -cne $qualification.Lane -or $proof.Value.HarnessDigest -cne $Harness.Binding.Digest -or
                $proof.Value.StageBinding -cne $Harness.Binding.Binding -or
                $proof.Value.HostId -cne $doc.HostId -or $proof.Value.EnvironmentId -cne $doc.EnvironmentId -or
                $proof.Value.NativeMachine -ne 0x8664 -or !(Test-SupervisorId $proof.Value.RunId) -or
                !$reviewed -or $reviewed -gt $now -or $now - $reviewed -gt [timespan]::FromDays(30) -or
                !(Test-SupervisorSha $proof.Value.RunHeaderSha256) -or $proof.Value.Controls -isnot [array] -or
                $proof.Value.Controls.Count -ne $controls.Count -or
                (Compare-Object -ReferenceObject $controls -DifferenceObject $proof.Value.Controls -CaseSensitive) -or
                $proof.Value.PublisherLoaded -isnot [bool] -or !$proof.Value.PublisherLoaded -or
                $proof.Value.LeaseCompiled -isnot [bool] -or !$proof.Value.LeaseCompiled) { throw 'CustodyQualificationUnavailable' }
        }
    }
    $session
}

function New-SupervisorFrame($Binding, [string]$Kind, [int]$Sequence, $Fields) {
    $frame = [ordered]@{ Version = 1; Kind = $Kind; Sequence = $Sequence; Lane = $Binding.Lane
        RunId = $Binding.RunId; Nonce = $Binding.Nonce; Deadline = $Binding.Deadline }
    foreach ($entry in $Fields.GetEnumerator()) { $frame.Add($entry.Key, $entry.Value) }
    $frame
}
function Test-SupervisorFrame($Frame, $Binding, [string]$Kind, [int]$Sequence, [long]$Deadline,
    [long]$Now = [Environment]::TickCount64) {
    $Frame -is [Collections.IDictionary] -and $Frame.Version -is [long] -and $Frame.Version -eq 1 -and
        $Frame.Sequence -is [long] -and $Frame.Sequence -eq $Sequence -and $Frame.Kind -ceq $Kind -and
        $Frame.Lane -ceq $Binding.Lane -and $Frame.RunId -ceq $Binding.RunId -and
        $Frame.Nonce -ceq $Binding.Nonce -and $Frame.Deadline -is [long] -and
        $Frame.Deadline -eq $Binding.Deadline -and $Now -lt $Deadline
}
function Read-SupervisorFrame($Stream, [long]$Deadline) {
    $text = Wait-VerificationTask ([InferenceDoctor.Verification.Custody]::ReadFrameAsync($Stream)) $Deadline
    [InferenceDoctor.Verification.Custody]::ValidateJsonObject($text,20)
    ConvertFrom-Json -InputObject $text -AsHashtable -Depth 20 -DateKind String
}
function Send-SupervisorFrame($Stream, $Frame, [long]$Deadline,
    [Threading.CancellationToken]$Stop = [Threading.CancellationToken]::None) {
    if ($Stop.IsCancellationRequested -or [Environment]::TickCount64 -ge $Deadline) { throw 'SupervisorUnavailable' }
    $text = ConvertTo-Json -InputObject $Frame -Depth 20 -Compress
    $null = Wait-VerificationTask ([InferenceDoctor.Verification.Custody]::WriteFrameAsync($Stream,$text,$Deadline,$Stop)) $Deadline
}

function New-SupervisorOutcome([string[]]$Gates, [string]$Reason, [string]$Run, [string]$CheckedSha) {
    foreach ($g in $Gates) {
        [ordered]@{ Gate = $g; Status = 'Unverified'; Reason = $Reason
            RunId = if ($Run) { $Run }; ZipSha256 = if ($CheckedSha) { $CheckedSha } }
    }
}

function Get-SupervisorRefusal([string]$Eligibility, [bool]$Qualified) {
    if ($Eligibility -cin @('AmbientJobUnsupported','WrongArchitecture')) { return $Eligibility }
    if ($Eligibility -cne 'Eligible') { return 'EligibilityUnavailable' }
    if (!$Qualified) { return 'CustodyQualificationUnavailable' }
}

function Receive-SupervisorResults($Binding,[long]$Generation,[string[]]$Gates,[string]$ZipSha,[long]$Deadline,
    $Measured,[scriptblock]$Read,[scriptblock]$Clock = { [Environment]::TickCount64 }) {
    for ($sequence = 6; $sequence -lt 10; $sequence++) {
        if ((& $Clock) -ge $Deadline) { throw 'CustodyPending' }
        $reply = & $Read $Deadline
        if ($reply.Generation -isnot [long] -or $reply.Generation -ne $Generation -or
            !(Test-SupervisorFrame $reply $Binding $reply.Kind $sequence $Deadline (& $Clock))) { throw 'CustodyPending' }
        if ($reply.Kind -ceq 'ACK' -and $sequence -eq 6 -and $reply.Count -eq 8) { continue }
        if ($reply.Count -ne 9 -or $reply.Kind -cnotin @('PROGRESS','PENDING','TERMINAL') -or $reply.Results -isnot [array] -or
            $reply.Results.Count -ne $Gates.Count) { throw 'CustodyPending' }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($result in $reply.Results) {
            if ($result.Gate -cnotin $Gates -or !$seen.Add($result.Gate) -or
                $result.ZipSha256 -and $result.ZipSha256 -cne $ZipSha -and $result.Reason -cne 'ArchiveMismatch' -or
                $result.Status -cnotin @('Adverse','Unverified','Pass') -or $result.Reason -cnotmatch '\A[A-Z][A-Za-z0-9]{0,63}\z' -or
                ($result.Status -ceq 'Pass' -and ($reply.Kind -cne 'TERMINAL' -or $result.ZipSha256 -cne $ZipSha))) {
                throw 'CustodyPending'
            }
        }
        foreach ($result in $reply.Results) {
            if ($result.Status -ceq 'Adverse' -and !$Measured.ContainsKey($result.Gate)) {
                $result.RunId = $Binding.RunId
                $Measured[$result.Gate] = $result
            }
        }
        if ($reply.Kind -cin @('TERMINAL','PENDING')) {
            foreach ($result in $reply.Results) {
                $selected = if ($Measured.ContainsKey($result.Gate)) { @{} + $Measured[$result.Gate] } else { $result }
                if ($result.Cleanup -ceq 'CleanupFailed') { $selected.Cleanup = 'CleanupFailed' }
                $selected.RunId = $Binding.RunId
                $selected
            }
            return
        }
    }
    throw 'CustodyPending'
}

function Test-SupervisorRequest($Request) {
    if ($Request -isnot [Collections.IDictionary] -or !(Test-SupervisorSha $Request.ZipSha256) -or
        $Request.EvidenceRoot -isnot [string] -or $Request.EvidenceRoot -cnotmatch '\A[A-Za-z]:\\') { return $false }
    if ($Request.Lane -cin @('LiveCustody','LivePendingReceipt')) { return $Request.Count -eq 3 }
    if ($Request.Zip -isnot [string] -or $Request.Zip -cnotmatch '\A[A-Za-z]:\\') { return $false }
    if ($Request.Lane -ceq 'NativeCheck') {
        return $Request.Count -eq 8 -and $Request.Runner -is [string] -and $Request.Runner -cmatch '\A[A-Za-z]:\\' -and
            $Request.Reference -is [string] -and $Request.Reference -cmatch '\A[A-Za-z]:\\' -and
            (Test-SupervisorSha $Request.RunnerSha256) -and (Test-SupervisorSha $Request.ReferenceSha256)
    }
    $Request.Lane -ceq 'PortableRunCases' -and $Request.Count -eq 6 -and $Request.Fixture -is [string] -and
        $Request.Fixture -cmatch '\A[A-Za-z]:\\' -and $Request.Gates -is [array] -and $Request.Gates.Count -in @(1,2) -and
        (@($Request.Gates | Where-Object { $_ -cnotin @('CleanRuntime','Passivity') }).Count -eq 0) -and
        (@($Request.Gates | Select-Object -Unique).Count -eq $Request.Gates.Count)
}

function Invoke-VerificationSupervisor($Request, [string[]]$Gates) {
    if (!(Test-SupervisorRequest $Request)) { return New-SupervisorOutcome $Gates RequestUnavailable }
    $start = [Environment]::TickCount64
    $state = [hashtable]::Synchronized(@{ Request = $Request; Gates = $Gates; Startup = $start + 10000L
        Deadline = $start + 240000L; Run = $null; Possible = $false; Measured = [hashtable]::Synchronized(@{})
        Cutoff = [Threading.CancellationTokenSource]::new() })
    # One isolated runspace in this caller, not an external process or a nested
    # agent. A stuck local open/hash/compiler does not trap the caller at cutoff.
    $operation = [PowerShell]::Create()
    try {
        $null = $operation.AddScript('param($TrustedScript,$State) . $TrustedScript; Invoke-SupervisorCaller $State').
            AddArgument((Join-Path $PSScriptRoot 'VerificationSupervisor.ps1')).AddArgument($state)
        $pending = $operation.BeginInvoke()
        $wait = [Math]::Max(0L,$state.Deadline - [Environment]::TickCount64)
        if ($pending.AsyncWaitHandle.WaitOne([int]$wait) -and [Environment]::TickCount64 -lt $state.Deadline) {
            # PSDataCollection unwraps results as they cross the pipeline.
            foreach ($value in $operation.EndInvoke($pending)) { $value }
            return
        }
    } catch { }
    finally {
        $state.Cutoff.Cancel()
        if (!$pending -or $pending.IsCompleted) { $operation.Dispose() }
        # A late operation has the original tick cutoffs, never fresh ones.
    }
    foreach ($g in $Gates) {
        if ($state.Measured.ContainsKey($g)) { $state.Measured[$g] }
        else {
            $reason = if ($state.Possible) { 'CustodyPending' } else { 'SupervisorUnavailable' }
            New-SupervisorOutcome @($g) $reason $state.Run
        }
    }
}

function Invoke-SupervisorCaller($State) {
    $Request = $State.Request
    $Gates = $State.Gates
    $deadline = $State.Deadline
    $startup = $State.Startup
    $harness = $null
    $pipe = $null
    $spawn = $null
    $stop = $State.Cutoff
    $run = $null
    $reservationPossible = $false
    $measured = $State.Measured
    try {
        $harness = Open-VerificationHarness $startup
        $session = Get-SupervisorSession $harness $Request.EvidenceRoot $Request $deadline
        $until = Get-SupervisorUtc $session.Value.EndsUtc
        $deadline = Get-SupervisorApprovalDeadline $deadline $until
        $startup = [Math]::Min($startup,$deadline)
        $eligibility = [InferenceDoctor.Verification.VerificationProcess]::LaunchEligibility()
        $refusal = Get-SupervisorRefusal $eligibility $true
        if ($refusal) { throw $refusal }
        $image = Join-Path $PSHOME 'pwsh.exe'
        $harness.Pins.PinFile($image)
        [InferenceDoctor.Verification.LocalPins]::ProtectAcl($PSHOME, $true, $true)
        [InferenceDoctor.Verification.LocalPins]::ProtectAcl($image, $false, $true)
        if (!(Test-SupervisorSha $session.Value.PowerShellSha256) -or
            $harness.Pins.Read($image,67108864L,$startup,$false).Sha -cne $session.Value.PowerShellSha256) { throw 'HarnessUnavailable' }
        $harness.Pins.Check()
        $spawn = [InferenceDoctor.Verification.VerificationProcess]::SpawnWorker(
            $image, (Join-Path $PSScriptRoot 'VerificationSupervisor.ps1'), $PSHOME, $startup, $until, $stop.Token)
        $pipe = Wait-VerificationTask $spawn $startup
        $identity = $pipe.Identity
        if (!$identity.Pid -or !$identity.StartedUtc -or $identity.ProcessMachine -ne 0 -or
            $identity.NativeMachine -ne 0x8664) { throw 'SupervisorUnavailable' }
        $run = [guid]::NewGuid().ToString('N')
        $State.Run = $run
        $nonce = [Convert]::ToHexStringLower([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
        $binding = @{ Lane = $Request.Lane; RunId = $run; Nonce = $nonce; Deadline = $deadline }
        Send-SupervisorFrame $pipe.Write (New-SupervisorFrame $binding CHALLENGE 1 @{}) $startup $stop.Token
        $hello = Read-SupervisorFrame $pipe.Read $startup
        if (!(Test-SupervisorFrame $hello $binding HELLO 2 $startup) -or $hello.Count -ne 11 -or
            $hello.OwnerPid -isnot [long] -or $hello.OwnerBirthUtc -isnot [string] -or
            $hello.OwnerPid -ne $identity.Pid -or $hello.OwnerBirthUtc -cne $identity.StartedUtc -or
            $hello.HarnessDigest -cne $harness.Binding.Digest -or $hello.StageBinding -cne $harness.Binding.Binding) {
            throw 'SupervisorUnavailable'
        }
        $reservationPossible = $true
        $State.Possible = $true
        Send-SupervisorFrame $pipe.Write (New-SupervisorFrame $binding PREPARE 3 @{
            Request = $Request; SessionSha256 = $session.Sha
        }) $deadline $stop.Token
        $reserved = Read-SupervisorFrame $pipe.Read $deadline
        if (!(Test-SupervisorFrame $reserved $binding RESERVED 4 $deadline) -or $reserved.Count -ne 8 -or
            $reserved.Generation -isnot [long] -or $reserved.Generation -le 0) { throw 'CustodyPending' }
        $generation = $reserved.Generation
        if ($Request.Lane -ceq 'LiveCustody' -and $session.Value.HoldReservedForObserver -eq $true) {
            # Fixture-only barrier, keyed by an unpredictable run ID, with a fixed cutoff.
            $barrier = [Math]::Min($deadline,[Environment]::TickCount64 + 30000L)
            $armed = $false
            while ([Environment]::TickCount64 -lt $barrier -and !$armed) {
                $marker = Read-SupervisorDocument (Join-Path $Request.EvidenceRoot 'fixture-start.json') $barrier 4096
                $armed = $marker.Value.RunId -ceq $run
                if (!$armed) { Start-Sleep -Milliseconds 50 }
            }
            if (!$armed) { throw 'CustodyPending' }
        }
        Send-SupervisorFrame $pipe.Write (New-SupervisorFrame $binding START 5 @{ Generation = $generation }) $deadline $stop.Token
        Receive-SupervisorResults $binding $generation $Gates $Request.ZipSha256 $deadline $measured {
            param($until) Read-SupervisorFrame $pipe.Read $until
        }
    } catch {
        $reason = 'SupervisorUnavailable'
        if ($reservationPossible) { $reason = 'CustodyPending' }
        else {
            for ($ex = $_.Exception; $ex; $ex = $ex.InnerException) {
                if ($ex.Message -cin @('AmbientJobUnsupported','EligibilityUnavailable','WrongArchitecture',
                    'CustodyQualificationUnavailable','SessionUnavailable','HarnessUnavailable','ElevatedSession')) {
                    $reason = $ex.Message
                    break
                }
            }
        }
        foreach ($g in $Gates) {
            if ($measured.ContainsKey($g)) { $measured[$g].RunId = $run; $measured[$g] }
            else { New-SupervisorOutcome @($g) $reason $run }
        }
    } finally {
        $stop.Cancel()
        if ($pipe) { $pipe.Dispose() }
        elseif ($spawn -and $spawn.IsCompletedSuccessfully) { $spawn.Result.Dispose() }
        if ($harness) { $harness.Pins.Dispose() }
    }
}

function Write-SupervisorRecord([string]$Directory, [string]$Name, $Body) {
    $path = Join-Path $Directory $Name
    $temp = Join-Path $Directory ('.write-' + [guid]::NewGuid().ToString('N'))
    $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes((ConvertTo-Json -InputObject $Body -Depth 20 -Compress) + "`n")
    if ($bytes.Length -gt 262144) { throw 'InvalidEvidence' }
    try {
        $writer = [IO.FileStream]::new($temp,'CreateNew','Write','None',4096,'WriteThrough')
        try { $writer.Write($bytes); $writer.Flush($true) } finally { $writer.Dispose() }
        [IO.File]::Move($temp,$path)
        [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($bytes))
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

function Invoke-SupervisorWorker {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $started = [Environment]::TickCount64
    $startup = $started + 10000L
    $harness = $null
    $ledger = $null
    $context = $null
    $ownerStop = [Threading.CancellationTokenSource]::new()
    $read = [Console]::OpenStandardInput()
    $write = [Console]::OpenStandardOutput()
    try {
        $harness = Open-VerificationHarness $startup
        $owner = [InferenceDoctor.Verification.VerificationProcess]::CurrentIdentity()
        $binding = Read-SupervisorFrame $read $startup
        if (!(Test-SupervisorFrame $binding $binding CHALLENGE 1 $startup) -or $binding.Count -ne 7 -or
            !(Test-SupervisorId $binding.RunId) -or !(Test-SupervisorSha $binding.Nonce) -or
            $binding.Lane -cnotin @('NativeCheck','PortableRunCases','LiveCustody','LivePendingReceipt') -or
            $binding.Deadline -le [Environment]::TickCount64 -or $binding.Deadline -gt $started + 240000L -or
            $owner.ProcessMachine -ne 0 -or $owner.NativeMachine -ne 0x8664 -or !$owner.Pid -or !$owner.StartedUtc) { return }
        $deadline = $binding.Deadline
        Send-SupervisorFrame $write (New-SupervisorFrame $binding HELLO 2 @{
            OwnerPid = $owner.Pid; OwnerBirthUtc = $owner.StartedUtc; HarnessDigest = $harness.Binding.Digest
            StageBinding = $harness.Binding.Binding
        }) $startup
        $prepare = Read-SupervisorFrame $read $deadline
        if (!(Test-SupervisorFrame $prepare $binding PREPARE 3 $deadline) -or $prepare.Count -ne 9 -or
            !(Test-SupervisorRequest $prepare.Request) -or $prepare.Request.Lane -cne $binding.Lane) { return }
        $request = $prepare.Request
        $session = Get-SupervisorSession $harness $request.EvidenceRoot $request $deadline
        $until = Get-SupervisorUtc $session.Value.EndsUtc
        $deadline = Get-SupervisorApprovalDeadline $deadline $until
        if ($session.Sha -cne $prepare.SessionSha256 -or
            [InferenceDoctor.Verification.VerificationProcess]::LaunchEligibility() -cne 'Eligible') { return }
        $ledgerPath = Join-Path $harness.Registered 'ledger.bin'
        [InferenceDoctor.Verification.LocalPins]::ProtectLedgerAcl($ledgerPath)
        $ledger = [InferenceDoctor.Verification.Reservation]::Open($ledgerPath,$session.Value.EnvironmentId)
        $generation = $ledger.Reserve($binding.RunId,$owner,[Environment]::TickCount64,$deadline)
        if ($binding.Lane -ceq 'LiveCustody' -and $session.Value.HoldReservedForObserver -eq $true) {
            $null = Write-SupervisorRecord $request.EvidenceRoot 'fixture-reserved.json' ([ordered]@{
                Schema = 'InferenceDoctor.FixtureReserved/1'; RunId = $binding.RunId; Generation = $generation
                OwnerPid = $owner.Pid; OwnerBirthUtc = $owner.StartedUtc; HarnessDigest = $harness.Binding.Digest
            })
        }
        Send-SupervisorFrame $write (New-SupervisorFrame $binding RESERVED 4 @{ Generation = $generation }) $deadline
        $start = Read-SupervisorFrame $read $deadline
        if (!(Test-SupervisorFrame $start $binding START 5 $deadline) -or $start.Count -ne 8 -or
            $start.Generation -isnot [long]) { return }
        [InferenceDoctor.Verification.VerificationProcess]::WatchOwnerStop($read,$ownerStop)
        if (!$ledger.Accept($binding.RunId,$start.Generation,$deadline,$ownerStop.Token)) {
            # This path irrevocably returns without dispatch. A reread mismatch
            # or failed durability check leaves the generation fenced.
            $null = $ledger.Reconcile($true)
            return
        }

        $journal = Join-Path $request.EvidenceRoot ('run-' + $binding.RunId)
        [InferenceDoctor.Verification.VerificationProcess]::CreatePrivateDirectory($journal)
        $harness.Pins.PinDirectory($journal)
        $loaded = @('tests/VerificationSupervisor.ps1','tests/VerificationProcess.cs')
        $header = [ordered]@{ Schema = 'InferenceDoctor.SupervisorRun/1'; Source = 'Live'; Lane = $binding.Lane
            RunId = $binding.RunId; Generation = $generation; EnvironmentId = $session.Value.EnvironmentId; DeadlineTick = $deadline
            HostId = $session.Value.HostId; SessionId = $session.Value.SessionId; SessionSha256 = $session.Sha
            OwnerPid = $owner.Pid; OwnerBirthUtc = $owner.StartedUtc; HarnessDigest = $harness.Binding.Digest
            StageBinding = $harness.Binding.Binding; ZipSha256 = $request.ZipSha256
            EvidenceBinding = $session.Value.EvidenceBinding; EnvironmentBinding = $session.Value.EnvironmentBinding
            LiveCustodySha256 = $session.Value.LiveCustodySha256; LivePendingReceiptSha256 = $session.Value.LivePendingReceiptSha256 }
        if ($binding.Lane -cin @('LiveCustody','LivePendingReceipt')) { $header.Source = 'LiveFixture' }
        $headerSha = Write-SupervisorRecord $journal 'run.json' $header
        $context = @{ Header = $header; HeaderSha = $headerSha; Session = $session.Value; Harness = $harness
            Journal = $journal; Deadline = $deadline; ApprovedUntil = $until; Stop = $ownerStop; Write = $write
            Binding = $binding; Sequence = 6; Loaded = $loaded; Active = $null; Pending = $false
            EvidenceRoot = $request.EvidenceRoot; Measure = @{} }
        [InferenceDoctor.Verification.VerificationProcess]::WatchStopMarker(
            (Join-Path $journal 'stop'),$binding.RunId,$deadline,$context.Stop)
        if ($binding.Lane -cne 'LiveCustody' -or $session.Value.WithholdAckForObserver -ne $true) {
            try {
                Send-SupervisorFrame $write (New-SupervisorFrame $binding ACK 6 @{ Generation = $generation }) ([Math]::Min($deadline,[Environment]::TickCount64 + 250L))
                $context.Sequence++
            } catch { $context.Stop.Cancel() }
        }
        $scratch = Join-Path $request.EvidenceRoot ('scratch-' + $binding.RunId)
        $context.Scratch = $scratch
        $madeScratch = $false
        $outcomes = @()
        $cleanup = $true
        try {
            if ($context.Stop.IsCancellationRequested -or [Environment]::TickCount64 -ge $deadline) { throw 'ProcessUnavailable' }
            $harness.Pins.Check()
            [InferenceDoctor.Verification.VerificationProcess]::CreatePrivateDirectory($scratch)
            $madeScratch = $true
            switch -CaseSensitive ($binding.Lane) {
                'NativeCheck' {
                    . (Join-Path $PSScriptRoot 'Test-WindowsNative.ps1')
                    . Import-VerificationPublisher
                    $context.Loaded += 'tests/Test-WindowsNative.ps1','tests/VerificationCommon.ps1','scripts/Publish-Portable.ps1'
                    $outcomes = @(Get-NativeResult $request.Zip $request.ZipSha256 $request.Runner $request.Reference `
                        $journal $request.RunnerSha256 $request.ReferenceSha256 $context)
                }
                'PortableRunCases' {
                    . (Join-Path $PSScriptRoot 'Test-Portable.ps1')
                    . Import-VerificationPublisher
                    $context.Loaded += 'tests/Test-Portable.ps1','tests/VerificationCommon.ps1','scripts/Publish-Portable.ps1'
                    $outcomes = @(Invoke-OwnedPortableCases $request $context)
                }
                default {
                    . (Join-Path $PSScriptRoot 'VerificationCommon.ps1')
                    . Import-VerificationPublisher
                    . (Join-Path $PSScriptRoot 'VerificationSupervisor.SelfTest.ps1') -Mode Software
                    $context.Loaded += 'tests/VerificationCommon.ps1','scripts/Publish-Portable.ps1','tests/VerificationSupervisor.SelfTest.ps1'
                    $outcomes = @(Invoke-SupervisorFixture $request $context)
                }
            }
        } catch {
            if ($context.Active) { Wait-SupervisorChildProof $context.Active }
            $gates = if ($binding.Lane -ceq 'NativeCheck') { @('Native') } elseif ($binding.Lane -ceq 'PortableRunCases') {
                @($request.Gates | Where-Object { $_ -cin @('CleanRuntime','Passivity') })
            } else { @($binding.Lane) }
            $outcomes = @(foreach ($g in $gates) {
                if ($context.Measure.ContainsKey($g)) { $context.Measure[$g] }
                else { New-SupervisorOutcome @($g) ProcessUnavailable $binding.RunId $context.CheckedSha }
            })
        } finally {
            if ($context.Active) { Wait-SupervisorChildProof $context.Active }
            try { if ($madeScratch) { [IO.Directory]::Delete($scratch,$true) } } catch { $cleanup = $false }
        }
        if ('InferenceDoctor.Verification.PayloadLease' -as [type]) { $context.Loaded += 'scripts/PayloadLease.cs' }
        $cleanup = $cleanup -and !($context.ContainsKey('CaseCleanup') -and !$context.CaseCleanup) -and
            !($context.ContainsKey('PayloadCleanup') -and !$context.PayloadCleanup) -and
            !(@($outcomes | Where-Object Cleanup -ceq 'CleanupFailed').Count)
        try {
            $harness.Pins.Check()
            if ($context.Manifest) { $outcomes = @(Complete-SupervisedPortableCases $context $cleanup) }
            if (!$cleanup) {
                foreach ($outcome in $outcomes) {
                    $outcome.Cleanup = 'CleanupFailed'
                    if ($outcome.Status -cne 'Adverse') { $outcome.Status = 'Unverified'; $outcome.Reason = 'CleanupFailed' }
                }
            }
            $reconciled = $cleanup -and !(@($outcomes | Where-Object Cleanup -ceq 'CleanupFailed').Count)
            $done = [ordered]@{ Schema = 'InferenceDoctor.SupervisorOutcome/1'; RunId = $binding.RunId
                HeaderSha256 = $headerSha; Generation = $generation
                Disposition = if ($reconciled) { 'TeardownComplete' } else { 'CleanupFailed' }
                Loaded = $context.Loaded; Results = $outcomes }
            if ($reconciled) {
                # Durable teardown proof precedes freeing the generation. The
                # separate credit-bearing receipt requires confirmed Free.
                $teardown = [ordered]@{} + $done
                $teardown.Results = @(foreach ($outcome in $outcomes) {
                    if ($outcome.Status -ceq 'Pass') { New-SupervisorOutcome @($outcome.Gate) CustodyPending $binding.RunId $context.CheckedSha }
                    else { $outcome }
                })
                $done.TeardownSha256 = Write-SupervisorRecord $journal 'teardown.json' $teardown
                if (!$ledger.Reconcile($true)) { throw 'CustodyPending' }
                $done.Disposition = 'Reconciled'
            }
            $null = Write-SupervisorRecord $journal 'terminal.json' $done
            Send-SupervisorFrame $write (New-SupervisorFrame $binding TERMINAL $context.Sequence @{
                Generation = $generation; Results = $outcomes
            }) $deadline
        } catch {
            # An absent terminal receipt cannot award Pass. Reuse depends on
            # the ledger, not the receipt. Preserve already measured adversity.
            $gates = if ($binding.Lane -ceq 'NativeCheck') { @('Native') }
                elseif ($binding.Lane -ceq 'PortableRunCases') { @($request.Gates) }
                else { @($binding.Lane) }
            $pending = @(foreach ($g in $gates) {
                $previous = $outcomes | Where-Object Gate -ceq $g | Select-Object -First 1
                $outcome = if ($context.Measure.ContainsKey($g)) { @{} + $context.Measure[$g] }
                    elseif ($previous.Status -ceq 'Adverse') { $previous }
                    else { New-SupervisorOutcome @($g) CustodyPending $binding.RunId $context.CheckedSha }
                if (!$cleanup -or $previous.Cleanup -ceq 'CleanupFailed') { $outcome.Cleanup = 'CleanupFailed' }
                $outcome
            })
            if ($pending.Count -and !$context.Pending) { Send-CustodyUpdate $context PENDING $pending }
        }
    } catch {
        # Protocol and storage faults are neutral; never send raw diagnostics.
    } finally {
        if ($ledger) {
            if (!$ledger.Accepted) { try { $null = $ledger.Reconcile($false) } catch { } }
            $ledger.Dispose()
        }
        $ownerStop.Cancel()
        $ownerStop.Dispose()
        if ($harness) { $harness.Pins.Dispose() }
        $write.Dispose()
        $read.Dispose()
    }
}

if ($Worker) { Invoke-SupervisorWorker; exit 0 }
