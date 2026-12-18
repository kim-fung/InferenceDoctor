#requires -Version 7.4
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [ValidateSet('BuildRunner','Check')][string]$Stage = 'Check',
    [string]$Zip, [string]$ExpectedSha256, [string]$RunnerRoot, [string]$ReferenceExe,
    [string]$RunnerInventorySha256, [string]$ReferenceSha256,
    [string]$EvidenceRoot, [string]$NuGetConfig
)
$ErrorActionPreference = 'Stop'
if ($MyInvocation.InvocationName -ne '.' -and !$SelfTest -and $Stage -ceq 'Check') {
    # Do not import any harness source until the live entry bootstrap is trusted.
    [ordered]@{ Gate = 'Native'; Status = 'Unverified'; Reason = 'HarnessUnavailable'; RunId = $null; ZipSha256 = $null } |
        ConvertTo-Json -Compress
    exit 0
}
. (Join-Path $PSScriptRoot 'VerificationCommon.ps1')

function Get-ReportInventory([string]$Report) {
    if (!(Test-FullReport $Report)) { return @{ Valid = $false } }
    $section = [regex]::Match($Report, '(?s)## Inventory\r?\nSource: Windows DXGI\r?\n(.*?)\r?\n\r?\n## Limitations')
    $rows = $section.Groups[1].Value -split '\r?\n'
    if ($rows[0] -cin @('Inventory unavailable','Inventory incomplete')) { return @{ Valid = $true; Complete = $false } }
    if ($rows[0] -cnotin @('No adapters enumerated','Software adapters only','Inventory complete')) { return @{ Valid = $false } }
    $adapters = [Collections.Generic.List[string]]::new()
    for ($index = 1; $index -lt $rows.Count; $index++) {
        $row = [regex]::Match($rows[$index], '\A- Adapter ([0-9]+): (software|hardware-class \(DXGI-reported\)); dedicated video capacity: ([0-9]+) bytes; shared system capacity: ([0-9]+) bytes\z')
        if (!$row.Success -or $row.Groups[1].Value -cne [string]$index) { return @{ Valid = $false } }
        $type = if ($row.Groups[2].Value -ceq 'software') { 'software' } else { 'hardware' }
        $adapters.Add("${type}:$($row.Groups[3].Value):$($row.Groups[4].Value)")
    }
    if (($adapters.Count -eq 0) -ne ($rows[0] -ceq 'No adapters enumerated') -or
        ($adapters.Count -gt 0 -and (@($adapters | Where-Object { $_ -clike 'hardware:*' }).Count -eq 0) -ne
            ($rows[0] -ceq 'Software adapters only'))) { return @{ Valid = $false } }
    @{ Valid = $true; Complete = $true; Adapters = $adapters.ToArray() }
}

function Get-AdapterMultiset($Rows) {
    $checked = [Collections.Generic.List[string]]::new()
    if ($Rows -isnot [array] -or $Rows.Count -gt 256) { throw 'InvalidEvidence' }
    foreach ($row in $Rows) {
        if ($row -isnot [string] -or $row -cnotmatch '\A(?:hardware|software):(?:0|[1-9][0-9]{0,19}):(?:0|[1-9][0-9]{0,19})\z') {
            throw 'InvalidEvidence'
        }
        $checked.Add($row)
    }
    $checked.Sort([StringComparer]::Ordinal)
    $checked -join '|'
}

function Get-NativePartialAdverse($Document,[string]$Role) {
    $expectedLayout = '312,272,280,288,296,304'
    if ($Role -ceq 'Runner') {
        if ($Document.InputStatus -ceq 'Adverse') { return 'FileAdmissionViolation' }
        if ($Document.LoadedExpectedApp -is [bool] -and !$Document.LoadedExpectedApp) { return 'RunnerAssemblyMismatch' }
    }
    if ($Document.Layout -is [array] -and $Document.Layout.Count -eq 6 -and
        !@($Document.Layout | Where-Object { $_ -isnot [int] -and $_ -isnot [long] }).Count -and
        ($Document.Layout -join ',') -cne $expectedLayout) {
        if ($Role -ceq 'Reference') { return 'ReferenceLayoutMismatch' }
        if ($Role -ceq 'Runner') { return 'ManagedLayoutMismatch' }
    }
}

function Save-NativeObservation($Context,$Capture,$HostInfo,[string]$Role,[string]$Sha) {
    if ($Context.Measure.ContainsKey('Native')) { return }
    $reason = if ($Capture.Protection -ceq 'PayloadDrift') { 'PayloadDrift' }
    if (!$reason -and $Capture.Resume -ceq 'Resumed' -and $Capture.Protection -ceq 'HeldAndRechecked' -and
        (Test-NativeArchitecture $HostInfo $Capture)) {
        if ($Role -cin @('Reference','Runner') -and $Capture.Stdout -is [string] -and $Capture.Stdout.Length) {
            try {
                [InferenceDoctor.Verification.Custody]::ValidateJsonObject($Capture.Stdout,20)
                $document = ConvertFrom-Json -AsHashtable -InputObject $Capture.Stdout -ErrorAction Stop
                $reason = Get-NativePartialAdverse $document $Role
            } catch { }
        } elseif ($Role -ceq 'Product' -and $Capture.CaptureStatus -ceq 'Complete' -and $Capture.Stop -ceq 'None') {
            if ($Capture.ExitCode -ne 0 -or $Capture.Stderr -or !(Get-ReportInventory $Capture.Stdout).Valid -or
                $Capture.Stdout -cnotmatch '## Verdict\r?\nInconclusive\r?\n') { $reason = 'ReportContractMismatch' }
        }
    }
    if ($reason) {
        $Context.Measure.Native = New-PortableResult Native Adverse $reason $Sha
        Send-MeasuredProgress $Context @('Native')
    }
}

function Get-NativeMeasurement($References, $Reports, $Runner) {
    $expectedLayout = '312,272,280,288,296,304'
    $early = Get-NativePartialAdverse $Runner Runner
    if ($early) { return @('Adverse',$early) }
    if ($Runner.LoadedExpectedApp -isnot [bool]) { return @('Unverified','InvalidEvidence') }
    foreach ($reference in $References) {
        $early = Get-NativePartialAdverse $reference Reference
        if ($early) { return @('Adverse',$early) }
        if ($reference.Layout -isnot [array] -or ($reference.Layout -join ',') -cne $expectedLayout) { return @('Unverified','InvalidEvidence') }
    }
    if ($Runner.Layout -isnot [array] -or ($Runner.Layout -join ',') -cne $expectedLayout) { return @('Unverified','InvalidEvidence') }
    if (@($Reports | Where-Object { !$_.Valid }).Count) { return @('Adverse','ReportContractMismatch') }
    if (@($References | Where-Object { $_.Complete -ne $true }).Count -or
        @($Reports | Where-Object { !$_.Complete }).Count) { return @('Unverified','InventoryIncomplete') }
    $before = Get-AdapterMultiset $References[0].Adapters
    $after = Get-AdapterMultiset $References[1].Adapters
    $snapshots = @($Reports | ForEach-Object { Get-AdapterMultiset $_.Adapters } | Select-Object -Unique)
    if ($before -cne $after -or $snapshots.Count -ne 1) { return @('Unverified','TopologyDrift') }
    if ($snapshots[0] -cne $before) { return @('Adverse','InventoryMismatch') }
    if ($Runner.InputStatus -cne 'Pass' -or $Runner.Reason -cne 'Verified') { return @('Unverified','FileControlsUnavailable') }
    $expectedAssertions = @('OrdinaryRead','NoLog','Missing','Directory','Ads','Locked','Junction','LeafReparse','UnpinnedControl','HeldAncestor')
    if ($Runner.Assertions -isnot [array] -or $Runner.Assertions.Count -ne $expectedAssertions.Count -or
        (Compare-Object $expectedAssertions $Runner.Assertions -CaseSensitive)) { return @('Unverified','FileControlsUnavailable') }
    @('Pass','Verified')
}

function Get-NativeHostRefusal($HostInfo, [bool]$Unprivileged) {
    if (!(Test-NativeHost $HostInfo)) { return 'NativeHostUnavailable' }
    if (!$Unprivileged) { return 'ElevatedSession' }
}

function Test-RunnerFileName([string]$Name) {
    $Name -cmatch '\A[A-Za-z0-9][A-Za-z0-9_.-]{0,159}\.(?:exe|dll|json|pdb)\z' -and $Name -cne 'runner.inventory.json'
}
function Open-CheckedRunner([string]$Root, [string]$ManifestSha, [string]$ProductSha) {
    $name = 'runner.inventory.json'
    $path = Get-LocalPath (Join-Path $Root $name)
    $stream = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -gt 2097152) { throw 'InvalidEvidence' }
        if ((Get-StreamSha $stream) -cne $ManifestSha) { throw 'PayloadDrift' }
        $stream.Position = 0
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false,$true), $false, 1024, $true)
        try { $manifest = ConvertFrom-Json -AsHashtable -Depth 4 -InputObject ($reader.ReadToEnd()) }
        finally { $reader.Dispose() }
        if ($manifest -isnot [Collections.IDictionary] -or $manifest.Count -gt 1024) { throw 'InvalidEvidence' }
        $inventory = New-Inventory
        foreach ($entry in $manifest.GetEnumerator()) {
            if (!(Test-RunnerFileName $entry.Key) -or !(Test-CanonicalSha $entry.Value)) { throw 'InvalidEvidence' }
            $inventory.Add($entry.Key, $entry.Value)
        }
        foreach ($required in 'InferenceDoctor.Tests.exe','InferenceDoctor.Tests.dll','InferenceDoctor.Tests.runtimeconfig.json',
            'InferenceDoctor.Tests.deps.json','InferenceDoctor.dll') {
            if (!$inventory.ContainsKey($required)) { throw 'InvalidEvidence' }
        }
        if ($inventory['InferenceDoctor.dll'] -cne $ProductSha) { throw 'PayloadDrift' }
        $inventory.Add($name, $ManifestSha)
        [pscustomobject]@{
            ExeSha256 = $inventory['InferenceDoctor.Tests.exe']
            Lease = Open-StagedPayloadLease $Root $inventory
        }
    } finally { $stream.Dispose() }
}
function Get-NativeToolProcessEvidence($Capture, $HostInfo, $Payload, [string]$Role, [string]$ToolSha, [string]$InventorySha) {
    $record = Get-ProcessEvidence $Capture $HostInfo $Payload
    $record['Role'] = $Role
    $record['ToolExeSha256'] = $ToolSha
    if ($InventorySha) { $record['ToolInventorySha256'] = $InventorySha }
    $record
}

function Get-NativeResult([string]$ZipPath, [string]$Expected, [string]$RunnerDirectory, [string]$Reference,
    [string]$Evidence, [string]$RunnerApproval, [string]$ReferenceApproval, $Context) {
    if (!$ZipPath -or !(Test-CanonicalSha $Expected)) { return New-PortableResult Native Unverified ArtifactUnavailable }
    if (!$Context) { return New-PortableResult Native Unverified SupervisorUnavailable }
    $payload = $null
    $scratch = $null
    $sha = $null
    $referenceLease = $null
    $runnerTool = $null
    $workLease = $null
    $archive = [InferenceDoctor.Verification.LocalPins]::new()
    $measured = $null
    $unprivileged = $null
    $result = . {
    try {
        $scratch = New-OwnedDirectory $Context.Scratch 'Native '
        $archive.PinFile((Get-LocalPath $ZipPath))
        try { $payload = Open-VerifiedPayload $ZipPath $Expected $scratch -CheckedSha ([ref]$sha) }
        finally { $Context.CheckedSha = $sha }
        $hostInfo = Get-VerificationHost
        $unprivileged = [InferenceDoctor.Verification.VerificationProcess]::IsUnprivileged()
        $refusal = Get-NativeHostRefusal $hostInfo $unprivileged
        if ($refusal) { return New-PortableResult Native Unverified $refusal $sha }
        if (!$RunnerDirectory -or !$Reference -or !$Evidence -or
            !(Test-CanonicalSha $RunnerApproval) -or !(Test-CanonicalSha $ReferenceApproval)) {
            return New-PortableResult Native Unverified NativeToolsUnavailable $sha
        }
        $runnerPath = Get-LocalPath $RunnerDirectory
        $refPath = Get-LocalPath $Reference
        $runnerExe = Join-Path $runnerPath 'InferenceDoctor.Tests.exe'
        if (![IO.File]::Exists($runnerExe) -or ![IO.File]::Exists((Join-Path $runnerPath 'runner.inventory.json'))) {
            return New-PortableResult Native Unverified NativeToolsUnavailable $sha
        }
        $work = New-OwnedDirectory $scratch 'unrelated working directory '
        $workLease = Open-StagedPayloadLease $work (New-Inventory) -ListedOnly
        $referenceName = [IO.Path]::GetFileName($refPath)
        $inventory = New-Inventory
        $inventory.Add($referenceName, $ReferenceApproval)
        $referenceLease = Open-StagedPayloadLease ([IO.Path]::GetDirectoryName($refPath)) $inventory
        $runnerTool = Open-CheckedRunner $runnerPath $RunnerApproval $payload.Inventory['InferenceDoctor.dll']
        $Context.ImageApprovals = @{ Reference = $ReferenceApproval; Runner = $runnerTool.ExeSha256 }
        $refCaptures = [Collections.Generic.List[object]]::new()
        $appCaptures = [Collections.Generic.List[object]]::new()
        $reports = [Collections.Generic.List[object]]::new()
        $first = Invoke-LeasedProcess $payload $refPath @() $work @($referenceLease,$workLease) `
            $Context ([guid]::NewGuid().ToString('N')) Reference -OnObserved {
                param($observed) Save-NativeObservation $Context $observed $hostInfo Reference $sha
            }
        $refCaptures.Add($first)
        Assert-SupervisedCapture $first
        if (!(Test-NativeArchitecture $hostInfo $first)) { return New-PortableResult Native Unverified WrongArchitecture $sha }
        $runner = Invoke-LeasedProcess $payload $runnerExe @('windows-native',$work) $work @($runnerTool.Lease,$workLease) `
            $Context ([guid]::NewGuid().ToString('N')) Runner -OnObserved {
                param($observed) Save-NativeObservation $Context $observed $hostInfo Runner $sha
            }
        Assert-SupervisedCapture $runner
        if (!(Test-NativeArchitecture $hostInfo $runner)) { return New-PortableResult Native Unverified WrongArchitecture $sha }
        try { $runnerResult = ConvertFrom-Json -AsHashtable -InputObject $runner.Stdout -ErrorAction Stop }
        catch { throw 'InvalidEvidence' }
        if ($runnerResult.InputStatus -cne 'Adverse' -and
            ($runner.ExitCode -ne 0 -or $runner.Stderr -or $runnerResult.InputStatus -cnotin @('Pass','Unverified'))) {
            throw 'InvalidEvidence'
        }
        foreach ($index in 1..3) {
            $app = Invoke-LeasedProcess $payload (Join-Path $payload.Root 'InferenceDoctor.exe') @() $work @($workLease) `
                $Context ([guid]::NewGuid().ToString('N')) Product -OnObserved {
                    param($observed) Save-NativeObservation $Context $observed $hostInfo Product $sha
                }
            Assert-SupervisedCapture $app
            if (!(Test-NativeArchitecture $hostInfo $app)) { throw 'WrongArchitecture' }
            $appCaptures.Add($app)
            $reportInventory = Get-ReportInventory $app.Stdout
            $reports.Add($reportInventory)
        }
        $last = Invoke-LeasedProcess $payload $refPath @() $work @($referenceLease,$workLease) `
            $Context ([guid]::NewGuid().ToString('N')) Reference -OnObserved {
                param($observed) Save-NativeObservation $Context $observed $hostInfo Reference $sha
            }
        Assert-SupervisedCapture $last
        $refCaptures.Add($last)
        $refs = @(foreach ($refCapture in $refCaptures) {
            if (!(Test-NativeArchitecture $hostInfo $refCapture) -or $refCapture.ExitCode -ne 0 -or $refCapture.Stderr) {
                throw 'InvalidEvidence'
            }
            try { ConvertFrom-Json -AsHashtable -InputObject $refCapture.Stdout -ErrorAction Stop }
            catch { throw 'InvalidEvidence' }
        })
        $measured = $Context.Measure.Native
        if (!$measured) {
            $status, $reason = Get-NativeMeasurement $refs $reports.ToArray() $runnerResult
            $measured = New-PortableResult Native $status $reason $sha
        }
        if ($measured.Status -ceq 'Adverse') { $Context.Measure.Native = $measured }
        $records = @(
            foreach ($capture in $refCaptures) { Get-NativeToolProcessEvidence $capture $hostInfo $payload Reference $ReferenceApproval }
            Get-NativeToolProcessEvidence $runner $hostInfo $payload Runner $runnerTool.ExeSha256 $RunnerApproval
            foreach ($capture in $appCaptures) {
                Get-NativeToolProcessEvidence $capture $hostInfo $payload Product $payload.Inventory['InferenceDoctor.exe']
            }
        )
        $measured['EvidenceSha256'] = Write-SupervisorRecord $Evidence 'native.json' ([ordered]@{
            Outcome = $measured.Status; Reason = $measured.Reason; Unprivileged = $unprivileged; Processes = $records
        })
        $measured
    } catch {
        if ($Context.Measure.Native) { return $Context.Measure.Native }
        New-VerificationFailure Native $_ $sha
    }
    }
    if ($null -ne $unprivileged) { $result['Unprivileged'] = $unprivileged }
    if (!(Invoke-VerificationCleanup @(
        { if ($runnerTool) { $runnerTool.Lease.Dispose() } }
        { if ($referenceLease) { $referenceLease.Dispose() } }
        { if ($workLease) { $workLease.Dispose() } }
        { Close-VerifiedPayload $payload }
        { $archive.Dispose() }
        { if ($scratch) { [IO.Directory]::Delete($scratch, $true) } }
    ))) { $result = Set-VerificationCleanupFailure $result }
    $result
}

function Invoke-NativeCheck($Request, [scriptblock]$SoftwareDispatch) {
    if (!$Request.Zip -or !(Test-SupervisorSha $Request.ZipSha256)) { return New-SupervisorOutcome @('Native') ArtifactUnavailable }
    if ($SoftwareDispatch) { return (& $SoftwareDispatch $Request) }
    Invoke-VerificationSupervisor $Request @('Native')
}

function Build-NativeRunner {
    if (!$Zip -or !(Test-CanonicalSha $ExpectedSha256)) { throw 'ArtifactUnavailable' }
    if (!$NuGetConfig) { throw 'ConfigNotApproved' }
    $scratch = New-OwnedDirectory ([IO.Path]::GetTempPath()) 'InferenceDoctor runner build '
    $payload = $null
    try {
        $payload = Open-VerifiedPayload $Zip $ExpectedSha256 $scratch
        $destination = New-PrivateRoot $RunnerRoot
        $build = Invoke-WinX64Publish Runner $NuGetConfig $payload.RuntimeVersion $scratch $destination
        $copy = Join-Path $destination 'InferenceDoctor.dll'
        Invoke-PayloadUse @($payload.Lease) {
            $inputStream = $payload.Lease.Read('InferenceDoctor.dll')
            try {
                $output = [IO.File]::Open((Get-LocalPath $copy), 'Truncate', 'Write', 'None')
                try { $inputStream.CopyTo($output) } finally { $output.Dispose() }
            } finally { $inputStream.Dispose() }
        }
        $inventory = New-Inventory
        foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($destination)) {
            $name = [IO.Path]::GetFileName($path)
            if (!(Test-RunnerFileName $name) -or ([IO.File]::GetAttributes($path) -band 0x410)) { throw 'InvalidEvidence' }
            $inventory.Add($name, (Get-FileSha $path))
        }
        $manifestText = ConvertTo-Json -Compress -InputObject $inventory
        $manifestSha = Get-TextSha $manifestText
        Write-NewFile (Join-Path $destination 'runner.inventory.json') $manifestText
        $pinned = Open-CheckedRunner $destination $manifestSha $payload.Inventory['InferenceDoctor.dll']
        try {
            [ordered]@{ Check = 'BuildRunner'; ZipSha256 = $payload.Sha; SelectedSdk = $build.SelectedSdk
                RunnerInventorySha256 = $manifestSha; RunnerExeSha256 = $pinned.ExeSha256 }
        } finally { $pinned.Lease.Dispose() }
    } finally {
        Close-VerifiedPayload $payload
        [IO.Directory]::Delete($scratch, $true)
    }
}

function Invoke-NativeSelfTest {
    function Assert-NativeTest([bool]$Test) { if (!$Test) { throw 'Native software assertion failed' } }
    $sha = '2' * 64
    $missing = Get-NativeResult '' '' '' '' ''
    Assert-NativeTest ($missing.Reason -ceq 'ArtifactUnavailable' -and !(Assert-GateResult $missing Native '' 0))
    $native = @{ Build = 22000; Client = $true; NativeMachine = 0x8664 }
    Assert-NativeTest ((Get-NativeHostRefusal $native $false) -ceq 'ElevatedSession')
    Assert-NativeTest (!(Get-NativeHostRefusal $native $true))
    if ($IsWindows) {
        $toolFixture = New-OwnedDirectory ([IO.Path]::GetTempPath()) 'InferenceDoctor runner receipt test '
        try {
            $inventory = New-Inventory
            foreach ($name in 'InferenceDoctor.Tests.exe','InferenceDoctor.Tests.dll','InferenceDoctor.Tests.runtimeconfig.json',
                'InferenceDoctor.Tests.deps.json','InferenceDoctor.dll') {
                Write-NewFile (Join-Path $toolFixture $name) $name
                $inventory.Add($name, (Get-TextSha $name))
            }
            $approval = ConvertTo-Json -Compress -InputObject $inventory
            Write-NewFile (Join-Path $toolFixture 'runner.inventory.json') $approval
            $approvalSha = Get-TextSha $approval
            $pinned = Open-CheckedRunner $toolFixture $approvalSha $inventory['InferenceDoctor.dll']
            try { Assert-NativeTest ($pinned.ExeSha256 -ceq $inventory['InferenceDoctor.Tests.exe']) }
            finally { $pinned.Lease.Dispose() }
            foreach ($alteration in 'Receipt','EntryAssembly') {
                $expected = $approvalSha
                if ($alteration -ceq 'Receipt') { $expected = '0' * 64 }
                else { [IO.File]::WriteAllText((Join-Path $toolFixture 'InferenceDoctor.Tests.dll'), 'different runner') }
                try {
                    $unexpected = Open-CheckedRunner $toolFixture $expected $inventory['InferenceDoctor.dll']
                    $unexpected.Lease.Dispose()
                    throw 'UnexpectedRunnerAcceptance'
                } catch { Assert-NativeTest ((Get-PortableReason $_) -ceq 'PayloadDrift') }
            }
        } finally { [IO.Directory]::Delete($toolFixture, $true) }
    }
    Assert-NativeTest (Test-NativeArchitecture $native @{ ProcessMachine = 0; NativeMachine = 0x8664 })
    Assert-NativeTest (!(Test-NativeArchitecture $native @{ ProcessMachine = 0x8664; NativeMachine = 0xaa64 }))
    $layout = @(312,272,280,288,296,304)
    $reference = @{ Layout = $layout; Complete = $true; Adapters = @('hardware:0:1') }
    $app = @{ Valid = $true; Complete = $true; Adapters = @('hardware:0:1') }
    $runner = @{ Layout = $layout; LoadedExpectedApp = $true; InputStatus = 'Pass'; Reason = 'Verified';
        Assertions = @('OrdinaryRead','NoLog','Missing','Directory','Ads','Locked','Junction','LeafReparse','UnpinnedControl','HeldAncestor') }
    $status, $reason = Get-NativeMeasurement @($reference,$reference) @($app,$app,$app) $runner
    Assert-NativeTest (Assert-GateResult (New-PortableResult Native $status $reason $sha) Native $sha 0)
    $runner.Layout = @(310,272,280,288,296,304)
    $status, $reason = Get-NativeMeasurement @($reference,$reference) @($app,$app,$app) $runner
    Assert-NativeTest ($status -eq 'Adverse' -and $reason -eq 'ManagedLayoutMismatch')
    Assert-NativeTest ((Get-NativePartialAdverse $runner Runner) -ceq 'ManagedLayoutMismatch')
    Assert-NativeTest ((Get-NativePartialAdverse @{ LoadedExpectedApp = $false } Runner) -ceq 'RunnerAssemblyMismatch')
    Assert-NativeTest (!(Get-NativePartialAdverse @{ Layout = @(310) } Runner))
    Assert-NativeTest ((Get-NativePartialAdverse @{ Layout = @(310,272,280,288,296,304) } Reference) -ceq 'ReferenceLayoutMismatch')
    function Invoke-VerificationSupervisor { throw 'Unexpected supervisor use in Native software test' }
    Assert-NativeTest ((Invoke-NativeCheck @{} { throw 'Unexpected dispatch' }).Reason -ceq 'ArtifactUnavailable')
    foreach ($pair in @(@('AmbientJobUnsupported',$true,'AmbientJobUnsupported'),
        @('Unknown',$true,'EligibilityUnavailable'), @('Eligible',$false,'CustodyQualificationUnavailable'))) {
        $model = Invoke-NativeCheck @{ Lane = 'NativeCheck'; Zip = 'model.zip'; ZipSha256 = $sha } {
            param($request)
            Assert-NativeTest ($request.Lane -ceq 'NativeCheck')
            New-SupervisorOutcome @('Native') (Get-SupervisorRefusal $pair[0] $pair[1])
        }
        Assert-NativeTest ($model.Status -ceq 'Unverified' -and $model.Reason -ceq $pair[2] -and !$model.ZipSha256)
    }
    Initialize-VerificationProcess
    [ordered]@{ Check = 'SelfTest'; Suite = 'Native'; Software = 'Passed' }
}

if ($MyInvocation.InvocationName -eq '.') { return }
try {
    if ($SelfTest) { . Import-VerificationPublisher; Invoke-NativeSelfTest | ConvertTo-Json -Compress; exit 0 }
    if ($Stage -eq 'BuildRunner') { . Import-VerificationPublisher; Build-NativeRunner | ConvertTo-Json -Compress; exit 0 }
    $result = Invoke-NativeCheck @{ Lane = 'NativeCheck'; Zip = $Zip; ZipSha256 = $ExpectedSha256; Runner = $RunnerRoot
        Reference = $ReferenceExe; EvidenceRoot = $EvidenceRoot; RunnerSha256 = $RunnerInventorySha256; ReferenceSha256 = $ReferenceSha256 }
    $code = Get-OutcomeExitCode @($result)
    $null = Assert-GateResult $result Native $ExpectedSha256 $code
    $result | ConvertTo-Json -Compress
    exit $code
} catch {
    if ($SelfTest) { [Console]::Error.WriteLine($_.ToString()) }
    elseif ($Stage -eq 'BuildRunner') { [Console]::Error.WriteLine((Get-PortableReason $_)) }
    else { New-SupervisorOutcome @('Native') VerifierError | ConvertTo-Json -Compress }
    exit 1
}
