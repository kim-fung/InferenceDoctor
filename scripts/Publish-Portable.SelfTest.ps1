function Assert-PublisherTest([bool]$Condition, [string]$Test) {
    if (!$Condition) { throw "Publisher self-test failed: $Test" }
}
function Assert-PublisherRefusal([scriptblock]$Action, [string]$Expected) {
    try { $null = & $Action }
    catch {
        $actual = Get-PortableReason $_
        Assert-PublisherTest ($actual -eq $Expected) "$Expected (got $actual)"
        return
    }
    throw "Publisher self-test unexpectedly accepted: $Expected"
}
function New-SyntheticArchive([string]$Path, [string[]]$Names, [string]$Content) {
    $stream = [IO.File]::Open($Path, 'CreateNew', 'ReadWrite', 'None')
    try {
        $archive = [IO.Compression.ZipArchive]::new($stream, 'Create', $true)
        try {
            foreach ($name in $Names) {
                $entry = $archive.CreateEntry($name)
                $writer = [IO.StreamWriter]::new($entry.Open())
                try { $writer.Write($Content) } finally { $writer.Dispose() }
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
}

function Test-GraphPolicy([string]$Root) {
    $feed = New-OwnedDirectory $Root 'local fixture packages '
    $package = [IO.Compression.ZipFile]::Open((Join-Path $feed 'fixture.marker.1.0.0.nupkg'), 'Create')
    try {
        $nuspec = [IO.StreamWriter]::new($package.CreateEntry('Fixture.Marker.nuspec').Open())
        try { $nuspec.Write('<package><metadata><id>Fixture.Marker</id><version>1.0.0</version><authors>Fixture</authors><description>Offline fixture</description></metadata></package>') }
        finally { $nuspec.Dispose() }
        $package.CreateEntry('lib/net10.0/_._').Open().Dispose()
    } finally { $package.Dispose() }
    $sources = @($feed)
    $config = Join-Path $Root 'synthetic.config'
    $sourceXml = [Security.SecurityElement]::Escape($feed)
    Write-NewFile $config "<configuration><packageSources><clear/><add key=`"fixture`" value=`"$sourceXml`"/></packageSources></configuration>"
    $appDir = New-OwnedDirectory $Root 'app '
    $runnerDir = New-OwnedDirectory $Root 'runner '
    $app = Join-Path $appDir 'App.csproj'
    $runner = Join-Path $runnerDir 'Runner.csproj'
    $base = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><OutputType>Exe</OutputType></PropertyGroup>'
    $ref = [Security.SecurityElement]::Escape($app)
    $appXml = "$base<ItemGroup><PackageReference Include=`"Fixture.Marker`" Version=`"1.0.0`"/></ItemGroup></Project>"
    [IO.File]::WriteAllText($app, $appXml)
    [IO.File]::WriteAllText($runner, "$base<ItemGroup><ProjectReference Include=`"$ref`"/></ItemGroup></Project>")
    foreach ($case in 'App','Runner','Drift','AppOverride','RunnerReferenceOverride') {
        $scratch = New-OwnedDirectory $Root "$case "
        $cache = New-OwnedDirectory $scratch 'packages '
        $artifacts = New-OwnedDirectory $scratch 'artifacts '
        $graphPath = Join-Path $scratch 'graph.json'
        $sdk = New-SdkStartInfo $Root
        $entry = if ($case.StartsWith('Runner')) { $runner } else { $app }
        $projects = if ($entry -eq $runner) { @($runner, $app) } else { @($app) }
        $properties = @(Get-BuildProperties $config $cache $graphPath $artifacts '10.0.16' | Where-Object {
            $_ -notmatch '^-p:(RuntimeIdentifier|RuntimeFrameworkVersion|SelfContained|UseAppHost)='
        }) + '-p:UseAppHost=false'
        $sdkVersion = Invoke-PrivateSdk $sdk @('--version') (Join-Path $scratch 'version.log')
        if ($case -eq 'AppOverride') {
            $sdk.Environment['RestoreSources'] = $appDir
        }
        if ($case -eq 'RunnerReferenceOverride') {
            $xmlPath = [Security.SecurityElement]::Escape($appDir)
            [IO.File]::WriteAllText($app, $appXml.Replace('</Project>', "<PropertyGroup><RestoreAdditionalProjectFallbackFolders>$xmlPath</RestoreAdditionalProjectFallbackFolders></PropertyGroup></Project>"))
        }
        if ($case.EndsWith('Override')) {
            Assert-PublisherRefusal {
                Invoke-CheckedRestore $sdk $entry $projects $config $sources $cache $graphPath $properties $scratch $sdkVersion
            } RestoreGraphRefused
            Assert-PublisherTest ([IO.File]::Exists($graphPath) -and ![IO.Directory]::Exists((Join-Path $cache 'fixture.marker'))) 'evaluated override never reaches restore'
        } else {
            if ($case -ceq 'Drift') {
                $null = Invoke-PrivateSdk $sdk (@('msbuild', $entry, '-noAutoResponse') + $properties + '-t:GenerateRestoreGraphFile') (Join-Path $scratch 'graph.log')
                try {
                    # The restore consumes the saved graph, not the now-different project.
                    [IO.File]::WriteAllText($app, "$base</Project>")
                    Invoke-PinnedRestore $graphPath $projects $sources $config $cache $entry
                } finally { [IO.File]::WriteAllText($app, $appXml) }
            } else {
                Invoke-CheckedRestore $sdk $entry $projects $config $sources $cache $graphPath $properties $scratch $sdkVersion
            }
            Assert-PublisherTest ([IO.Directory]::Exists((Join-Path $cache 'fixture.marker/1.0.0')) -and
                @(Get-ChildItem -LiteralPath $artifacts -Recurse -Filter project.assets.json).Count -eq $projects.Count) 'real local restore consumes the approved graph only'
            Assert-PublisherRefusal { Assert-RestoreGraph @{ format = 1; projects = @{} } $projects $sources $config $cache $entry } RestoreGraphRefused
        }
    }
}

function Test-LeaseSharing([string]$Root, $Inventory, [string]$Stage) {
    $runner = New-OwnedDirectory $Root 'runner copy '
    $runnerFile = Join-Path $runner 'sentinel.txt'
    Write-NewFile $runnerFile 'original'
    $original = Join-Path $Stage 'sentinel.txt'
    $paths = @(@{ Tree = $Stage; File = $original }, @{ Tree = $runner; File = $runnerFile })
    foreach ($item in $paths) {
        [IO.File]::WriteAllText($item.File, 'modified')
        [IO.File]::Delete($item.File)
        [IO.Directory]::Move($item.Tree, "$($item.Tree) moved")
        $null = [IO.Directory]::CreateDirectory($item.Tree)
        Write-NewFile $item.File 'replacement'
        Assert-PublisherTest ([IO.File]::ReadAllText($item.File) -ceq 'replacement') 'unpinned replacement control'
        [IO.Directory]::Delete($item.Tree, $true)
        [IO.Directory]::Move("$($item.Tree) moved", $item.Tree)
        Write-NewFile $item.File 'original'
    }
    Write-NewFile (Join-Path $Stage 'extra.txt') 'unexpected'
    Assert-PublisherRefusal { Open-StagedPayloadLease $Stage $Inventory } PayloadDrift
    [IO.File]::Delete((Join-Path $Stage 'extra.txt'))
    $writer = [IO.File]::Open($runnerFile, 'Open', 'Write', 'ReadWrite')
    try { Assert-PublisherRefusal { Open-StagedPayloadLease $runner $Inventory -ListedOnly } PayloadProtectionUnavailable }
    finally { $writer.Dispose() }
    $first = Open-StagedPayloadLease $Stage $Inventory
    try {
        $second = Open-StagedPayloadLease $runner $Inventory -ListedOnly
        try {
            Invoke-PayloadUse @($first,$second) {
                foreach ($lease in @($first,$second)) {
                    $sentinel = $lease.Read('sentinel.txt')
                    try { Assert-PublisherTest ($sentinel.ReadByte() -eq [byte][char]'o') 'in-use sentinel' }
                    finally { $sentinel.Dispose() }
                }
                # The synchronous callback has begun reading and does not return until the
                # controls complete; no sleep or thread scheduling assumption is involved.
                foreach ($item in $paths) {
                    $probes = @(
                        { [IO.File]::WriteAllText($item.File, 'modified') },
                        { [IO.File]::Delete($item.File) },
                        { [IO.Directory]::Move($item.Tree, "$($item.Tree) moved") }
                    )
                    foreach ($probe in $probes) {
                        $refused = $false
                        try { & $probe } catch {
                            $actual = $_.Exception.InnerException
                            $refused = $actual -is [IO.IOException] -or $actual -is [UnauthorizedAccessException]
                        }
                        Assert-PublisherTest $refused 'pinned write/delete/rename refused'
                    }
                }
            }
            Assert-PublisherRefusal {
                Invoke-PayloadUse @($first,$second) {
                    Write-NewFile (Join-Path $Stage 'extra.txt') 'unexpected'
                    'unusable callback result'
                }
            } PayloadDrift
        } finally { $second.Dispose() }
    } finally { $first.Dispose() }
}

function Test-PayloadRolePolicy {
    $image = @{ PEHeaders = @{
        CoffHeader = @{ Machine = [Reflection.PortableExecutable.Machine]::Amd64
            Characteristics = [Reflection.PortableExecutable.Characteristics]::ExecutableImage }
        PEHeader = @{ Magic = [Reflection.PortableExecutable.PEMagic]::PE32Plus; AddressOfEntryPoint = 4096 }
    } }
    Assert-NativeImageRole $image $false
    Assert-PublisherRefusal { Assert-NativeImageRole $image $true } InvalidPayload
    $image.PEHeaders.CoffHeader.Characteristics = $image.PEHeaders.CoffHeader.Characteristics -bor [Reflection.PortableExecutable.Characteristics]::Dll
    Assert-NativeImageRole $image $true
    Assert-PublisherRefusal { Assert-NativeImageRole $image $false } InvalidPayload
    $image.PEHeaders.PEHeader.Magic = [Reflection.PortableExecutable.PEMagic]::PE32
    Assert-PublisherRefusal { Assert-NativeImageRole $image $true } InvalidPayload

    $target = '.NETCoreApp,Version=v10.0/win-x64'
    $app = 'InferenceDoctor/1.0.0'
    $pack = 'runtimepack.Microsoft.NETCore.App.Runtime.win-x64/10.0.16'
    $runtime = @{ 'System.Private.CoreLib.dll' = @{}; 'System.Runtime.dll' = @{} }
    $symbolReader = 'Microsoft.DiaSymReader.Native.amd64.dll'
    $native = @{ 'hostfxr.dll' = @{}; 'hostpolicy.dll' = @{}; 'coreclr.dll' = @{}; 'clrjit.dll' = @{}; $symbolReader = @{} }
    $manifest = @{
        runtimeTarget = @{ name = $target }
        targets = @{ $target = @{ $app = @{ runtime = @{ 'InferenceDoctor.dll' = @{} } }; $pack = @{ runtime = $runtime; native = $native } } }
        libraries = @{ $app = @{ type = 'project' }; $pack = @{ type = 'runtimepack' } }
    }
    $inventory = New-Inventory
    foreach ($name in (@($runtime.Keys) + @($native.Keys) + 'InferenceDoctor.dll')) { $inventory.Add($name, ('1' * 64)) }
    Assert-PayloadDependencies $manifest $inventory '10.0.16'
    $native.Remove($symbolReader)
    Assert-PublisherRefusal { Assert-PayloadDependencies $manifest $inventory '10.0.16' } InvalidPayload
    $native.Add($symbolReader, @{})
    Assert-PublisherRefusal { Assert-PayloadDependencies $manifest $inventory '10.0.17' } InvalidPayload
    $null = $inventory.Remove('coreclr.dll')
    Assert-PublisherRefusal { Assert-PayloadDependencies $manifest $inventory '10.0.16' } InvalidPayload
}

function Test-BundleCommit([string]$Root) {
    $stage = New-OwnedDirectory $Root 'bundle fixture '
    $destination = New-OwnedDirectory $Root 'occupied '
    $inventory = New-Inventory
    foreach ($name in 'app.zip','app.zip.sha256','inventory.json') {
        Write-NewFile (Join-Path $stage $name) $name
        $inventory.Add($name, (Get-TextSha $name))
    }
    Write-NewFile (Join-Path $destination 'existing.txt') 'original'
    $refused = $false
    try { $null = Move-VerifiedBundle $stage $destination $inventory 'app.zip' }
    catch [IO.IOException] { $refused = $true }
    Assert-PublisherTest ($refused -and @([IO.Directory]::EnumerateFiles($destination)).Count -eq 1 -and
        @([IO.Directory]::EnumerateFiles($stage)).Count -eq 3) 'occupied destination keeps original and complete staged bundle'
    $final = Join-Path $Root 'committed bundle'
    $result = Move-VerifiedBundle $stage $final $inventory 'app.zip'
    Assert-PublisherTest ($result.ZipSha256 -ceq (Get-FileSha $result.ZipPath) -and
        ![IO.Directory]::Exists($stage) -and @([IO.Directory]::EnumerateFiles($final)).Count -eq 3) 'committed bundle and receipt'
}

function Invoke-PublisherSelfTest {
    $root = New-OwnedDirectory ([IO.Path]::GetTempPath()) 'InferenceDoctor self-test '
    try {
        $zip = Join-Path $root 'InferenceDoctor-win-x64.zip'
        New-SyntheticArchive $zip @('sentinel.txt') 'original'
        $sha = Get-FileSha $zip
        $wrong = '1' * 64
        $outcome = Get-ArchiveResult $root $wrong
        Assert-PublisherTest ($outcome.Status -eq 'Adverse' -and $outcome.Reason -eq 'ArchiveMismatch' -and
            $outcome.ZipSha256 -ceq $sha) 'bad SHA retains actual digest'
        $missing = Get-ArchiveResult '' ''
        Assert-PublisherTest ($missing.Status -eq 'Unverified' -and $null -eq $missing.ZipSha256) 'no artifact outcome'
        $receipt = '{"ZipPath":"fixture.zip","ZipSha256":"' + $sha + '"}' | ConvertFrom-Json
        Assert-PublisherTest (Test-CanonicalSha $receipt.ZipSha256) 'canonical receipt SHA'
        $stage = New-OwnedDirectory $root 'stage '
        $stream = [IO.File]::Open($zip, 'Open', 'Read', 'Read')
        try {
            Assert-PublisherTest ((Get-StreamSha $stream) -ceq $sha) 'stream hash'
            $replacement = "$zip replacement"
            $holdingName = "$zip prior"
            New-SyntheticArchive $replacement @('sentinel.txt') 'replacement'
            if ($IsWindows) {
                $refused = $false
                try { [IO.File]::Move($zip, $holdingName) } catch [IO.IOException] { $refused = $true }
                Assert-PublisherTest $refused 'ZIP held across extraction'
            } else {
                [IO.File]::Move($zip, $holdingName)
                [IO.File]::Move($replacement, $zip)
            }
            $stream.Position = 0
            $inventory = Expand-CheckedZip $stream $stage -Synthetic
            Assert-PublisherTest ([IO.File]::ReadAllText((Join-Path $stage 'sentinel.txt')) -ceq 'original') 'original stream extraction'
        } finally { $stream.Dispose() }
        Assert-PublisherRefusal { Compare-PayloadInventory $inventory @{ 'sentinel.txt' = $wrong } } ArchiveMismatch
        $dac = 'mscordaccore_amd64_amd64_10.0.1626.57010.dll'
        $dacZip = Join-Path $root 'runtime-dac.zip'
        New-SyntheticArchive $dacZip @($dac) 'synthetic diagnostics component'
        $stream = [IO.File]::OpenRead($dacZip)
        try {
            $dacInventory = Expand-CheckedZip $stream (New-OwnedDirectory $root 'DAC staging ')
            Assert-PublisherTest ($dacInventory.ContainsKey($dac)) 'versioned x64 DAC filename'
        } finally { $stream.Dispose() }
        foreach ($names in @(@('../outside.txt'), @('Case.txt','case.txt'), @('file.txt:ads'), @('con.txt'),
                @('other_amd64.dll'), @('mscordaccore_amd64_amd64_10..26.1.dll'))) {
            $unsafe = Join-Path $root ([guid]::NewGuid().ToString('N') + '.zip')
            New-SyntheticArchive $unsafe $names 'unsafe'
            $stream = [IO.File]::OpenRead($unsafe)
            $empty = New-OwnedDirectory $root 'unsafe staging '
            try { Assert-PublisherRefusal { Expand-CheckedZip $stream $empty -Synthetic } UnsafeArchive }
            finally { $stream.Dispose() }
            Assert-PublisherTest (@([IO.Directory]::EnumerateFileSystemEntries($empty)).Count -eq 0) 'reject all entries before writing'
        }
        if ($IsWindows) {
            Test-LeaseSharing $root $inventory $stage
            Test-BundleCommit $root
        }
        Test-GraphPolicy $root
        Test-PayloadRolePolicy
        [ordered]@{ Check = 'SelfTest'; Suite = 'Publisher'; RestoreGraph = 'Passed'; Archive = 'Passed';
            WindowsSharing = if ($IsWindows) { 'Passed' } else { 'NotRun' } }
    } finally { [IO.Directory]::Delete($root, $true) }
}
