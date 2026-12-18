#requires -Version 7.4
[CmdletBinding()]
param(
    [switch]$Library, [switch]$SelfTest, [switch]$VerifyOnly,
    [string]$OutputRoot, [string]$ExpectedSha256, [string]$NuGetConfig,
    [string]$RuntimeFrameworkVersion = '10.0.16'
)

$script:PortableLibraryRoot = $PSScriptRoot
$script:PortableRepo = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, '..'))

function Test-CanonicalSha([string]$Hash) { $Hash -cmatch '\A[0-9a-f]{64}\z' }
function Get-StreamSha([IO.Stream]$Stream) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Stream)).ToLowerInvariant()
}
function Get-FileSha([string]$Path) {
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try { Get-StreamSha $stream } finally { $stream.Dispose() }
}
function Get-TextSha([string]$Text) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}
function New-Inventory {
    ,([Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal))
}
function Get-InventoryDigest($Inventory) {
    [string[]]$names = @($Inventory.Keys)
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $text = ($names | ForEach-Object { "$($Inventory[$_])  $_`n" }) -join ''
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text))).ToLowerInvariant()
}

function Get-PortableReason($ErrorRecord) {
    for ($ex = $ErrorRecord.Exception; $null -ne $ex; $ex = $ex.InnerException) {
        if ($ex.Message -in @('PayloadDrift','PayloadProtectionUnavailable','ArchiveMismatch','UnsafeArchive',
                'InvalidPayload','RestoreGraphRefused','ConfigNotApproved','BuildUnavailable','InvalidOutputRoot',
                'ArtifactUnavailable','InvalidEvidence','ProcessUnavailable','WrongArchitecture','CleanupFailed')) {
            return $ex.Message
        }
    }
    'VerifierError'
}

function Get-LocalPath([string]$Path, [switch]$AllowMissingLeaf) {
    if (!$Path -or ![IO.Path]::IsPathFullyQualified($Path)) { throw 'InvalidOutputRoot' }
    if ($IsWindows -and $Path -notmatch '\A[A-Za-z]:[\\/]') { throw 'InvalidOutputRoot' }
    $full = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Path))
    $root = [IO.Path]::GetPathRoot($full)
    if ($IsWindows -and [IO.DriveInfo]::new($root).DriveType -ne 'Fixed') { throw 'InvalidOutputRoot' }
    $current = $full
    while ($current) {
        try {
            $attributes = [IO.File]::GetAttributes($current)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
                ($current -ne $full -and !($attributes -band [IO.FileAttributes]::Directory))) {
                throw 'InvalidOutputRoot'
            }
        } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            if (!$AllowMissingLeaf -or $current -ne $full) { throw }
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
    $full
}

function New-PrivateRoot([string]$Path) {
    $full = Get-LocalPath $Path -AllowMissingLeaf
    if ($full -eq [IO.Path]::GetPathRoot($full) -or [IO.File]::Exists($full)) { throw 'InvalidOutputRoot' }
    if ([IO.Directory]::Exists($full)) {
        if (@([IO.Directory]::EnumerateFileSystemEntries($full) | Select-Object -First 1).Count) { throw 'InvalidOutputRoot' }
    } else {
        $null = [IO.Directory]::CreateDirectory($full)
    }
    Get-LocalPath $full
}
function New-OwnedDirectory([string]$Parent, [string]$Prefix = 'InferenceDoctor verification ') {
    $parentPath = Get-LocalPath $Parent
    $name = $Prefix + [guid]::NewGuid().ToString('N')
    $path = [IO.Path]::Combine($parentPath, $name)
    if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { throw 'InvalidOutputRoot' }
    $null = [IO.Directory]::CreateDirectory($path)
    Get-LocalPath $path
}
function Write-NewFile([string]$Path, [string]$Text) {
    $stream = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
        $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
}
function Read-BoundedJson([string]$Path, [int]$Limit = 2097152) {
    $stream = [IO.File]::Open((Get-LocalPath $Path), 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -gt $Limit) { throw 'InvalidEvidence' }
        $reader = [IO.StreamReader]::new($stream)
        try { ConvertFrom-Json -AsHashtable -Depth 40 -InputObject ($reader.ReadToEnd()) -ErrorAction Stop }
        finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Open-StagedPayloadLease([string]$Root, $Inventory, [switch]$ListedOnly) {
    if (!$IsWindows) { throw 'PayloadProtectionUnavailable' }
    if (!('InferenceDoctor.Verification.PayloadLease' -as [type])) {
        Add-Type -Path (Join-Path $script:PortableLibraryRoot 'PayloadLease.cs') -ErrorAction Stop
    }
    [InferenceDoctor.Verification.PayloadLease]::new($Root, $Inventory, !$ListedOnly)
}

function Invoke-PayloadUse([object[]]$Leases, [scriptblock]$Use) {
    foreach ($item in $Leases) { $item.Check() }
    try { $result = & $Use }
    finally {
        $failure = $null
        foreach ($item in $Leases) {
            try { $item.Check() }
            catch {
                if (!$failure -or (Get-PortableReason $_) -eq 'PayloadDrift') { $failure = $_ }
            }
        }
        if ($failure) { throw $failure }
    }
    $result
}

function Test-PayloadName([string]$Name) {
    # This project has no content items, satellite libraries or package dependencies.
    # The framework publish is flat. Do not accept an arbitrary application DLL name.
    $Name -cmatch '\A(?:InferenceDoctor\.(?:exe|dll|deps\.json|runtimeconfig\.json)|(?:LICENSE-InferenceDoctor|LICENSE-dotnet|THIRD-PARTY-NOTICES-dotnet)\.txt|(?:hostfxr|hostpolicy|coreclr|clrjit|clrgc|clrgcexp|clretwrc|mscordaccore(?:_amd64_amd64_[0-9.]+)?|mscordbi|mscorrc|msquic|createdump|mscorlib|netstandard|WindowsBase|Microsoft\.(?:CSharp|DiaSymReader\.Native\.amd64|VisualBasic(?:\.Core)?|Win32\.[A-Za-z0-9.]+)|System(?:\.[A-Za-z0-9.]+)?)\.dll|createdump\.exe)\z'
}

function Expand-CheckedZip([IO.Stream]$Stream, [string]$Destination, [switch]$Synthetic) {
    $archive = [IO.Compression.ZipArchive]::new($Stream, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        [long]$total = 0
        if ($archive.Entries.Count -lt 1 -or $archive.Entries.Count -gt 512) { throw 'UnsafeArchive' }
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName
            $unixType = ($entry.ExternalAttributes -shr 16) -band 0xf000
            $flatName = $name -cmatch '\A[A-Za-z0-9][A-Za-z0-9.-]{0,159}\z' -or
                $name -cmatch '\Amscordaccore_amd64_amd64_[0-9]+(?:\.[0-9]+){3}\.dll\z'
            if ($name.Length -gt 160 -or !$flatName -or
                $name.EndsWith('.') -or $name -match '\A(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|\z)' -or
                !$seen.Add($name) -or ($entry.ExternalAttributes -band 0x450) -or
                $unixType -notin @(0, 0x8000) -or (!$Synthetic -and !(Test-PayloadName $name)) -or
                $entry.Length -le 0 -or $entry.Length -gt 134217728) { throw 'UnsafeArchive' }
            $total += $entry.Length
            if ($total -gt 536870912) { throw 'UnsafeArchive' }
        }
        $inventory = New-Inventory
        foreach ($entry in $archive.Entries) {
            $path = [IO.Path]::Combine($Destination, $entry.FullName)
            $inputStream = $entry.Open()
            try {
                $output = [IO.File]::Open($path, 'CreateNew', 'ReadWrite', 'None')
                try {
                    $buffer = [byte[]]::new(65536)
                    [long]$length = 0
                    while (($read = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        $length += $read
                        if ($length -gt $entry.Length) { throw 'UnsafeArchive' }
                        $output.Write($buffer, 0, $read)
                    }
                    if ($length -ne $entry.Length) { throw 'UnsafeArchive' }
                    $output.Position = 0
                    $inventory.Add($entry.FullName, (Get-StreamSha $output))
                } finally { $output.Dispose() }
            } finally { $inputStream.Dispose() }
        }
        ,$inventory
    } catch [IO.InvalidDataException] { throw 'UnsafeArchive' }
    finally { $archive.Dispose() }
}

function Get-PayloadRuntime($Lease) {
    $stream = $Lease.Read('InferenceDoctor.runtimeconfig.json')
    try {
        if ($stream.Length -gt 65536) { throw 'InvalidPayload' }
        $reader = [IO.StreamReader]::new($stream)
        try { $runtime = (ConvertFrom-Json -AsHashtable -InputObject ($reader.ReadToEnd()) -ErrorAction Stop).runtimeOptions }
        catch { throw 'InvalidPayload' }
        finally { $reader.Dispose() }
        $frameworks = @($runtime.includedFrameworks)
        if ($runtime.tfm -cne 'net10.0' -or $frameworks.Count -ne 1 -or
            $frameworks[0].name -cne 'Microsoft.NETCore.App' -or $frameworks[0].version -cnotmatch '\A10\.0\.[1-9][0-9]*\z' -or
            $runtime.framework -or $runtime.frameworks) { throw 'InvalidPayload' }
        $frameworks[0].version
    } finally { $stream.Dispose() }
}
function Assert-NativeImageRole($Pe, [bool]$Dll) {
    $header = $Pe.PEHeaders
    $flags = $header.CoffHeader.Characteristics
    if ($header.CoffHeader.Machine -ne [Reflection.PortableExecutable.Machine]::Amd64 -or
        $header.PEHeader.Magic -ne [Reflection.PortableExecutable.PEMagic]::PE32Plus -or
        $header.CorHeader -or
        !($flags -band [Reflection.PortableExecutable.Characteristics]::ExecutableImage) -or
        [bool]($flags -band [Reflection.PortableExecutable.Characteristics]::Dll) -ne $Dll -or
        (!$Dll -and $header.PEHeader.AddressOfEntryPoint -eq 0)) { throw 'InvalidPayload' }
}
function Assert-ManagedApplication($Pe) {
    $cor = $Pe.PEHeaders.CorHeader
    if (!$Pe.HasMetadata -or !$cor -or
        !($cor.Flags -band [Reflection.PortableExecutable.CorFlags]::ILOnly) -or
        ($cor.Flags -band [Reflection.PortableExecutable.CorFlags]::NativeEntryPoint)) { throw 'InvalidPayload' }
    $token = $cor.EntryPointTokenOrRelativeVirtualAddress
    if (($token -band 0xff000000L) -ne 0x06000000 -or ($token -band 0x00ffffff) -eq 0) { throw 'InvalidPayload' }
    $reader = [Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($Pe)
    if (!$reader.IsAssembly) { throw 'InvalidPayload' }
    $assembly = $reader.GetAssemblyDefinition()
    if ($reader.GetString($assembly.Name) -cne 'InferenceDoctor') { throw 'InvalidPayload' }
    $method = $reader.GetMethodDefinition([Reflection.Metadata.Ecma335.MetadataTokens]::MethodDefinitionHandle($token -band 0x00ffffff))
    if (!($method.Attributes -band [Reflection.MethodAttributes]::Static) -or $method.RelativeVirtualAddress -le 0) {
        throw 'InvalidPayload'
    }
    $body = [Reflection.Metadata.PEReaderExtensions]::GetMethodBody($Pe, $method.RelativeVirtualAddress)
    if (!$body -or !$body.GetILBytes().Length) { throw 'InvalidPayload' }
}
function Assert-PayloadDependencies($Deps, $Inventory, [string]$RuntimeVersion) {
    $target = '.NETCoreApp,Version=v10.0/win-x64'
    $runtime = "runtimepack.Microsoft.NETCore.App.Runtime.win-x64/$RuntimeVersion"
    if ($Deps.runtimeTarget.name -cne $target -or $Deps.targets -isnot [Collections.IDictionary] -or
        $Deps.libraries -isnot [Collections.IDictionary]) { throw 'InvalidPayload' }
    $libraries = $Deps.targets[$target]
    if ($libraries -isnot [Collections.IDictionary] -or $libraries.Count -ne 2 -or $Deps.libraries.Count -ne 2) {
        throw 'InvalidPayload'
    }
    $app = @($libraries.Keys | Where-Object { $_ -cmatch '\AInferenceDoctor/[0-9][A-Za-z0-9.+-]*\z' })
    if ($app.Count -ne 1 -or $Deps.libraries[$app[0]].type -cne 'project' -or
        $Deps.libraries[$runtime].type -cne 'runtimepack') { throw 'InvalidPayload' }
    $appAssets = $libraries[$app[0]].runtime
    if ($appAssets -isnot [Collections.IDictionary] -or $appAssets.Count -ne 1 -or
        'InferenceDoctor.dll' -cnotin $appAssets.Keys) { throw 'InvalidPayload' }
    foreach ($role in 'native','runtime') {
        $assets = $libraries[$runtime][$role]
        if ($assets -isnot [Collections.IDictionary]) { throw 'InvalidPayload' }
        $required = if ($role -ceq 'native') { @('hostfxr.dll','hostpolicy.dll','coreclr.dll','clrjit.dll','Microsoft.DiaSymReader.Native.amd64.dll') }
            else { @('System.Private.CoreLib.dll','System.Runtime.dll') }
        foreach ($name in $required) { if ($name -cnotin $assets.Keys) { throw 'InvalidPayload' } }
        foreach ($name in $assets.Keys) {
            if ($name -cmatch '\AInferenceDoctor\.' -or !(Test-PayloadName $name) -or !$Inventory.ContainsKey($name)) {
                throw 'InvalidPayload'
            }
        }
    }
}
function Assert-PayloadLayout($Lease, $Inventory, [string]$RuntimeVersion) {
    $nativeDlls = 'hostfxr.dll','hostpolicy.dll','coreclr.dll','clrjit.dll','Microsoft.DiaSymReader.Native.amd64.dll'
    $required = @('InferenceDoctor.exe','InferenceDoctor.dll','InferenceDoctor.runtimeconfig.json','InferenceDoctor.deps.json',
        'System.Private.CoreLib.dll','System.Runtime.dll',
        'LICENSE-InferenceDoctor.txt','LICENSE-dotnet.txt','THIRD-PARTY-NOTICES-dotnet.txt') + $nativeDlls
    foreach ($name in $required) { if (!$Inventory.ContainsKey($name)) { throw 'InvalidPayload' } }
    $actualRuntime = Get-PayloadRuntime $Lease
    if ($RuntimeVersion -and $actualRuntime -cne $RuntimeVersion) { throw 'InvalidPayload' }
    foreach ($name in (@('InferenceDoctor.exe','InferenceDoctor.dll') + $nativeDlls)) {
        $stream = $Lease.Read($name)
        try {
            $pe = [Reflection.PortableExecutable.PEReader]::new($stream)
            try {
                if ($name -ceq 'InferenceDoctor.dll') { Assert-ManagedApplication $pe }
                else { Assert-NativeImageRole $pe ($name -cne 'InferenceDoctor.exe') }
            } finally { $pe.Dispose() }
        } catch { throw 'InvalidPayload' }
        finally { $stream.Dispose() }
    }
    $deps = $Lease.Read('InferenceDoctor.deps.json')
    try {
        if ($deps.Length -gt 2097152) { throw 'InvalidPayload' }
        $reader = [IO.StreamReader]::new($deps, [Text.UTF8Encoding]::new($false,$true))
        try {
            $manifest = ConvertFrom-Json -AsHashtable -Depth 20 -InputObject ($reader.ReadToEnd()) -ErrorAction Stop
            Assert-PayloadDependencies $manifest $Inventory $actualRuntime
        } finally { $reader.Dispose() }
    } catch { throw 'InvalidPayload' }
    finally { $deps.Dispose() }
    $actualRuntime
}

function Open-VerifiedPayload([string]$Zip, [string]$ExpectedSha256, [string]$StagingParent,
    [switch]$Producer, [string]$RuntimeVersion, [ref]$CheckedSha) {
    if (!$Zip -or (!$Producer -and !(Test-CanonicalSha $ExpectedSha256))) { throw 'ArtifactUnavailable' }
    try { $zipPath = Get-LocalPath $Zip } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
        throw 'ArtifactUnavailable'
    }
    $stream = [IO.File]::Open($zipPath, 'Open', 'Read', 'Read')
    $stage = $null
    $lease = $null
    $parentLease = $null
    $failure = $null
    try {
        if (!$stream.CanSeek -or $stream.Length -gt 536870912) { throw 'UnsafeArchive' }
        $sha = Get-StreamSha $stream
        if ($CheckedSha) { $CheckedSha.Value = $sha }
        if (!$Producer -and $sha -cne $ExpectedSha256) { throw 'ArchiveMismatch' }
        $stream.Position = 0
        $stage = New-OwnedDirectory $StagingParent 'Extracted payload '
        $parentLease = Open-StagedPayloadLease $stage (New-Inventory) -ListedOnly
        $inventory = Expand-CheckedZip $stream $stage
        $lease = Open-StagedPayloadLease $stage $inventory
        $runtime = Invoke-PayloadUse @($lease) { Assert-PayloadLayout $lease $inventory $RuntimeVersion }
        $payload = [pscustomobject]@{ Root = $stage; Lease = $lease; Inventory = $inventory
            InventoryDigest = Get-InventoryDigest $inventory; Sha = $sha; RuntimeVersion = $runtime }
    } catch { $failure = $_ }
    $clean = Invoke-VerificationCleanup @(
        { $stream.Dispose() }
        { if ($parentLease) { $parentLease.Dispose() } }
    )
    if ($failure -or !$clean) {
        $stageClean = Invoke-VerificationCleanup @(
            { if ($lease) { $lease.Dispose() } }
            { if ($stage) { [IO.Directory]::Delete($stage, $true) } }
        )
        if ($failure) {
            if (!$clean -or !$stageClean) { $failure.Exception.Data['Cleanup'] = 'CleanupFailed' }
            throw $failure
        }
        throw 'CleanupFailed'
    }
    $payload
}
function Close-VerifiedPayload($Payload) {
    if ($Payload) {
        if (!(Invoke-VerificationCleanup @(
            { $Payload.Lease.Dispose() }
            { [IO.Directory]::Delete($Payload.Root, $true) }
        ))) { throw 'CleanupFailed' }
    }
}
function Invoke-VerificationCleanup([scriptblock[]]$Actions) {
    $ErrorActionPreference = 'Stop'
    $clean = $true
    foreach ($action in $Actions) {
        try { $null = & $action } catch { $clean = $false }
    }
    $clean
}
function Set-VerificationCleanupFailure($Result) {
    $Result['Cleanup'] = 'CleanupFailed'
    if ($Result.Status -ceq 'Pass') {
        $Result['Status'] = 'Unverified'
        $Result['Reason'] = 'CleanupFailed'
    }
    $Result
}

function Get-ApprovedSources([IO.Stream]$Config) {
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = 'Prohibit'
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 65536
    $reader = [Xml.XmlReader]::Create($Config, $settings)
    try {
        $xml = [Xml.XmlDocument]::new()
        $xml.XmlResolver = $null
        $xml.Load($reader)
        if ($xml.DocumentElement.Name -cne 'configuration' -or $xml.DocumentElement.Attributes.Count) { throw 'ConfigNotApproved' }
        $sections = @($xml.DocumentElement.ChildNodes | Where-Object NodeType -eq 'Element')
        $sourceList = @($sections | Where-Object Name -ceq 'packageSources')
        $disabledList = @($sections | Where-Object Name -ceq 'disabledPackageSources')
        if ($sourceList.Count -ne 1 -or $disabledList.Count -gt 1 -or
            $sections.Count -ne ($sourceList.Count + $disabledList.Count)) { throw 'ConfigNotApproved' }
        $sources = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
        $enabled = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($section in $sections) {
            if ($section.Attributes.Count) { throw 'ConfigNotApproved' }
            $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $index = 0
            foreach ($node in ($section.ChildNodes | Where-Object NodeType -eq 'Element')) {
                if ($node.HasChildNodes) { throw 'ConfigNotApproved' }
                if ($node.Name -ceq 'clear' -and !$index -and !$node.Attributes.Count) { $index++; continue }
                if ($node.Name -cne 'add' -or !$node.HasAttribute('key') -or !$node.HasAttribute('value') -or
                    !$keys.Add($node.GetAttribute('key'))) { throw 'ConfigNotApproved' }
                foreach ($attr in $node.Attributes) {
                        if ($attr.Name -cnotin @('key','value','protocolVersion') -or
                        ($attr.Name -ceq 'protocolVersion' -and ($section.Name -cne 'packageSources' -or $attr.Value -cne '3'))) {
                        throw 'ConfigNotApproved'
                    }
                }
                if ($section.Name -ceq 'packageSources') {
                    $source = $node.GetAttribute('value')
                    # Explicit operator approval of this exact config is still required.
                    $valid = $source -cmatch '\Ahttps://(?:packagefeedproxy\.microsoft\.io/nuget/v3/index\.json|pkgs\.dev\.azure\.com/dnceng/public/_packaging/[A-Za-z0-9.-]+/nuget/v3/index\.json)\z'
                    if (!$valid -or !$enabled.Add($source)) { throw 'ConfigNotApproved' }
                    $sources.Add($node.GetAttribute('key'), $source)
                }
                $index++
            }
        }
        if ($disabledList.Count) {
            foreach ($node in ($disabledList[0].ChildNodes | Where-Object Name -ceq 'add')) {
                if (!$sources.ContainsKey($node.GetAttribute('key')) -or $node.GetAttribute('value') -cnotin @('true','false')) {
                    throw 'ConfigNotApproved'
                }
                if ($node.GetAttribute('value') -ceq 'true') { $null = $enabled.Remove($sources[$node.GetAttribute('key')]) }
            }
        }
        if (!$enabled.Count) { throw 'ConfigNotApproved' }
        [string[]]@($enabled)
    } catch { throw 'ConfigNotApproved' }
    finally { $reader.Dispose() }
}

function Assert-RestoreGraph($Graph, [string[]]$Projects, [string[]]$Sources, [string]$Config, [string]$Cache, [string]$Entry) {
    try {
        if ($Graph.format -ne 1 -or $Graph.projects -isnot [Collections.IDictionary] -or
            $Graph.projects.Count -ne $Projects.Count -or $Graph.restore -isnot [Collections.IDictionary] -or
            $Graph.restore.Count -lt 1 -or !$Graph.restore.Contains($Entry)) { throw 'graph header' }
        foreach ($restoreProject in $Graph.restore.Keys) {
            if ($restoreProject -notin $Projects) { throw 'graph restore project' }
        }
        foreach ($project in $Projects) {
            $settings = $Graph.projects[$project].restore
            if (!$settings -or $settings.projectPath -ne $project -or $settings.projectUniqueName -ne $project -or
                $settings.packagesPath -ne $Cache -or $settings.configFilePaths -isnot [array] -or
                @($settings.configFilePaths).Count -ne 1 -or $settings.configFilePaths[0] -ne $Config -or
                ($null -ne $settings.fallbackFolders -and ($settings.fallbackFolders -isnot [array] -or $settings.fallbackFolders.Count)) -or
                $settings.sources -isnot [Collections.IDictionary] -or $settings.sources.Count -ne $Sources.Count -or
                $settings.originalTargetFrameworks.Count -ne 1 -or $settings.originalTargetFrameworks[0] -cne 'net10.0' -or
                $settings.frameworks.Count -ne 1 -or !$settings.frameworks.Contains('net10.0')) {
                Write-Verbose ("Graph checks: present={0}, project={1}, unique={2}, cache={3}, configType={4}, configCount={5}, config={6}, fallback={7}, sourceCount={8}, tfms={9}, frameworks={10}" -f
                    [bool]$settings, ($settings.projectPath -eq $project), ($settings.projectUniqueName -eq $project),
                    ($settings.packagesPath -eq $Cache), ($settings.configFilePaths -is [array]), $settings.configFilePaths.Count,
                    ($settings.configFilePaths[0] -eq $Config), $settings.fallbackFolders.Count, $settings.sources.Count,
                    $settings.originalTargetFrameworks.Count, $settings.frameworks.Count)
                throw 'graph project settings'
            }
            foreach ($source in $settings.sources.Keys) { if ($source -cnotin $Sources) { throw 'graph source mismatch' } }
            $refs = $settings.frameworks['net10.0'].projectReferences
            $expectedRefs = if ($project -eq $Entry) { @($Projects | Where-Object { $_ -ne $Entry }) } else { @() }
            if ($refs.Count -ne @($expectedRefs | Where-Object { $_ }).Count) { throw 'graph reference count' }
            foreach ($ref in $expectedRefs) {
                if (!$refs.Contains($ref) -or $refs[$ref].projectPath -ne $ref) { throw 'graph reference identity' }
            }
        }
    } catch { Write-Debug ('Graph policy rejected: ' + $_.Exception.Message); throw 'RestoreGraphRefused' }
}

function Invoke-PrivateSdk($StartInfo, [string[]]$Arguments, [string]$Log) {
    $StartInfo.ArgumentList.Clear()
    foreach ($arg in $Arguments) { $StartInfo.ArgumentList.Add($arg) }
    $child = [Diagnostics.Process]::Start($StartInfo)
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit(600000)) {
            $child.Kill($true)
            $child.WaitForExit()
            throw 'BuildUnavailable'
        }
        $text = $stdout.GetAwaiter().GetResult()
        Write-NewFile $Log ($text + $stderr.GetAwaiter().GetResult())
        if ($child.ExitCode -ne 0) { throw 'BuildUnavailable' }
        $text.Trim()
    } finally { $child.Dispose() }
}

function Import-SdkRestoreAssemblies($Sdk, [string]$SdkVersion, [string]$Scratch) {
    $inventory = Invoke-PrivateSdk $Sdk @('--list-sdks') (Join-Path $Scratch 'sdks.log')
    $pattern = '^' + [regex]::Escape($SdkVersion) + ' \[(.+)\]$'
    $selected = @($inventory -split '\r?\n' | ForEach-Object {
        if ($_ -cmatch $pattern) { Join-Path $Matches[1] $SdkVersion }
    })
    if ($selected.Count -ne 1) { throw 'BuildUnavailable' }
    foreach ($name in 'Common','Versioning','Frameworks','LibraryModel','Configuration','Packaging',
        'ProjectModel','Protocol','DependencyResolver.Core','Commands') {
        $path = Get-LocalPath (Join-Path $selected[0] "NuGet.$name.dll")
        # Refuse a runtime binding to a NuGet assembly from another installation.
        if ([Reflection.Assembly]::LoadFrom($path).Location -ne $path) { throw 'BuildUnavailable' }
    }
}

function Invoke-PinnedRestore([string]$GraphFile, [string[]]$Projects, [string[]]$Sources,
    [string]$Config, [string]$Cache, [string]$Entry) {
    $graph = [IO.File]::Open((Get-LocalPath $GraphFile), 'Open', 'Read', 'Read')
    $settingsFile = $null
    try {
        $settingsFile = [IO.File]::Open((Get-LocalPath $Config), 'Open', 'Read', 'Read')
        Assert-RestoreGraph (Read-BoundedJson $GraphFile) $Projects $Sources $Config $Cache $Entry
        $spec = [NuGet.ProjectModel.DependencyGraphSpec]::Load($GraphFile)
        $settings = [NuGet.Configuration.Settings]::LoadSpecificSettings([IO.Path]::GetDirectoryName($Config), [IO.Path]::GetFileName($Config))
        $provider = [NuGet.Commands.DependencyGraphSpecRequestProvider]::new(
            [NuGet.Commands.RestoreCommandProvidersCache]::new(), $spec, $settings)
        $restoreArgs = [NuGet.Commands.RestoreArgs]::new()
        $restoreArgs.ConfigFile = $Config
        $restoreArgs.GlobalPackagesFolder = $Cache
        $restoreArgs.AllowNoOp = $false
        $restoreArgs.Log = [NuGet.Common.NullLogger]::Instance
        $restoreArgs.CacheContext = [NuGet.Protocol.Core.Types.SourceCacheContext]::new()
        $restoreArgs.CacheContext.NoCache = $true
        $restoreArgs.CacheContext.DirectDownload = $true
        try {
            # Inspect the actual in-memory requests before NuGet resolves any package.
            # Run these exact requests; never ask MSBuild to evaluate Restore again.
            $requests = $provider.CreateRequests($restoreArgs).GetAwaiter().GetResult()
            $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($request in $requests) {
                $inner = $request.Request
                $metadata = $inner.Project.RestoreMetadata
                $effectiveSources = @($inner.DependencyProviders.RemoteProviders | ForEach-Object { $_.Source.Source } | Sort-Object -Unique -CaseSensitive)
                if ($metadata.ProjectPath -notin $Projects -or !$seen.Add($metadata.ProjectPath) -or
                    $inner.PackagesDirectory -ne $Cache -or $inner.DependencyProviders.GlobalPackages.RepositoryRoot -ne $Cache -or
                    $inner.DependencyProviders.FallbackPackageFolders.Count -ne 0 -or
                    $metadata.RestoreAuditProperties.EnableAudit -ine 'false' -or
                    @($request.ConfigFiles).Count -ne 1 -or @($request.ConfigFiles)[0] -ne $Config -or
                    $effectiveSources.Count -ne $Sources.Count -or
                    @($effectiveSources | Where-Object { $_ -cnotin $Sources }).Count -ne 0) { throw 'RestoreGraphRefused' }
            }
            if ($seen.Count -ne $Projects.Count) { throw 'RestoreGraphRefused' }
            $deadline = [Threading.CancellationTokenSource]::new([timespan]::FromMinutes(10))
            try {
                $results = [NuGet.Commands.RestoreRunner]::RunWithoutCommitAsync($requests, $restoreArgs, $deadline.Token).GetAwaiter().GetResult()
                if ($results.Count -ne $requests.Count -or @($results | Where-Object { !$_.Result.Success }).Count) {
                    throw 'BuildUnavailable'
                }
                foreach ($result in $results) {
                    $summary = [NuGet.Commands.RestoreRunner]::CommitAsync($result, $deadline.Token).GetAwaiter().GetResult()
                    if (!$summary.Success) { throw 'BuildUnavailable' }
                }
            } catch { throw 'BuildUnavailable' }
            finally { $deadline.Dispose() }
        } finally { $restoreArgs.CacheContext.Dispose() }
    } finally {
        if ($settingsFile) { $settingsFile.Dispose() }
        $graph.Dispose()
    }
}

function Invoke-CheckedRestore($Sdk, [string]$Project, [string[]]$Projects, [string]$Config, [string[]]$Sources,
    [string]$Cache, [string]$GraphFile, [string[]]$Properties, [string]$Scratch, [string]$SdkVersion) {
    $common = @('msbuild', $Project, '-noAutoResponse') + $Properties
    try { $null = Invoke-PrivateSdk $Sdk ($common + '-t:GenerateRestoreGraphFile') (Join-Path $Scratch 'graph.log') }
    catch { throw 'RestoreGraphRefused' }
    Import-SdkRestoreAssemblies $Sdk $SdkVersion $Scratch
    Invoke-PinnedRestore $GraphFile $Projects $Sources $Config $Cache $Project
}

function New-SdkStartInfo([string]$WorkingDirectory) {
    $dotnet = (Get-Command dotnet -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $info = [Diagnostics.ProcessStartInfo]::new($dotnet)
    $info.WorkingDirectory = $WorkingDirectory
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.Environment['DOTNET_CLI_TELEMETRY_OPTOUT'] = '1'
    $info.Environment['DOTNET_NOLOGO'] = '1'
    $info.Environment['DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE'] = 'true'
    $info.Environment['MSBUILDDISABLENODEREUSE'] = '1'
    $info
}

function Get-BuildProperties([string]$Config, [string]$Cache, [string]$Graph, [string]$Artifacts, [string]$Version) {
    foreach ($path in @($Config, $Cache, $Graph, $Artifacts)) {
        if ($path -match '[;,%"]') { throw 'InvalidOutputRoot' }
    }
    '-p:Configuration=Release','-p:RuntimeIdentifier=win-x64','-p:SelfContained=true','-p:UseAppHost=true',
        "-p:RuntimeFrameworkVersion=$Version",'-p:PublishSingleFile=false','-p:PublishTrimmed=false','-p:PublishAot=false',
        '-p:NuGetAudit=false','-p:DisableImplicitNuGetFallbackFolder=true','-p:DisableImplicitLibraryPacksFolder=true',
        '-p:RestoreUseStaticGraphEvaluation=false',
        "-p:RestoreConfigFile=$Config","-p:RestorePackagesPath=$Cache","-p:RestoreGraphOutputPath=$Graph",
        "-p:ArtifactsPath=$Artifacts",'-p:DebugType=None','-p:DebugSymbols=false'
}

function Invoke-WinX64Publish([ValidateSet('App','Runner')][string]$Kind, [string]$NuGetConfig,
    [string]$RuntimeFrameworkVersion, [string]$Scratch, [string]$PublishDirectory) {
    if (!$NuGetConfig) { throw 'ConfigNotApproved' }
    try {
        $configPath = Get-LocalPath $NuGetConfig
        $config = [IO.File]::Open($configPath, 'Open', 'Read', 'Read')
    } catch { throw 'ConfigNotApproved' }
    try {
        $sources = @(Get-ApprovedSources $config)
        if ($RuntimeFrameworkVersion -cnotmatch '\A10\.0\.[1-9][0-9]*\z') { throw 'BuildUnavailable' }
        $cache = New-OwnedDirectory $Scratch 'packages '
        $artifacts = New-OwnedDirectory $Scratch 'artifacts '
        $graphPath = Join-Path $Scratch 'restore-graph.json'
        $app = Join-Path $script:PortableRepo 'src/InferenceDoctor/InferenceDoctor.csproj'
        $runner = Join-Path $script:PortableRepo 'tests/InferenceDoctor.Tests/InferenceDoctor.Tests.csproj'
        $entry = if ($Kind -eq 'App') { $app } else { $runner }
        $projects = if ($Kind -eq 'App') { @($app) } else { @($runner, $app) }
        $sdk = New-SdkStartInfo $script:PortableRepo
        $version = Invoke-PrivateSdk $sdk @('--version') (Join-Path $Scratch 'sdk.log')
        if ($version -notmatch '\A\d+\.\d+\.\d+(?:[-.][A-Za-z0-9.-]+)?\z') { throw 'BuildUnavailable' }
        $properties = @(Get-BuildProperties $configPath $cache $graphPath $artifacts $RuntimeFrameworkVersion)
        Invoke-CheckedRestore $sdk $entry $projects $configPath $sources $cache $graphPath $properties $Scratch $version
        $null = Invoke-PrivateSdk $sdk (@('publish', $entry, '--no-restore', '--output', $PublishDirectory, '-noAutoResponse') + $properties) (Join-Path $Scratch 'publish.log')
        [pscustomobject]@{ SelectedSdk = $version; Cache = $cache }
    } finally { $config.Dispose() }
}

function Get-PublishInventory([string]$Folder) {
    $inventory = New-Inventory
    foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($Folder)) {
        $name = [IO.Path]::GetFileName($path)
        if (!(Test-PayloadName $name) -or ([IO.File]::GetAttributes($path) -band 0x410)) { throw 'InvalidPayload' }
        $inventory.Add($name, (Get-FileSha $path))
    }
    ,$inventory
}

function Compare-PayloadInventory($Actual, $Expected) {
    if ($Expected -isnot [Collections.IDictionary] -or $Expected.Count -ne $Actual.Count) { throw 'ArchiveMismatch' }
    foreach ($key in $Actual.Keys) { if ($Expected[$key] -cne $Actual[$key]) { throw 'ArchiveMismatch' } }
}

function New-PortableResult([string]$Gate, [string]$Status, [string]$Reason, [string]$Sha) {
    [ordered]@{ Gate = $Gate; Status = $Status; Reason = $Reason; ZipSha256 = if ($Sha) { $Sha } else { $null } }
}
function Get-ArchiveResult([string]$Root, [string]$ExpectedSha) {
    $sha = $null
    $payload = $null
    $scratch = $null
    if (!$Root -or !(Test-CanonicalSha $ExpectedSha)) {
        return New-PortableResult Archive Unverified ArtifactUnavailable
    }
    try {
        if (![IO.Directory]::Exists($Root)) { throw 'ArtifactUnavailable' }
        $rootPath = Get-LocalPath $Root
        $scratch = New-OwnedDirectory ([IO.Path]::GetTempPath())
        $payload = Open-VerifiedPayload (Join-Path $rootPath 'InferenceDoctor-win-x64.zip') $ExpectedSha $scratch -CheckedSha ([ref]$sha)
        $sidecar = Join-Path $rootPath 'InferenceDoctor-win-x64.zip.sha256'
        $inventoryFile = Join-Path $rootPath 'InferenceDoctor-win-x64.inventory.json'
        if (![IO.File]::Exists($sidecar) -or ![IO.File]::Exists($inventoryFile)) { throw 'ArtifactUnavailable' }
        $sideStream = [IO.File]::Open((Get-LocalPath $sidecar), 'Open', 'Read', 'Read')
        try {
            $sideReader = [IO.StreamReader]::new($sideStream)
            try {
                if ($sideStream.Length -gt 66 -or $sideReader.ReadToEnd().Trim() -cne $sha) { throw 'ArchiveMismatch' }
            } finally { $sideReader.Dispose() }
        } finally { $sideStream.Dispose() }
        try { $independent = Read-BoundedJson $inventoryFile } catch { throw 'ArchiveMismatch' }
        Compare-PayloadInventory $payload.Inventory $independent
        $result = New-PortableResult Archive Pass Verified $sha
    } catch {
        $reason = Get-PortableReason $_
        $status = if ($reason -in @('ArchiveMismatch','UnsafeArchive','InvalidPayload','PayloadDrift')) { 'Adverse' } else { 'Unverified' }
        $result = New-PortableResult Archive $status $reason $sha
        if ($_.Exception.Data['Cleanup'] -or $reason -ceq 'CleanupFailed') {
            $result = Set-VerificationCleanupFailure $result
        }
    }
    if (!(Invoke-VerificationCleanup @(
        { Close-VerifiedPayload $payload }
        { if ($scratch) { [IO.Directory]::Delete($scratch, $true) } }
    ))) {
        $result = Set-VerificationCleanupFailure $result
    }
    $result
}

function New-PortableArchive([string]$Root, [string]$Config, [string]$Version) {
    if (!$Config) { throw 'ConfigNotApproved' }
    if (!$IsWindows) { throw 'PayloadProtectionUnavailable' }
    $rootPath = Get-LocalPath $Root -AllowMissingLeaf
    if ([IO.Directory]::Exists($rootPath) -or [IO.File]::Exists($rootPath)) { throw 'InvalidOutputRoot' }
    # Stage beside the final path, not inside it, so committing the bundle is a
    # single same-volume rename that refuses any existing destination.
    $scratch = New-OwnedDirectory ([IO.Path]::GetDirectoryName($rootPath)) 'InferenceDoctor build '
    $payload = $null
    try {
        $published = New-OwnedDirectory $scratch 'published '
        $bundle = New-OwnedDirectory $scratch 'bundle '
        $build = Invoke-WinX64Publish App $Config $Version $scratch $published
        $pack = Join-Path $build.Cache "microsoft.netcore.app.runtime.win-x64/$Version"
        $notices = @{
            'LICENSE-InferenceDoctor.txt' = Join-Path $script:PortableRepo 'LICENSE'
            'LICENSE-dotnet.txt' = Join-Path $pack 'LICENSE.TXT'
            'THIRD-PARTY-NOTICES-dotnet.txt' = Join-Path $pack 'THIRD-PARTY-NOTICES.TXT'
        }
        foreach ($name in $notices.Keys) {
            $source = Get-LocalPath $notices[$name]
            if ([IO.FileInfo]::new($source).Length -le 0) { throw 'InvalidPayload' }
            [IO.File]::Copy($source, (Join-Path $published $name))
        }
        $inventory = Get-PublishInventory $published
        $zipName = 'InferenceDoctor-win-x64.zip'
        $manifestName = 'InferenceDoctor-win-x64.inventory.json'
        $draft = Join-Path $bundle $zipName
        [IO.Compression.ZipFile]::CreateFromDirectory($published, $draft, 'Optimal', $false)
        $payload = Open-VerifiedPayload $draft '' $scratch -Producer -RuntimeVersion $Version
        Compare-PayloadInventory $payload.Inventory $inventory
        $sideText = $payload.Sha + "`n"
        $manifestText = ConvertTo-Json -Compress -InputObject $inventory
        Write-NewFile (Join-Path $bundle "$zipName.sha256") $sideText
        Write-NewFile (Join-Path $bundle $manifestName) $manifestText
        $bundleInventory = New-Inventory
        $bundleInventory.Add($zipName, $payload.Sha)
        $bundleInventory.Add("$zipName.sha256", (Get-TextSha $sideText))
        $bundleInventory.Add($manifestName, (Get-TextSha $manifestText))
        $receipt = Move-VerifiedBundle $bundle $rootPath $bundleInventory $zipName
        [Console]::Error.WriteLine("Selected .NET SDK: $($build.SelectedSdk)")
    } finally {
        Close-VerifiedPayload $payload
        [IO.Directory]::Delete($scratch, $true)
    }
    $receipt
}

function Move-VerifiedBundle([string]$Stage, [string]$Destination, $Inventory, [string]$ZipName) {
    $before = Open-StagedPayloadLease $Stage $Inventory
    $before.Dispose() # The file protection also denies a directory rename.
    [IO.Directory]::Move($Stage, $Destination)
    # Reacquire from the committed names and bind every file to pre-rename
    # expectations. A failed check returns no receipt, even though the rename ran.
    $after = Open-StagedPayloadLease $Destination $Inventory
    try {
        Invoke-PayloadUse @($after) {
            [ordered]@{ ZipPath = Join-Path $Destination $ZipName; ZipSha256 = $Inventory[$ZipName] }
        }
    } finally { $after.Dispose() }
}

if ($Library) { return }
$ErrorActionPreference = 'Stop'
try {
    if ($SelfTest) {
        . (Join-Path $PSScriptRoot 'Publish-Portable.SelfTest.ps1')
        Invoke-PublisherSelfTest | ConvertTo-Json -Compress
    } elseif ($VerifyOnly) {
        $result = Get-ArchiveResult $OutputRoot $ExpectedSha256
        $result | ConvertTo-Json -Compress
        if ($result.Status -eq 'Adverse' -or $result.Reason -eq 'VerifierError' -or $result.Cleanup) { exit 1 }
    } else {
        New-PortableArchive $OutputRoot $NuGetConfig $RuntimeFrameworkVersion | ConvertTo-Json -Compress
    }
    exit 0
} catch {
    if ($SelfTest) { [Console]::Error.WriteLine($_.ToString()) }
    else { [Console]::Error.WriteLine((Get-PortableReason $_)) }
    exit 1
}
