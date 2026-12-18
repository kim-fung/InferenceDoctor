param(
    [Parameter(Mandatory)][ValidateSet('Tracer','Fixtures')][string]$Check,
    [string]$Groups = 'all'
)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE = 'true'
$env:DOTNET_NOLOGO = '1'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $dotnet = (Get-Command dotnet -CommandType Application | Select-Object -First 1).Source
    & $dotnet --version
    if ($LASTEXITCODE) { throw 'SDK discovery failed.' }
    $packs = Join-Path (Split-Path -Parent $dotnet) 'packs'
    if (!(Test-Path -LiteralPath $packs -PathType Container)) { throw 'The installed SDK packs are unavailable.' }
    $directory = if ($Check -eq 'Tracer') { 'src\InferenceDoctor' } else { 'tests\InferenceDoctor.Tests' }
    $name = Split-Path -Leaf $directory
    $project = Join-Path $directory "$name.csproj"
    & $dotnet restore $project --source $packs -p:Configuration=Release -p:UseAppHost=false -p:NuGetAudit=false
    if ($LASTEXITCODE) { throw 'Developer restore failed.' }
    & $dotnet build $project -c Release --no-restore -p:UseAppHost=false
    if ($LASTEXITCODE) { throw 'Developer build failed.' }
    $dll = Join-Path $root "$directory\bin\Release\net10.0\$name.dll"
    if ($Check -eq 'Fixtures') {
        & $dotnet $dll $Groups
        if ($LASTEXITCODE) { throw 'Fixture checks failed.' }
        return
    }

    $start = [System.Diagnostics.ProcessStartInfo]::new($dotnet)
    $start.ArgumentList.Add($dll)
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.UseShellExecute = $false
    $start.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false, $true)
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $stdout = [System.IO.MemoryStream]::new()
        $read = $process.StandardOutput.BaseStream.CopyToAsync($stdout)
        $err = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $null = $read.GetAwaiter().GetResult()
        $report = $start.StandardOutputEncoding.GetString($stdout.ToArray())
        $pattern = '\A# InferenceDoctor report\n\n## Verdict\nInconclusive\n\n## Requested behavior\nUnknown\n\n## Observed behavior\nUnknown\n\n## Inventory\nSource: Windows DXGI\n(?:Inventory complete|Inventory unavailable|Inventory incomplete|No adapters enumerated|Software adapters only)\n(?:- Adapter [1-9][0-9]*: (?:software|hardware-class \(DXGI-reported\)); dedicated video capacity: (?:[0-9]+ bytes|unknown); shared system capacity: (?:[0-9]+ bytes|unknown)\n)*\n## Limitations\nNo llama\.cpp log was supplied\.\nAdapter inventory does not establish how inference ran\.\n\n## Next step\nSupply one explicitly named capture \(see Supported capture profile in README\.md\)\.\n\z'
        if ($process.ExitCode -ne 0 -or $err.GetAwaiter().GetResult().Length -ne 0 -or $report -cnotmatch $pattern) {
            throw 'The no-log process did not satisfy the Markdown and stream contract.'
        }
        'Tracer passed.'
    } finally { $process.Dispose() }
} finally { Pop-Location }
