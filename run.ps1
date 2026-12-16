$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$aixsecArguments = @($args)
$candidates = @(
    @{ Name = "python3"; Prefix = @() },
    @{ Name = "py"; Prefix = @("-3") },
    @{ Name = "python"; Prefix = @() }
)

$selected = $null
foreach ($candidate in $candidates) {
    $command = Get-Command $candidate.Name -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $command) {
        continue
    }
    if ($command.Source -like "*\WindowsApps\*") {
        continue
    }
    $probeArguments = @($candidate.Prefix) + @(
        "-c",
        "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 3)"
    )
    & $command.Source @probeArguments *> $null
    if ($LASTEXITCODE -eq 0) {
        $selected = @{
            Path = $command.Source
            Prefix = @($candidate.Prefix)
        }
        break
    }
}

if (-not $selected) {
    [Console]::Error.WriteLine("AIxSec requires a working Python 3.9 or newer.")
    [Console]::Error.WriteLine("Azure Cloud Shell normally includes Python.")
    [Console]::Error.WriteLine(
        "On Windows, install Python with: winget install --id Python.Python.3.13 --exact"
    )
    [Console]::Error.WriteLine("Then reopen the terminal and run: python --version")
    exit 2
}

$pythonArguments = @($selected.Prefix) +
    @((Join-Path (Join-Path $scriptDirectory "aixsec") "__main__.py")) +
    $aixsecArguments
$previousPowerShellMarker = $env:AIXSEC_WINDOWS_POWERSHELL
try {
    $unattendedPowerShell = (
        [Environment]::CommandLine -match "(?i)(^|\s)-NonInteractive(\s|$)" -or
        $env:CI -match "^(?i:true|1)$" -or
        $env:TF_BUILD -match "^(?i:true|1)$" -or
        $env:GITHUB_ACTIONS -match "^(?i:true|1)$" -or
        $env:AIXSEC_UNATTENDED -eq "1" -or
        [Console]::IsInputRedirected -or
        [Console]::IsOutputRedirected
    )
    if (
        (
            $PSVersionTable.PSEdition -eq "Desktop" -or
            $env:OS -eq "Windows_NT"
        ) -and
        -not $unattendedPowerShell
    ) {
        $env:AIXSEC_WINDOWS_POWERSHELL = "1"
    }
    else {
        Remove-Item Env:AIXSEC_WINDOWS_POWERSHELL -ErrorAction SilentlyContinue
    }
    & $selected.Path @pythonArguments
    $aixsecExitCode = $LASTEXITCODE
}
finally {
    if ($null -eq $previousPowerShellMarker) {
        Remove-Item Env:AIXSEC_WINDOWS_POWERSHELL -ErrorAction SilentlyContinue
    }
    else {
        $env:AIXSEC_WINDOWS_POWERSHELL = $previousPowerShellMarker
    }
}
exit $aixsecExitCode
