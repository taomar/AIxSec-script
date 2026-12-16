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
& $selected.Path @pythonArguments
exit $LASTEXITCODE
