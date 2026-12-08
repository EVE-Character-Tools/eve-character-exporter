param([string]$Destination = (Join-Path $PSScriptRoot 'dist'))
$ErrorActionPreference = 'Stop'
$destinationPath = [IO.Path]::GetFullPath($Destination)
$buildPath = Join-Path $PSScriptRoot 'src/bin/packaging'
$project = Join-Path $PSScriptRoot 'src/EveCharacterExporter.csproj'
& dotnet publish $project -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -p:EnableSingleFileAnalyzer=false -p:DebugType=None -p:DebugSymbols=false -m:1 -o $buildPath
if ($LASTEXITCODE -ne 0) { throw 'Exporter publish failed.' }

$binary = Join-Path $buildPath 'EveCharacterExporter.exe'
$version = (& $binary --version)
if ($LASTEXITCODE -ne 0 -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Unexpected exporter version.' }
$releaseFolder = Join-Path $destinationPath "v$version"
New-Item -ItemType Directory -Force -Path $releaseFolder | Out-Null
$asset = Join-Path $releaseFolder 'EveConsole.Export.exe'
Copy-Item -LiteralPath $binary -Destination $asset -Force
$manifest = [ordered]@{
    Url = "https://github.com/EVE-Character-Tools/eve-character-exporter/releases/download/v$version/EveConsole.Export.exe"
    Sha256 = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash
}
[IO.File]::WriteAllText((Join-Path $releaseFolder 'retail-release.json'), ($manifest | ConvertTo-Json))
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'LICENSE') -Destination $releaseFolder -Force
Write-Output "Prepared v$version in $releaseFolder"
