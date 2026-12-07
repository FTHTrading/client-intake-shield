param(
  [Parameter(Mandatory = $true)]
  [string]$RepoPath
)

$ErrorActionPreference = 'Stop'
$resolved = (Resolve-Path $RepoPath).Path

Write-Host "[1/2] Running zero-execution static pre-flight scan on $resolved..."
node "$PSScriptRoot\..\src\scan-repo.mjs" $resolved
if ($LASTEXITCODE -ne 0) {
  Write-Error "Pre-flight scan flagged findings (exit $LASTEXITCODE). Aborting sandbox mount."
  exit $LASTEXITCODE
}

Write-Host "[2/2] Building and launching offline read-only container..."
docker build -t client-intake-sandbox $PSScriptRoot | Out-Null
docker run --rm -it `
  --network none `
  --read-only `
  --cap-drop ALL `
  --security-opt no-new-privileges `
  --memory 512m `
  --cpus 1 `
  -v "${resolved}:/workspace:ro" `
  client-intake-sandbox
