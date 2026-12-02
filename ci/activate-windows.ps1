# Run once from this checkout, using the Windows account that prepared the key.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = 'abuobaidah313/tor_android'
$keyFile = Join-Path $env:LOCALAPPDATA 'TorAndroidPublisher/engine-signing-key.dpapi'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $login = gh api user --jq .login
    if ($LASTEXITCODE -or $login -ne 'abuobaidah313') {
        throw 'Sign into GitHub CLI locally as abuobaidah313 with repository and workflow access.'
    }
    $protected = Get-Content -LiteralPath $keyFile -Raw
    $secret = ConvertTo-SecureString $protected.Trim()
    $credential = [PSCredential]::new('engine', $secret)
    $credential.GetNetworkCredential().Password | gh secret set ENGINE_SIGNING_KEY --repo $repo
    if ($LASTEXITCODE) { throw 'The engine signing secret could not be configured.' }
    git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push "https://github.com/$repo.git" HEAD:main
    if ($LASTEXITCODE) { throw 'GitHub rejected the workflow push.' }
} finally {
    Pop-Location
}
