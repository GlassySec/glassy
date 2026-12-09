# Sample managed install of glassbox for Windows, as an Intune platform script
# or the install command of a Win32 app (both run as SYSTEM). Deploy
# glassbox.exe first, for example in the same Win32 app package. Edit the
# values below. See docs/managed-install.md.
$ErrorActionPreference = 'Stop'

$SourceBinary = "$PSScriptRoot\glassbox.exe"
$Server = 'https://glassbox.example.com'
$Org = 'acme'
$PolicyKey = '<64 hex digits>'
$PolicyFile = ''

$argsList = @('install', '--managed', '--server', $Server, '--org', $Org, '--policy-key', $PolicyKey, '--no-pause', '--lock')
if ($PolicyFile) { $argsList += @('--policy-file', $PolicyFile) }
& $SourceBinary @argsList
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Only Administrators and SYSTEM may change these (doctor --managed doesn't
# check Windows ACLs yet; this sets them).
$paths = @("$env:ProgramFiles\glassbox", "$env:ProgramData\glassbox")
foreach ($p in $paths) {
  icacls $p /inheritance:r /grant:r 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F' 'Users:(OI)(CI)RX' | Out-Null
}
& "$env:ProgramFiles\glassbox\glassbox.exe" doctor --managed
