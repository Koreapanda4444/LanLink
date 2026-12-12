[CmdletBinding()]
param(
    [ValidateSet('Install', 'Modify', 'Repair', 'Update')] [string] $Mode = 'Install',
    [string] $SetupExecutable,
    [string] $ProgressFile,
    [switch] $NoCli,
    [switch] $NoStartMenu,
    [switch] $DesktopShortcut,
    [string] $InstallDirectory = "$env:ProgramFiles\LanLink",
    [string] $DataDirectory = "$env:ProgramData\LanLink",
    [switch] $NoStart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ClientSetup.psm1') -Force
Assert-LanLinkAdministrator
Write-LanLinkSetupProgress $ProgressFile 0 'prepare'
$InstallDirectory = Get-LanLinkFullPath $InstallDirectory
$DataDirectory = Get-LanLinkFullPath $DataDirectory
if ($InstallDirectory -eq $DataDirectory -or
    $InstallDirectory.StartsWith("$DataDirectory\", [StringComparison]::OrdinalIgnoreCase) -or
    $DataDirectory.StartsWith("$InstallDirectory\", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Program files and persistent data must use separate directories.'
}
foreach ($path in $InstallDirectory, $DataDirectory) {
    if ((Test-Path -LiteralPath $path) -and
        ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Installation directories cannot be links or junctions.'
    }
}
$hadProgram = Test-Path -LiteralPath $InstallDirectory
$hadData = Test-Path -LiteralPath $DataDirectory
$package = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'build-info.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$packageIdentity = Get-LanLinkBuildIdentity $package
if ($packageIdentity.build_number -lt 1 -or $packageIdentity.source_commit -notmatch '^[0-9a-f]{40}$') { throw 'This package has no ordered build identity. Use a complete official Setup or a full-history source build.' }
$existingInstallation = Get-LanLinkInstallation $InstallDirectory -Recover
if ($existingInstallation) {
    $previous = $existingInstallation.settings
    if ($previous.data_directory -ne $DataDirectory) {
        throw 'An upgrade must preserve the existing program and data directories.'
    }
    $comparison = Compare-LanLinkBuild $packageIdentity $existingInstallation.identity
    if ($comparison -lt 0) { throw 'This Setup is older than the installed LanLink. Download the installed or a newer build for Modify or Repair. No files were changed.' }
    if ($comparison -eq 0 -and $existingInstallation.identity.source_commit -and $packageIdentity.source_commit -ne $existingInstallation.identity.source_commit) {
        throw 'These packages have the same version/build number but different sources. Use the matching Setup; no source SHA ordering is assumed.'
    }
    if ($comparison -gt 0) { $Mode = 'Update' }
    elseif ($Mode -eq 'Install' -or $Mode -eq 'Update') { $Mode = 'Repair' }
}
if ($Mode -ne 'Install' -and -not $existingInstallation) { throw 'Maintenance requires a verifiable existing LanLink installation.' }
if ($Mode -eq 'Repair' -or $Mode -eq 'Update') {
    $NoCli = $previous.PSObject.Properties['cli'] -and -not $previous.cli
    $NoStartMenu = $previous.PSObject.Properties['start_menu'] -and -not $previous.start_menu
    $DesktopShortcut = $previous.PSObject.Properties['desktop'] -and $previous.desktop
}
foreach ($file in 'bin\lanlink-service.exe', 'bin\lanlink-ui.exe', 'bin\lanlink-ui-cli.exe',
                  'bin\wintun.dll', 'package-version.txt', 'Uninstall-LanLink.ps1',
                  'build-info.json', 'INSTALL.md', 'SERVER-SETUP.md', 'RELEASE-NOTES.md', 'Maintenance-LanLink.ps1') {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $file) -PathType Leaf)) {
        throw "The client package is incomplete: $file"
    }
}
if ($PSScriptRoot -eq $InstallDirectory) { throw 'Extract the new package outside the installed directory.' }
$configPath = Join-Path $DataDirectory 'client.conf'
$tokenPath = Join-Path $DataDirectory 'auth.token'
# Installation owns only local paths. It never accepts or rewrites server credentials.
$configuration = New-LanLinkUnconfiguredClientConfig $DataDirectory
$encoding = [Text.UTF8Encoding]::new($false)
$staging = "$InstallDirectory.staging-$([Guid]::NewGuid().ToString('N'))"
$backup = "$InstallDirectory.previous-$([Guid]::NewGuid().ToString('N'))"
$service = Get-Service -Name LanLink -ErrorAction SilentlyContinue
$hadService = $null -ne $service
$wasRunning = $hadService -and $service.Status -eq 'Running'
$serviceStartMode = $null
if ($service) {
    $service.Dispose()
    if (-not $existingInstallation) { throw 'The existing LanLink service must be upgraded from its current installation directory.' }
    $serviceDetails = Get-CimInstance Win32_Service -Filter "Name='LanLink'"
    $expectedExecutable = Join-Path $InstallDirectory 'bin\lanlink-service.exe'
    if (-not $serviceDetails.PathName.StartsWith('"' + $expectedExecutable + '" ', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The existing LanLink service belongs to another installation directory.'
    }
    $serviceStartMode = $serviceDetails.StartMode
}
$oldConfig = if (Test-Path -LiteralPath $configPath) { ,[IO.File]::ReadAllBytes($configPath) } else { $null }
$oldDataAcl = if ($hadData) { Get-Acl -LiteralPath $DataDirectory } else { $null }
$oldRegistration = Get-LanLinkRegistrationSnapshot
$oldUrl = Get-LanLinkUrlSnapshot
$urlChanged = $false
$shortcutPath = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'LanLink.lnk'
$desktopPath = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'LanLink.lnk'
$oldShortcut = if (Test-Path -LiteralPath $shortcutPath) { ,[IO.File]::ReadAllBytes($shortcutPath) } else { $null }
$oldDesktop = if (Test-Path -LiteralPath $desktopPath) { ,[IO.File]::ReadAllBytes($desktopPath) } else { $null }
$firewallBackups = @()
$programBackedUp = $false
$programInstallStarted = $false
$serviceStopped = $false
$serviceChanged = $false
$dataChanged = $false
$firewallChanged = $false
$shortcutChanged = $false
$registrationChanged = $false
$committed = $false
$rollbackComplete = $false
try {
    New-Item -ItemType Directory -Path $staging -Force | Out-Null
    $payload = [Collections.Generic.List[object]]::new()
    foreach ($folder in 'bin', 'licenses') {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $folder) -Recurse -File) {
            $payload.Add([pscustomobject]@{ source = $file.FullName; relative = $file.FullName.Substring($PSScriptRoot.Length + 1); size = $file.Length })
        }
    }
    foreach ($name in 'Install-LanLink.ps1', 'Uninstall-LanLink.ps1', 'ClientSetup.psm1', 'package-version.txt',
                     'build-info.json', 'INSTALL.md', 'SERVER-SETUP.md', 'RELEASE-NOTES.md', 'Maintenance-LanLink.ps1') {
        $source = Join-Path $PSScriptRoot $name
        $payload.Add([pscustomobject]@{ source = $source; relative = $name; size = (Get-Item -LiteralPath $source).Length })
    }
    if ($SetupExecutable) {
        $payload.Add([pscustomobject]@{ source = $SetupExecutable; relative = 'maintenance\LanLink-Setup.exe'; size = (Get-Item -LiteralPath $SetupExecutable).Length })
    }
    $totalBytes = ($payload | Measure-Object -Property size -Sum).Sum
    $copiedBytes = 0L
    foreach ($item in $payload) {
        $destination = Join-Path $staging $item.relative
        New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
        Copy-Item -LiteralPath $item.source -Destination $destination
        $copiedBytes += $item.size
        Write-LanLinkSetupProgress $ProgressFile (5 + [int](40.0 * $copiedBytes / [Math]::Max(1, $totalBytes))) 'copy'
    }
    $version = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'package-version.txt') -Raw).Trim()
    if ($NoCli) { Remove-Item -LiteralPath (Join-Path $staging 'bin\lanlink-ui-cli.exe') -Force }
    if ($version -ne $packageIdentity.version) { throw 'Package version and build metadata disagree.' }
    $marker = @{ format = 2; installation = @{ install_directory = $InstallDirectory; data_directory = $DataDirectory; version = $version
        build_number = $packageIdentity.build_number; source_commit = $packageIdentity.source_commit
        cli = -not $NoCli; start_menu = -not $NoStartMenu; desktop = [bool]$DesktopShortcut } } | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText((Join-Path $staging 'installation.json'), $marker, $encoding)
    Set-LanLinkDirectoryAcl $staging -AllowUsers
    Write-LanLinkSetupProgress $ProgressFile 50 'apply'
    $firewallBackups = Backup-LanLinkFirewallRules
    $dataChanged = $true
    New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
    Set-LanLinkDirectoryAcl $DataDirectory
    if ($hadService) {
        $serviceStopped = $true
        Stop-LanLinkService
    }
    Write-LanLinkSetupProgress $ProgressFile 60 'apply'
    # Same-volume renames must be atomic. Move-Item can fall back to moving
    # individual children and leave half a program tree after a sharing error.
    if ($hadProgram) {
        [IO.Directory]::Move($InstallDirectory, $backup)
        $programBackedUp = $true
    }
    $programInstallStarted = $true
    [IO.Directory]::Move($staging, $InstallDirectory)
    if (-not (Test-Path -LiteralPath $configPath)) { [IO.File]::WriteAllText($configPath, "$configuration`n", $encoding) }
    Write-LanLinkSetupProgress $ProgressFile 68 'apply'
    $executable = Join-Path $InstallDirectory 'bin\lanlink-service.exe'
    $serviceChanged = $true
    Push-Location $DataDirectory
    try { Invoke-LanLinkServiceCommand $executable @('--install', $configPath) } finally { Pop-Location }
    Write-LanLinkSetupProgress $ProgressFile 76 'apply'
    $firewallChanged = $true
    Set-LanLinkFirewallRules $executable
    Write-LanLinkSetupProgress $ProgressFile 83 'shortcuts'
    $shortcutChanged = $true
    if (-not $NoStartMenu) { Invoke-LanLinkServiceCommand $executable @('--create-shortcut', $shortcutPath) }
    elseif (Test-Path -LiteralPath $shortcutPath) { Remove-Item -LiteralPath $shortcutPath -Force }
    if ($DesktopShortcut) { Invoke-LanLinkServiceCommand $executable @('--create-shortcut', $desktopPath) }
    elseif (Test-Path -LiteralPath $desktopPath) { Remove-Item -LiteralPath $desktopPath -Force }
    Write-LanLinkSetupProgress $ProgressFile 90 'apply'
    $preserveServiceMode = $hadService -and $Mode -ne 'Install'
    if (-not $NoStart -and (-not $preserveServiceMode -or $wasRunning)) {
        Invoke-LanLinkServiceCommand $executable @('--start')
    }
    if ($preserveServiceMode) {
        $startupType = switch ($serviceStartMode) { 'Auto' { 'Automatic' }; 'Manual' { 'Manual' }; 'Disabled' { 'Disabled' } }
        Set-Service -Name LanLink -StartupType $startupType
    }
    Write-LanLinkSetupProgress $ProgressFile 95 'apply'
    $registrationChanged = $true
    Register-LanLinkInstallation $InstallDirectory $version
    if ($null -ne $oldUrl -and (-not $oldUrl[''].ContainsKey('LanLinkOwnerPath') -or $oldUrl['']['LanLinkOwnerPath'].value -ne $InstallDirectory)) { throw 'The lanlink URL scheme belongs to another installation.' }
    $urlChanged = $true
    Register-LanLinkUrl $InstallDirectory
    $committed = $true
    Write-Output "LanLink $version installed in $InstallDirectory. Data: $DataDirectory"
} catch {
    Write-LanLinkSetupProgress $ProgressFile -1 'rollback'
    $failure = $_
    $rollbackErrors = [Collections.Generic.List[Exception]]::new()
    $actions = @(
        {
            if ($serviceChanged -or $serviceStopped) { Stop-LanLinkService }
            if ($serviceChanged -and -not $hadService) { Remove-LanLinkService }
        },
        {
            if ($programInstallStarted -and (Test-Path -LiteralPath $InstallDirectory)) {
                Remove-Item -LiteralPath $InstallDirectory -Recurse -Force
            }
            if ($programBackedUp) { [IO.Directory]::Move($backup, $InstallDirectory) }
        },
        { if ($dataChanged) { Restore-LanLinkFile $configPath $oldConfig } },
        {
            if ($dataChanged) {
                if ($hadData) { Set-Acl -LiteralPath $DataDirectory -AclObject $oldDataAcl }
                elseif (Test-Path -LiteralPath $DataDirectory) { Remove-Item -LiteralPath $DataDirectory -Recurse -Force }
            }
        },
        { if ($firewallChanged) { Restore-LanLinkFirewallRules $firewallBackups } },
        {
            if ($shortcutChanged) {
                Restore-LanLinkFile $shortcutPath $oldShortcut
                Restore-LanLinkFile $desktopPath $oldDesktop
            }
        },
        { if ($registrationChanged) { Restore-LanLinkRegistration $oldRegistration } },
        { if ($urlChanged) { Restore-LanLinkUrl $oldUrl } },
        {
            if ($hadService -and ($serviceChanged -or $serviceStopped)) {
                $executable = Join-Path $InstallDirectory 'bin\lanlink-service.exe'
                $startupType = switch ($serviceStartMode) { 'Auto' { 'Automatic' }; 'Manual' { 'Manual' }; 'Disabled' { 'Disabled' } }
                try {
                    if ($rollbackErrors.Count -ne 0) {
                        throw 'Service restart was skipped because rollback did not fully restore the previous state.'
                    }
                    if ($serviceChanged) {
                        Push-Location $DataDirectory
                        try { Invoke-LanLinkServiceCommand $executable @('--install', $configPath) } finally { Pop-Location }
                    }
                    if ($wasRunning) { Invoke-LanLinkServiceCommand $executable @('--start') }
                } finally { Set-Service -Name LanLink -StartupType $startupType }
            }
        }
    )
    foreach ($action in $actions) {
        try { & $action } catch { $rollbackErrors.Add($_.Exception) }
    }
    $rollbackComplete = $rollbackErrors.Count -eq 0
    if (-not $rollbackComplete) {
        $rollbackErrors.Insert(0, $failure.Exception)
        throw [AggregateException]::new("LanLink installation failed and rollback was incomplete. Retained backup: $backup", $rollbackErrors)
    }
    throw $failure
} finally {
    if ($committed) { Write-LanLinkSetupProgress $ProgressFile 98 'cleanup' }
    if ($committed -or $rollbackComplete) {
        try { Remove-LanLinkFirewallBackups $firewallBackups } catch { Write-Warning "Cannot remove temporary firewall backups: $_" }
    }
    if ($committed -and (Test-Path -LiteralPath $backup)) {
        try { Remove-Item -LiteralPath $backup -Recurse -Force } catch { Write-Warning "Previous program files remain in ${backup}: $_" }
    }
    if (Test-Path -LiteralPath $staging) {
        try { Remove-Item -LiteralPath $staging -Recurse -Force } catch { Write-Warning "Staging files remain in ${staging}: $_" }
    }
}

if ($committed) { Write-LanLinkSetupProgress $ProgressFile 99 'cleanup' }
