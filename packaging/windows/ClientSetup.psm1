Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-LanLinkSetupProgress([string] $Path, [int] $Percent, [string] $Stage) {
    if (-not $Path) { return }
    if ($Percent -lt -1 -or $Percent -gt 100 -or $Stage -notmatch '^[a-z]+$') { throw 'Invalid setup progress.' }
    $temporary = "$Path.pending"
    try {
        [IO.File]::WriteAllText($temporary, "$Percent|$Stage", [Text.Encoding]::ASCII)
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            try {
                if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary, $Path, [NullString]::Value) }
                else { [IO.File]::Move($temporary, $Path) }
                return
            } catch [IO.IOException] {
                if ($attempt -eq 2) { throw }
                Start-Sleep -Milliseconds 20
            }
        }
    } catch { Write-Verbose "Cannot update setup progress: $_" }
    finally { try { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } } catch { Write-Verbose "Cannot remove setup progress temporary file: $_" } }
}

function Assert-LanLinkAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this installer from an administrator PowerShell session.'
    }
}

function Get-LanLinkFullPath([string] $Path) {
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    if ($full.Length -le [IO.Path]::GetPathRoot($full).Length -or $full -match '[\r\n]') {
        throw 'An installation directory cannot be a drive root or contain newlines.'
    }
    return $full
}

function Set-LanLinkDirectoryAcl([string] $Path, [switch] $AllowUsers) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', $inherit,
            [Security.AccessControl.PropagationFlags]::None, 'Allow')
        $acl.AddAccessRule($rule)
    }
    if ($AllowUsers) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'), 'ReadAndExecute',
            $inherit, [Security.AccessControl.PropagationFlags]::None, 'Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-LanLinkToken([string] $Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 4096) { throw 'Authentication token exceeds 4096 bytes.' }
    $length = $bytes.Length
    while ($length -gt 0 -and $bytes[$length - 1] -in 10, 13) { $length-- }
    if ($length -lt 32 -or @($bytes[0..($length - 1)] | Where-Object { $_ -lt 33 -or $_ -gt 126 }).Count -gt 0) {
        throw 'Authentication token must contain at least 32 printable non-space ASCII characters.'
    }
    return [Text.Encoding]::ASCII.GetString($bytes, 0, $length)
}

function New-LanLinkClientConfig([string] $RelayHost, [int] $RelayPort, [string] $DataDirectory) {
    if ([string]::IsNullOrWhiteSpace($RelayHost) -or $RelayHost -match '[\s=#/\\]' -or
        $RelayPort -lt 1 -or $RelayPort -gt 65535) {
        throw 'A relay hostname or IP address and port between 1 and 65535 are required.'
    }
    return @(
        "relay_host=$RelayHost"
        "relay_port=$RelayPort"
        "device_identity_file=$DataDirectory\device.identity"
        "auth_token_file=$DataDirectory\auth.token"
        "log_directory=$DataDirectory\logs"
    ) -join "`n"
}

function New-LanLinkUnconfiguredClientConfig([string] $DataDirectory) {
    return @(
        '# Server connections are managed separately in the LanLink app.'
        "device_identity_file=$DataDirectory\device.identity"
        "auth_token_file=$DataDirectory\auth.token"
        "log_directory=$DataDirectory\logs"
    ) -join "`n"
}

function Invoke-LanLinkServiceCommand([string] $Executable, [string[]] $Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "LanLink service command failed with exit code $LASTEXITCODE." }
}

function Restore-LanLinkFile([string] $Path, [byte[]] $Bytes) {
    if ($null -eq $Bytes) {
        if ([IO.File]::Exists($Path)) { Remove-Item -LiteralPath $Path -Force }
        return
    }
    if ([IO.File]::Exists($Path)) {
        $current = [IO.File]::ReadAllBytes($Path)
        $equal = $current.Length -eq $Bytes.Length
        for ($index = 0; $equal -and $index -lt $Bytes.Length; $index++) {
            $equal = $current[$index] -eq $Bytes[$index]
        }
        if ($equal) { return }
    }
    [IO.File]::WriteAllBytes($Path, $Bytes)
}

function Stop-LanLinkService {
    $service = Get-Service -Name LanLink -ErrorAction SilentlyContinue
    if (-not $service) { return }
    try {
        if ($service.Status -ne 'Stopped') {
            Stop-Service -Name LanLink -ErrorAction Stop
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
    } finally { $service.Dispose() }
}

function Remove-LanLinkService {
    Stop-LanLinkService
    $service = Get-Service -Name LanLink -ErrorAction SilentlyContinue
    if (-not $service) { return }
    $service.Dispose()
    & "$env:SystemRoot\System32\sc.exe" delete LanLink | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot remove the failed LanLink service installation.' }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $remaining = Get-Service -Name LanLink -ErrorAction SilentlyContinue
        if (-not $remaining) { return }
        $remaining.Dispose()
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Timed out removing the failed LanLink service installation.' }
        Start-Sleep -Milliseconds 100
    } while ($true)
}

function Get-LanLinkRegistrationSnapshot {
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LanLink'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $key = Get-Item -LiteralPath $path
    try {
        $values = @{}
        foreach ($name in $key.GetValueNames()) {
            $values[$name] = @{
                value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                kind = $key.GetValueKind($name)
            }
        }
        return $values
    } finally { $key.Close() }
}

function Restore-LanLinkRegistration($Snapshot) {
    $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LanLink'
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    if ($null -eq $Snapshot) { return }
    $key = New-Item -Path $path -Force
    try {
        foreach ($entry in $Snapshot.GetEnumerator()) {
            $key.SetValue($entry.Key, $entry.Value.value, $entry.Value.kind)
        }
    } finally { $key.Close() }
}

function Backup-LanLinkFirewallRules {
    $backups = [Collections.Generic.List[object]]::new()
    try {
        foreach ($name in 'LanLink-Client-TCP', 'LanLink-Client-UDP', 'LanLink-Virtual-LAN') {
            $rule = Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue
            if (-not $rule) { continue }
            $backupName = "$name-rollback-$([Guid]::NewGuid().ToString('N'))"
            $backups.Add(@{ name = $name; backup = $backupName; enabled = $rule.Enabled })
            Copy-NetFirewallRule -Name $name -PolicyStore PersistentStore -NewName $backupName | Out-Null
            Disable-NetFirewallRule -Name $backupName -PolicyStore PersistentStore | Out-Null
        }
        return ,$backups
    } catch {
        foreach ($entry in $backups) {
            Get-NetFirewallRule -Name $entry.backup -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
                Remove-NetFirewallRule
        }
        throw
    }
}

function Restore-LanLinkFirewallRules($Backups) {
    Remove-LanLinkFirewallRules
    foreach ($entry in $Backups) {
        Copy-NetFirewallRule -Name $entry.backup -PolicyStore PersistentStore -NewName $entry.name | Out-Null
        Set-NetFirewallRule -Name $entry.name -PolicyStore PersistentStore -Enabled $entry.enabled | Out-Null
    }
}

function Remove-LanLinkFirewallBackups($Backups) {
    foreach ($entry in $Backups) {
        Get-NetFirewallRule -Name $entry.backup -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
            Remove-NetFirewallRule
    }
}

function Set-LanLinkFirewallRules([string] $Executable) {
    foreach ($protocol in 'TCP', 'UDP') {
        $name = "LanLink-Client-$protocol"
        Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule -Name $name -DisplayName "LanLink client $protocol" -Group 'LanLink' `
            -Direction Outbound -Action Allow -Program $Executable -Protocol $protocol -Profile Any | Out-Null
    }
    Get-NetFirewallRule -Name 'LanLink-Virtual-LAN' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -Name 'LanLink-Virtual-LAN' -DisplayName 'LanLink virtual LAN' -Group 'LanLink' `
        -Direction Inbound -Action Allow -LocalAddress '10.64.0.0/10' -RemoteAddress '10.64.0.0/10' `
        -Protocol Any -Profile Any | Out-Null
}

function Remove-LanLinkFirewallRules {
    foreach ($name in 'LanLink-Client-TCP', 'LanLink-Client-UDP', 'LanLink-Virtual-LAN') {
        Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
}

function Register-LanLinkInstallation([string] $Directory, [string] $Version) {
    $marker = (Get-Content -LiteralPath (Join-Path $Directory 'installation.json') -Raw -Encoding UTF8 | ConvertFrom-Json).installation
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LanLink'
    New-Item -Path $key -Force | Out-Null
    $command = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' +
        (Join-Path $Directory 'Uninstall-LanLink.ps1') + '" -InstallDirectory "' + $Directory + '"'
    foreach ($entry in @{
        DisplayName = 'LanLink'; DisplayVersion = $Version; Publisher = 'Koreapanda4444'
        InstallLocation = $Directory; UninstallString = $command
        DataDirectory = $marker.data_directory; SourceCommit = $marker.source_commit
        DisplayIcon = (Join-Path $Directory 'bin\lanlink-ui.exe')
    }.GetEnumerator()) {
        New-ItemProperty -Path $key -Name $entry.Key -Value $entry.Value -PropertyType String -Force | Out-Null
    }
    New-ItemProperty -Path $key -Name BuildNumber -Value ([uint32]$marker.build_number) -PropertyType DWord -Force | Out-Null
    $setup = Join-Path $Directory 'maintenance\LanLink-Setup.exe'
    if (Test-Path -LiteralPath $setup) {
        New-ItemProperty -Path $key -Name UninstallString -Value (Get-LanLinkMaintenanceCommand $Directory 'Uninstall') -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $key -Name ModifyPath -Value (Get-LanLinkMaintenanceCommand $Directory 'Modify') -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $key -Name NoModify -Value 0 -PropertyType DWord -Force | Out-Null
    } else {
        # A ZIP contains no Setup EXE; its explicit PowerShell uninstaller can
        # still offer data removal. Run the full Setup for EXE maintenance.
        New-ItemProperty -Path $key -Name UninstallString -Value ($command + ' -PromptForData') -PropertyType String -Force | Out-Null
        Remove-ItemProperty -Path $key -Name ModifyPath -ErrorAction SilentlyContinue
        New-ItemProperty -Path $key -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
    }
    foreach ($entry in @{Cli = [int][bool]$marker.cli; StartMenu = [int][bool]$marker.start_menu; Desktop = [int][bool]$marker.desktop}.GetEnumerator()) {
        New-ItemProperty -Path $key -Name $entry.Key -Value $entry.Value -PropertyType DWord -Force | Out-Null
    }
    New-ItemProperty -Path $key -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null
}

function Unregister-LanLinkInstallation([string] $Directory) {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LanLink'
    if (Test-Path $key) {
        if ((Get-ItemProperty $key).InstallLocation -ne $Directory) {
            throw 'The registered uninstall path does not match this installation.'
        }
        Remove-Item -Path $key -Recurse -Force
    }
}

Export-ModuleMember -Function *-LanLink*

function Get-LanLinkUrlSnapshot {
    $path = 'HKLM:\SOFTWARE\Classes\lanlink'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $result = @{}
    foreach ($key in @((Get-Item -LiteralPath $path)) + @(Get-ChildItem -LiteralPath $path -Recurse)) {
        try {
            $relative = $key.Name.Substring('HKEY_LOCAL_MACHINE\SOFTWARE\Classes\lanlink'.Length)
            $values = @{}
            foreach ($name in $key.GetValueNames()) { $values[$name] = @{ value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); kind = $key.GetValueKind($name) } }
            $result[$relative] = $values
        } finally { $key.Close() }
    }
    return $result
}
function Restore-LanLinkUrl($Snapshot) {
    $path = 'HKLM:\SOFTWARE\Classes\lanlink'
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    if ($null -eq $Snapshot) { return }
    foreach ($relative in @($Snapshot.Keys | Sort-Object Length)) {
        $key = New-Item -Path ($path + $relative) -Force
        try { foreach ($entry in $Snapshot[$relative].GetEnumerator()) { $key.SetValue($entry.Key, $entry.Value.value, $entry.Value.kind) } } finally { $key.Close() }
    }
}
function Register-LanLinkUrl([string] $InstallDirectory) {
    $path = 'HKLM:\SOFTWARE\Classes\lanlink'
    if (Test-Path -LiteralPath $path) {
        $owner = (Get-ItemProperty -LiteralPath $path).PSObject.Properties['LanLinkOwnerPath']
        if (-not $owner -or $owner.Value -ne $InstallDirectory) { throw 'The lanlink URL scheme belongs to another installation.' }
    }
    $key = New-Item -Path $path -Force
    try { $key.SetValue('', 'URL:LanLink invitation'); $key.SetValue('URL Protocol', ''); $key.SetValue('LanLinkOwnerPath', $InstallDirectory) } finally { $key.Close() }
    $key = New-Item -Path "$path\shell\open\command" -Force
    try { $key.SetValue('', '"' + (Join-Path $InstallDirectory 'bin\lanlink-ui.exe') + '" --invite "%1"') } finally { $key.Close() }
}
function Unregister-LanLinkUrl([string] $InstallDirectory) {
    $path = 'HKLM:\SOFTWARE\Classes\lanlink'
    if (Test-Path -LiteralPath $path) {
        $owner = (Get-ItemProperty -LiteralPath $path).PSObject.Properties['LanLinkOwnerPath']
        if ($owner -and $owner.Value -eq $InstallDirectory) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
}

function Get-LanLinkBuildIdentity($Value) {
    $versionText = if ($Value.PSObject.Properties['version']) { [string]$Value.version } else { [string]$Value.DisplayVersion }
    $version = [version]$versionText
    $build = 0L
    if ($Value.PSObject.Properties['build_number']) { $build = [long]$Value.build_number }
    elseif ($Value.PSObject.Properties['BuildNumber']) { $build = [long]$Value.BuildNumber }
    if ($build -lt 0 -or $build -gt [uint32]::MaxValue) { throw 'Invalid LanLink build number.' }
    $source = ''
    if ($Value.PSObject.Properties['source_commit']) { $source = [string]$Value.source_commit }
    elseif ($Value.PSObject.Properties['SourceCommit']) { $source = [string]$Value.SourceCommit }
    [pscustomobject]@{ version = $version.ToString(); build_number = $build; source_commit = $source }
}

function Compare-LanLinkBuild($Left, $Right) {
    $leftVersion = [version]$Left.version
    $rightVersion = [version]$Right.version
    $leftVersion = [version]::new($leftVersion.Major, $leftVersion.Minor, [Math]::Max(0, $leftVersion.Build), [Math]::Max(0, $leftVersion.Revision))
    $rightVersion = [version]::new($rightVersion.Major, $rightVersion.Minor, [Math]::Max(0, $rightVersion.Build), [Math]::Max(0, $rightVersion.Revision))
    $result = $leftVersion.CompareTo($rightVersion)
    if ($result -ne 0) { return [Math]::Sign($result) }
    return [Math]::Sign([long]$Left.build_number - [long]$Right.build_number)
}

function Get-LanLinkInstallation([string] $Directory, [switch] $Recover) {
    $Directory = Get-LanLinkFullPath $Directory
    $registration = $null
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LanLink'
    if (Test-Path -LiteralPath $key) {
        $registration = Get-ItemProperty -LiteralPath $key
        if ($registration.InstallLocation -ne $Directory -or $registration.Publisher -ne 'Koreapanda4444' -or $registration.DisplayName -ne 'LanLink') {
            throw 'The registered LanLink installation belongs to another directory. Use its original Setup.'
        }
        foreach ($name in 'DataDirectory', 'DisplayVersion', 'Cli', 'StartMenu', 'Desktop') {
            if (-not $registration.PSObject.Properties[$name]) { throw "LanLink registration is missing $name. Keep the installed program and data folders; restore the registration from a system backup or use the matching Setup after correcting its registered paths. No data was reset." }
        }
        $null = Get-LanLinkFullPath $registration.DataDirectory
    }
    $marker = $null
    try {
        $document = Get-Content -LiteralPath (Join-Path $Directory 'installation.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $marker = if ($document.PSObject.Properties['format']) {
            if ($document.format -ne 2) { throw 'Unsupported installation metadata.' }
            $document.installation
        } else { $document }
        if ($marker.install_directory -ne $Directory) { throw 'Installation path mismatch.' }
        $null = Get-LanLinkFullPath $marker.data_directory
        $null = Get-LanLinkBuildIdentity $marker
    } catch {
        $marker = $null
        if (-not $Recover) { throw 'LanLink installation information is missing or damaged. Download the current original Setup and choose Repair. User data must be kept.' }
    }
    if ($marker -and $registration -and $registration.DataDirectory -ne $marker.data_directory) {
        throw 'The marker and registration disagree about the data directory. Keep both directories and repair the registered paths before continuing.'
    }
    $programExists = Test-Path -LiteralPath $Directory
    if (-not $marker -and -not $registration) {
        if ($programExists) { throw 'This folder has no verifiable LanLink installation. Select the registered installation folder; do not overwrite another program.' }
        return $null
    }
    $binaryInfo = $null
    try { $binaryInfo = Get-LanLinkBuildIdentity (Get-Content -LiteralPath (Join-Path $Directory 'build-info.json') -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { }
    if ($marker -and -not $registration -and (-not $binaryInfo -or $binaryInfo.source_commit -notmatch '^[0-9a-f]{40}$' -or
        $binaryInfo.source_commit -ne $marker.source_commit -or -not (Test-Path -LiteralPath (Join-Path $Directory 'bin\lanlink-service.exe') -PathType Leaf))) {
        throw 'The marker cannot be verified against program provenance. Keep the data folder and recover the registered LanLink installation before running the matching original Setup. This folder was not changed.'
    }
    if (-not $marker) {
        $service = Get-CimInstance Win32_Service -Filter "Name='LanLink'" -ErrorAction SilentlyContinue
        $expected = '"' + (Join-Path $Directory 'bin\lanlink-service.exe') + '" '
        $serviceMatches = $service -and $service.PathName.StartsWith($expected, [StringComparison]::OrdinalIgnoreCase) -and
            $service.PathName.Contains('"' + (Join-Path $registration.DataDirectory 'client.conf') + '"')
        $buildMatches = $binaryInfo -and $registration.PSObject.Properties['SourceCommit'] -and
            $binaryInfo.source_commit -eq $registration.SourceCommit
        if (-not $serviceMatches -and -not $buildMatches) {
            throw 'Cannot verify the damaged installation against its service or registered source. Keep the data directory and use the matching or newer original Setup for the registered program folder.'
        }
        $identity = Get-LanLinkBuildIdentity $registration
        $marker = [pscustomobject]@{ install_directory = $Directory; data_directory = $registration.DataDirectory
            version = $identity.version; build_number = $identity.build_number; source_commit = $identity.source_commit
            cli = [bool]$registration.Cli; start_menu = [bool]$registration.StartMenu; desktop = [bool]$registration.Desktop }
    }
    $identity = Get-LanLinkBuildIdentity $marker
    # Interrupted updates can leave a newer payload or registration behind. Never
    # decide that an older Setup is safe by looking at only the oldest record.
    foreach ($candidate in @($binaryInfo, $(if ($registration) { Get-LanLinkBuildIdentity $registration }))) {
        if ($null -ne $candidate -and (Compare-LanLinkBuild $candidate $identity) -gt 0) { $identity = $candidate }
    }
    [pscustomobject]@{ settings = $marker; identity = $identity }
}

function Get-LanLinkMaintenanceCommand([string] $Directory, [string] $Mode) {
    $script = (Join-Path $Directory 'Maintenance-LanLink.ps1').Replace("'", "''")
    $message = 'LanLink maintenance files are missing. Use the matching or newer original Setup and choose Repair for the existing folder. Keep user data. Official downloads: https://github.com/Koreapanda4444/LanLink/releases/latest . For an Actions installation, recover the same source/build artifact from https://github.com/Koreapanda4444/LanLink/actions/workflows/build.yml . / 유지보수 파일이 없습니다. 설치에 사용한 빌드와 같거나 더 새로운 원본 Setup으로 기존 폴더를 복구하세요. 사용자 데이터는 보존하세요. Actions 설치본은 해당 실행의 동일 빌드 파일을 다시 받으세요.'
    $code = "if (Test-Path -LiteralPath '$script') { & '$script' -Mode $Mode } else { Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.MessageBox]::Show('$message', 'LanLink') | Out-Null; exit 1 }"
    'powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
}
Export-ModuleMember -Function *-LanLink*
