[CmdletBinding()]
param(
    [string] $ProgressFile,
    [string] $InstallDirectory = "$env:ProgramFiles\LanLink",
    [switch] $RemoveData,
    [switch] $PromptForData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ClientSetup.psm1') -Force
Assert-LanLinkAdministrator
Write-LanLinkSetupProgress $ProgressFile 0 'prepare'
$InstallDirectory = Get-LanLinkFullPath $InstallDirectory
$record = Get-LanLinkInstallation $InstallDirectory -Recover
if (-not $record) { throw 'No verifiable LanLink installation was found.' }
$marker = $record.settings
$dataDirectory = Get-LanLinkFullPath $marker.data_directory
if ($PromptForData -and -not $RemoveData) {
    Add-Type -AssemblyName System.Windows.Forms
    $choice = [Windows.Forms.MessageBox]::Show('Delete saved LanLink server profiles, device credentials and settings? Choose No to keep them.',
        'Uninstall LanLink', 'YesNoCancel', 'Question', 'Button2')
    if ($choice -eq 'Cancel') { return }
    $RemoveData = $choice -eq 'Yes'
}
Write-LanLinkSetupProgress $ProgressFile 20 'remove'
if (Get-Service -Name LanLink -ErrorAction SilentlyContinue) {
    Invoke-LanLinkServiceCommand (Join-Path $InstallDirectory 'bin\lanlink-service.exe') @('--uninstall')
    $deadline = (Get-Date).AddSeconds(30)
    while (Get-Service -Name LanLink -ErrorAction SilentlyContinue) {
        if ((Get-Date) -ge $deadline) { throw 'Timed out waiting for the service to be deleted.' }
        Start-Sleep -Milliseconds 200
    }
}
Write-LanLinkSetupProgress $ProgressFile 45 'remove'
Remove-LanLinkFirewallRules
Write-LanLinkSetupProgress $ProgressFile 60 'remove'
Unregister-LanLinkInstallation $InstallDirectory
Unregister-LanLinkUrl $InstallDirectory
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$startup = (Get-ItemProperty -LiteralPath $runKey -Name LanLink -ErrorAction SilentlyContinue)
if ($startup -and $startup.LanLink -eq ('"' + (Join-Path $InstallDirectory 'bin\lanlink-ui.exe') + '" --start-hidden')) {
    Remove-ItemProperty -LiteralPath $runKey -Name LanLink
}
Write-LanLinkSetupProgress $ProgressFile 70 'remove'
foreach ($folder in 'CommonPrograms', 'CommonDesktopDirectory') {
    $shortcut = Join-Path ([Environment]::GetFolderPath($folder)) 'LanLink.lnk'
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut -Force }
}
Write-LanLinkSetupProgress $ProgressFile 80 'remove'
Remove-Item -LiteralPath $InstallDirectory -Recurse -Force
Write-LanLinkSetupProgress $ProgressFile 90 'remove'
if ($RemoveData) {
    if (Test-Path -LiteralPath $dataDirectory) { Remove-Item -LiteralPath $dataDirectory -Recurse -Force }
    $preferences = 'HKCU:\Software\LanLink'
    if (Test-Path -LiteralPath $preferences) { Remove-Item -LiteralPath $preferences -Recurse -Force }
}
Write-Output $(if ($RemoveData) { 'LanLink and its data were removed.' } else { "LanLink removed. Data preserved in $dataDirectory." })

Write-LanLinkSetupProgress $ProgressFile 99 'cleanup'
