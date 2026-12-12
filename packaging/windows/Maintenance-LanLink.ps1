[CmdletBinding()]
param(
    [ValidateSet('Modify', 'Repair', 'Uninstall')] [string] $Mode = 'Modify',
    [switch] $Silent,
    [switch] $RemoveData
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($file in 'ClientSetup.psm1', 'maintenance\LanLink-Setup.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $file))) {
        $message = 'LanLink maintenance files are missing. Use the matching or newer original Setup and choose Repair for the installed folder. Keep user data. Official downloads: https://github.com/Koreapanda4444/LanLink/releases/latest . For an Actions installation, recover the same source/build artifact from https://github.com/Koreapanda4444/LanLink/actions/workflows/build.yml . / 유지보수 파일이 없습니다. 설치에 사용한 빌드와 같거나 더 새로운 원본 Setup으로 기존 폴더를 복구하세요. 사용자 데이터는 보존하세요. Actions 설치본은 해당 실행의 동일 빌드 파일을 다시 받으세요.'
        if ($Silent) { Write-Error $message }
        else { Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.MessageBox]::Show($message, 'LanLink') | Out-Null }
        exit 1
    }
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -Mode ' + $Mode
    if ($Silent) { $arguments += ' -Silent' }
    if ($RemoveData) { $arguments += ' -RemoveData' }
    $elevated = Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    exit $elevated.ExitCode
}
# Execute a private temporary copy so repair/uninstall can replace or remove
# every installed file, including the cached Setup itself.
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('LanLink-maintenance-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
$result = 1
try {
    Import-Module (Join-Path $PSScriptRoot 'ClientSetup.psm1') -Force
    Set-LanLinkDirectoryAcl $temporary
    $setup = Join-Path $temporary 'LanLink-Setup.exe'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'maintenance\LanLink-Setup.exe') -Destination $setup
    $arguments = @("/MODE=$Mode", '/NORESTART')
    if ($Silent) { $arguments += @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/SP-') }
    if ($RemoveData) { $arguments += '/RemoveData=1' }
    $process = Start-Process -FilePath $setup -ArgumentList $arguments -Wait -PassThru
    $result = $process.ExitCode
} finally {
    Remove-Item -LiteralPath $temporary -Recurse -Force
}
exit $result
