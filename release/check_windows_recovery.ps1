param([Parameter(Mandatory=$true)][string] $Setup)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $env:PSModulePath = "$PSHOME\Modules" + [IO.Path]::PathSeparator +
        [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules'
}
Set-StrictMode -Version Latest
$root = Join-Path $env:RUNNER_TEMP 'LanLink-recovery-check'
$target = Join-Path $root 'program'
$data = Join-Path $env:ProgramData 'LanLink'
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LanLink'
if ((Test-Path $root) -or (Test-Path $data) -or (Get-Service LanLink -ErrorAction SilentlyContinue)) { throw 'Unexpected existing state on isolated installer runner.' }
New-Item -ItemType Directory -Path $root | Out-Null
$iteration = 0
function Setup-Run([string] $Mode, [bool] $Success = $true, [string[]] $Extra = @()) {
    $script:iteration++
    $log = Join-Path $root "$iteration-$Mode.log"
    $arguments = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/LANG=en', '/NoStart=1', "/MODE=$Mode", ('/DIR="{0}"' -f $target), ('/LOG="{0}"' -f $log)) + $Extra
    $process = Start-Process -FilePath $Setup -ArgumentList $arguments -Wait -PassThru
    if (($process.ExitCode -eq 0) -ne $Success) { Get-Content $log | Select-Object -Last 50; throw "Unexpected $Mode result: $($process.ExitCode)" }
    if (-not $Success -and (Select-String -Path $log -Pattern 'LanLink progress: 100 ')) { throw 'Failed maintenance reported completion.' }
}
function Identity([long] $Build) {
    $marker = Get-Content (Join-Path $target 'installation.json') -Raw | ConvertFrom-Json
    $marker.installation.build_number = $Build
    $marker | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $target 'installation.json') -Encoding UTF8
    $info = Get-Content (Join-Path $target 'build-info.json') -Raw | ConvertFrom-Json
    $info.build_number = $Build
    $info | ConvertTo-Json | Set-Content (Join-Path $target 'build-info.json') -Encoding UTF8
    Set-ItemProperty -LiteralPath $key -Name BuildNumber -Value ([uint32]$Build)
}
$retained = @{}
function Verify-Preserved {
    foreach ($path in $retained.Keys) {
        if ((Get-FileHash -LiteralPath $path).Hash -ne $retained[$path]) { throw "Maintenance changed retained data: $path" }
    }
    $record = Get-Content (Join-Path $target 'installation.json') -Raw | ConvertFrom-Json
    $registration = Get-ItemProperty -LiteralPath $key
    $info = Get-Content (Join-Path $target 'build-info.json') -Raw | ConvertFrom-Json
    if ($record.format -ne 2 -or $registration.BuildNumber -ne $info.build_number -or $record.installation.build_number -ne $info.build_number -or $registration.DisplayVersion -ne $info.version -or $registration.SourceCommit -ne $info.source_commit) { throw 'Installed version/build/source records disagree.' }
    if ($record.installation.cli -or $record.installation.start_menu -or $record.installation.desktop -or (Test-Path (Join-Path $target 'bin/lanlink-ui-cli.exe'))) { throw 'Repair/update changed installation options.' }
    if (-not (Get-Service LanLink -ErrorAction SilentlyContinue)) { throw 'Repair did not restore its service.' }
}
try {
    Setup-Run -Mode install -Extra @('/Cli=0', '/StartMenu=0', '/Desktop=0')
    $build = (Get-Content (Join-Path $target 'build-info.json') -Raw | ConvertFrom-Json).build_number
    $profiles = Join-Path $data 'profiles'
    New-Item -ItemType Directory -Path $profiles -Force | Out-Null
    foreach ($name in 'retained.identity', 'retained.credential', 'servers.state') {
        [IO.File]::WriteAllText((Join-Path $profiles $name), 'isolated preservation fixture')
    }
    foreach ($path in (@((Join-Path $data 'client.conf')) + @((Get-ChildItem $profiles -File).FullName))) { $retained[$path] = (Get-FileHash -LiteralPath $path).Hash }
    # Simulate an earlier ordered installation identity, using the real Setup update path.
    Identity ($build - 1)
    Setup-Run -Mode repair -Extra @('/Cli=1', '/StartMenu=1', '/Desktop=1')
    Verify-Preserved
    # Original Setup must refuse an installed build newer than its own payload.
    Identity ($build + 1)
    $before = (Get-FileHash (Join-Path $target 'bin/lanlink-ui.exe')).Hash
    Setup-Run -Mode modify -Success $false
    Setup-Run -Mode repair -Success $false
    if ((Get-FileHash (Join-Path $target 'bin/lanlink-ui.exe')).Hash -ne $before) { throw 'Older Setup overwrote a newer binary.' }
    Identity $build
    # A pre-build-policy backend also fails before mutation on the guarded marker.
    $old = Join-Path $root 'old-backend'
    New-Item -ItemType Directory -Path $old | Out-Null
    foreach ($file in 'Install-LanLink.ps1', 'ClientSetup.psm1') {
        $source = & git show "7717ffb8ac80022b694d2c2fe6f0ec9a4f321652`:packaging/windows/$file"
        if ($LASTEXITCODE -ne 0) { throw 'Could not load the historical backend fixture.' }
        [IO.File]::WriteAllText((Join-Path $old $file), ($source -join "`n"), [Text.UTF8Encoding]::new($true))
    }
    foreach ($mode in 'Repair', 'Modify') {
        $ErrorActionPreference = 'Continue'
        $failure = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $old 'Install-LanLink.ps1') -Mode $mode -InstallDirectory $target -DataDirectory $data -NoStart 2>&1 | Out-String
        $code = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($code -eq 0 -or $failure -notmatch 'install_directory') { throw 'Historical maintenance did not refuse the guarded installation before mutation.' }
    }
    Verify-Preserved
    Remove-Item (Join-Path $target 'installation.json'), (Join-Path $target 'ClientSetup.psm1'), (Join-Path $target 'maintenance/LanLink-Setup.exe') -Force
    $ErrorActionPreference = 'Continue'
    $guidance = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $target 'Maintenance-LanLink.ps1') -Mode Repair -Silent 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -eq 0 -or $guidance -notmatch 'original\s+Setup') { throw 'Missing maintenance files did not explain the original Setup recovery path.' }
    Setup-Run -Mode repair
    Verify-Preserved
    # A corrupted marker plus missing service can still be verified against registration and payload provenance.
    & (Join-Path $target 'bin/lanlink-service.exe') --uninstall
    if ($LASTEXITCODE -ne 0) { throw 'Could not remove the isolated service fixture.' }
    [IO.File]::WriteAllText((Join-Path $target 'installation.json'), '{broken')
    Setup-Run -Mode repair
    Verify-Preserved
    # Interrupted atomic rename: registry and stopped service still point to the original program path.
    $previous = Join-Path $root 'interrupted-program'
    [IO.Directory]::Move($target, $previous)
    Setup-Run -Mode repair
    Verify-Preserved
    Remove-Item -LiteralPath $previous -Recurse -Force
    Setup-Run -Mode uninstall -Extra @('/RemoveData=1')
    if ((Test-Path $target) -or (Test-Path $data) -or (Test-Path $key) -or (Get-Service LanLink -ErrorAction SilentlyContinue)) { throw 'Recovery fixture cleanup was incomplete.' }
    Import-Module (Join-Path $env:GITHUB_WORKSPACE 'packaging/windows/ClientSetup.psm1') -Force
    foreach ($case in @(@('1.10.0', 1, '1.2.0', 999, 1), @('1.0.0', 12, '1.0.0', 2, 1), @('1.0.0', 2, '1.0.0.0', 2, 0))) {
        $left = [pscustomobject]@{ version=$case[0]; build_number=$case[1] }
        $right = [pscustomobject]@{ version=$case[2]; build_number=$case[3] }
        if ((Compare-LanLinkBuild $left $right) -ne $case[4]) { throw 'Numeric version/build order is inconsistent.' }
    }
    $unknown = Join-Path $root 'unrelated'
    New-Item -ItemType Directory -Path $unknown | Out-Null
    $rejected = $false
    try { Get-LanLinkInstallation $unknown -Recover | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'An unrelated directory was treated as a damaged installation.' }
    Write-Output 'Native Setup update, downgrade refusal (current and historical backends), damaged metadata/cache/module recovery, interrupted retry, option/data preservation and unknown-directory refusal passed.'
} finally {
    if (Test-Path -LiteralPath $target) {
        Setup-Run -Mode uninstall -Extra @('/RemoveData=1')
    }
    if (-not (Get-Service LanLink -ErrorAction SilentlyContinue) -and -not (Test-Path $data)) { Remove-Item -LiteralPath $root -Recurse -Force }
}
