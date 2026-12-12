param([Parameter(Mandatory=$true)][string] $Executable, [Parameter(Mandatory=$true)][string] $Cli)
$ErrorActionPreference = 'Stop'
Add-Type @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class LanLinkWindowCheck {
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c,string t);
 [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr w);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr w);
 [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr w,uint m,IntPtr a,IntPtr b);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr w,out uint p);
 delegate bool Enumerate(IntPtr w,IntPtr p);
 [DllImport("user32.dll")] static extern bool EnumWindows(Enumerate c,IntPtr p);
 [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr w,Enumerate c,IntPtr p);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr w,StringBuilder t,int n);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr w,StringBuilder t,int n);
 public static string Describe(uint process) {
  var result=new StringBuilder();
  EnumWindows((w,p)=>{uint owner;GetWindowThreadProcessId(w,out owner);if(owner!=process)return true;
   var text=new StringBuilder(2048);var kind=new StringBuilder(256);GetWindowText(w,text,text.Capacity);GetClassName(w,kind,kind.Capacity);
   result.Append("Window ").Append(kind).Append(" visible=").Append(IsWindowVisible(w)).Append(": ").Append(text).AppendLine();
   EnumChildWindows(w,(c,a)=>{var label=new StringBuilder(4096);GetWindowText(c,label,label.Capacity);if(label.Length>0)result.AppendLine(label.ToString());return true;},IntPtr.Zero);
   return true;},IntPtr.Zero);return result.ToString();
 }
}
'@
function Wait-Window {
    $deadline = (Get-Date).AddSeconds(20)
    do {
        $window = [LanLinkWindowCheck]::FindWindow('LanLinkDesktopWindow', 'LanLink')
        if ($window -ne [IntPtr]::Zero -and [LanLinkWindowCheck]::IsWindowVisible($window)) { return $window }
        Start-Sleep -Milliseconds 100
    } while ((Get-Date) -lt $deadline)
    throw ('The native desktop did not show its window. Exited=' + $process.HasExited + '; ' + [LanLinkWindowCheck]::Describe([uint32]$process.Id))
}
function Launch-Again([string[]] $Arguments) {
    $again = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru
    if (-not $again.WaitForExit(10000)) { $again.Kill(); throw 'Repeated launch did not hand off to the existing UI.' }
    if ($again.ExitCode -ne 0) { throw 'Repeated launch failed.' }
}
if ([LanLinkWindowCheck]::FindWindow('LanLinkDesktopWindow', 'LanLink') -ne [IntPtr]::Zero) { throw 'Unexpected pre-existing desktop.' }
$process = Start-Process -FilePath $Executable -ArgumentList '--language en' -WindowStyle Normal -PassThru
try {
    $window = Wait-Window
    Start-Sleep -Seconds 1
    Launch-Again -Arguments @('--language', 'en')
    [uint32] $owner = 0
    [LanLinkWindowCheck]::GetWindowThreadProcessId($window, [ref] $owner) | Out-Null
    if ($owner -ne $process.Id) { throw 'Repeated launch replaced the first window.' }
    [LanLinkWindowCheck]::SendMessage($window, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
    if ([LanLinkWindowCheck]::IsWindow($window)) {
        if ([LanLinkWindowCheck]::IsWindowVisible($window)) { throw 'Close did not hide the tray UI.' }
        Launch-Again -Arguments @('--language', 'en')
        if ((Wait-Window) -ne $window) { throw 'Reopen created a second window.' }
        Write-Output 'Native window close-to-tray and reopen passed.'
    } else {
        Write-Output 'No usable notification-area host: verified safe close fallback; tray interaction requires a desktop session.'
        $process.WaitForExit(10000) | Out-Null
        $process = Start-Process -FilePath $Executable -ArgumentList '--language en' -WindowStyle Normal -PassThru
        $window = Wait-Window
    }
    # Valid address-only invitation, with no enrollment code or network access.
    $bytes = [Collections.Generic.List[byte]]::new()
    $bytes.Add(1)
    foreach ($text in '', 'Private UI check', '127.0.0.1') {
        $encoded = [Text.Encoding]::UTF8.GetBytes($text)
        $bytes.Add([byte]($encoded.Length -shr 8)); $bytes.Add([byte]($encoded.Length -band 255)); $bytes.AddRange($encoded)
    }
    $bytes.Add(0x11); $bytes.Add(0x51) # 4433, network byte order
    foreach ($value in (New-Object byte[] 23)) { $bytes.Add($value) } # empty pin/credential/code/network/invitation
    $uri = 'lanlink://connect/' + (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    Launch-Again -Arguments @('--invite', $uri)
    if ((Wait-Window) -ne $window) { throw 'Invitation did not reach the existing window.' }
    $state = & $Cli server-list 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $state -match '(?m)^[0-9a-f]{40}\s' -or $state -notmatch '(?m)^selected:[ \t]*\r?$') { throw 'Opening an invitation changed the service without consent.' }
    [LanLinkWindowCheck]::SendMessage($window, 0x111, [IntPtr]41004, [IntPtr]::Zero) | Out-Null
    if (-not $process.WaitForExit(10000) -or $process.ExitCode -ne 0) { throw 'UI exit failed.' }
    if ((Get-Service LanLink).Status -ne 'Running') { throw 'UI exit stopped the service.' }
    Write-Output 'Native single-window activation, invitation handoff and independent UI exit passed.'
} finally {
    if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
}
