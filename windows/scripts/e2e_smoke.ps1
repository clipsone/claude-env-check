param(
  [Parameter(Mandatory=$true)][string]$SetupExe,
  [Parameter(Mandatory=$true)][string]$OutDir
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "=== 1. Running NSIS x64 Silent Install: $SetupExe ==="
$instProc = Start-Process -FilePath $SetupExe -ArgumentList "/S" -Wait -PassThru
if ($instProc.ExitCode -ne 0) {
  throw "NSIS silent install failed with exit code $($instProc.ExitCode)"
}

$installDir = "C:\Program Files\ClaudeEnvironmentCheck"
$installedExe = Join-Path $installDir "ClaudeEnvironmentCheck.exe"
$uninstaller = Join-Path $installDir "uninstall.exe"
$desktopLnk = Join-Path $env:PUBLIC "Desktop\Claude 环境体检.lnk"
$startMenuLnk = "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Claude 环境体检.lnk"

foreach ($p in @($installedExe, $uninstaller, $desktopLnk, $startMenuLnk)) {
  if (-not (Test-Path $p)) {
    throw "Expected installed file/shortcut missing: $p"
  }
  Write-Host "  [OK] Exists: $p"
}

$uninstReg = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" |
  Get-ItemProperty |
  Where-Object { $_.DisplayName -like "*Claude*" }
if (-not $uninstReg) {
  throw "Uninstall registry entry not found under HKLM Uninstall!"
}
Write-Host "  [OK] Uninstall Registry: DisplayName=$($uninstReg.DisplayName) DisplayVersion=$($uninstReg.DisplayVersion)"

Write-Host "=== 2. Launching Installed Wails v2 WebView2 Desktop App ==="
$appProc = Start-Process -FilePath $installedExe -PassThru
$hwnd = [IntPtr]::Zero
$title = ""
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 1
  $p = Get-Process -Id $appProc.Id -ErrorAction SilentlyContinue
  if (-not $p) {
    throw "Installed desktop app exited prematurely!"
  }
  if ($p.MainWindowHandle -ne [IntPtr]::Zero -and $p.MainWindowTitle) {
    $hwnd = $p.MainWindowHandle
    $title = $p.MainWindowTitle
    break
  }
}
if ($hwnd -eq [IntPtr]::Zero) {
  throw "Desktop app window handle never appeared within 30s!"
}
Write-Host "  [OK] Native Window Opened: HWND=$hwnd Title='$title'"

$wv2 = Get-Process -Name "msedgewebview2" -ErrorAction SilentlyContinue
if ($wv2) {
  Write-Host "  [OK] Edge WebView2 runtime active (processes: $($wv2.Count))"
} else {
  Write-Warning "msedgewebview2 process not detected yet; waiting..."
}

# Wait for initial auto-online 20-item scan to complete and render inside WebView2
Write-Host "  Waiting 12s for live 20-item online scan to render..."
Start-Sleep -Seconds 12

$wv2After = Get-Process -Name "msedgewebview2" -ErrorAction SilentlyContinue
Write-Host "  WebView2 processes after render: $(@($wv2After).Count)"

Write-Host "=== 3. Capturing Real Window & Desktop Screenshots ==="
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class WinCapture {
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hWnd, IntPtr hdcBlt, uint nFlags);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
}
"@

[WinCapture]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 600

$rect = New-Object WinCapture+RECT
if ([WinCapture]::GetWindowRect($hwnd, [ref]$rect)) {
  $w = [Math]::Max(1, $rect.Right - $rect.Left)
  $h = [Math]::Max(1, $rect.Bottom - $rect.Top)
  Write-Host "  Window Geometry: ${w}x${h} at ($($rect.Left),$($rect.Top))"
  $bmp = New-Object System.Drawing.Bitmap($w, $h)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $hdc = $g.GetHdc()
  # PW_RENDERFULLCONTENT = 2 captures DirectComposition / WebView2 content
  $ok = [WinCapture]::PrintWindow($hwnd, $hdc, 2)
  $g.ReleaseHdc($hdc)
  $g.Dispose()
  $winPng = Join-Path $OutDir "windows-desktop-window.png"
  $bmp.Save($winPng, [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  Write-Host "  [OK] PrintWindow=$ok saved: $winPng ($( (Get-Item $winPng).Length ) bytes)"
}

$bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$screenBmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
$sg = [System.Drawing.Graphics]::FromImage($screenBmp)
$sg.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$sg.Dispose()
$scrPng = Join-Path $OutDir "windows-full-screen.png"
$screenBmp.Save($scrPng, [System.Drawing.Imaging.ImageFormat]::Png)
$screenBmp.Dispose()
Write-Host "  [OK] Full screen saved: $scrPng ($( (Get-Item $scrPng).Length ) bytes)"

Write-Host "=== 4. Verifying Single-Instance Lock ==="
Start-Process -FilePath $installedExe
Start-Sleep -Seconds 3
$runningProcs = @(Get-Process -Name "ClaudeEnvironmentCheck" -ErrorAction SilentlyContinue)
Write-Host "  Active ClaudeEnvironmentCheck instances after 2nd launch: $($runningProcs.Count)"
if ($runningProcs.Count -ne 1) {
  throw "SingleInstanceLock failed! Expected 1 instance, found $($runningProcs.Count)"
}
Write-Host "  [OK] SingleInstanceLock verified!"

Write-Host "=== 5. Stopping App & Testing NSIS Silent Uninstall ==="
$runningProcs | Stop-Process -Force
Start-Sleep -Seconds 2

$uninstProc = Start-Process -FilePath $uninstaller -ArgumentList "/S" -Wait -PassThru
if ($uninstProc.ExitCode -ne 0) {
  throw "NSIS silent uninstall failed with exit code $($uninstProc.ExitCode)"
}
for ($i = 0; $i -lt 15; $i++) {
  if (-not (Test-Path $installedExe)) { break }
  Start-Sleep -Seconds 1
}
if (Test-Path $installedExe) {
  throw "Installed exe still exists after uninstall: $installedExe"
}
if ((Test-Path $desktopLnk) -or (Test-Path $startMenuLnk)) {
  throw "Shortcuts were not cleaned up by uninstaller!"
}
Write-Host "=== ALL WINDOWS INSTALL, GUI, SCREENSHOT & UNINSTALL CHECKS PASSED! ==="
