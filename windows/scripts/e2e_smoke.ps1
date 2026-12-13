param(
  [Parameter(Mandatory=$true)][string]$SetupExe,
  [Parameter(Mandatory=$false)][string]$PortableExe = "",
  [Parameter(Mandatory=$true)][string]$OutDir
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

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
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, int dwData, UIntPtr dwExtraInfo);
    public const uint MOUSEEVENTF_LEFTDOWN = 0x0002;
    public const uint MOUSEEVENTF_LEFTUP   = 0x0004;
    public const uint MOUSEEVENTF_WHEEL    = 0x0800;
}
"@

function Get-ExternalBrowserPids {
  $pids = @()
  foreach ($name in @("msedge", "chrome", "firefox")) {
    $procs = Get-Process -Name $name -ErrorAction SilentlyContinue
    if ($procs) { $pids += $procs.Id }
  }
  return @($pids | Sort-Object -Unique)
}

function Assert-NoNewExternalBrowser([int[]]$BaselinePids, [string]$Phase) {
  $now = Get-ExternalBrowserPids
  $spawned = @($now | Where-Object { $BaselinePids -notcontains $_ })
  if ($spawned.Count -gt 0) {
    $details = ($spawned | ForEach-Object {
      $p = Get-Process -Id $_ -ErrorAction SilentlyContinue
      if ($p) { "$($p.ProcessName)(pid=$($p.Id))" } else { "pid=$_" }
    }) -join ", "
    throw "[$Phase] External browser was unexpectedly launched: $details (app must render in native WebView2 window, NOT open browser!)"
  }
  Write-Host "  [OK] [$Phase] Zero external browser processes spawned (msedge/chrome/firefox)."
}

function Capture-WindowAndVerifyNotBlank([IntPtr]$Hwnd, [string]$Path, [string]$Label) {
  [WinCapture]::SetForegroundWindow($Hwnd) | Out-Null
  Start-Sleep -Milliseconds 500
  $rect = New-Object WinCapture+RECT
  if (-not [WinCapture]::GetWindowRect($Hwnd, [ref]$rect)) {
    throw "GetWindowRect failed for $Label"
  }
  $w = [Math]::Max(1, $rect.Right - $rect.Left)
  $h = [Math]::Max(1, $rect.Bottom - $rect.Top)
  $bmp = New-Object System.Drawing.Bitmap($w, $h)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $hdc = $g.GetHdc()
  $ok = [WinCapture]::PrintWindow($Hwnd, $hdc, 2)
  $g.ReleaseHdc($hdc)
  $g.Dispose()

  # Sample a 16x16 grid inside the content area (below titlebar) to ensure WebView2 actually rendered content (not blank)
  $colors = New-Object 'System.Collections.Generic.HashSet[int]'
  for ($gx = 1; $gx -le 15; $gx++) {
    for ($gy = 2; $gy -le 15; $gy++) {
      $px = [Math]::Min($w - 1, [int]($w * $gx / 16))
      $py = [Math]::Min($h - 1, [int]($h * $gy / 16))
      $c = $bmp.GetPixel($px, $py).ToArgb()
      [void]$colors.Add($c)
    }
  }
  $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  $size = (Get-Item $Path).Length
  Write-Host "  [OK] [$Label] PrintWindow=$ok ${w}x${h} distinctColors=$($colors.Count) bytes=$size -> $Path"
  if ($colors.Count -lt 8) {
    throw "[$Label] Captured window looks blank/unrendered (only $($colors.Count) distinct colors)!"
  }
  return $rect
}

function Focus-WebViewContent([IntPtr]$Hwnd) {
  [WinCapture]::SetForegroundWindow($Hwnd) | Out-Null
  Start-Sleep -Milliseconds 300
  $rect = New-Object WinCapture+RECT
  if ([WinCapture]::GetWindowRect($Hwnd, [ref]$rect)) {
    # Click a safe neutral area inside the WebView2 body (left margin below header)
    $cx = $rect.Left + 36
    $cy = $rect.Top + 260
    [WinCapture]::SetCursorPos($cx, $cy) | Out-Null
    Start-Sleep -Milliseconds 120
    [WinCapture]::mouse_event([WinCapture]::MOUSEEVENTF_LEFTDOWN, 0, 0, 0, [UIntPtr]::Zero)
    [WinCapture]::mouse_event([WinCapture]::MOUSEEVENTF_LEFTUP, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 250
  }
}

function Wait-NativeDesktopWindow([System.Diagnostics.Process]$Proc, [int]$TimeoutSec = 30) {
  for ($i = 0; $i -lt $TimeoutSec; $i++) {
    Start-Sleep -Seconds 1
    $p = Get-Process -Id $Proc.Id -ErrorAction SilentlyContinue
    if (-not $p) {
      throw "Desktop app exited prematurely!"
    }
    if ($p.MainWindowHandle -ne [IntPtr]::Zero -and $p.MainWindowTitle) {
      return @{ Handle = $p.MainWindowHandle; Title = $p.MainWindowTitle }
    }
  }
  throw "Desktop app native window handle never appeared within ${TimeoutSec}s!"
}

# Pre-seed realistic local environment fixtures so the real Windows GUI reads genuine local files/ports
$createdPaths = @()
$mockListener = $null
$mockPort = 17987
$baselineBrowsers = Get-ExternalBrowserPids
Write-Host "Baseline external browser PIDs: $($baselineBrowsers -join ', ')"

try {
  Write-Host "=== 0. Seeding Realistic Local Windows Fixtures (Proxy Listener + Claude Desktop + CLI + settings.json) ==="
  try {
    $mockListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $mockPort)
    $mockListener.Start()
    Write-Host "  [OK] Local mock proxy TCP listener bound on 127.0.0.1:$mockPort"
  } catch {
    Write-Warning "Could not bind 127.0.0.1:${mockPort}: $_"
  }

  $claudeDir = Join-Path $env:USERPROFILE ".claude"
  $settingsPath = Join-Path $claudeDir "settings.json"
  if (-not (Test-Path $settingsPath)) {
    New-Item -ItemType Directory -Force -Path $claudeDir | Out-Null
    Set-Content -Path $settingsPath -Value "{`"env`":{`"HTTPS_PROXY`":`"http://127.0.0.1:$mockPort`",`"TZ`":`"America/Chicago`"}}" -Encoding UTF8
    $createdPaths += $settingsPath
    Write-Host "  [OK] Seeded $settingsPath"
  }

  $localBin = Join-Path $env:USERPROFILE ".local\bin"
  $cliStub = Join-Path $localBin "claude.cmd"
  if (-not (Test-Path $cliStub)) {
    New-Item -ItemType Directory -Force -Path $localBin | Out-Null
    Set-Content -Path $cliStub -Value "@echo off`r`necho 2.1.345 (Claude Code)`r`n" -Encoding Ascii
    $createdPaths += $cliStub
    Write-Host "  [OK] Seeded $cliStub"
  }

  $desktopRoot = Join-Path $env:LOCALAPPDATA "AnthropicClaude"
  if (-not (Test-Path $desktopRoot)) {
    $oldDir = Join-Path $desktopRoot "app-9.9.0"
    $newDir = Join-Path $desktopRoot "app-19.9903.1"
    New-Item -ItemType Directory -Force -Path $oldDir, $newDir | Out-Null
    Set-Content -Path (Join-Path $oldDir "claude.exe") -Value "stub" -Encoding Ascii
    Set-Content -Path (Join-Path $newDir "claude.exe") -Value "stub" -Encoding Ascii
    $createdPaths += $desktopRoot
    Write-Host "  [OK] Seeded $oldDir and $newDir"
  }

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

  $product = (Get-Content (Join-Path $PSScriptRoot "..\wails.json") -Raw -Encoding UTF8 | ConvertFrom-Json).info
  $uninstReg = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" |
    Get-ItemProperty |
    Where-Object { $_.DisplayName -eq $product.productName }
  if (-not $uninstReg) {
    throw "Uninstall registry entry not found under HKLM Uninstall!"
  }
  if ($uninstReg.DisplayVersion -ne $product.productVersion) {
    throw "Installed version $($uninstReg.DisplayVersion) differs from expected $($product.productVersion)"
  }
  Write-Host "  [OK] Uninstall Registry: DisplayName=$($uninstReg.DisplayName) DisplayVersion=$($uninstReg.DisplayVersion)"

  Write-Host "=== 2. Launching Installed Wails v2 WebView2 Desktop App ==="
  $appProc = Start-Process -FilePath $installedExe -PassThru
  $win = Wait-NativeDesktopWindow -Proc $appProc -TimeoutSec 30
  $hwnd = $win.Handle
  Write-Host "  [OK] Native Window Opened: HWND=$hwnd Title='$($win.Title)'"

  $wv2 = @(Get-Process -Name "msedgewebview2" -ErrorAction SilentlyContinue)
  if ($wv2.Count -lt 1) {
    throw "Edge WebView2 runtime process (msedgewebview2) is NOT running!"
  }
  Write-Host "  [OK] Edge WebView2 runtime active (processes: $($wv2.Count))"
  Assert-NoNewExternalBrowser -BaselinePids $baselineBrowsers -Phase "InstalledAppLaunch"

  Write-Host "  Waiting 12s for live 20-item online scan to complete inside WebView2..."
  Start-Sleep -Seconds 12
  Assert-NoNewExternalBrowser -BaselinePids $baselineBrowsers -Phase "AfterOnlineScan"

  Write-Host "=== 3. Capturing Multi-View Real Window Screenshots ==="
  $null = Capture-WindowAndVerifyNotBlank -Hwnd $hwnd -Path (Join-Path $OutDir "01-installed-top.png") -Label "InstalledTop"

  # Scroll down to capture all 20 diagnostic items including local Claude Desktop/CLI/settings data
  Focus-WebViewContent -Hwnd $hwnd
  for ($s = 0; $s -lt 8; $s++) {
    [WinCapture]::mouse_event([WinCapture]::MOUSEEVENTF_WHEEL, 0, 0, -240, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 120
  }
  Start-Sleep -Milliseconds 500
  $null = Capture-WindowAndVerifyNotBlank -Hwnd $hwnd -Path (Join-Path $OutDir "02-installed-20items-scrolled.png") -Label "Installed20Items"

  # Switch to Tab 2 (代理共生与一键脚本) via Ctrl+2
  Focus-WebViewContent -Hwnd $hwnd
  [System.Windows.Forms.SendKeys]::SendWait("^2")
  Start-Sleep -Milliseconds 800
  $null = Capture-WindowAndVerifyNotBlank -Hwnd $hwnd -Path (Join-Path $OutDir "03-installed-symbiosis.png") -Label "TabSymbiosis"

  # Switch to Tab 3 (工作台与安全壳) via Ctrl+3
  Focus-WebViewContent -Hwnd $hwnd
  [System.Windows.Forms.SendKeys]::SendWait("^3")
  Start-Sleep -Milliseconds 1200
  $null = Capture-WindowAndVerifyNotBlank -Hwnd $hwnd -Path (Join-Path $OutDir "04-installed-workbench.png") -Label "TabWorkbench"

  # Simulate in-place Claude Desktop upgrade (19.9903.1 -> 20.0.1) while app stays running, then switch tabs to trigger live refresh
  $upDir = Join-Path $desktopRoot "app-20.0.1"
  New-Item -ItemType Directory -Force -Path $upDir | Out-Null
  Set-Content -Path (Join-Path $upDir "claude.exe") -Value "stub" -Encoding Ascii
  Focus-WebViewContent -Hwnd $hwnd
  [System.Windows.Forms.SendKeys]::SendWait("^1")
  Start-Sleep -Milliseconds 400
  [System.Windows.Forms.SendKeys]::SendWait("^3")
  Start-Sleep -Milliseconds 1500
  $null = Capture-WindowAndVerifyNotBlank -Hwnd $hwnd -Path (Join-Path $OutDir "04b-workbench-after-update.png") -Label "TabWorkbenchAfterUpdate"

  # Full screen capture
  $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
  $screenBmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
  $sg = [System.Drawing.Graphics]::FromImage($screenBmp)
  $sg.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
  $sg.Dispose()
  $scrPng = Join-Path $OutDir "05-installed-fullscreen.png"
  $screenBmp.Save($scrPng, [System.Drawing.Imaging.ImageFormat]::Png)
  $screenBmp.Dispose()
  Write-Host "  [OK] Full screen saved: $scrPng ($( (Get-Item $scrPng).Length ) bytes)"

  Assert-NoNewExternalBrowser -BaselinePids $baselineBrowsers -Phase "AfterTabNavigation"

  Write-Host "=== 4. Verifying Single-Instance Lock ==="
  Start-Process -FilePath $installedExe
  Start-Sleep -Seconds 3
  $runningProcs = @(Get-Process -Name "ClaudeEnvironmentCheck" -ErrorAction SilentlyContinue)
  Write-Host "  Active ClaudeEnvironmentCheck instances after 2nd launch: $($runningProcs.Count)"
  if ($runningProcs.Count -ne 1) {
    throw "SingleInstanceLock failed! Expected 1 instance, found $($runningProcs.Count)"
  }
  Assert-NoNewExternalBrowser -BaselinePids $baselineBrowsers -Phase "SingleInstanceLock"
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
  Write-Host "  [OK] NSIS silent uninstall verified!"

  if ($PortableExe -and (Test-Path $PortableExe)) {
    Write-Host "=== 6. Verifying Portable EXE Directly (No Install, No Browser Fallback) ==="
    $portProc = Start-Process -FilePath $PortableExe -PassThru
    $pWin = Wait-NativeDesktopWindow -Proc $portProc -TimeoutSec 30
    Write-Host "  [OK] Portable Native Window Opened: HWND=$($pWin.Handle) Title='$($pWin.Title)'"
    $wv2Port = @(Get-Process -Name "msedgewebview2" -ErrorAction SilentlyContinue)
    if ($wv2Port.Count -lt 1) {
      throw "Portable EXE did not spin up msedgewebview2!"
    }
    Start-Sleep -Seconds 10
    Assert-NoNewExternalBrowser -BaselinePids $baselineBrowsers -Phase "PortableEXELaunch"
    $null = Capture-WindowAndVerifyNotBlank -Hwnd $pWin.Handle -Path (Join-Path $OutDir "06-portable-window.png") -Label "PortableWindow"
    Get-Process -Id $portProc.Id -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 2
    Write-Host "  [OK] Portable EXE verified cleanly!"
  }

  Write-Host "=== ALL WINDOWS INSTALL, PORTABLE, MULTI-TAB GUI, LOCAL-DATA & UNINSTALL CHECKS PASSED! ==="
} finally {
  Get-Process -Name "ClaudeEnvironmentCheck" -ErrorAction SilentlyContinue | Stop-Process -Force
  if ($mockListener) {
    try { $mockListener.Stop() } catch {}
  }
  foreach ($p in $createdPaths) {
    if (Test-Path $p) {
      Remove-Item -Recurse -Force $p -ErrorAction SilentlyContinue
    }
  }
}
