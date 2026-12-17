# Changelog · 更新记录

Dates use UTC. Each version links to the original release notes and downloads.

## [v1.4.1](https://github.com/clipsone/claude-env-check/releases/tag/v1.4.1) · 2026-12-17

- Detect MSIX installations of Claude Desktop on Windows (`Claude_pzs8sxrjxfjjc`) using native Win32 AppModel APIs, AppModel registry fallback, `WindowsApps` execution aliases (including the package family subdirectory), and running MSIX process paths, while also checking `AnthropicClaude\current\claude.exe` and `Program Files (x86)\Claude\Claude.exe`.
- Distinguish MSIX packages with an execution alias from container-only installs without one, so the workbench disables direct aligned launch instead of failing or claiming proxy alignment, and guides users to rely on the system proxy or Clash TUN.
- Clear stale Desktop state when the app is uninstalled and avoid misclassifying running Claude Code CLI binaries as Claude Desktop.

## [v1.4.0](https://github.com/clipsone/claude-env-check/releases/tag/v1.4.0) · 2026-12-13

- Both clients can copy an issue summary with fixed check names and statuses. Detailed reports now explain which information may be private.
- CI checks desktop and installer versions and verifies that all three packages are present before staging a release.
- Added English setup instructions, a contributor guide and bilingual issue forms.

## [v1.3.3](https://github.com/clipsone/claude-env-check/releases/tag/v1.3.3) · 2026-12-12

Improved Windows WebView2 startup and refreshed the detected Desktop version when returning to the app. Fixed an audit write race and expanded the Windows UI smoke test.

## [v1.3.2](https://github.com/clipsone/claude-env-check/releases/tag/v1.3.2) · 2026-12-12

Fixed stale macOS version readings after in-place updates and improved CLI and Desktop version selection.

## [v1.3.1](https://github.com/clipsone/claude-env-check/releases/tag/v1.3.1) · 2026-12-05

Reduced false alarms for DNS, IPv6 and rate-limited lookups. The results banner identifies inconclusive checks.

## [v1.3.0](https://github.com/clipsone/claude-env-check/releases/tag/v1.3.0) · 2026-12-05

Added a native Windows desktop window using Wails and WebView2, an NSIS installer and a portable executable. Expanded the Windows diagnostics to 20 checks.

## [v1.2.2](https://github.com/clipsone/claude-env-check/releases/tag/v1.2.2) · 2026-11-30

Fixed a macOS startup crash related to the notification permission callback.

## [v1.2.1](https://github.com/clipsone/claude-env-check/releases/tag/v1.2.1) · 2026-11-30

Added per-client connection status and distinguished inconclusive results from completed checks on both platforms.

## [v1.2.0](https://github.com/clipsone/claude-env-check/releases/tag/v1.2.0) · 2026-11-20

Introduced the Windows Go client with a system tray and a local browser dashboard.

## [v1.1.2](https://github.com/clipsone/claude-env-check/releases/tag/v1.1.2) · 2026-11-20

Published the Swift 6 macOS application for Apple Silicon with diagnostics, a local guard and a browser workbench.
