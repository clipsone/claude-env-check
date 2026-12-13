# Claude Environment Check

[简体中文](README.md) · [Download](https://github.com/clipsone/claude-env-check/releases/latest) · [Changelog](CHANGELOG.md) · [Report a problem](https://github.com/clipsone/claude-env-check/issues/new/choose) · [Contribute](CONTRIBUTING.md)

When Claude works in a browser but fails in the terminal, start by checking which CLI the terminal finds and which settings it reads. Claude Environment Check brings those details together with the Desktop version, DNS settings and connectivity results in a single window.

Both builds offer 20 checks. The interface is in Simplified Chinese. The labels below match the controls in the app.

## Install

Choose a file under **Assets** on the [latest release](https://github.com/clipsone/claude-env-check/releases/latest). The asterisk stands for the version number.

| Platform | File ending | Installation |
| --- | --- | --- |
| Apple Silicon, macOS 13+ | `*-arm64.dmg` | Open the disk image and drag **Claude 环境体检** into Applications. The build is ad hoc signed. macOS may prompt you to verify the developer. |
| Windows 10/11 x64 | `*-windows-x64-setup.exe` | Run the installer. It checks for the Edge WebView2 runtime and adds an uninstaller. |
| Windows 10/11 x64, portable | `*-windows-x64-portable.exe` | Run the executable on a machine with the Edge WebView2 runtime. |

<details>
<summary>Verify a download with SHA-256</summary>

Save the chosen package and `SHA256SUMS.txt` from the same release in a new folder. Open a terminal there.

**macOS** should print `OK` next to the DMG name.

```bash
grep 'arm64.dmg$' SHA256SUMS.txt | shasum -a 256 -c -
```

**Windows PowerShell** shows the file hash and the release manifest. Compare the entire hash against the line for your filename, ignoring case.

```powershell
Get-FileHash .\Claude-Environment-Check-*.exe -Algorithm SHA256 | Format-List Path, Hash
Get-Content .\SHA256SUMS.txt
```

If the values differ, download the matching package and manifest again.

</details>

## Run a check

1. Open **检测结果** (Results) and choose **本机检测** (Local check). Look under **Claude 客户端与配置审计** for the detected CLI and Desktop versions and potential configuration conflicts.
2. Select **联网检测** (Online check) to compare network results. macOS starts with a local check. Windows automatically runs an online check after the initial local scan. See the network details below.
3. If you see **无法确认** (Inconclusive), read the check details. A timeout or a provider rate limit can leave a check inconclusive. Repeat the check after changing one setting. On macOS, **基线对比** (Compare snapshots) lets you compare against up to ten saved baselines.

![Windows diagnostics showing the scan controls, summary and per-client status](docs/screenshots/windows-diagnostics.png)

*Captured during the Windows desktop smoke test. Results depend on the machine and network.*

## Reporting a problem

Open the [issue form](https://github.com/clipsone/claude-env-check/issues/new/choose) and describe the smallest set of steps that reproduces the problem. English and Chinese reports are welcome.

Starting with v1.4.0, select **复制 Issue 摘要** (Copy issue summary) after a scan. Review the clipboard contents and paste them into the optional summary field. For older builds, type the affected check and its status. An abbreviated example follows.

```text
claude-env-check v1.4.0 | Windows | online
unconfirmed: api
ok: claudeCLI, desktop
```

**复制报告** (Copy report) produces a detailed local report that can include addresses, file paths and network configuration. Use the short summary for public issues and redact personal information from screenshots.

## What the app reads and changes

- **Online checks** contact Claude endpoints, Cloudflare, ipwho.is, ipinfo.io or ip.sb, ipify, DNS resolvers and IP reputation services. Services can see the request source and some requests include the IP being checked. The optional guard runs periodic checks while enabled.
- **Optional integrations** include a local connection guard, Clash/Mihomo integration, a separate browser profile, Desktop launch options and a terminal launcher. The guard backs up and updates `.claude/settings.json` in your home directory. Script integration can change proxy client settings. Use the app's stop and restore controls before uninstalling if you enabled these features.
- **Local history** includes a 48-hour view of connection events and network changes. Clear it from **连接审计** (Connection audit) and **出口历史** (Network history). The files `connection-audit.json` and `exit-history.json` live under `~/Library/Application Support/local.claude-environment-check/` on macOS and `%APPDATA%\ClaudeEnvironmentCheck\` on Windows.

## Development

The macOS client uses Swift 6 and SwiftUI. The Windows client uses Go, Wails v2 and WebView2. The [contributor guide](CONTRIBUTING.md) covers building, testing and the source layout. [GitHub Actions](https://github.com/clipsone/claude-env-check/actions/workflows/ci-release.yml) records both native builds and the Windows install, launch and uninstall tests.

An independently maintained community project, licensed under [MIT](LICENSE).
