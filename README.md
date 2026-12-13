# Claude 环境体检 · Claude Environment Check

[English guide](README.en.md) · [下载最新版](https://github.com/clipsone/claude-env-check/releases/latest) · [更新记录](CHANGELOG.md) · [反馈问题](https://github.com/clipsone/claude-env-check/issues/new/choose) · [参与开发](CONTRIBUTING.md)

A desktop diagnostic tool for Claude Code, Claude Desktop and Claude Web on macOS and Windows. Check installed versions, spot conflicting settings and compare local results with live connectivity checks. The interface is in Simplified Chinese.

如果 Claude Desktop 已更新，终端里却仍显示旧版，或网页可以打开、Claude Code 却无法连接，可以先用这款工具核对客户端版本、配置来源和网络状态。两端均提供 **20 项检测**，可以单独使用检测功能。

[![构建与测试](https://github.com/clipsone/claude-env-check/actions/workflows/ci-release.yml/badge.svg?branch=main)](https://github.com/clipsone/claude-env-check/actions/workflows/ci-release.yml) [![GitHub Release](https://img.shields.io/github/v/release/clipsone/claude-env-check)](https://github.com/clipsone/claude-env-check/releases/latest) [![MIT](https://img.shields.io/badge/license-MIT-16766d)](LICENSE)

## 选择安装包

打开 [GitHub Releases](https://github.com/clipsone/claude-env-check/releases/latest)，在 **Assets** 中按文件名末尾选择。`*` 代表版本号。应用界面为简体中文。

| 系统 | 文件名末尾 | 打开方式 |
| --- | --- | --- |
| macOS 13 及以上，Apple Silicon | `*-arm64.dmg` | 挂载磁盘映像，把「Claude 环境体检」拖入「应用程序」。发布包使用本地签名，macOS 可能提示开发者身份无法验证。 |
| Windows 10/11 x64 | `*-windows-x64-setup.exe` | 运行安装向导，安装器会检查 WebView2 运行时，可从系统设置卸载。 |
| Windows 10/11 x64 便携版 | `*-windows-x64-portable.exe` | 已安装 Edge WebView2 运行时的设备可以直接运行。 |

<details>
<summary>如何核对安装包的 SHA-256？</summary>

把安装包和同一版本的 `SHA256SUMS.txt` 放到一个新文件夹，在该目录打开终端。每个系统只需校验自己下载的文件。

**macOS**

```bash
grep 'arm64.dmg$' SHA256SUMS.txt | shasum -a 256 -c -
```

**Windows PowerShell**

```powershell
Get-FileHash .\Claude-Environment-Check-*.exe -Algorithm SHA256 | Format-List Path, Hash
Get-Content .\SHA256SUMS.txt
```

macOS 应显示 `OK`。Windows 请逐一比对相同文件名的完整哈希值，大小写可忽略。校验失败时请重新下载对应版本。

</details>

## 第一次使用

1. 打开「检测结果」，选择 **本机检测**。在「Claude 客户端与配置审计」里，核对终端找到的 `claude` 版本、Desktop 版本以及配置覆盖提示。
2. 如需检查网络，选择 **联网检测**。macOS 启动时先做本机检测。Windows 桌面版启动后会自动进行一次联网检测，详情见下方的数据说明。
3. 遇到「无法确认」，先查看该项的原因和完成的查询数。超时或外部服务限流都可能造成这个状态。更改配置后重新检测，macOS 还可以用「基线对比」查看前后差异。

![Windows 桌面版的检测结果页，包含检测入口、结果摘要和各客户端状态](docs/screenshots/windows-diagnostics.png)

*Windows 自动化测试环境实拍。显示的检测结果取决于运行环境。*

## 如何反馈问题

打开[问题表单](https://github.com/clipsone/claude-env-check/issues/new/choose)，写下系统版本、最短复现步骤、期望结果和实际结果。可以用中文或英文。自 v1.4.0 起，检测完成后可选择 **复制 Issue 摘要**，检查内容后粘贴到表单。旧版用户可直接填写出问题的检测项名称和状态。

下面是精简摘要的格式示例，省略了其他检测项。

```text
claude-env-check v1.4.0 | Windows | online
unconfirmed: api
ok: claudeCLI, desktop
```

「复制报告」提供用于本地排查的完整报告，可能含有 IP、路径和网络配置。公开反馈请使用精简摘要。提交截图前请遮盖个人信息。

## 功能与数据说明

| 页面 | 可以查看或操作的内容 |
| --- | --- |
| 检测结果 | 客户端安装和版本、配置冲突、DNS、IPv4/IPv6、网络连通性以及系统语言和时区。 |
| 客户端守卫状态 | 分别显示 Code、Desktop 和工作台浏览器的状态。「待验证」表示尚未在对应入口观察到成功转发。 |
| 代理共生与工作台 | 查看本地代理客户端、管理可选的 Clash/Mihomo 集成、独立浏览器配置、Desktop 启动方式和 `claude-safe`。 |
| 连接审计和出口历史 | 查看最近 48 小时的连接记录和出口变化，可在对应页面清空。 |
| 基线对比（macOS） | 保存最多 10 份命名快照，筛选与当前结果不同的检测项。 |

- **联网范围**　联网检测会请求 Claude API 和网页、Cloudflare、ipwho.is、ipinfo.io 或 ip.sb、ipify，以及 DNS 和 IP 信誉查询服务。相关服务可以看到请求来源，部分查询会携带待核对的 IP。开启守卫后还会周期性复检。检测结果仅反映采样时的观测。
- **本机改动**　守卫功能会备份并更新用户目录下的 `.claude/settings.json`，可选脚本集成也会修改相应客户端配置。使用软件内的关闭或还原操作恢复设置，再退出或卸载。运行检测时可以保持这些可选功能关闭。
- **本地记录**　连接和出口历史文件为 `connection-audit.json` 与 `exit-history.json`，位于 macOS 的 `~/Library/Application Support/local.claude-environment-check/` 或 Windows 的 `%APPDATA%\ClaudeEnvironmentCheck\`。公开反馈前请检查准备分享的内容。

## 参与开发

macOS 使用 Swift 6 和 SwiftUI，Windows 使用 Go、Wails v2 和 WebView2。欢迎提交可复现的错误、兼容性反馈、测试和文档改进。[贡献指南](CONTRIBUTING.md) 包含本地构建命令、代码目录和测试方式。[GitHub Actions](https://github.com/clipsone/claude-env-check/actions/workflows/ci-release.yml) 提供两个平台的构建与测试记录。

本项目由社区独立维护，采用 [MIT 许可证](LICENSE)。
