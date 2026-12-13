# Contributing · 参与开发

欢迎用中文或英文反馈问题、补充测试或提交修复。请提供系统与应用版本、复现步骤、预期和实际结果。公开讨论请使用「复制 Issue 摘要」，完整报告和连接日志可能含有个人信息。

English and Chinese contributions are welcome. For a bug, include the OS and app versions, steps to reproduce, expected behavior and actual behavior. For a feature request, describe the task you want to complete and where you get stuck. [Open an issue](https://github.com/clipsone/claude-env-check/issues/new/choose)

## Find the relevant code · 代码位置

| Task | macOS | Windows |
| --- | --- | --- |
| Checks and report formatting | [Diagnostics.swift](Sources/Diagnostics.swift) | [diagnostics](windows/internal/diagnostics) |
| Dashboard and copy actions | [EnvironmentCheckApp.swift](Sources/EnvironmentCheckApp.swift) | [webui](windows/internal/webui) and [app.go](windows/app.go) |
| Browser and Desktop inventory | [ClaudeDesktopManager.swift](Sources/ClaudeDesktopManager.swift) and [IsolatedWorkbench.swift](Sources/IsolatedWorkbench.swift) | [workbench](windows/internal/workbench) |
| Regression tests | [RunAllTests.swift](Tests/RunAllTests.swift) | `*_test.go` alongside the relevant package |

## Build and test · 构建与测试

Start at the repository root. Work on the platform you have available. The [CI workflow](.github/workflows/ci-release.yml) runs both native builds for pull requests against `main`.

### macOS

Use an Apple Silicon Mac with Swift 6 and the macOS SDK. The test script compiles into a temporary directory. The build script writes to `build/`.

```bash
bash test.sh
bash build.sh --dmg
```

To run both steps together, use `bash build.sh --test --dmg`. The optional `--install` flag replaces the copy in `/Applications`.

### Windows

Use the Go version in [go.mod](windows/go.mod). The desktop build uses Wails v2, NSIS and Edge WebView2. In PowerShell, start with the unit tests.

```powershell
cd windows
go test -count=1 ./...
go run ./cmd/claude-env-check -version
```

With `makensis` and the Go binary directory on `PATH`, build the installer and portable executable under `windows/build/bin/`.

```powershell
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
wails build -clean -s -skipbindings -nsis -trimpath -platform windows/amd64
```

The Windows CI runner also runs live checks and an [installer smoke test](windows/scripts/e2e_smoke.ps1). The smoke test creates local fixtures, installs the app, captures the desktop and uninstalls it. Use a disposable Windows environment for that script.

## Submit a change · 提交改动

- Describe the user-visible behavior and how you checked it. Mention which platform you tested. A focused change on one platform is welcome.
- For a bug fix, include a small regression case when possible. Use invented paths and reserved example addresses such as `192.0.2.1` for fixtures.
- For changes to **复制 Issue 摘要**, check the local and online modes. Only the app version, platform, scan mode and predefined check names and states belong in the public summary. Keep the detailed report available for local troubleshooting.
- For UI changes, a screenshot with private information removed helps reviewers. Please keep full reports, configuration files and audit logs out of public discussions.

## Release checks · 版本检查

Maintainers update the macOS version and build number in [Info.plist](Info.plist), the installer version in [wails.json](windows/wails.json) and the runtime version in [version.go](windows/internal/version/version.go). CI compares them with the release tag, builds the DMG and both Windows binaries, then stages a draft release with `SHA256SUMS.txt`. Review the draft and the test results before publishing.
