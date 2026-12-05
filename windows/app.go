package main

import (
	"context"
	"os"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/clipsone/claude-env-check/windows/internal/tray"
	"github.com/clipsone/claude-env-check/windows/internal/webui"
)

// DesktopApp bridges the Wails v2 WebView2 desktop window with the local Engine.
type DesktopApp struct {
	ctx          context.Context
	engine       *webui.Engine
	silent       bool
	shutdownOnce sync.Once
}

func NewDesktopApp(engine *webui.Engine, silent bool) *DesktopApp {
	return &DesktopApp{
		engine: engine,
		silent: silent,
	}
}

func (a *DesktopApp) startup(ctx context.Context) {
	a.ctx = ctx

	tray.StartAsync("Claude 环境体检 v"+webui.AppVersion, tray.Callbacks{
		OnOpen:    a.ShowWindow,
		OnRecheck: func() { a.engine.RecheckGuard(false) },
		OnTrip:    func() { a.engine.ManualTrip() },
		OnQuit:    a.QuitApp,
	})

	if a.silent {
		go a.engine.AutoStartGuardIfReady()
	}
}

func (a *DesktopApp) shutdown(_ context.Context) {
	a.shutdownOnce.Do(func() {
		a.engine.Shutdown()
		tray.Quit()
	})
}

func (a *DesktopApp) ShowWindow() {
	if a.ctx == nil {
		return
	}
	runtime.WindowUnminimise(a.ctx)
	runtime.WindowShow(a.ctx)
}

func (a *DesktopApp) QuitApp() {
	a.shutdownOnce.Do(func() {
		a.engine.Shutdown()
		tray.Quit()
	})
	if a.ctx != nil {
		runtime.Quit(a.ctx)
	}
}

// CallAPI executes local engine APIs directly in-process over Wails IPC.
func (a *DesktopApp) CallAPI(method, path, bodyJSON string) (string, error) {
	return a.engine.CallAPI(method, path, bodyJSON)
}

// CopyMarkdownReport copies a sanitized Markdown diagnostic report to the OS clipboard.
func (a *DesktopApp) CopyMarkdownReport() error {
	if a.ctx == nil {
		return nil
	}
	return runtime.ClipboardSetText(a.ctx, a.engine.MarkdownReport())
}

// SaveMarkdownReport opens a native Windows save dialog to export the Markdown report.
func (a *DesktopApp) SaveMarkdownReport() (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "导出 Claude 环境体检报告",
		DefaultFilename: "claude-env-report.md",
		Filters: []runtime.FileFilter{
			{DisplayName: "Markdown 文档 (*.md)", Pattern: "*.md"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := os.WriteFile(path, []byte(a.engine.MarkdownReport()), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// SaveAuditCSV opens a native Windows save dialog to export the 48h connection audit CSV.
func (a *DesktopApp) SaveAuditCSV() (string, error) {
	if a.ctx == nil {
		return "", nil
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "导出 48h 连接审计日志",
		DefaultFilename: "claude-env-audit.csv",
		Filters: []runtime.FileFilter{
			{DisplayName: "CSV 文件 (*.csv)", Pattern: "*.csv"},
		},
	})
	if err != nil || path == "" {
		return "", err
	}
	if err := os.WriteFile(path, []byte(a.engine.ExportAuditCSV()), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (a *DesktopApp) GetVersion() string {
	return webui.AppVersion
}
