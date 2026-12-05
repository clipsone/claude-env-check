package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/clipsone/claude-env-check/windows/internal/tray"
	"github.com/clipsone/claude-env-check/windows/internal/webui"
	"github.com/clipsone/claude-env-check/windows/internal/workbench"
)

func main() {
	silent := flag.Bool("silent", false, "Start silently in system tray and auto-start guard when proxy is ready")
	webMode := flag.Bool("web", false, "Run legacy local HTTP server + browser mode instead of native desktop window")
	noBrowser := flag.Bool("no-browser", false, "Do not open browser automatically when using --web")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("Claude Environment Check (Windows) v%s\n", webui.AppVersion)
		return
	}

	engine := webui.NewEngine()

	// Optional fallback for headless/browser troubleshooting (--web)
	if *webMode {
		url, err := engine.StartHTTPServer()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to start local dashboard: %v\n", err)
			os.Exit(1)
		}
		if *silent {
			go engine.AutoStartGuardIfReady()
		} else if !*noBrowser {
			workbench.OpenURL(url)
		}
		tray.Run("Claude 环境体检 v"+webui.AppVersion, tray.Callbacks{
			OnOpen:    func() { workbench.OpenURL(url) },
			OnRecheck: func() { engine.RecheckGuard(false) },
			OnTrip:    func() { engine.ManualTrip() },
			OnQuit:    func() { engine.Shutdown() },
		})
		return
	}

	assetsFS, err := fs.Sub(webui.Assets, "assets")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load embedded UI assets: %v\n", err)
		os.Exit(1)
	}

	app := NewDesktopApp(engine, *silent)

	webviewDataDir := ""
	if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
		webviewDataDir = filepath.Join(localApp, "ClaudeEnvironmentCheck", "WebView2")
		_ = os.MkdirAll(webviewDataDir, 0o700)
	}

	err = wails.Run(&options.App{
		Title:             "Claude 环境体检 v" + webui.AppVersion,
		Width:             1160,
		Height:            840,
		MinWidth:          920,
		MinHeight:         640,
		StartHidden:       *silent,
		HideWindowOnClose: true,
		BackgroundColour:  &options.RGBA{R: 243, G: 246, B: 248, A: 255},
		AssetServer: &assetserver.Options{
			Assets: assetsFS,
		},
		OnStartup:  app.startup,
		OnShutdown: app.shutdown,
		Bind: []any{
			app,
		},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "local.claude-environment-check.windows.v1",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				app.ShowWindow()
			},
		},
		Windows: &windows.Options{
			Theme:               windows.SystemDefault,
			WebviewUserDataPath: webviewDataDir,
			OnResume:            engine.OnSystemResume,
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to launch desktop window: %v\n", err)
		engine.Shutdown()
		os.Exit(1)
	}
}
