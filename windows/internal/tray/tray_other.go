//go:build !windows

package tray

type Callbacks struct {
	OnOpen    func()
	OnRecheck func()
	OnTrip    func()
	OnQuit    func()
}

func StartAsync(tooltip string, cb Callbacks) {}
func Run(tooltip string, cb Callbacks)        {}
func UpdateTooltip(tooltip string)            {}
func Quit()                                   {}
