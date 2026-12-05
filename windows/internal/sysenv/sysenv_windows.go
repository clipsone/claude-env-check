//go:build windows

package sysenv

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetExtendedTcpTable        = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetUserDefaultLocaleName   = modKernel32.NewProc("GetUserDefaultLocaleName")
	procGetSystemDefaultLocaleName = modKernel32.NewProc("GetSystemDefaultLocaleName")
)

const (
	afInet                 = 2
	tcpTableOwnerPIDListen = 3
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// ReadSystemProxy reads Windows WinINet registry proxy settings (HKCU\...\Internet Settings).
// Falls back to process/registry environment variables if WinINet ProxyEnable is off.
func ReadSystemProxy() SystemProxyConfig {
	cfg := SystemProxyConfig{Protocol: ProtoDirect}
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		enable, _, _ := k.GetIntegerValue("ProxyEnable")
		server, _, _ := k.GetStringValue("ProxyServer")
		override, _, _ := k.GetStringValue("ProxyOverride")
		pac, _, _ := k.GetStringValue("AutoConfigURL")

		cfg.RawServer = strings.TrimSpace(server)
		cfg.Override = strings.TrimSpace(override)
		cfg.AutoConfigURL = strings.TrimSpace(pac)

		if enable != 0 && cfg.RawServer != "" {
			u, h, p, pr := ParseWindowsProxyServer(cfg.RawServer)
			if u != "" {
				cfg.Enabled = true
				cfg.ProxyURL = u
				cfg.Host = h
				cfg.Port = p
				cfg.Protocol = pr
				cfg.Source = "Windows 系统代理 (WinINet)"
				return cfg
			}
		}
	}

	if envCfg := ParseEnvProxy(os.Getenv); envCfg.Enabled {
		if cfg.AutoConfigURL != "" && envCfg.AutoConfigURL == "" {
			envCfg.AutoConfigURL = cfg.AutoConfigURL
		}
		return envCfg
	}
	return cfg
}

// ReadSystemDNS uses Win32 GetAdaptersAddresses (zero subprocesses) to list active DNS servers.
func ReadSystemDNS() []string {
	var size uint32 = 16384
	buf := make([]byte, size)
	flags := uint32(windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_UNICAST)
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		err = windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			buf = make([]byte, size)
			continue
		}
		break
	}
	if err != nil || size == 0 {
		return nil
	}

	seen := map[string]bool{}
	var v4, v6 []string
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			sa, err := dns.Address.Sockaddr.Sockaddr()
			if err != nil || sa == nil {
				continue
			}
			var ip net.IP
			switch s := sa.(type) {
			case *syscall.SockaddrInet4:
				ip = net.IP(s.Addr[:])
			case *syscall.SockaddrInet6:
				ip = net.IP(s.Addr[:])
				// Ignore Windows stateless site-local placeholder fec0:0:0:ffff::1/2/3
				if strings.HasPrefix(strings.ToLower(ip.String()), "fec0:0:0:ffff:") {
					continue
				}
			}
			if ip == nil {
				continue
			}
			ipStr := ip.String()
			if seen[ipStr] {
				continue
			}
			seen[ipStr] = true
			if ip.To4() != nil {
				v4 = append(v4, ipStr)
			} else {
				v6 = append(v6, ipStr)
			}
		}
	}
	return append(v4, v6...)
}

// ListLoopbackTCPListeners enumerates local IPv4 TCP listeners (127.0.0.1 / 0.0.0.0) with their process names via Win32 APIs.
func ListLoopbackTCPListeners() []TCPListener {
	var size uint32
	r1, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDListen, 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size == 0 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ = procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDListen, 0)
	if r1 != 0 {
		return nil
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	if uintptr(len(buf)) < 4+uintptr(count)*rowSize {
		return nil
	}

	if count == 0 {
		return nil
	}
	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), int(count))
	procNames := snapshotProcessNames()
	seen := map[int]bool{}
	var out []TCPListener
	for i := range rows {
		row := &rows[i]
		// LocalAddr is network byte order in uint32 (little endian on x64: octet0 = low byte)
		b0 := byte(row.LocalAddr & 0xFF)
		b1 := byte((row.LocalAddr >> 8) & 0xFF)
		b2 := byte((row.LocalAddr >> 16) & 0xFF)
		b3 := byte((row.LocalAddr >> 24) & 0xFF)
		isLoopbackOrAll := (b0 == 127 && b1 == 0 && b2 == 0 && b3 == 1) || (b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0)
		if !isLoopbackOrAll {
			continue
		}
		port := int(((row.LocalPort & 0xFF) << 8) | ((row.LocalPort >> 8) & 0xFF))
		if port < 1 || port > 65535 || seen[port] {
			continue
		}
		seen[port] = true
		pName := procNames[row.OwningPID]
		fullPath := queryProcessImagePath(row.OwningPID)
		if pName == "" && fullPath != "" {
			pName = filepath.Base(fullPath)
		}
		out = append(out, TCPListener{
			Port:        port,
			PID:         row.OwningPID,
			ProcessName: pName,
			CommandPath: fullPath,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func snapshotProcessNames() map[uint32]string {
	m := map[uint32]string{}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return m
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return m
	}
	for {
		m[pe.ProcessID] = windows.UTF16ToString(pe.ExeFile[:])
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return m
}

func queryProcessImagePath(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// IsProcessRunningByName checks running Windows processes by case-insensitive executable name (e.g. "claude.exe").
func IsProcessRunningByName(exeNames ...string) bool {
	if len(exeNames) == 0 {
		return false
	}
	want := map[string]bool{}
	for _, n := range exeNames {
		want[strings.ToLower(strings.TrimSpace(n))] = true
	}
	for _, name := range snapshotProcessNames() {
		if want[strings.ToLower(name)] {
			return true
		}
	}
	return false
}

func ReadPlatformInfo() PlatformInfo {
	info := PlatformInfo{
		OSName:    "Windows",
		OSVersion: "amd64",
		SystemDNS: ReadSystemDNS(),
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		prod, _, _ := k.GetStringValue("ProductName")
		disp, _, _ := k.GetStringValue("DisplayVersion")
		if disp == "" {
			disp, _, _ = k.GetStringValue("ReleaseId")
		}
		buildStr, _, _ := k.GetStringValue("CurrentBuildNumber")
		ubr, _, _ := k.GetIntegerValue("UBR")
		info.OSName, info.OSVersion = FormatWindowsBuildVersion(prod, disp, buildStr, uint32(ubr))
		info.BuildNumber = buildStr
	}

	buf := make([]uint16, 85)
	if n, _, _ := procGetUserDefaultLocaleName.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n > 0 {
		info.Locale = windows.UTF16ToString(buf[:n])
		info.Language = info.Locale
	}
	if info.Locale == "" {
		if n, _, _ := procGetSystemDefaultLocaleName.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf))); n > 0 {
			info.Locale = windows.UTF16ToString(buf[:n])
			info.Language = info.Locale
		}
	}
	return info
}

// ReadRegistryEnvOverrides inspects Windows User and Machine persistent Environment registry keys for proxy/Claude overrides.
func ReadRegistryEnvOverrides(keys []string) []EnvOverride {
	var out []EnvOverride
	readKey := func(root registry.Key, subkey, scope string) {
		k, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE)
		if err != nil {
			return
		}
		defer k.Close()
		names, err := k.ReadValueNames(-1)
		if err != nil {
			return
		}
		wanted := map[string]bool{}
		for _, kw := range keys {
			wanted[strings.ToUpper(kw)] = true
		}
		for _, name := range names {
			if !wanted[strings.ToUpper(name)] {
				continue
			}
			val, _, err := k.GetStringValue(name)
			if err != nil || strings.TrimSpace(val) == "" {
				continue
			}
			out = append(out, EnvOverride{Scope: scope, Key: name, Value: strings.TrimSpace(val)})
		}
	}
	readKey(registry.CURRENT_USER, `Environment`, "userRegistry")
	readKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "machineRegistry")
	return out
}

// HideCmdWindow prevents console window flashes when launching subprocesses from a windowsgui binary.
func HideCmdWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
}

// ReadAutoStart checks HKCU\...\Run via Win32 Registry API (zero reg.exe subprocesses).
func ReadAutoStart(valueName string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(valueName)
	return err == nil && strings.TrimSpace(val) != ""
}

// WriteAutoStart sets or deletes HKCU\...\Run via Win32 Registry API (zero reg.exe subprocesses).
func WriteAutoStart(valueName string, enabled bool, exePath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !enabled {
		err = k.DeleteValue(valueName)
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	return k.SetStringValue(valueName, fmt.Sprintf(`"%s" --silent`, exePath))
}
