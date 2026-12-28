package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const windowsTaskName = "PatchGuardAgent"

// InstallBootService configures the agent to start automatically on OS boot
// and starts it immediately using the persisted state & server URL.
func InstallBootService(statePath string, interval string) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	exePath, _ = filepath.Abs(exePath)
	absState, _ := filepath.Abs(statePath)

	switch runtime.GOOS {
	case "windows":
		cmdArg := fmt.Sprintf(`"%s" --state "%s" --interval %s`, exePath, absState, interval)
		out, err := exec.Command("schtasks", "/Create",
			"/TN", windowsTaskName,
			"/SC", "ONSTART",
			"/RU", "SYSTEM",
			"/RL", "HIGHEST",
			"/TR", cmdArg,
			"/F",
		).CombinedOutput()
		if err != nil {
			return fmt.Errorf("schtasks create failed (run as Administrator): %w — %s", err, strings.TrimSpace(string(out)))
		}
		// Start immediately in background.
		_, _ = exec.Command("schtasks", "/Run", "/TN", windowsTaskName).CombinedOutput()
		return nil

	case "linux":
		unit := fmt.Sprintf(`[Unit]
Description=PatchGuard Continuous CVE & Inventory Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s --state %s --interval %s
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`, exePath, absState, interval)
		const unitPath = "/etc/systemd/system/patchguard-agent.service"
		if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
			return fmt.Errorf("write %s (run with sudo): %w", unitPath, err)
		}
		if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl daemon-reload: %w — %s", err, strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("systemctl", "enable", "--now", "patchguard-agent").CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl enable --now: %w — %s", err, strings.TrimSpace(string(out)))
		}
		return nil

	case "darwin":
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.patchguard.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>--state</string><string>%s</string>
    <string>--interval</string><string>%s</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/patchguard-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/patchguard-agent.err.log</string>
</dict>
</plist>
`, exePath, absState, interval)
		const plistPath = "/Library/LaunchDaemons/com.patchguard.agent.plist"
		if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
			return fmt.Errorf("write %s (run with sudo): %w", plistPath, err)
		}
		_, _ = exec.Command("launchctl", "unload", plistPath).CombinedOutput()
		if out, err := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err != nil {
			return fmt.Errorf("launchctl load: %w — %s", err, strings.TrimSpace(string(out)))
		}
		return nil

	case "freebsd":
		rcScript := fmt.Sprintf(`#!/bin/sh
# PROVIDE: patchguard_agent
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr
name="patchguard_agent"
rcvar="patchguard_agent_enable"
command="/usr/sbin/daemon"
command_args="-f -p /var/run/patchguard_agent.pid %s --state %s --interval %s"
pidfile="/var/run/patchguard_agent.pid"
load_rc_config $name
run_rc_command "$1"
`, exePath, absState, interval)
		const rcPath = "/usr/local/etc/rc.d/patchguard_agent"
		if err := os.WriteFile(rcPath, []byte(rcScript), 0o755); err != nil {
			return fmt.Errorf("write %s (run as root): %w", rcPath, err)
		}
		_, _ = exec.Command("sysrc", "patchguard_agent_enable=YES").CombinedOutput()
		if out, err := exec.Command("service", "patchguard_agent", "restart").CombinedOutput(); err != nil {
			return fmt.Errorf("service start: %w — %s", err, strings.TrimSpace(string(out)))
		}
		return nil

	default:
		return fmt.Errorf("auto-start service install not supported on %s", runtime.GOOS)
	}
}

// UninstallBootService stops and removes the OS auto-start service/task.
func UninstallBootService() error {
	switch runtime.GOOS {
	case "windows":
		_, _ = exec.Command("schtasks", "/End", "/TN", windowsTaskName).CombinedOutput()
		out, err := exec.Command("schtasks", "/Delete", "/TN", windowsTaskName, "/F").CombinedOutput()
		if err != nil {
			return fmt.Errorf("schtasks delete: %w — %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	case "linux":
		_, _ = exec.Command("systemctl", "disable", "--now", "patchguard-agent").CombinedOutput()
		_ = os.Remove("/etc/systemd/system/patchguard-agent.service")
		_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
		return nil
	case "darwin":
		const plistPath = "/Library/LaunchDaemons/com.patchguard.agent.plist"
		_, _ = exec.Command("launchctl", "unload", "-w", plistPath).CombinedOutput()
		_ = os.Remove(plistPath)
		return nil
	case "freebsd":
		_, _ = exec.Command("service", "patchguard_agent", "stop").CombinedOutput()
		_, _ = exec.Command("sysrc", "-x", "patchguard_agent_enable").CombinedOutput()
		_ = os.Remove("/usr/local/etc/rc.d/patchguard_agent")
		return nil
	default:
		return fmt.Errorf("unsupported OS %s", runtime.GOOS)
	}
}
