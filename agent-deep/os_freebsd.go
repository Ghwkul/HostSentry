//go:build freebsd

package main

import (
	"bufio"
	"bytes"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func collectOSContext() AssetContext {
	ctx := AssetContext{
		OSFamily: "freebsd",
		Distro:   "freebsd",
		Arch:     runtime.GOARCH,
	}
	if out, err := exec.Command("freebsd-version", "-u").Output(); err == nil {
		ctx.DistroRelease = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("freebsd-version", "-k").Output(); err == nil {
		ctx.KernelVersion = strings.TrimSpace(string(out))
	}
	return ctx
}

func collectHotfixes() ([]InventoryItem, string) {
	return nil, "ok"
}

func collectPackages() ([]InventoryItem, string) {
	out, err := exec.Command("pkg", "query", "%n\t%v\t%q").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) < 2 || parts[0] == "" {
			continue
		}
		arch := ""
		if len(parts) >= 3 {
			arch = parts[2]
		}
		items = append(items, InventoryItem{
			Ecosystem: "pkg",
			Name:      parts[0],
			SourcePkg: parts[0],
			Version:   parts[1],
			EVR:       parts[1],
			Arch:      arch,
		})
	}
	return items, "ok"
}

func collectServices() ([]InventoryItem, string) {
	out, err := exec.Command("service", "-e").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if p == "" {
			continue
		}
		items = append(items, InventoryItem{
			Name:        filepath.Base(p),
			Version:     "enabled",
			InstallPath: p,
			Ecosystem:   "freebsd",
		})
	}
	return items, "ok"
}

func collectProcesses() ([]InventoryItem, string) {
	out, err := exec.Command("ps", "-axo", "pid=,comm=,args=").Output()
	if err != nil {
		return nil, "partial"
	}
	var items []InventoryItem
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) < 2 {
			continue
		}
		cmd := ""
		if len(fields) > 2 {
			cmd = strings.Join(fields[2:], " ")
			if len(cmd) > 256 {
				cmd = cmd[:256]
			}
		}
		items = append(items, InventoryItem{
			Name:        filepath.Base(fields[1]),
			Version:     "running",
			InstallPath: fields[1],
			Metadata:    map[string]any{"pid": fields[0], "cmdline": cmd},
		})
		if len(items) >= 2000 {
			break
		}
	}
	return items, "ok"
}

func defaultScanRoots() []string {
	return []string{"/"}
}
