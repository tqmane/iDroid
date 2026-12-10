// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestEnsureOwnJobs(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	firmware := map[string]any{"Label": "com.apple.lsd", "Program": "/usr/libexec/lsd"}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.apple.lsd.plist": firmware}}); err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnJobs(root); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds := doc["LaunchDaemons"].(map[string]any)
	if !reflect.DeepEqual(lds[installerJobKey], installerJob()) {
		t.Errorf("installer job = %#v", lds[installerJobKey])
	}
	if _, hasIrisin := lds[irisinJobKey]; hasIrisin {
		t.Errorf("irisin job should not be added without irisind binary")
	}
	if !reflect.DeepEqual(lds["/System/Library/LaunchDaemons/com.apple.lsd.plist"], firmware) {
		t.Errorf("firmware job changed: %#v", lds["/System/Library/LaunchDaemons/com.apple.lsd.plist"])
	}

	// Once there, the cache is left as it is.
	st, _ := os.Stat(cache)
	if err := os.Chtimes(cache, st.ModTime().Add(-3600e9), st.ModTime().Add(-3600e9)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(cache)
	if err := ensureOwnJobs(root); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(cache)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("the cache was written again")
	}
}

func TestEnsureOwnJobsWithIrisin(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	irisind := filepath.Join(root, "private/var/jb/usr/libexec/irisind")
	if err := os.MkdirAll(filepath.Dir(irisind), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(irisind, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{
		legacyIrisinJobKey: irisinJob(),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnJobs(root); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds := doc["LaunchDaemons"].(map[string]any)
	if irisinJobKey != "/System/Library/LaunchDaemons/wiki.qaq.irisind.plist" {
		t.Fatalf("irisinJobKey = %q, must live under /System/Library/LaunchDaemons/", irisinJobKey)
	}
	if _, stillLegacy := lds[legacyIrisinJobKey]; stillLegacy {
		t.Errorf("legacy %s entry was not removed", legacyIrisinJobKey)
	}
	if !reflect.DeepEqual(lds[irisinJobKey], irisinJob()) {
		t.Errorf("irisin job = %#v, want %#v", lds[irisinJobKey], irisinJob())
	}
}

func TestEnsureOwnJobsNoCache(t *testing.T) {
	if err := ensureOwnJobs(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestPruneLaunchdKeepsChronodAndDisablesSettingsBlockers(t *testing.T) {
	keptOnDemand := []string{
		"com.apple.chronod",
	}
	prunedBlockers := []string{
		"com.apple.bluetoothd",
		"com.apple.linkd",
		"com.apple.siriappintentsd",
		"com.apple.remoteappintentsd",
		"com.apple.liveactivitiesd",
		"com.apple.symptomsd",
	}
	lds := map[string]any{}
	for _, label := range append(append([]string{}, keptOnDemand...), prunedBlockers...) {
		lds["/System/Library/LaunchDaemons/"+label+".plist"] = map[string]any{
			"Label":        label,
			"Program":      "/usr/libexec/" + label,
			"RunAtLoad":    true,
			"MachServices": map[string]any{label: true},
		}
	}
	doc := map[string]any{"LaunchDaemons": lds}
	pruneLaunchdDoc(doc)
	for _, label := range keptOnDemand {
		key := "/System/Library/LaunchDaemons/" + label + ".plist"
		raw, ok := lds[key]
		if !ok {
			t.Fatalf("%s was pruned from LaunchDaemons", label)
		}
		job := raw.(map[string]any)
		if _, eager := job["RunAtLoad"]; eager {
			t.Errorf("%s kept RunAtLoad", label)
		}
		if _, hasMach := job["MachServices"]; !hasMach {
			t.Errorf("%s lost MachServices", label)
		}
	}
	for _, label := range prunedBlockers {
		key := "/System/Library/LaunchDaemons/" + label + ".plist"
		if _, exists := lds[key]; exists {
			t.Errorf("%s should be pruned so Preferences.app does not hang", label)
		}
	}

	dir := t.TempDir()
	preDisabled := map[string]any{"com.apple.chronod": true}
	if err := writePlist(filepath.Join(dir, "disabled.plist"), preDisabled); err != nil {
		t.Fatal(err)
	}
	if err := disableDaemons(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "disabled.plist"))
	if err != nil {
		t.Fatal(err)
	}
	var after map[string]any
	if _, err := plist.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	if _, still := after["com.apple.chronod"]; still {
		t.Error("com.apple.chronod remained in disabled.plist")
	}
	for _, label := range prunedBlockers {
		if after[label] != true {
			t.Errorf("%s missing from disabled.plist", label)
		}
	}
}

func TestDNSJob(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "System/Library/xpc/launchd.plist")
	daemon := filepath.Join(root, "usr/libexec/idroid-dns")
	for _, file := range []string{cache, daemon} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const service = "com.apple.dnssd.service"
	const control = "com.apple.mDNSResponder.control"
	mdns := map[string]any{"MachServices": map[string]any{service: true, control: true}}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{mdnsJobKey: mdns}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemon, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, installed := range []bool{true, true, false} {
		if !installed {
			if err := os.Remove(daemon); err != nil {
				t.Fatal(err)
			}
		}
		if err := ensureOwnJobs(root); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(cache)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		jobs := doc["LaunchDaemons"].(map[string]any)
		services := jobs[mdnsJobKey].(map[string]any)["MachServices"].(map[string]any)
		job, ok := jobs[dnsJobKey].(map[string]any)
		if ok != installed || services[control] != true || (services[service] == true) == installed {
			t.Fatalf("installed=%t: DNS job %#v, mDNS services %#v", installed, job, services)
		}
		if installed && job["MachServices"].(map[string]any)[service] != true {
			t.Fatal("bridge did not claim DNS-SD")
		}
	}
}
