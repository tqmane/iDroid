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

func TestPruneLaunchdKeepsWidgetAndNetworkServices(t *testing.T) {
	keptOnDemand := []string{
		"com.apple.chronod",
		"com.apple.linkd",
		"com.apple.siriappintentsd",
		"com.apple.remoteappintentsd",
		"com.apple.liveactivitiesd",
		"com.apple.symptomsd",
	}
	prunedBlockers := []string{}
	lds := map[string]any{}
	for _, label := range append(append([]string{}, keptOnDemand...), prunedBlockers...) {
		lds["/System/Library/LaunchDaemons/"+label+".plist"] = map[string]any{
			"Label":        label,
			"Program":      "/usr/libexec/" + label,
			"RunAtLoad":    true,
			"MachServices": map[string]any{label: true},
			"LaunchEvents": map[string]any{"test-event": true},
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
		_, hasEvents := job["LaunchEvents"]
		if launchdEventKeepLabels[label] && !hasEvents {
			t.Errorf("%s lost LaunchEvents", label)
		}
		if !launchdEventKeepLabels[label] && hasEvents {
			t.Errorf("%s kept LaunchEvents", label)
		}
	}
	for _, label := range prunedBlockers {
		key := "/System/Library/LaunchDaemons/" + label + ".plist"
		if _, exists := lds[key]; exists {
			t.Errorf("%s should be pruned so Preferences.app does not hang", label)
		}
	}

	dir := t.TempDir()
	preDisabled := map[string]any{}
	for _, label := range keptOnDemand {
		preDisabled[label] = true
	}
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
	for _, label := range keptOnDemand {
		if _, still := after[label]; still {
			t.Errorf("%s remained in disabled.plist", label)
		}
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

// `fwprep job` on a root an older fwprep pruned, stamped or not: chronod and the posters come
// back, without a firmware install.
func TestJobRepruneOldRoot(t *testing.T) {
	for _, stamp := range []string{"p1-2-v3\n", ""} {
		repruneOldRoot(t, stamp)
	}
}

// pruneLaunchdCache alone, as a failure after it would leave the cache: iDroid's jobs are in it.
func TestPruneKeepsOwnJobs(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	raw, _ := os.ReadFile(cache)
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["LaunchDaemons"].(map[string]any)[installerJobKey] == nil {
		t.Error("installer job missing after prune")
	}
}

func repruneOldRoot(t *testing.T, stamp string) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	db := filepath.Join(root, "private/var/db/com.apple.xpc.launchd")
	for _, d := range []string{xpc, db} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const chronodKey = "/System/Library/LaunchDaemons/com.apple.chronod.plist"
	const poster = "/System/Library/ExtensionKit/Extensions/CollectionsPoster.appex"
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache+".orig", map[string]any{
		"LaunchDaemons": map[string]any{chronodKey: map[string]any{
			"Label": "com.apple.chronod", "RunAtLoad": true,
			"MachServices": map[string]any{"com.apple.chronoservices": true}}},
		"AppExtensions": map[string]any{poster: map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	// As the older prune left it.
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}, "AppExtensions": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if stamp != "" {
		if err := os.WriteFile(filepath.Join(xpc, ".launchd.pruned"), []byte(stamp), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writePlist(filepath.Join(db, "disabled.plist"), map[string]any{"com.apple.chronod": true}); err != nil {
		t.Fatal(err)
	}
	if err := jobCmd([]string{"-root", root}); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	raw, _ := os.ReadFile(cache)
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	job, ok := doc["LaunchDaemons"].(map[string]any)[chronodKey].(map[string]any)
	if !ok || job["RunAtLoad"] != nil || job["MachServices"] == nil {
		t.Errorf("chronod job = %#v, want on demand", job)
	}
	if doc["LaunchDaemons"].(map[string]any)[installerJobKey] == nil {
		t.Error("installer job missing")
	}
	if _, ok := doc["AppExtensions"].(map[string]any)[poster]; !ok {
		t.Error("poster extension still pruned")
	}
	var disabled map[string]any
	raw, _ = os.ReadFile(filepath.Join(db, "disabled.plist"))
	if _, err := plist.Unmarshal(raw, &disabled); err != nil {
		t.Fatal(err)
	}
	if _, ok := disabled["com.apple.chronod"]; ok {
		t.Error("chronod still in disabled.plist")
	}
	if b, _ := os.ReadFile(filepath.Join(xpc, ".launchd.pruned")); string(b) != launchdPruneVersion {
		t.Errorf("stamp = %q", b)
	}
}

// disableDaemons writes via temp+rename, so a failing update leaves existing overrides intact.
func TestDisableDaemonsPreservesExistingOnFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
	db := filepath.Join(t.TempDir(), "com.apple.xpc.launchd")
	if err := os.MkdirAll(db, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(db, "disabled.plist")
	if err := writePlist(path, map[string]any{
		"com.apple.chronod": true,
		"com.example.kept":  true,
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(db, 0o755)

	if err := disableDaemons(db); err == nil {
		t.Fatal("expected error writing into read-only directory")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("disabled.plist was modified on failed write")
	}
	if _, err := os.Stat(filepath.Join(db, "disabled.migrated")); !os.IsNotExist(err) {
		t.Errorf("disabled.migrated created despite failed write: %v", err)
	}
}
