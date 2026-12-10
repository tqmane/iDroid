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
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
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
	if !reflect.DeepEqual(lds[irisinJobKey], irisinJob()) {
		t.Errorf("irisin job = %#v, want %#v", lds[irisinJobKey], irisinJob())
	}
}

func TestEnsureOwnJobsNoCache(t *testing.T) {
	if err := ensureOwnJobs(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestPruneLaunchdKeepsWidgetAndNetworkDaemons(t *testing.T) {
	keptOnDemand := []string{
		"com.apple.chronod",
		"com.apple.liveactivitiesd",
		"com.apple.linkd",
		"com.apple.siriappintentsd",
		"com.apple.remoteappintentsd",
		"com.apple.symptomsd",
	}
	lds := map[string]any{}
	for _, label := range keptOnDemand {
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
}

func TestPruneLaunchdMDNSResponderAndSocketProxies(t *testing.T) {
	lds := map[string]any{
		"/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist": map[string]any{
			"Label":   "com.apple.mDNSResponder.reloaded",
			"Program": "/usr/sbin/mDNSResponder",
			"Sockets": map[string]any{
				"Listeners": map[string]any{"SockPathName": "/var/run/mDNSResponder"},
			},
			"MachServices": map[string]any{"com.apple.dnssd.service": true},
		},
		"/System/Library/LaunchDaemons/com.apple.PurpleReverseProxy.plist": map[string]any{
			"Label":   "com.apple.PurpleReverseProxy",
			"Program": "/usr/libexec/PurpleReverseProxy",
			"Sockets": map[string]any{
				"notify": map[string]any{"SockNodeName": "localhost", "SockServiceName": "1083"},
			},
		},
		"/System/Library/LaunchDaemons/com.apple.ftp-proxy-embedded.plist": map[string]any{
			"Label":   "com.apple.ftp-proxy-embedded",
			"Program": "/usr/libexec/ftp-proxy",
		},
		"/System/Library/LaunchDaemons/bootps.plist": map[string]any{
			"Label":   "com.apple.bootpd",
			"Program": "/usr/libexec/bootpd",
		},
		"/System/Library/LaunchDaemons/com.apple.racoon.plist": map[string]any{
			"Label":   "com.apple.racoon",
			"Program": "/usr/sbin/racoon",
		},
		"/System/Library/LaunchDaemons/com.apple.customondemand.plist": map[string]any{
			"Label":        "com.apple.customondemand",
			"Program":      "/usr/libexec/customondemand",
			"RunAtLoad":    true,
			"Sockets":      map[string]any{"Listeners": map[string]any{}},
			"MachServices": map[string]any{"com.apple.customondemand": true},
		},
	}
	doc := map[string]any{"LaunchDaemons": lds}
	pruneLaunchdDoc(doc)

	mdnsRaw, ok := lds["/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist"]
	if !ok {
		t.Fatal("mDNSResponder was removed")
	}
	mdns := mdnsRaw.(map[string]any)
	if _, hasSock := mdns["Sockets"]; hasSock {
		t.Error("mDNSResponder kept launchd Sockets")
	}
	if mdns["RunAtLoad"] != true || mdns["KeepAlive"] != true {
		t.Errorf("mDNSResponder RunAtLoad=%v KeepAlive=%v", mdns["RunAtLoad"], mdns["KeepAlive"])
	}
	if _, hasMach := mdns["MachServices"]; !hasMach {
		t.Error("mDNSResponder lost MachServices")
	}

	for _, key := range []string{
		"/System/Library/LaunchDaemons/com.apple.PurpleReverseProxy.plist",
		"/System/Library/LaunchDaemons/com.apple.ftp-proxy-embedded.plist",
		"/System/Library/LaunchDaemons/bootps.plist",
		"/System/Library/LaunchDaemons/com.apple.racoon.plist",
	} {
		if _, exists := lds[key]; exists {
			t.Errorf("%s should have been pruned", key)
		}
	}

	custom := lds["/System/Library/LaunchDaemons/com.apple.customondemand.plist"].(map[string]any)
	if _, hasSock := custom["Sockets"]; hasSock {
		t.Error("non-core daemon kept Sockets")
	}
}
