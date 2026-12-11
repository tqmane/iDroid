// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestStageSystemApps(t *testing.T) {
	root := t.TempDir()
	staged := filepath.Join(root, "private/var/staged_system_apps")
	if err := os.MkdirAll(filepath.Join(staged, "Calculator.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "Calculator.app/Info.plist"), []byte("calc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(staged, "EmojiPoster.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, ".DS_Store"), []byte("ignore"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pre-existing non-colliding app in /Applications must remain untouched; pre-existing
	// pruned poster proxy apps in /Applications must be moved aside into .pruned.
	if err := os.MkdirAll(filepath.Join(root, "Applications/Preferences.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "Applications/PridePosterApp.app"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := stageSystemApps(root); err != nil {
		t.Fatalf("stageSystemApps: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "Applications/Calculator.app/Info.plist")); err != nil || string(b) != "calc" {
		t.Fatalf("moved app missing or wrong: %q, %v", string(b), err)
	}
	if _, err := os.Stat(filepath.Join(staged, "Calculator.app")); !os.IsNotExist(err) {
		t.Fatalf("staged Calculator.app still exists: %v", err)
	}
	for _, poster := range []string{"EmojiPoster.app", "PridePosterApp.app"} {
		if _, err := os.Stat(filepath.Join(root, "Applications", poster)); !os.IsNotExist(err) {
			t.Fatalf("poster proxy %s should not be in /Applications", poster)
		}
		if _, err := os.Stat(filepath.Join(staged, ".pruned", poster)); err != nil {
			t.Fatalf("poster proxy %s missing from .pruned: %v", poster, err)
		}
	}
	if _, err := os.Stat(filepath.Join(staged, ".DS_Store")); err != nil {
		t.Fatalf("non-.app file should be left alone: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "Applications/Preferences.app")); err != nil {
		t.Fatalf("existing /Applications app missing: %v", err)
	}

	// Second call must be a clean no-op.
	if err := stageSystemApps(root); err != nil {
		t.Fatalf("second stageSystemApps: %v", err)
	}

	// Re-staging over an existing /Applications/<App> replaces cleanly.
	if err := os.MkdirAll(filepath.Join(staged, "Calculator.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "Calculator.app/Info.plist"), []byte("calc2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stageSystemApps(root); err != nil {
		t.Fatalf("overwrite stageSystemApps: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "Applications/Calculator.app/Info.plist")); err != nil || string(b) != "calc2" {
		t.Fatalf("overwritten app wrong: %q, %v", string(b), err)
	}
}

func TestMarkMigrated(t *testing.T) {
	root := t.TempDir()
	v := filepath.Join(root, "private/var")
	if err := os.MkdirAll(filepath.Join(v, "mobile/Library/Preferences"), 0o755); err != nil {
		t.Fatal(err)
	}
	sysDir := filepath.Join(root, "System/Library/CoreServices")
	if err := os.MkdirAll(sysDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(filepath.Join(sysDir, "SystemVersion.plist"), map[string]any{
		"ProductBuildVersion": "24B156",
		"ProductVersion":      "27.2.1",
	}); err != nil {
		t.Fatal(err)
	}

	if err := markMigrated(root, v); err != nil {
		t.Fatalf("markMigrated: %v", err)
	}
	migPath := filepath.Join(v, "mobile/Library/Preferences/com.apple.migration.plist")
	b, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatalf("read migration plist: %v", err)
	}
	var got map[string]any
	if _, err := plist.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal migration plist: %v", err)
	}
	if got["LastSystemVersion"] != "24B156" {
		t.Fatalf("LastSystemVersion = %v, want 24B156", got["LastSystemVersion"])
	}
	res, ok := got["DMLastMigrationResults"].(map[string]any)
	if !ok || res["buildVersion"] != "24B156" || res["success"] != true {
		t.Fatalf("DMLastMigrationResults = %#v", got["DMLastMigrationResults"])
	}

	// Existing migration plist must be preserved across subsequent runs.
	if err := writePlist(migPath, map[string]any{"LastSystemVersion": "CUSTOM"}); err != nil {
		t.Fatal(err)
	}
	if err := markMigrated(root, v); err != nil {
		t.Fatalf("second markMigrated: %v", err)
	}
	b, _ = os.ReadFile(migPath)
	got = nil
	plist.Unmarshal(b, &got)
	if got["LastSystemVersion"] != "CUSTOM" {
		t.Fatalf("existing migration plist overwritten: %#v", got)
	}
}

func TestPruneLaunchdCache(t *testing.T) {
	// Guard against accidental duplicates or overlap between core keep and disabled sets.
	seen := make(map[string]bool, len(launchdDisabledLabels))
	for _, lbl := range launchdDisabledLabels {
		if seen[lbl] {
			t.Fatalf("duplicate label %q in launchdDisabledLabels", lbl)
		}
		seen[lbl] = true
		if launchdCoreKeepLabels[lbl] {
			t.Fatalf("label %q is in both launchdDisabledLabels and launchdCoreKeepLabels", lbl)
		}
	}

	seenAx := make(map[string]bool, len(launchdDisabledAppExtensions))
	for _, ax := range launchdDisabledAppExtensions {
		if seenAx[ax] {
			t.Fatalf("duplicate appex %q in launchdDisabledAppExtensions", ax)
		}
		seenAx[ax] = true
	}

	root := t.TempDir()
	// Missing launchd.plist is a clean no-op.
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("pruneLaunchdCache (missing): %v", err)
	}

	xpcDir := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origDoc := map[string]any{
		"VersionNumber": uint64(42),
		"AppExtensions": map[string]any{
			"/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex": map[string]any{"_executablePath": "mercury"},
			"/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex":   map[string]any{"_executablePath": "photos"},
		},
		"LaunchDaemons": map[string]any{
			"/System/Library/LaunchDaemons/com.apple.SpringBoard.plist": map[string]any{
				"Label":        "com.apple.SpringBoard",
				"RunAtLoad":    true,
				"KeepAlive":    true,
				"MachServices": map[string]any{"com.apple.springboard.services": true},
			},
			"/System/Library/LaunchDaemons/com.apple.coreduetd.plist": map[string]any{
				"Label":        "com.apple.coreduetd",
				"RunAtLoad":    true,
				"LaunchEvents": map[string]any{"com.apple.notifyd.matching": map[string]any{}},
				"MachServices": map[string]any{"com.apple.coreduetd": true},
			},
			"/System/Library/LaunchDaemons/com.apple.fairplayd.A2.plist": map[string]any{
				"Label":     "com.apple.fairplayd.A2",
				"KeepAlive": true,
			},
			"/System/Library/LaunchDaemons/com.apple.studentd.plist": map[string]any{
				"Label":     "com.apple.studentd",
				"RunAtLoad": true,
			},
			"/System/Library/LaunchDaemons/com.apple.powerlog.extended.plist": map[string]any{
				"Label":            "com.apple.powerlog.extended",
				"ProgramArguments": []any{"/usr/libexec/PerfPowerServicesExtended"},
				"KeepAlive":        true,
			},
			"/System/Library/LaunchDaemons/com.apple.mobile.installd.plist": map[string]any{
				"Label":        "com.apple.mobile.installd",
				"Program":      "/usr/libexec/installd",
				"RunAtLoad":    true,
				"KeepAlive":    map[string]any{"SuccessfulExit": false},
				"LaunchEvents": map[string]any{"com.apple.xpc.activity": map[string]any{}},
				"MachServices": map[string]any{"com.apple.mobile.installd": true},
			},
		},
	}
	cachePath := filepath.Join(xpcDir, "launchd.plist")
	if err := writePlist(cachePath, origDoc); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("pruneLaunchdCache: %v", err)
	}
	// Original backup preserved byte-for-byte.
	bakBytes, err := os.ReadFile(cachePath + ".orig")
	if err != nil || string(bakBytes) != string(origBytes) {
		t.Fatalf("launchd.plist.orig mismatch: err=%v", err)
	}

	b, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if _, err := plist.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal pruned: %v", err)
	}
	appex, ok := got["AppExtensions"].(map[string]any)
	if !ok {
		t.Fatalf("top-level AppExtensions lost: %#v", got["AppExtensions"])
	}
	if _, ok := appex["/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex"]; !ok {
		t.Fatalf("default MercuryPosterExtension was unexpectedly removed")
	}
	if _, ok := appex["/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex"]; ok {
		t.Fatalf("disabled PhotosPosterProvider was not removed from AppExtensions")
	}
	lds := got["LaunchDaemons"].(map[string]any)

	sb := lds["/System/Library/LaunchDaemons/com.apple.SpringBoard.plist"].(map[string]any)
	if sb["RunAtLoad"] != true || sb["KeepAlive"] != true {
		t.Fatalf("core SpringBoard modified: %#v", sb)
	}

	for _, removedKey := range []string{
		"/System/Library/LaunchDaemons/com.apple.coreduetd.plist",
		"/System/Library/LaunchDaemons/com.apple.fairplayd.A2.plist",
		"/System/Library/LaunchDaemons/com.apple.studentd.plist",
		"/System/Library/LaunchDaemons/com.apple.powerlog.extended.plist",
	} {
		if _, ok := lds[removedKey]; ok {
			t.Fatalf("%s was not removed from LaunchDaemons", removedKey)
		}
	}

	inst := lds["/System/Library/LaunchDaemons/com.apple.mobile.installd.plist"].(map[string]any)
	if inst["Disabled"] == true {
		t.Fatalf("installd should stay enabled on-demand, got Disabled=true")
	}
	for _, k := range []string{"RunAtLoad", "KeepAlive", "LaunchEvents"} {
		if _, ok := inst[k]; ok {
			t.Fatalf("installd still has %s", k)
		}
	}
	if _, ok := inst["MachServices"].(map[string]any); !ok {
		t.Fatalf("installd MachServices lost: %#v", inst)
	}
	if inst["Program"] != "/usr/libexec/installd" {
		t.Fatalf("installd Program changed: %#v", inst["Program"])
	}

	// Second call with matching stamp is a clean no-op; removing stamp re-prunes from .orig.
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("second pruneLaunchdCache: %v", err)
	}
	os.Remove(filepath.Join(xpcDir, ".launchd.pruned"))
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("re-prune from .orig: %v", err)
	}
}

func assertUniqueRegNodeIDs(t *testing.T, root *regNode) {
	t.Helper()
	seen := make(map[uint64]string)
	var walk func(n *regNode, path string)
	walk = func(n *regNode, path string) {
		cur := path + "/" + n.name
		if prev, dup := seen[n.id]; dup {
			t.Fatalf("duplicate registry node ID %#x between %s and %s", n.id, prev, cur)
		}
		seen[n.id] = cur
		for _, c := range n.children {
			walk(c, cur)
		}
	}
	walk(root, "")
}

func assertIOMFBProps(t *testing.T, root *regNode) {
	t.Helper()
	iomfb := findRegNodeByClass(root, "IOMobileFramebufferShim")
	if iomfb == nil {
		t.Fatal("missing IOMobileFramebufferShim node")
	}
	if v, i := iomfb.props.get("IOMFBDisplayExternal"); i < 0 || v != vBool(false) {
		t.Fatalf("IOMFBDisplayExternal = %#v, want false", v)
	}
	if v, i := iomfb.props.get("IOMFBSupportsICC"); i < 0 || v != vBool(false) {
		t.Fatalf("IOMFBSupportsICC = %#v, want false", v)
	}
	rawMax, i := iomfb.props.get("IOMFBMaxSrcPixels")
	if i < 0 {
		t.Fatal("missing IOMFBMaxSrcPixels on IOMobileFramebufferShim")
	}
	maxDict, ok := rawMax.(vDict)
	if !ok {
		t.Fatalf("IOMFBMaxSrcPixels is %T, want vDict", rawMax)
	}
	if v, j := maxDict.get("IOMFBCompressionSupport"); j < 0 || v != vNum(0) {
		t.Fatalf("IOMFBCompressionSupport = %#v, want vNum(0)", v)
	}
	if _, j := iomfb.props.get("IOMFBRGBMultiPlaneSupportKey"); j >= 0 {
		t.Fatal("IOMFBRGBMultiPlaneSupportKey must remain unset so 'b3a8' never maps to unsupported 'w40a'")
	}
}

func assertGraphicsPreferences(t *testing.T, root string) {
	t.Helper()
	for _, rel := range []string{
		"private/var/Managed Preferences/mobile/.GlobalPreferences.plist",
		"private/var/Managed Preferences/root/.GlobalPreferences.plist",
		"Library/Preferences/.GlobalPreferences.plist",
		"private/var/root/Library/Preferences/.GlobalPreferences.plist",
		"private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
	} {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		var got map[string]any
		if _, err := plist.Unmarshal(b, &got); err != nil {
			t.Fatalf("unmarshal %s: %v", rel, err)
		}
		for _, k := range []string{"CAEnableDeepFramebuffer", "CAEnableIOSurfaceCompression", "CAEnableFramebufferCompression"} {
			if got[k] != false {
				t.Fatalf("%s[%s] = %#v, want false", rel, k, got[k])
			}
		}
	}
}

func TestIPadRegistrySanitizationAndRefresh(t *testing.T) {
	// Synthetic iPad (J310AP) DeviceTree containing all iPad-specific quirks:
	// product.multiuser-sessions=1 (no oled-display), backlight spmi-backlight/use-trinity/
	// sync-backlight-off/backlight-update-policy=1, nub-spmi1/spmi-backlight, no core-brightness,
	// disp0.display-timing-info=[1024x600], dispext0/dcpext/..., filesystems.e-apfs, and chosen
	// non-placeholder chip-id/board-id/unique-chip-id.
	dt := &dtNode{
		props: []dtProp{
			{name: "name", value: []byte("device-tree\x00")},
			{name: "model", value: []byte("iPad14,1\x00")},
			{name: "target-sub-type", value: []byte("J310AP\x00")},
			{name: "compatible", value: []byte("J310AP\x00iPad14,1\x00AppleARM\x00")},
			{name: "serial-number", placeholder: true},
		},
		children: []*dtNode{
			{
				props: []dtProp{
					{name: "name", value: []byte("chosen\x00")},
					{name: "chip-id", value: make([]byte, 4)},
					{name: "board-id", value: make([]byte, 4)},
					{name: "unique-chip-id", value: make([]byte, 8)},
				},
			},
			{
				props: []dtProp{
					{name: "name", value: []byte("product\x00")},
					{name: "multiuser-sessions", value: u32(1)},
				},
			},
			{
				props: []dtProp{
					{name: "name", value: []byte("backlight\x00")},
					{name: "spmi-backlight", value: u32(1)},
					{name: "use-trinity", value: u32(1)},
					{name: "sync-backlight-off", value: u32(1)},
					{name: "backlight-update-policy", value: u32(1)},
				},
			},
			{
				props: []dtProp{
					{name: "name", value: []byte("filesystems\x00")},
					{name: "e-apfs", value: []byte{1}},
				},
			},
			{
				props: []dtProp{{name: "name", value: []byte("arm-io\x00")}},
				children: []*dtNode{
					{
						props: []dtProp{
							{name: "name", value: []byte("disp0\x00")},
							{name: "device_type", value: []byte("display-subsystem\x00")},
							{name: "display-timing-info", value: make([]byte, 32)},
						},
					},
					{
						props: []dtProp{{name: "name", value: []byte("nub-spmi1\x00")}},
						children: []*dtNode{
							{props: []dtProp{{name: "name", value: []byte("spmi-backlight\x00")}}},
						},
					},
					{props: []dtProp{{name: "name", value: []byte("dispext0\x00")}}},
					{props: []dtProp{{name: "name", value: []byte("dcpext\x00")}}},
					{props: []dtProp{{name: "name", value: []byte("dcpext-expert\x00")}}},
					{props: []dtProp{{name: "name", value: []byte("dart-dcpext\x00")}}},
					{props: []dtProp{{name: "name", value: []byte("dart-dispext0\x00")}}},
					{props: []dtProp{{name: "name", value: []byte("dp-audio1\x00")}}},
					{props: []dtProp{{name: "name", value: []byte("wlan\x00")}}},
				},
			},
		},
	}

	reg := buildRegistry(dt, false)
	assertUniqueRegNodeIDs(t, reg)
	assertIOMFBProps(t, reg)
	bin1 := serializeRegistry(reg)

	// Verify exact OSSerializeBinary round-trip bijection.
	roundTrip, err := deserializeRegistry(bin1)
	if err != nil {
		t.Fatalf("deserializeRegistry: %v", err)
	}
	bin2 := serializeRegistry(roundTrip)
	if !bytes.Equal(bin1, bin2) {
		t.Fatalf("OSSerializeBinary round-trip mismatch (%d vs %d bytes)", len(bin1), len(bin2))
	}
	assertIOMFBProps(t, roundTrip)

	tree := findRegNode(roundTrip, "device-tree")
	if tree == nil {
		t.Fatal("missing device-tree node")
	}
	if prod := findRegNode(tree, "product"); prod == nil {
		t.Fatal("missing product")
	} else {
		if _, i := prod.props.get("multiuser-sessions"); i >= 0 {
			t.Fatal("product still has multiuser-sessions")
		}
		if v, i := prod.props.get("oled-display"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(1)) {
			t.Fatalf("product oled-display = %v, want u32(1)", v)
		}
	}
	if bl := findRegNode(tree, "backlight"); bl == nil {
		t.Fatal("missing backlight")
	} else {
		for _, bad := range []string{"spmi-backlight", "use-trinity", "sync-backlight-off"} {
			if _, i := bl.props.get(bad); i >= 0 {
				t.Fatalf("backlight still has %s", bad)
			}
		}
		if v, i := bl.props.get("use-syncdbv"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(1)) {
			t.Fatalf("backlight use-syncdbv = %v, want u32(1)", v)
		}
		if v, i := bl.props.get("backlight-update-policy"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(4)) {
			t.Fatalf("backlight backlight-update-policy = %v, want u32(4)", v)
		}
	}
	if cb := findRegNode(tree, "core-brightness"); cb == nil {
		t.Fatal("missing core-brightness")
	} else if v, i := cb.props.get("syncdbv-supported"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(1)) {
		t.Fatalf("core-brightness syncdbv-supported = %v, want u32(1)", v)
	}
	if disp0 := findRegNode(tree, "disp0"); disp0 == nil {
		t.Fatal("missing disp0")
	} else if _, i := disp0.props.get("display-timing-info"); i >= 0 {
		t.Fatal("disp0 still has display-timing-info")
	}
	for _, dropped := range droppedDTNodes {
		if findRegNode(tree, dropped) != nil {
			t.Fatalf("unemulated node %s was not dropped", dropped)
		}
	}
	if chosen := findRegNode(tree, "chosen"); chosen == nil {
		t.Fatal("missing chosen")
	} else {
		if v, _ := chosen.props.get("display-scale"); !bytes.Equal([]byte(v.(vData)), u32(2)) {
			t.Fatalf("iPad display-scale = %x, want 2", v)
		}
		if v, _ := chosen.props.get("chip-id"); !bytes.Equal([]byte(v.(vData)), make([]byte, 4)) {
			t.Fatalf("chosen chip-id = %x, want 0", v)
		}
	}

	// Simulate an older root without firmware/ left on disk (dirty registry.bin + legacy
	// /Applications/irisin.app symlink + corrupt IconServices store + pre-existing locale
	// preferences) and verify refreshRoot repairs it in place while keeping existing keys.
	root := t.TempDir()
	regPath := filepath.Join(root, "System/Library/Caches/idroid/registry.bin")
	if err := os.MkdirAll(filepath.Dir(regPath), 0o755); err != nil {
		t.Fatal(err)
	}
	// Inject dirty properties back into roundTrip and write to regPath.
	findRegNode(tree, "product").props.set("multiuser-sessions", vData(u32(1)))
	findRegNode(tree, "product").props.del("oled-display")
	findRegNode(tree, "backlight").props.set("spmi-backlight", vData(u32(1)))
	findRegNode(tree, "backlight").props.set("backlight-update-policy", vData(u32(1)))
	findRegNode(tree, "backlight").props.del("use-syncdbv")
	dropRegNode(tree, "core-brightness")
	findRegNode(tree, "disp0").props.set("display-timing-info", vData(make([]byte, 32)))
	findRegNode(tree, "chosen").props.set("chip-id", vData(u32(0x8110)))
	iomfb := findRegNodeByClass(roundTrip, "IOMobileFramebufferShim")
	iomfb.props.del("IOMFBSupportsICC")
	iomfb.props.del("IOMFBMaxSrcPixels")
	armIO := findRegNode(tree, "arm-io")
	armIO.children = append(armIO.children,
		&regNode{name: "dispext0", class: "IOService", chain: base, planes: 2, id: 999},
		&regNode{name: "spmi-backlight", class: "IOService", chain: base, planes: 2, id: 998},
	)
	if err := os.WriteFile(regPath, serializeRegistry(roundTrip), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(root, "Applications"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/private/var/jb/Applications/irisin.app", filepath.Join(root, "Applications/irisin.app")); err != nil {
		t.Fatal(err)
	}
	corruptIconStore := filepath.Join(root, "private/var/containers/Shared/SystemGroup/systemgroup.com.apple.iconservices/Library/Caches/com.apple.iconservices.store")
	if err := os.MkdirAll(corruptIconStore, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptIconStore, "store.index"), make([]byte, 65536), 0o644); err != nil {
		t.Fatal(err)
	}
	mobileGlobal := filepath.Join(root, "private/var/mobile/Library/Preferences/.GlobalPreferences.plist")
	if err := os.MkdirAll(filepath.Dir(mobileGlobal), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(mobileGlobal, map[string]any{
		"AppleLocale":                  "ja_JP",
		"CAEnableIOSurfaceCompression": true,
	}); err != nil {
		t.Fatal(err)
	}

	if err := refreshRoot(root, ""); err != nil {
		t.Fatalf("refreshRoot: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, "Applications/irisin.app")); !os.IsNotExist(err) {
		t.Fatalf("legacy /Applications/irisin.app symlink still exists: %v", err)
	}
	if _, err := os.Stat(corruptIconStore); !os.IsNotExist(err) {
		t.Fatalf("corrupt IconServices store was not cleaned: %v", err)
	}
	assertGraphicsPreferences(t, root)
	mgBytes, err := os.ReadFile(mobileGlobal)
	if err != nil {
		t.Fatal(err)
	}
	var mg map[string]any
	if _, err := plist.Unmarshal(mgBytes, &mg); err != nil {
		t.Fatal(err)
	}
	if mg["AppleLocale"] != "ja_JP" {
		t.Fatalf("AppleLocale lost during ensureGraphicsPreferences: %#v", mg)
	}

	repairedBytes, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatal(err)
	}
	repaired, err := deserializeRegistry(repairedBytes)
	if err != nil {
		t.Fatalf("deserialize repaired: %v", err)
	}
	assertUniqueRegNodeIDs(t, repaired)
	assertIOMFBProps(t, repaired)
	rtree := findRegNode(repaired, "device-tree")
	if _, i := findRegNode(rtree, "product").props.get("multiuser-sessions"); i >= 0 {
		t.Fatal("repaired registry still has multiuser-sessions")
	}
	if v, i := findRegNode(rtree, "product").props.get("oled-display"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(1)) {
		t.Fatalf("repaired product oled-display = %v, want u32(1)", v)
	}
	rbl := findRegNode(rtree, "backlight")
	if _, i := rbl.props.get("spmi-backlight"); i >= 0 {
		t.Fatal("repaired backlight still has spmi-backlight")
	}
	if v, i := rbl.props.get("use-syncdbv"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(1)) {
		t.Fatalf("repaired backlight use-syncdbv = %v, want u32(1)", v)
	}
	if v, i := rbl.props.get("backlight-update-policy"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(4)) {
		t.Fatalf("repaired backlight backlight-update-policy = %v, want u32(4)", v)
	}
	if rcb := findRegNode(rtree, "core-brightness"); rcb == nil {
		t.Fatal("repaired registry missing core-brightness")
	} else if v, i := rcb.props.get("syncdbv-supported"); i < 0 || !bytes.Equal([]byte(v.(vData)), u32(1)) {
		t.Fatalf("repaired core-brightness syncdbv-supported = %v, want u32(1)", v)
	}
	if _, i := findRegNode(rtree, "disp0").props.get("display-timing-info"); i >= 0 {
		t.Fatal("repaired registry still has display-timing-info")
	}
	if findRegNode(rtree, "dispext0") != nil || findRegNode(rtree, "spmi-backlight") != nil {
		t.Fatal("repaired registry still has dropped nodes")
	}
	if v, _ := findRegNode(rtree, "chosen").props.get("chip-id"); !bytes.Equal([]byte(v.(vData)), make([]byte, 4)) {
		t.Fatalf("repaired chosen chip-id = %x, want 0", v)
	}
}

func TestRealDeviceTreesIfPresent(t *testing.T) {
	for _, tc := range []struct {
		label string
		path  string
	}{
		{"iPhone D27AP", "/tmp/dt_iphone.im4p"},
		{"iPad J310AP", "/tmp/dt_ipad.im4p"},
	} {
		if _, err := os.Stat(tc.path); os.IsNotExist(err) {
			t.Skipf("%s not present on this host", tc.path)
		}
		out := filepath.Join(t.TempDir(), "registry.bin")
		if err := makeRegistry(tc.path, out, false); err != nil {
			t.Fatalf("%s makeRegistry: %v", tc.label, err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		root, err := deserializeRegistry(b)
		if err != nil {
			t.Fatalf("%s deserializeRegistry: %v", tc.label, err)
		}
		assertUniqueRegNodeIDs(t, root)
		assertIOMFBProps(t, root)
		tree := findRegNode(root, "device-tree")
		for _, target := range []string{"product", "backlight", "core-brightness"} {
			n := findRegNode(tree, target)
			if n == nil {
				t.Fatalf("%s missing %s", tc.label, target)
			}
		}
		if findRegNode(tree, "spmi-backlight") != nil {
			t.Fatalf("%s still has spmi-backlight", tc.label)
		}
		// Verify in-place sanitizeRegistryFile is idempotent and preserves unique IDs.
		if err := sanitizeRegistryFile(out); err != nil {
			t.Fatalf("%s sanitizeRegistryFile: %v", tc.label, err)
		}
		b2, _ := os.ReadFile(out)
		root2, err := deserializeRegistry(b2)
		if err != nil {
			t.Fatal(err)
		}
		assertUniqueRegNodeIDs(t, root2)
		assertIOMFBProps(t, root2)
	}
}
