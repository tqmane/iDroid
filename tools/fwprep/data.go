// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/blacktop/go-plist"
)

// prepareData makes what the restore process makes on a device and the firmware image does
// not carry, in the Data volume (/private/var) of root and beside it. It may run again on
// a root that has booted (scripts/prepare-data.sh runs it before every boot from a
// computer): what the system has made since is kept, except where it says otherwise.
// lockscreen leaves the phone's lock screen as the firmware has it.
func prepareData(root, ikernel string, lockscreen bool) error {
	v := filepath.Join(root, "private/var")
	// The xART gigalocker SEP makes at restore, named after the platform UUID (gethostuuid).
	if err := os.MkdirAll(filepath.Join(root, "private/xarts"), 0o755); err != nil {
		return err
	}
	if err := touch(filepath.Join(root, "private/xarts/6B0E3C9A-1D27-4F2A-9C11-D27A00000001.gl")); err != nil {
		return err
	}
	for _, d := range []string{"tmp", "vm", "boot", "containers/Shared/SystemGroup", "containers/Data/System",
		"containers/Bundle/Application", "mobile/Library/Preferences", "mobile/Library/Caches", "mobile/Media",
		"root/Library/Preferences", "root/Library/Caches", "db/timezone", "run/lockdown", "logs/CrashReporter",
		"installd/Library/Caches", "keybags"} {
		if err := os.MkdirAll(filepath.Join(v, d), 0o755); err != nil {
			return err
		}
	}
	if err := os.Chmod(filepath.Join(v, "tmp"), 0o777|os.ModeSticky); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(v, "keybags"), 0o700); err != nil {
		return err
	}
	localtime := filepath.Join(v, "db/timezone/localtime")
	os.Remove(localtime)
	if err := os.Symlink("/usr/share/zoneinfo/UTC", localtime); err != nil {
		return err
	}

	if err := makeDisk(root, ikernel); err != nil {
		return err
	}

	if err := ensureAccounts(root); err != nil {
		return err
	}

	// The persona manifest restore leaves for usermanagerd: version 1, no users yet (it
	// treats that as a first boot after erase install). Kept where it is.
	persona := filepath.Join(v, "keybags/persona.kb")
	if _, err := os.Lstat(persona); os.IsNotExist(err) {
		if err := writePlist(persona, map[string]any{
			"UsePersonaManifestVersion": 1, "UsePersonaGenerationID": 1, "UserPersonaDictionary": map[string]any{}}); err != nil {
			return err
		}
	}
	// The Setup Assistant has run: what a device looks like after its first-boot setup
	// (SetupDone and friends in com.apple.purplebuddy), so SpringBoard goes to the Home
	// Screen instead of launching Setup. ForceNoBuddy is the firmware's own switch for the
	// mini buddies an update would queue. Written every time (the migrators rewrite this file).
	if err := writePlist(filepath.Join(v, "mobile/Library/Preferences/com.apple.purplebuddy.plist"), map[string]any{
		"SetupDone": true, "SetupFinishedAllSteps": true, "SetupState": "SetupUsingAssistant", "SetupVersion": 11,
		"ForceNoBuddy": true, "SetupLastExit": time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "setupMigratorVersion": 13,
		"HSA2UpgradeMiniBuddy3Ran": true, "PaymentMiniBuddy4Ran": true, "Language": "en-US", "Locale": "en_US"}); err != nil {
		return err
	}
	// A watch's setup is pairing with a phone, which there is none of here. ForceNoBuddy in
	// com.apple.nanobuddy is the firmware's own switch for it ("PSSetupAssistantNeedsToRun
	// is NO due to ForceNoBuddy", and the same for NanoRegistry's wish to pair and for the
	// paired sync): Carousel goes to the watch face.
	if isWatch(root) {
		if err := writePlist(filepath.Join(v, "mobile/Library/Preferences/com.apple.nanobuddy.plist"), map[string]any{
			"ForceNoBuddy": true, "SetupDone": true}); err != nil {
			return err
		}
	}
	// No lock screen: the phone is a window on an Android device, which has its own. With
	// SpringBoard's SBDontLockEver the boot ends at the Home Screen, the screen stays on (no
	// auto-lock) and the side button does not lock. Set as a managed preference of the user
	// (what a configuration profile would leave), not in com.apple.springboard.plist, which
	// SpringBoard rewrites.
	managed := filepath.Join(v, "Managed Preferences/mobile")
	if err := os.MkdirAll(managed, 0o755); err != nil {
		return err
	}
	if lockscreen {
		os.Remove(filepath.Join(managed, "com.apple.springboard.plist"))
	} else if err := writePlist(filepath.Join(managed, "com.apple.springboard.plist"), map[string]any{"SBDontLockEver": true}); err != nil {
		return err
	}
	// An 8-bit framebuffer (BGRA). The firmware's display has extended colour
	// (HasExtendedColorDisplay), so without this Core Animation composites into a deep one,
	// RGB10A8_2P_XR10 with its alpha in a plane of its own ('b3a8'; CADeviceUseCIF10): its
	// pipelines read that plane in place (luma_boost_lph, fixed_frag_lph_c), which a GPU
	// without VK_EXT_attachment_feedback_loop_layout cannot, and the display shows its 10-bit
	// words as 8-bit ones. Also written by the app at every boot (GuestFiles.java), for a
	// Data volume made before.
	if err := writePlist(filepath.Join(managed, ".GlobalPreferences.plist"), map[string]any{"CAEnableDeepFramebuffer": false}); err != nil {
		return err
	}
	if err := stageSystemApps(root); err != nil {
		return err
	}
	if err := markMigrated(root, v); err != nil {
		return err
	}
	if err := pruneLaunchdCache(root); err != nil {
		return err
	}
	if err := ensureOwnJobs(root); err != nil {
		return err
	}
	return disableDaemons(filepath.Join(v, "db/com.apple.xpc.launchd"), isWatch(root))
}

// Auto-removable optional wallpaper proxy apps (no Home Screen icons) that PosterBoard
// wakes up during boot and itself tries to offload via DownloadablePosterManager. Moved
// aside into /private/var/staged_system_apps/.pruned instead of living in /Applications.
var prunedPosterApps = map[string]bool{
	"AegirProxyApp.app":         true,
	"EmojiPoster.app":           true,
	"GradientPoster.app":        true,
	"KaleidoscopePosterApp.app": true,
	"PridePosterApp.app":        true,
	"UnityPosterApp.app":        true,
	"WeatherPosterApp.app":      true,
}

func moveReplace(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		if err := os.RemoveAll(dst); err != nil {
			return err
		}
	}
	return os.Rename(src, dst)
}

// stageSystemApps moves removable system apps out of /private/var/staged_system_apps into
// /Applications so LaunchServices registers them in place on first boot instead of
// SystemAppMigrator copying ~1 GB through installd. Auto-removable wallpaper proxy apps
// in prunedPosterApps are moved aside into staged_system_apps/.pruned (including on
// already-staged roots) so PosterBoard does not spawn a boot-time extension burst.
func stageSystemApps(root string) error {
	staged := filepath.Join(root, "private/var/staged_system_apps")
	pruned := filepath.Join(staged, ".pruned")
	apps := filepath.Join(root, "Applications")

	if entries, err := os.ReadDir(staged); err == nil {
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".app") {
				continue
			}
			src := filepath.Join(staged, e.Name())
			dstDir := apps
			if prunedPosterApps[e.Name()] {
				dstDir = pruned
			}
			if err := moveReplace(src, filepath.Join(dstDir, e.Name())); err != nil {
				return err
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	for name := range prunedPosterApps {
		src := filepath.Join(apps, name)
		if _, err := os.Lstat(src); err == nil {
			if err := moveReplace(src, filepath.Join(pruned, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// markMigrated records the current firmware build as already migrated when no migration
// record exists yet. On a fresh install there is no prior user data to migrate; skipping
// DataMigrator avoids both SystemAppMigrator (the apps are already in /Applications) and
// SpringBoard.migrator's upfront snapshot rendering, while lsd builds its database and
// containermanagerd creates app containers on demand.
func markMigrated(root, v string) error {
	path := filepath.Join(v, "mobile/Library/Preferences/com.apple.migration.plist")
	if _, err := os.Lstat(path); err == nil {
		return nil
	}
	sysVer := filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist")
	b, err := os.ReadFile(sysVer)
	if err != nil {
		return fmt.Errorf("read SystemVersion.plist: %w", err)
	}
	var sv struct {
		ProductBuildVersion string `plist:"ProductBuildVersion"`
	}
	if _, err := plist.Unmarshal(b, &sv); err != nil {
		return fmt.Errorf("parse SystemVersion.plist: %w", err)
	}
	if sv.ProductBuildVersion == "" {
		return fmt.Errorf("SystemVersion.plist: missing ProductBuildVersion")
	}
	build := sv.ProductBuildVersion
	return writePlist(path, map[string]any{
		"DMLastMigrationResults": map[string]any{
			"buildVersion": build,
			"success":      true,
		},
		"DMUserDataDisposition": map[string]any{
			"EraseIsRapidReturnToService": false,
			"SyntheticDidUpgrade":         false,
			"buildVersion":                build,
		},
		"LastSystemVersion": build,
	})
}

// makeDisk makes the disk. IOKit publishes the phone's storage (disk0, its APFS container
// disk0s1 and the volumes), and devfs has its nodes; what disk0s1 holds is the image
// disks/disk0s1 beside the root. Restore formats the container: here the firmware's own
// newfs_apfs does, once (an image that is there is kept). The files live in the host
// directory, not in the image: the image is what a raw read of the disk sees, which is what
// the boot-time fsck checks.
func makeDisk(root, ikernel string) error {
	disks := filepath.Join(filepath.Dir(root), "disks")
	image := filepath.Join(disks, "disk0s1")
	if info, err := os.Stat(image); err == nil && info.Size() > 0 {
		return nil
	}
	if err := os.MkdirAll(disks, 0o755); err != nil {
		return err
	}
	f, err := os.Create(image)
	if err != nil {
		return err
	}
	err = f.Truncate(128 << 30) // sparse
	f.Close()
	if err != nil {
		return err
	}
	// A scratch directory of its own: a system booted on this root keeps its state in the
	// root's directory, and this run must not touch it.
	scratch := filepath.Join(filepath.Dir(root), "fwprep-scratch")
	os.RemoveAll(scratch)
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		return err
	}
	cmd := exec.Command(ikernel, "--root", root, "--scratch", scratch, "--panel-port", "0",
		"/sbin/newfs_apfs", "-C", "-v", "System", "/dev/disk0s1")
	cmd.Dir = filepath.Dir(root)
	out, err := cmd.CombinedOutput()
	os.RemoveAll(scratch)
	magic := make([]byte, 4)
	if g, e := os.Open(image); e == nil {
		g.ReadAt(magic, 32)
		g.Close()
	}
	if string(magic) != "NXSB" {
		os.Remove(image)
		return fmt.Errorf("newfs_apfs did not format disk0s1 (%v): %s", err, lastLines(out, 10))
	}
	return nil
}

// disableDaemons turns off daemons backed by hardware drivers or sockets that do not exist
// here (SEP FairPlay DRM, IOWatchdog, NVMe panic log, CoreDevice TCP pairing): leaving them
// enabled makes launchd hold their MachServices while respawning them every 10 s, stalling
// clients such as appstored (45 s SystemAppMigrator timeout) and generating crash loops
// during boot. Labels the system has disabled itself are kept.
func disableDaemons(dir string, watch bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "disabled.plist")
	disabled := map[string]any{}
	var old []byte
	if b, err := os.ReadFile(path); err == nil {
		old = b
		if _, err := plist.Unmarshal(b, &disabled); err != nil || disabled == nil {
			disabled = map[string]any{}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// What an earlier prune disabled, back on; then this device's, which a watch keeps of them.
	for _, label := range launchdReenabledLabels {
		delete(disabled, label)
	}
	for _, label := range disabledLabels(watch) {
		disabled[label] = true
	}
	b, err := plist.MarshalIndent(disabled, plist.XMLFormat, "\t")
	if err != nil {
		return err
	}
	migrated := filepath.Join(dir, "disabled.migrated")
	// `fwprep job` runs before every boot: a current root is left as it is.
	if old != nil && bytes.Equal(old, b) {
		if _, err := os.Stat(migrated); err == nil {
			return nil
		}
	}
	if err := writeFileAtomic(path, b); err != nil {
		return err
	}
	return touch(migrated)
}

// touch makes an empty file where there is none, and gives it the time now.
func touch(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	f.Close()
	now := time.Now()
	return os.Chtimes(path, now, now)
}

func dataCmd(args []string) error {
	fl := flag.NewFlagSet("data", flag.ExitOnError)
	root := fl.String("root", "", "the root")
	ikernel := fl.String("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk")
	lockscreen := fl.Bool("lockscreen", false, "keep the phone's lock screen")
	fl.Parse(args)
	if *root == "" || fl.NArg() != 0 {
		usage()
	}
	if b, err := os.ReadFile(filepath.Join(*root, "System/Library/CoreServices/SystemVersion.plist")); err == nil &&
		bytes.Contains(b, []byte("macOS")) {
		return prepareMacOSData(*root)
	}
	if *ikernel == "" {
		usage()
	}
	return prepareData(*root, *ikernel, *lockscreen)
}

// ensureAccounts seeds root/mobile passwd, group and dslocal records.
// Called from prepareData and from fwprep job (every boot), so roots
// prepared before this existed gain the accounts without a reinstall.
func ensureAccounts(root string) error {
	v := filepath.Join(root, "private/var")
	// The accounts a jailbroken device has: root and mobile. The firmware
	// image carries no usable /private/etc/passwd or group for them, so
	// getpwuid(501) fails (NewTerm: no login account) and name-based
	// chown root:wheel cannot resolve. Seed both files the way the macOS
	// side seeds its darwin user. A stock root/mobile line already present
	// is replaced, not kept: its shell (/bin/sh) and locked password are
	// exactly what makes login(1) answer "Login incorrect" with no
	// password prompt. /etc/shells lines carry no colon, so they are
	// keyed by the whole line.
	etc := filepath.Join(root, "private/etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		return err
	}
	for _, seed := range []struct {
		file  string
		lines []string
	}{
		{"passwd", []string{
			"root:*:0:0:System Administrator:/var/root:/var/jb/bin/zsh",
			"mobile:*:501:501:Mobile User:/var/mobile:/var/jb/bin/zsh",
		}},
		{"group", []string{
			"wheel:*:0:root",
			"mobile:*:501:",
		}},
		{"master.passwd", []string{
			"root:/smx7MYTQIi2M:0:0::0:0:System Administrator:/var/root:/var/jb/bin/zsh",
			"mobile:/smx7MYTQIi2M:501:501::0:0:Mobile User:/var/mobile:/var/jb/bin/zsh",
		}},
		{"shells", []string{
			"/var/jb/bin/zsh",
			"/var/jb/bin/bash",
			"/var/jb/bin/sh",
		}},
	} {
		path := filepath.Join(etc, seed.file)
		b, _ := os.ReadFile(path)
		var existing []string
		if len(b) > 0 {
			existing = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		}
		for _, line := range seed.lines {
			key := line
			if i := strings.IndexByte(line, ':'); i >= 0 {
				key = line[:i+1]
			}
			replaced := false
			for j, old := range existing {
				if old == line || (strings.HasSuffix(key, ":") && strings.HasPrefix(old, key)) {
					existing[j] = line
					replaced = true
					break
				}
			}
			if !replaced {
				existing = append(existing, line)
			}
		}
		s := strings.Join(existing, "\n") + "\n"
		if s != string(b) {
			if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
				return err
			}
		}
	}

	// Virtual system packages build-sileo.sh records in dpkg status
	// (libkrw0-plugin etc.) can be lost on a clean root, after which
	// apt refuses every install ("Depends libkrw0-plugin"). Re-seed
	// any that are missing, every boot.
	status := filepath.Join(root, "private/var/jb/Library/dpkg/status")
	if b, err := os.ReadFile(status); err == nil {
		// Stanzas must be blank-line separated; build-sileo.sh appends
		// virtual packages without one when status lacks a trailing
		// blank line, and apt then drops the stanza (libkrw0-plugin
		// "missing" though present). Repair separation every boot.
		lines := strings.Split(string(b), "\n")
		var fixed []string
		for _, line := range lines {
			if strings.HasPrefix(line, "Package: ") && len(fixed) > 0 &&
				fixed[len(fixed)-1] != "" {
				fixed = append(fixed, "")
			}
			fixed = append(fixed, line)
		}
		s := strings.Join(fixed, "\n")
		for pkg, ver := range map[string]string{
			"firmware": "27.2.1", "cy+os.ios": "27.2.1",
			"cy+cpu.arm64": "0", "org.swift.libswift": "5.0",
			"libkrw0-plugin": "1.0",
		} {
			if !strings.Contains(s, "\nPackage: "+pkg+"\n") &&
				!strings.HasPrefix(s, "Package: "+pkg+"\n") {
				s += "\nPackage: " + pkg +
					"\nStatus: install ok installed" +
					"\nPriority: required\nSection: System" +
					"\nMaintainer: iDroid" +
					"\nArchitecture: iphoneos-arm64" +
					"\nVersion: " + ver +
					"\nDescription: Virtual package (iDroid)\n"
			}
		}
		if s != string(b) {
			if err := os.WriteFile(status, []byte(s), 0o644); err != nil {
				return err
			}
		}
	}

	// Guest chown from installd does not stick for these files
	// (sudoers stayed uid 501 on device though prep ran), so record
	// root ownership host-side in the owner xattr ikernel reads
	// (kernel/darwin.cpp kOwnerAttr, uid+gid little-endian).
	for _, rel := range []string{
		"usr/bin/sudo", "usr/bin/su", "usr/bin/login",
		"etc/sudo.conf", "etc/sudoers",
		"usr/lib/libpam.2.dylib", "usr/lib/pam",
		"usr/lib/pam/pam_deny.so", "usr/lib/pam/pam_group.so",
		"usr/lib/pam/pam_launchd.so", "usr/lib/pam/pam_nologin.so",
		"usr/lib/pam/pam_permit.so", "usr/lib/pam/pam_rootok.so",
		"usr/lib/pam/pam_sacl.so", "usr/lib/pam/pam_self.so",
		"usr/lib/pam/pam_unix.so", "usr/lib/pam/pam_uwtmp.so",
	} {
		path := filepath.Join(root, "private/var/jb", rel)
		if _, err := os.Stat(path); err == nil {
			_ = syscall.Setxattr(path, "user.idroid.owner",
				[]byte{0, 0, 0, 0, 0, 0, 0, 0}, 0)
		}
	}
	// libpam looks in /etc/pam.d, which the firmware does not carry:
	// su answers "pam_start: System error" and login(1) exits silently
	// once setuid exec works. Seed service files with relative module
	// paths into the bootstrap.
	pamd := filepath.Join(etc, "pam.d")
	if err := os.MkdirAll(pamd, 0o755); err != nil {
		return err
	}
	const pam = "/var/jb/usr/lib/pam/"
	for file, body := range map[string]string{
		"login": "auth required " + pam + "pam_unix.so\n" +
			"account required " + pam + "pam_unix.so\n" +
			"password required " + pam + "pam_unix.so\n" +
			"",
		"su": "auth sufficient " + pam + "pam_rootok.so no_warn\n" +
			"auth required " + pam + "pam_unix.so\n" +
			"account required " + pam + "pam_unix.so no_check_shell\n" +
			"password required " + pam + "pam_unix.so\n" +
			"",
		"sudo": "auth required " + pam + "pam_unix.so\n" +
			"account required " + pam + "pam_unix.so\n" +
			"password required " + pam + "pam_unix.so\n" +
			"",
		"passwd": "password required " + pam + "pam_unix.so\n",
		"other": "auth required " + pam + "pam_deny.so\n" +
			"account required " + pam + "pam_deny.so\n" +
			"password required " + pam + "pam_deny.so\n" +
			"session required " + pam + "pam_deny.so\n",
	} {
		path := filepath.Join(pamd, file)
		if b, _ := os.ReadFile(path); string(b) != body {
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				return err
			}
		}
	}

	// login(1) authenticates through OpenDirectory, not /etc/passwd: seed
	// Procursus login(1) reads /var/jb/etc, where root is locked ("!") and
	// mobile has an unknown hash: seed the same accounts there too.
	jbetc := filepath.Join(root, "private/var/jb/etc")
	if _, err := os.Stat(jbetc); err == nil {
		for file, lines := range map[string][]string{
			"passwd": {
				"root:*:0:0:System Administrator:/var/root:/var/jb/bin/zsh",
				"mobile:*:501:501:Mobile User:/var/mobile:/var/jb/bin/zsh",
			},
			"master.passwd": {
				"root:/smx7MYTQIi2M:0:0::0:0:System Administrator:/var/root:/var/jb/bin/zsh",
				"mobile:/smx7MYTQIi2M:501:501::0:0:Mobile User:/var/mobile:/var/jb/bin/zsh",
			},
			"group": {"wheel:*:0:root", "mobile:*:501:"},
			"shells": {"/var/jb/bin/zsh", "/var/jb/bin/bash", "/var/jb/bin/sh"},
		} {
			path := filepath.Join(jbetc, file)
			b, _ := os.ReadFile(path)
			var existing []string
			if len(b) > 0 {
				existing = strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
			}
			for _, line := range lines {
				key := line
				if i := strings.IndexByte(line, ':'); i >= 0 {
					key = line[:i+1]
				}
				replaced := false
				for j, old := range existing {
					if old == line || (strings.HasSuffix(key, ":") && strings.HasPrefix(old, key)) {
						existing[j] = line
						replaced = true
						break
					}
				}
				if !replaced {
					existing = append(existing, line)
				}
			}
			s := strings.Join(existing, "\n") + "\n"
			if s != string(b) {
				if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
					return err
				}
			}
		}
	}

	// dslocal records for root/mobile with the traditional jailbreak
	// password "alpine", mirroring the macOS darwin user provisioning.
	if err := os.MkdirAll(filepath.Join(v, "db/dslocal/nodes/Default/users"), 0o755); err != nil {
		return err
	}
	accountPolicy := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n" +
		"<plist version=\"1.0\">\n<dict>\n" +
		"\t<key>failedLoginCount</key>\n\t<integer>0</integer>\n" +
		"\t<key>failedLoginTimestamp</key>\n\t<integer>0</integer>\n" +
		"</dict>\n</plist>\n")
	for _, acct := range []struct{ name, uid, gid, home, real, guid string }{
		{"root", "0", "0", "/var/root", "System Administrator", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"},
		{"mobile", "501", "501", "/var/mobile", "Mobile User", "DAC00501-0000-4000-8000-000000000501"},
	} {
		salt := sha256.Sum256([]byte("idroid-ios-" + acct.name + "-" + acct.uid))
		const iterations = 40000
		entropy := pbkdf2SHA512([]byte("alpine"), salt[:], iterations, 128)
		shadowBytes, err := plist.Marshal(map[string]any{
			"SALTED-SHA512-PBKDF2": map[string]any{
				"entropy":    entropy,
				"iterations": iterations,
				"salt":       salt[:],
			},
		}, plist.BinaryFormat)
		if err != nil {
			return err
		}
		rec := map[string]any{
			"name":     []string{acct.name},
			"realname": []string{acct.real},
			"uid":      []string{acct.uid},
			"gid":      []string{acct.gid},
			"home":     []string{acct.home},
			"shell":    []string{"/var/jb/bin/zsh"},
			"passwd":   []string{"********"},
			"authentication_authority": []string{
				";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>",
			},
			"generateduid":          []string{acct.guid},
			"record_daemon_version": []string{"10070000"},
			"ShadowHashData":        [][]byte{shadowBytes},
			"accountPolicyData":     [][]byte{accountPolicy},
		}
		p := filepath.Join(v, "db/dslocal/nodes/Default/users/"+acct.name+".plist")
		// Written every boot, not only when missing, so a record seeded
		// by an earlier incomplete version is replaced. This also resets
		// the password to "alpine" on every boot.
		if err := writePlist(p, rec); err != nil {
			return err
		}
		_ = os.Chmod(p, 0o600)
	}
	return nil
}
