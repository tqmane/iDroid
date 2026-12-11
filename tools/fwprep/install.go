// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/blacktop/go-plist"
)

const deviceTreeDir = "Firmware/all_flash/" // in the IPSW; the download keeps the base name

type firmwareMembers struct {
	ipswSize       int64
	system         string
	systemSize     uint64
	cryptex        string
	cryptexSize    uint64
	deviceTree     string
	deviceTreeSize uint64
}

// The IPSWs and the members of them the app downloads (FirmwareDownload.java), with their
// unpacked sizes, for the iPhone (iPhone14,7), iPad mini (iPad14,1) and iPad Pro (iPad14,5)
// builds on 27.2.1 (24B156).
var knownFirmwares = []firmwareMembers{
	{
		ipswSize:       11435790353,
		system:         "141-10327-223.dmg.aea",
		systemSize:     8388608000,
		cryptex:        "141-09773-235.dmg.aea",
		cryptexSize:    2415919104,
		deviceTree:     "DeviceTree.d27ap.im4p",
		deviceTreeSize: 51568,
	},
	{
		ipswSize:       11076975641,
		system:         "141-10472-224.dmg.aea",
		systemSize:     8053063680,
		cryptex:        "141-09336-234.dmg.aea",
		cryptexSize:    2415919104,
		deviceTree:     "DeviceTree.j310ap.im4p",
		deviceTreeSize: 40079,
	},
	{
		ipswSize:       11723832868,
		system:         "141-09563-224.dmg.aea",
		systemSize:     8388608000,
		cryptex:        "141-09839-235.dmg.aea",
		cryptexSize:    2415919104,
		deviceTree:     "DeviceTree.j620ap.im4p",
		deviceTreeSize: 52195,
	},
}

func resolveFirmwareMembers(dir string) (firmwareMembers, error) {
	for _, m := range knownFirmwares {
		if _, err := os.Stat(filepath.Join(dir, m.deviceTree)); err == nil {
			return m, nil
		}
	}
	return knownFirmwares[0], fmt.Errorf("no known DeviceTree.*.im4p in %s", dir)
}

// install makes a root ikernel boots out of the downloaded members (or a seekable local IPSW),
// in `root`, which must not exist yet or be what an interrupted install left (it is started over).
func install(args []string) error {
	fl := flag.NewFlagSet("install", flag.ExitOnError)
	firmware := fl.String("firmware", "", "directory of the downloaded members")
	root := fl.String("root", "", "the root to make")
	ikernel := fl.String("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk")
	local := fl.Bool("local-ipsw", false, "read a seekable IPSW on stdin or a passed descriptor")
	socket := fl.String("local-ipsw-socket", "", "private Unix socket for IPSW descriptor")
	keep := fl.Bool("keep", false, "keep the images afterwards")
	fl.Parse(args)
	if *firmware == "" || *root == "" || *ikernel == "" {
		usage()
	}
	img := func(name string) string { return filepath.Join(*firmware, name) }
	open := func(name string) (*image, error) { return openImage(img(name)) }
	var members firmwareMembers
	if *local {
		if err := os.MkdirAll(*firmware, 0700); err != nil {
			return err
		}
		source := os.Stdin
		if *socket != "" {
			var err error
			source, err = receiveFirmwareFD(*socket)
			if err != nil {
				return err
			}
			defer source.Close()
		}
		archive, err := openLocalIPSW(source)
		if err != nil {
			return err
		}
		members = archive.fw
		tree, err := archive.tree()
		if err != nil {
			return err
		}
		// Keep the tiny device tree separate; large AEA members are never copied.
		if err := os.WriteFile(img(members.deviceTree)+".local", tree, 0600); err != nil {
			return err
		}
		defer os.Remove(img(members.deviceTree) + ".local")
		open = func(name string) (*image, error) {
			r, size, err := archive.section(name)
			if err != nil {
				return nil, err
			}
			return openImageSource(img(name), r, size)
		}
	} else {
		var err error
		members, err = resolveFirmwareMembers(*firmware)
		if err != nil {
			return err
		}
	}
	if err := os.RemoveAll(*root); err != nil {
		return err
	}

	// The System volume, with what restore leaves of the Data volume under private/var.
	step("system")
	im, err := open(members.system)
	if err != nil {
		return err
	}
	// The volume's root has a .file (a placeholder of the APFS driver's) no root has.
	err = extract(im, "", *root, func(rel string) bool { return rel == ".file" }, progressBytes)
	im.Close()
	if err != nil {
		return fmt.Errorf("system volume: %w", err)
	}

	// The OS cryptex, where the System volume's System/Cryptexes/OS points.
	step("cryptex")
	im, err = open(members.cryptex)
	if err != nil {
		return err
	}
	err = extract(im, "", filepath.Join(*root, "private/preboot/Cryptexes/OS"), nil, progressBytes)
	im.Close()
	if err != nil {
		return fmt.Errorf("OS cryptex: %w", err)
	}

	step("cache")
	if err := prepareCache(filepath.Join(*root, "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"), HostOptions(),
		func(done, total int) { fmt.Printf("progress %d %d\n", done, total) }); err != nil {
		return fmt.Errorf("shared cache: %w", err)
	}

	step("registry")
	treePath := img(members.deviceTree)
	if *local {
		treePath += ".local"
	}
	if err := installRegistry(*root, treePath); err != nil {
		return fmt.Errorf("registry: %w", err)
	}

	step("data")
	if err := prepareData(*root, *ikernel, false); err != nil {
		return fmt.Errorf("data volume: %w", err)
	}

	// What scripts/demo.sh marks a root it installed with.
	for _, f := range []string{".system-volume", "private/var/.data-volume"} {
		if err := os.WriteFile(filepath.Join(*root, f), nil, 0o644); err != nil {
			return err
		}
	}
	if !*keep && !*local {
		for _, name := range []string{members.system, members.cryptex} {
			os.Remove(img(name))
			os.Remove(img(name) + ".key")
		}
	}
	step("done")
	return nil
}

// cleanIconServicesCaches removes any IconServices store / cache directories that an earlier
// boot may have zero-filled via vm_copy over MAP_SHARED, so iconservicesagent regenerates
// clean .index / .storedata files on next launch.
func cleanIconServicesCaches(root string) {
	patterns := []string{
		"Library/Caches/com.apple.iconservices.store",
		"private/var/root/Library/Caches/com.apple.iconservices.store",
		"private/var/mobile/Library/Caches/com.apple.iconservices.store",
		"private/var/mobile/Library/Caches/com.apple.IconsCache",
		"private/var/containers/Shared/SystemGroup/*/Library/Caches/com.apple.iconservices.store",
		"private/var/containers/Data/System/*/Library/Caches/com.apple.iconservices.store",
	}
	for _, pat := range patterns {
		matches, err := filepath.Glob(filepath.Join(root, pat))
		if err != nil {
			continue
		}
		for _, m := range matches {
			os.RemoveAll(m)
		}
	}
}

// refreshRoot repairs an already-unpacked root in place after an APK upgrade: regenerates
// registry.bin from DeviceTree.*.im4p (or sanitizes the existing registry.bin if firmware/
// was removed), removes any legacy /Applications/irisin.app symlink, clears any previously
// corrupted IconServices caches, ensures QuartzCore global graphics preferences, re-prunes
// launchd.plist from launchd.plist.orig, updates iDroid/Irisin launchd jobs, refreshes
// disabled.plist, and ensures runtime service directories whose absence only becomes visible
// after apps start using them.
func refreshRoot(root, firmware string) error {
	var treePath string
	if firmware != "" {
		if members, err := resolveFirmwareMembers(firmware); err == nil {
			treePath = filepath.Join(firmware, members.deviceTree)
		}
	}
	fmt.Printf("refresh: root=%s firmware=%s resolvedTree=%q\n", root, firmware, treePath)
	reg := filepath.Join(root, registryDir, registryFile)
	keptTree := filepath.Join(root, registryDir, registryTree)
	_, hasReg := os.Stat(reg)
	_, hasKept := os.Stat(keptTree)
	if treePath != "" || hasKept == nil || hasReg == nil {
		made, err := refreshRegistry(root, treePath)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		fmt.Printf("refresh: registry updated=%v\n", made)
	}
	irisinLink := filepath.Join(root, "Applications/irisin.app")
	if fi, err := os.Lstat(irisinLink); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		os.Remove(irisinLink)
	}
	cleanIconServicesCaches(root)
	if err := os.MkdirAll(filepath.Join(root, "private/var/keychains"), 0o755); err != nil {
		return err
	}
	if err := ensureGraphicsPreferences(root); err != nil {
		return err
	}
	if err := pruneLaunchdCache(root); err != nil {
		return err
	}
	if err := ensureOwnJobs(root); err != nil {
		return err
	}
	return disableDaemons(filepath.Join(root, "private/var/db/com.apple.xpc.launchd"))
}

func refreshCmd(args []string) error {
	fl := flag.NewFlagSet("refresh", flag.ExitOnError)
	root := fl.String("root", "", "the root")
	firmware := fl.String("firmware", "", "optional directory of the downloaded members")
	fl.Parse(args)
	if *root == "" || fl.NArg() != 0 {
		usage()
	}
	return refreshRoot(*root, *firmware)
}

func step(name string) { fmt.Println("step", name) }

func progressBytes(files, bytes int64) { fmt.Printf("progress %d %d\n", bytes, files) }

func writePlist(path string, v any) error {
	b, err := plist.Marshal(v, plist.BinaryFormat)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func lastLines(b []byte, n int) string {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return string(bytes.Join(lines, []byte("\n")))
}
