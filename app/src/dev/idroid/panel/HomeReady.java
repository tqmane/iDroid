// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.os.FileObserver;

import java.io.File;

/**
 * When iOS's Home Screen is up: the app installer's daemon in iOS (guest/installer) writes
 * /private/var/idroid/home-ready once SpringBoard has finished starting, and its Apple
 * logo boot screen is gone. A file, not a message: it says so as well to an app process that
 * comes later, or was not looking then. Kernel.boot removes it before it boots iOS.
 */
final class HomeReady {
    private static final String NAME = "home-ready";

    private static File dir(Context c) {
        // Not /var/run: the boot makes that anew, and a watch on the one before sees nothing.
        return new File(Kernel.home(c), "root/private/var/idroid");
    }

    /** A new system is about to boot: what the last one said goes. */
    static void forget(Context c) {
        new File(dir(c), NAME).delete();
    }

    private final File dir;
    private final PanelView panel;
    private FileObserver observer;

    HomeReady(Context c, PanelView panel) {
        this.dir = dir(c);
        this.panel = panel;
    }

    /** Tells the panel now, and when the file comes. */
    @SuppressWarnings("deprecation")  // FileObserver(File, int) is Android 10's
    synchronized void start() {
        stop();
        dir.mkdirs();
        observer = new FileObserver(dir.getPath(), FileObserver.MOVED_TO | FileObserver.CLOSE_WRITE | FileObserver.CREATE) {
            @Override
            public void onEvent(int event, String path) {
                if (NAME.equals(path)) check();
            }
        };
        observer.startWatching();
        check();
    }

    synchronized void stop() {
        if (observer != null) observer.stopWatching();
        observer = null;
    }

    private void check() {
        panel.onReady(new File(dir, NAME).exists());
    }
}
