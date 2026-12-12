// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Handles the Stop action from RunningNotification: cleanly stops ikernel and gpu-host (allowing
 * gpu-host to flush its Vulkan pipeline cache), closes MainActivity, and exits the app process.
 */
public final class StopReceiver extends BroadcastReceiver {
    static final String ACTION_STOP = "dev.idroid.panel.STOP";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !ACTION_STOP.equals(intent.getAction())) return;
        RunningNotification.cancel(context);
        MainActivity.finishCurrent();
        final PendingResult pr = goAsync();
        new Thread(() -> {
            try {
                Kernel.shutdown();
            } finally {
                pr.finish();
                android.os.Process.killProcess(android.os.Process.myPid());
            }
        }, "idroid-stop").start();
    }
}
