package com.keptino.app

import android.app.ActivityManager
import android.app.Application

class KeptinoApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        manager = getSystemService(ActivityManager::class.java)
    }

    companion object {
        private lateinit var manager: ActivityManager

        /** Called by JNI immediately before allocating native Argon2 memory. */
        @JvmStatic fun availableArenaBytes(): Long {
            val info = ActivityManager.MemoryInfo()
            manager.getMemoryInfo(info)
            return if (info.lowMemory) 0 else (info.availMem - info.threshold).coerceAtLeast(0L)
        }
    }
}
