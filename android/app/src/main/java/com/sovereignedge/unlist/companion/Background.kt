// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion

import android.Manifest
import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build

object Alerts {
    private const val CHANNEL = "review"
    private const val ID = 1
    const val EXTRA_PATH = "path"

    fun channel(ctx: Context) {
        val ch = NotificationChannel(CHANNEL, "Needs your review", NotificationManager.IMPORTANCE_DEFAULT)
        ch.description = "New listings, requests to approve, overdue requests and listings that came back"
        ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
    }

    /** Android 13 and later ask the owner; before that, notifications are on unless switched off in system settings. */
    fun allowed(ctx: Context) =
        if (Build.VERSION.SDK_INT >= 33) ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        else ctx.getSystemService(NotificationManager::class.java).areNotificationsEnabled()

    /**
     * Remembers the counts as seen and, for the background check ([notify]), posts one
     * notification when a watched count is higher than last time. The notification carries
     * counts only, so nothing personal shows on a lock screen.
     */
    fun seen(ctx: Context, s: Summary, notify: Boolean) {
        val up = rises(Store.lastCounts(ctx), s.counts)
        Store.setLastCounts(ctx, watched(s.counts))
        Store.setLastCheck(ctx, System.currentTimeMillis())
        if (!notify || up.isEmpty() || !Store.alerts(ctx) || !allowed(ctx)) return
        val (title, lines) = alertText(up)
        val intent = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (up.size == 1) intent.putExtra(EXTRA_PATH, up[0].tile.path)
        val open = PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = Notification.Builder(ctx, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(0xFF0B7285.toInt())
            .setContentTitle(title)
            .setContentText(if (lines.size == 1) "Open unlist to look." else lines.joinToString(", "))
            .setContentIntent(open)
            .setAutoCancel(true)
        if (lines.size > 1) n.setStyle(Notification.InboxStyle().also { st -> lines.forEach(st::addLine) })
        ctx.getSystemService(NotificationManager::class.java).notify(ID, n.build())
    }

    fun clear(ctx: Context) = ctx.getSystemService(NotificationManager::class.java).cancel(ID)
}

/**
 * The background check: asks the paired computer for its summary every so often, when there is
 * a network. JobScheduler rather than WorkManager or a push service: no extra library, no
 * Google services, and nothing about the owner passes through anyone else's servers.
 */
class PollJob : JobService() {
    @Volatile private var worker: Thread? = null

    override fun onStartJob(params: JobParameters): Boolean {
        val origin = Store.origin(this)
        val token = Store.token(this)
        if (origin.isEmpty() || token == null) return false
        worker = Thread {
            try {
                Alerts.seen(this, UnlistApi(origin).summary(token), notify = true)
            } catch (e: ApiError) {
                if (e.kind == ApiError.Kind.NotPaired) {
                    // removed on the computer: the token is dead, so stop holding and using it
                    Store.forget(this, UnlistApi.REMOVED)
                    schedule(this)
                }
                // otherwise the computer is asleep or off the tailnet; the next period tries again
            }
            jobFinished(params, false)
        }.also { it.start() }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        worker?.interrupt()
        return false
    }

    companion object {
        const val JOB = 42
        val INTERVALS = listOf(15, 60, 360) // minutes; 15 is Android's shortest period

        /** Call after anything that changes whether or how often to check: pairing, unpairing, settings. */
        fun schedule(ctx: Context) {
            val js = ctx.getSystemService(JobScheduler::class.java)
            if (!Store.alerts(ctx) || !Store.paired(ctx)) {
                js.cancel(JOB)
                return
            }
            val period = Store.intervalMinutes(ctx) * 60_000L
            if (js.getPendingJob(JOB)?.intervalMillis == period) return
            js.schedule(
                JobInfo.Builder(JOB, ComponentName(ctx, PollJob::class.java))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(period)
                    .setPersisted(true)
                    .build(),
            )
        }
    }
}

class UnlistApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Alerts.channel(this)
        PollJob.schedule(this)
    }
}
