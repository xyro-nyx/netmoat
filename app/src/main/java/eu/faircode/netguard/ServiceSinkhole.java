package eu.faircode.netguard;

/*
    This file is part of NetGuard.

    NetGuard is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetGuard is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetGuard.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2015-2026 by Marcel Bokhorst (M66B)
*/

import android.annotation.TargetApi;
import android.app.AlarmManager;
import android.app.ForegroundServiceStartNotAllowedException;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.usage.NetworkStatsManager;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStats;
import android.app.usage.UsageStatsManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.res.Configuration;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.media.AudioManager;
import android.graphics.Typeface;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.NetworkRequest;
import android.net.TrafficStats;
import android.net.Uri;
import android.net.VpnService;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Message;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;
import android.provider.Settings;
import android.telephony.PhoneStateListener;
import android.telephony.TelephonyManager;
import android.text.Spannable;
import android.text.SpannableString;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.util.Log;
import android.util.Pair;
import android.util.TypedValue;
import android.widget.RemoteViews;

import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;
import androidx.localbroadcastmanager.content.LocalBroadcastManager;
import androidx.preference.PreferenceManager;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URL;
import java.net.UnknownHostException;
import java.text.DateFormat;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import javax.net.ssl.HttpsURLConnection;

public class ServiceSinkhole extends VpnService implements SharedPreferences.OnSharedPreferenceChangeListener {
    private static final String TAG = "NetGuard.Service";

    private boolean registeredUser = false;
    private boolean registeredIdleState = false;
    private boolean registeredApState = false;
    private boolean registeredConnectivityChanged = false;
    private boolean registeredPackageChanged = false;

    private boolean phone_state = false;
    private Object networkCallback = null;

    private boolean registeredInteractiveState = false;
    private PhoneStateListener callStateListener = null;

    private State state = State.none;
    private boolean user_foreground = true;
    private boolean last_connected = false;
    private boolean last_metered = true;
    private boolean last_interactive = false;

    private int last_allowed = -1;
    private int last_blocked = -1;
    private int last_hosts = -1;

    private static Object jni_lock = new Object();
    private static long jni_context = 0;
    private Thread tunnelThread = null;
    private ServiceSinkhole.Builder last_builder = null;
    private ParcelFileDescriptor vpn = null;
    private boolean temporarilyStopped = false;

    private long last_hosts_modified = 0;
    private long last_malware_modified = 0;
    private Map<String, Boolean> mapHostsBlocked = new HashMap<>();
    private Map<String, Boolean> mapMalware = new HashMap<>();
    private Map<String, Boolean> mapFingerprint = new HashMap<>();
    private Map<Integer, Boolean> mapUidAllowed = new HashMap<>();
    private Map<Integer, Integer> mapUidKnown = new HashMap<>();
    private final Map<IPKey, Map<InetAddress, IPRule>> mapUidIPFilters = new HashMap<>();
    private Map<Integer, Forward> mapForward = new HashMap<>();
    private Set<Integer> httpsExempt = Collections.emptySet();
    private DnsProxy dnsProxy;
    private TlsFilter tlsFilter;
    private Map<Integer, Boolean> mapNotify = new HashMap<>();
    private ReentrantReadWriteLock lock = new ReentrantReadWriteLock(true);

    // Foreground only lockdown
    private static final long FG_POLL_INTERVAL = 700;
    private static final int FG_NO_APP = -2;
    private static final String[] FG_ESSENTIALS = {
            "com.google.android.gms",
            "com.google.android.gsf"
    };
    private final Map<Integer, Boolean> mapForegroundAllow = new HashMap<>();
    private final Map<String, Integer> fgUidCache = new ConcurrentHashMap<>();
    private volatile boolean fg_enabled = false;
    private volatile boolean fg_strict = false;
    private volatile boolean fg_interactive = true;

    // Smart data saver (metered networks)
    private volatile boolean ds_enabled = false;
    private volatile boolean ds_metered = false;
    private volatile boolean ds_screen_keep = true;
    private volatile boolean ds_ready = false;
    private volatile long ds_recent_ms = 10 * 60 * 1000L;
    private volatile Map<Integer, Boolean> mapRecentUids = Collections.emptyMap();
    private long ds_last_scan = 0;

    // Data plan management
    private volatile boolean plan_enabled = false;
    private volatile boolean plan_metered = false;
    private volatile int plan_level = DataPlan.LEVEL_OK;
    private volatile String plan_text = null;
    private volatile String plan_action = "background";
    private volatile boolean plan_blocking = false;
    private long plan_last = 0;

    // Visible foreground apps
    private final Set<String> fgVisible = new HashSet<>();
    private long fg_events_ts = 0;
    private volatile int fg_count = 0;
    private volatile String fg_names = null;
    private final Map<String, String> fgLabels = new HashMap<>();

    // Grace and media/call exceptions
    private volatile int fg_hold_uid = -1;
    private long fg_hold_until = 0;
    private volatile int fg_media_uid = -1;

    // Thermal cooldown (see CooldownManager)
    private volatile boolean cd_active = false;
    private volatile int cd_uid = -1;
    private long cd_decide_last = 0;
    private boolean cd_auto = false;
    private long cd_kill_last = 0;

    // Hibernation, schedules, network profiles, panic
    private volatile long hibernate_ms = 0;
    private final Map<Integer, Long> mapLastUsedUid = new HashMap<>();
    private volatile boolean ds_window = false;
    private volatile boolean fg_net_ok = true;
    private volatile boolean panic = false;
    private long alert_last = 0;

    // Per-app daily mobile limits
    private volatile Map<Integer, Long> mapCapUid = new HashMap<>();
    private volatile Map<Integer, Long> mapCapToday = new HashMap<>();
    private long cap_last = 0;

    // Network profiles (metered 4G / unlimited 5G / capped 5G)
    private volatile boolean pm_enabled = false;
    private volatile boolean nm_session = false;
    private volatile String nm_mode = NetworkProfile.MODE_AUTO;
    private volatile boolean nm_capped = false;
    private volatile boolean nm_unlimited = false;
    private volatile boolean nm_limit = false;
    private volatile boolean nm_metered_enforce = false;
    private volatile boolean nm_throttle = false;
    private volatile boolean nm_hotspot_blocked = false;
    private volatile long nm_cap = 0;
    private volatile long nm_used = 0;
    private volatile int nm_percent = 0;
    private volatile String nm_text = null;
    private long nm_last = 0;
    private long nm_warn_last = 0;
    private long hotspot_warn_last = 0;
    private volatile boolean session_cleared = false;
    private final Set<Integer> sessionUids = new HashSet<>();
    private volatile Set<Integer> essentialUids = Collections.emptySet();

    private String notify_status_last = null;

    private volatile int fg_uid = -1;
    private volatile String fg_package = null;
    private String fg_candidate = null;
    private long fg_candidate_since = 0;
    private boolean fg_warned = false;
    private HandlerThread fgThread = null;
    private Handler fgHandler = null;
    private final Runnable fgPoll = new Runnable() {
        @Override
        public void run() {
            try {
                pollForeground();
            } catch (Throwable ex) {
                Log.e(TAG, "Foreground poll " + ex + "\n" + Log.getStackTraceString(ex));
            }
            if (fgHandler != null)
                fgHandler.postDelayed(this, FG_POLL_INTERVAL);
        }
    };

    private volatile Looper commandLooper;
    private volatile Looper logLooper;
    private volatile Looper statsLooper;
    private volatile CommandHandler commandHandler;
    private volatile LogHandler logHandler;
    private volatile StatsHandler statsHandler;

    private static final int NOTIFY_ENFORCING = 1;
    private static final int NOTIFY_WAITING = 2;
    private static final int NOTIFY_DISABLED = 3;
    private static final int NOTIFY_AUTOSTART = 5;
    private static final int NOTIFY_ERROR = 6;
    private static final int NOTIFY_TRAFFIC = 7;
    private static final int NOTIFY_UPDATE = 8;
    public static final int NOTIFY_EXTERNAL = 9;
    public static final int NOTIFY_DOWNLOAD = 10;
    private static final int NOTIFY_FOREGROUND = 11;
    private static final int NOTIFY_PLAN = 12;
    private static final int NOTIFY_NM = 13;
    private static final int NOTIFY_COOLDOWN = 15;

    public static final String EXTRA_COMMAND = "Command";
    private static final String EXTRA_REASON = "Reason";
    public static final String EXTRA_NETWORK = "Network";
    public static final String EXTRA_UID = "UID";
    public static final String EXTRA_PACKAGE = "Package";
    public static final String EXTRA_BLOCKED = "Blocked";
    public static final String EXTRA_INTERACTIVE = "Interactive";
    public static final String EXTRA_TEMPORARY = "Temporary";

    private static final int MSG_STATS_START = 1;
    private static final int MSG_STATS_STOP = 2;
    private static final int MSG_STATS_UPDATE = 3;
    private static final int MSG_PACKET = 4;
    private static final int MSG_USAGE = 5;

    private enum State {none, waiting, enforcing, stats}

    public enum Command {run, start, reload, stop, stats, set, householding, watchdog}

    private static volatile PowerManager.WakeLock wlInstance = null;

    private static volatile boolean service_running = false;

    public static boolean isRunning() {
        return service_running;
    }

    private ExecutorService executor = Executors.newCachedThreadPool();

    private static final String ACTION_HOUSE_HOLDING = "eu.faircode.netguard.HOUSE_HOLDING";
    private static final String ACTION_SCREEN_OFF_DELAYED = "eu.faircode.netguard.SCREEN_OFF_DELAYED";
    static final String ACTION_WATCHDOG = "eu.faircode.netguard.WATCHDOG";

    private native long jni_init(int sdk);

    private native void jni_start(long context, int loglevel);

    private native void jni_run(long context, int tun, boolean fwd53, int rcode);

    private native void jni_stop(long context);

    private native void jni_clear(long context);

    private native int jni_get_mtu();

    private native int[] jni_get_stats(long context);

    private static native void jni_pcap(String name, int record_size, int file_size);

    private native void jni_socks5(String addr, int port, String username, String password);

    private native void jni_done(long context);

    public static void setPcap(boolean enabled, Context context) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);

        int record_size = 64;
        try {
            String r = prefs.getString("pcap_record_size", null);
            if (TextUtils.isEmpty(r))
                r = "64";
            record_size = Integer.parseInt(r);
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }

        int file_size = 2 * 1024 * 1024;
        try {
            String f = prefs.getString("pcap_file_size", null);
            if (TextUtils.isEmpty(f))
                f = "2";
            file_size = Integer.parseInt(f) * 1024 * 1024;
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }

        File pcap = (enabled ? new File(context.getDir("data", MODE_PRIVATE), "netguard.pcap") : null);
        jni_pcap(pcap == null ? null : pcap.getAbsolutePath(), record_size, file_size);
    }

    synchronized private static PowerManager.WakeLock getLock(Context context) {
        if (wlInstance == null) {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            wlInstance = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, context.getString(R.string.app_name) + " wakelock");
            wlInstance.setReferenceCounted(true);
        }
        return wlInstance;
    }

    synchronized private static void releaseLock(Context context) {
        if (wlInstance != null) {
            while (wlInstance.isHeld())
                wlInstance.release();
            wlInstance = null;
        }
    }

    private final class CommandHandler extends Handler {
        public int queue = 0;

        // Exponential reconnect backoff for transient tunnel failures
        private int restartAttempt = 0;
        private long restartAt = 0;

        public CommandHandler(Looper looper) {
            super(looper);
        }

        private void reportQueueSize() {
            Intent ruleset = new Intent(ActivityMain.ACTION_QUEUE_CHANGED);
            ruleset.putExtra(ActivityMain.EXTRA_SIZE, queue);
            LocalBroadcastManager.getInstance(ServiceSinkhole.this).sendBroadcast(ruleset);
        }

        public void queue(Intent intent) {
            synchronized (this) {
                queue++;
                reportQueueSize();
            }
            Command cmd = (Command) intent.getSerializableExtra(EXTRA_COMMAND);
            Message msg = commandHandler.obtainMessage();
            msg.obj = intent;
            msg.what = cmd.ordinal();
            commandHandler.sendMessage(msg);
        }

        @Override
        public void handleMessage(Message msg) {
            try {
                synchronized (ServiceSinkhole.this) {
                    handleIntent((Intent) msg.obj);
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            } finally {
                synchronized (this) {
                    queue--;
                    reportQueueSize();
                }
                try {
                    PowerManager.WakeLock wl = getLock(ServiceSinkhole.this);
                    if (wl.isHeld())
                        wl.release();
                    else
                        Log.w(TAG, "Wakelock under-locked");
                    Log.i(TAG, "Messages=" + hasMessages(0) + " wakelock=" + wlInstance.isHeld());
                } catch (Throwable ex) {
                    Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                }
            }
        }

        private void handleIntent(Intent intent) {
            final SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);

            Command cmd = (Command) intent.getSerializableExtra(EXTRA_COMMAND);
            String reason = intent.getStringExtra(EXTRA_REASON);
            Log.i(TAG, "Executing intent=" + intent + " command=" + cmd + " reason=" + reason +
                    " vpn=" + (vpn != null) + " user=" + (Process.myUid() / 100000));

            // Check if foreground
            if (cmd != Command.stop)
                if (!user_foreground) {
                    Log.i(TAG, "Command " + cmd + " ignored for background user");
                    return;
                }

            // Handle temporary stop
            if (cmd == Command.stop)
                temporarilyStopped = intent.getBooleanExtra(EXTRA_TEMPORARY, false);
            else if (cmd == Command.start)
                temporarilyStopped = false;
            else if (cmd == Command.reload && temporarilyStopped) {
                // Prevent network/interactive changes from restarting the VPN
                Log.i(TAG, "Command " + cmd + " ignored because of temporary stop");
                return;
            }

            // Optionally listen for interactive state changes
            if (prefs.getBoolean("screen_on", true)) {
                if (!registeredInteractiveState) {
                    Log.i(TAG, "Starting listening for interactive state changes");
                    last_interactive = Util.isInteractive(ServiceSinkhole.this);
                    IntentFilter ifInteractive = new IntentFilter();
                    ifInteractive.addAction(Intent.ACTION_SCREEN_ON);
                    ifInteractive.addAction(Intent.ACTION_SCREEN_OFF);
                    ifInteractive.addAction(ACTION_SCREEN_OFF_DELAYED);
                    ContextCompat.registerReceiver(ServiceSinkhole.this, interactiveStateReceiver, ifInteractive, ContextCompat.RECEIVER_NOT_EXPORTED);
                    registeredInteractiveState = true;
                }
            } else {
                if (registeredInteractiveState) {
                    Log.i(TAG, "Stopping listening for interactive state changes");
                    unregisterReceiver(interactiveStateReceiver);
                    registeredInteractiveState = false;
                    last_interactive = false;
                }
            }

            // Optionally listen for call state changes
            TelephonyManager tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
            if (prefs.getBoolean("disable_on_call", false)) {
                if (tm != null && callStateListener == null && Util.hasPhoneStatePermission(ServiceSinkhole.this)) {
                    Log.i(TAG, "Starting listening for call states");
                    PhoneStateListener listener = new PhoneStateListener() {
                        @Override
                        public void onCallStateChanged(int state, String incomingNumber) {
                            Log.i(TAG, "New call state=" + state);
                            if (prefs.getBoolean("enabled", false))
                                if (state == TelephonyManager.CALL_STATE_IDLE)
                                    ServiceSinkhole.start("call state", ServiceSinkhole.this);
                                else
                                    ServiceSinkhole.stop("call state", ServiceSinkhole.this, true);
                        }
                    };
                    tm.listen(listener, PhoneStateListener.LISTEN_CALL_STATE);
                    callStateListener = listener;
                }
            } else {
                if (tm != null && callStateListener != null) {
                    Log.i(TAG, "Stopping listening for call states");
                    tm.listen(callStateListener, PhoneStateListener.LISTEN_NONE);
                    callStateListener = null;
                }
            }

            // Watchdog
            if (cmd == Command.start || cmd == Command.reload || cmd == Command.stop) {
                Intent watchdogIntent = new Intent(ServiceSinkhole.this, ServiceSinkhole.class);
                watchdogIntent.setAction(ACTION_WATCHDOG);
                PendingIntent pi;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                    pi = PendingIntentCompat.getForegroundService(ServiceSinkhole.this, 1, watchdogIntent, PendingIntent.FLAG_UPDATE_CURRENT);
                else
                    pi = PendingIntentCompat.getService(ServiceSinkhole.this, 1, watchdogIntent, PendingIntent.FLAG_UPDATE_CURRENT);

                AlarmManager am = (AlarmManager) getSystemService(Context.ALARM_SERVICE);
                am.cancel(pi);

                if (cmd != Command.stop) {
                    int watchdog = Integer.parseInt(prefs.getString("watchdog", "15"));
                    if (watchdog > 0) {
                        Log.i(TAG, "Watchdog " + watchdog + " minutes");
                        am.setInexactRepeating(AlarmManager.ELAPSED_REALTIME, SystemClock.elapsedRealtime() + watchdog * 60 * 1000, watchdog * 60 * 1000, pi);
                    }
                }
            }

            try {
                switch (cmd) {
                    case run:
                        break;

                    case start:
                        start();
                        break;

                    case reload:
                        reload(intent.getBooleanExtra(EXTRA_INTERACTIVE, false));
                        break;

                    case stop:
                        stop(temporarilyStopped);
                        break;

                    case stats:
                        statsHandler.sendEmptyMessage(MSG_STATS_STOP);
                        statsHandler.sendEmptyMessage(MSG_STATS_START);
                        break;

                    case householding:
                        householding(intent);
                        SmartDnsEngine.maybeRun(ServiceSinkhole.this, "householding");
                        break;

                    case watchdog:
                        watchdog(intent);
                        break;

                    default:
                        Log.e(TAG, "Unknown command=" + cmd);
                }

                if (cmd == Command.start || cmd == Command.reload || cmd == Command.stop) {
                    // Update main view
                    Intent ruleset = new Intent(ActivityMain.ACTION_RULES_CHANGED);
                    ruleset.putExtra(ActivityMain.EXTRA_CONNECTED, cmd == Command.stop ? false : last_connected);
                    ruleset.putExtra(ActivityMain.EXTRA_METERED, cmd == Command.stop ? false : last_metered);
                    LocalBroadcastManager.getInstance(ServiceSinkhole.this).sendBroadcast(ruleset);

                    // Update widgets
                    WidgetMain.updateWidgets(ServiceSinkhole.this);
                }

                // Stop service if needed
                if (!commandHandler.hasMessages(Command.start.ordinal()) &&
                        !commandHandler.hasMessages(Command.reload.ordinal()) &&
                        !prefs.getBoolean("enabled", false) &&
                        !prefs.getBoolean("show_stats", false))
                    stopForeground(true);

                // Tunnel is up again
                restartAttempt = 0;
                restartAt = 0;

                // Request garbage collection
                System.gc();
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));

                if (cmd == Command.start || cmd == Command.reload) {
                    if (VpnService.prepare(ServiceSinkhole.this) == null) {
                        Log.w(TAG, "VPN prepared connected=" + last_connected);
                        if (last_connected && !(ex instanceof StartFailedException)) {
                            //showAutoStartNotification();
                            if (!Util.isPlayStoreInstall(ServiceSinkhole.this))
                                showErrorNotification(ex.toString());
                        }
                        // Retried on connectivity change and below with backoff
                        if (ex instanceof StartFailedException &&
                                prefs.getBoolean("enabled", false))
                            scheduleBackoff();
                    } else {
                        showErrorNotification(ex.toString());

                        // Disable firewall
                        if (!(ex instanceof StartFailedException)) {
                            prefs.edit().putBoolean("enabled", false).apply();
                            WidgetMain.updateWidgets(ServiceSinkhole.this);
                        }
                    }
                } else
                    showErrorNotification(ex.toString());
            }
        }

        private void scheduleBackoff() {
            long now = System.currentTimeMillis();
            if (now - restartAt < 10 * 1000L) {
                Log.i(TAG, "Reconnect already scheduled");
                return;
            }
            restartAt = now;
            restartAttempt = Math.min(restartAttempt + 1, 6);
            long delay = Math.min(5000L * (1L << (restartAttempt - 1)), 5 * 60 * 1000L);
            Log.i(TAG, "Reconnect backoff attempt=" + restartAttempt + " delay=" + delay);
            Keepalive.scheduleRestart(ServiceSinkhole.this, delay);
        }

        private void start() {
            if (vpn == null) {
                if (state != State.none) {
                    Log.d(TAG, "Stop foreground state=" + state.toString());
                    stopForeground(true);
                }
                startForeground(NOTIFY_ENFORCING, getEnforcingNotification(-1, -1, -1));
                state = State.enforcing;
                Log.d(TAG, "Start foreground state=" + state.toString());

                List<Rule> listRule = Rule.getRules(true, ServiceSinkhole.this);
                List<Rule> listAllowed = getAllowedRules(listRule);

                last_builder = getBuilder(listAllowed, listRule);
                vpn = startVPN(last_builder);
                if (vpn == null)
                    throw new StartFailedException(getString((R.string.msg_start_failed)));

                startNative(vpn, listAllowed, listRule);

                removeWarningNotifications();
                updateEnforcingNotification(listAllowed.size(), listRule.size());
                Keepalive.ensure(ServiceSinkhole.this);
            }
        }

        private void reload(boolean interactive) {
            List<Rule> listRule = Rule.getRules(true, ServiceSinkhole.this);

            // Check if rules needs to be reloaded
            if (interactive) {
                boolean process = false;
                for (Rule rule : listRule) {
                    boolean blocked = (last_metered ? rule.other_blocked : rule.wifi_blocked);
                    boolean screen = (last_metered ? rule.screen_other : rule.screen_wifi);
                    if (blocked && screen) {
                        process = true;
                        break;
                    }
                }
                if (!process) {
                    Log.i(TAG, "No changed rules on interactive state change");
                    return;
                }
            }

            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);

            if (state != State.enforcing) {
                if (state != State.none) {
                    Log.d(TAG, "Stop foreground state=" + state.toString());
                    stopForeground(true);
                }
                startForeground(NOTIFY_ENFORCING, getEnforcingNotification(-1, -1, -1));
                state = State.enforcing;
                Log.d(TAG, "Start foreground state=" + state.toString());
            }

            List<Rule> listAllowed = getAllowedRules(listRule);
            ServiceSinkhole.Builder builder = getBuilder(listAllowed, listRule);

            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.LOLLIPOP_MR1) {
                last_builder = builder;
                Log.i(TAG, "Legacy restart");

                if (vpn != null) {
                    stopNative(vpn);
                    stopVPN(vpn);
                    vpn = null;
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException ignored) {
                    }
                }
                vpn = startVPN(last_builder);

            } else {
                if (vpn != null && prefs.getBoolean("filter", false) && builder.equals(last_builder)) {
                    Log.i(TAG, "Native restart");
                    stopNative(vpn);

                } else {
                    last_builder = builder;

                    boolean handover = prefs.getBoolean("handover", false);
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                        handover = false;
                    Log.i(TAG, "VPN restart handover=" + handover);

                    if (handover) {
                        // Attempt seamless handover
                        ParcelFileDescriptor prev = vpn;
                        vpn = startVPN(builder);

                        if (prev != null && vpn == null) {
                            Log.w(TAG, "Handover failed");
                            stopNative(prev);
                            stopVPN(prev);
                            prev = null;
                            try {
                                Thread.sleep(3000);
                            } catch (InterruptedException ignored) {
                            }
                            vpn = startVPN(last_builder);
                            if (vpn == null)
                                throw new IllegalStateException("Handover failed");
                        }

                        if (prev != null) {
                            stopNative(prev);
                            stopVPN(prev);
                        }
                    } else {
                        if (vpn != null) {
                            stopNative(vpn);
                            stopVPN(vpn);
                        }

                        vpn = startVPN(builder);
                    }
                }
            }

            if (vpn == null)
                throw new StartFailedException(getString((R.string.msg_start_failed)));

            startNative(vpn, listAllowed, listRule);

            removeWarningNotifications();
            updateEnforcingNotification(listAllowed.size(), listRule.size());
        }

        private void stop(boolean temporary) {
            Keepalive.release();
            if (vpn != null) {
                stopNative(vpn);
                stopVPN(vpn);
                vpn = null;
                unprepare();
            }
            if (state == State.enforcing && !temporary) {
                Log.d(TAG, "Stop foreground state=" + state.toString());
                last_allowed = -1;
                last_blocked = -1;
                last_hosts = -1;

                stopForeground(true);

                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                if (prefs.getBoolean("show_stats", false)) {
                    startForeground(NOTIFY_WAITING, getWaitingNotification());
                    state = State.waiting;
                    Log.d(TAG, "Start foreground state=" + state.toString());
                } else {
                    state = State.none;
                    stopSelf();
                }
            }
        }

        private void householding(Intent intent) {
            // Keep log records for three days
            DatabaseHelper.getInstance(ServiceSinkhole.this).cleanupLog(new Date().getTime() - 3 * 24 * 3600 * 1000L);

            // Clear expired DNS records
            DatabaseHelper.getInstance(ServiceSinkhole.this).cleanupDns();

            // Check for update
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
            if (!Util.isPlayStoreInstall(ServiceSinkhole.this) &&
                    Util.hasValidFingerprint(ServiceSinkhole.this) &&
                    prefs.getBoolean("update_check", true))
                checkUpdate();
        }

        private void watchdog(Intent intent) {
            if (vpn == null) {
                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                if (prefs.getBoolean("enabled", false)) {
                    Log.e(TAG, "Service was killed");
                    start();
                }
            }
        }

        private void checkUpdate() {
            StringBuilder json = new StringBuilder();
            HttpsURLConnection urlConnection = null;
            try {
                URL url = new URL(BuildConfig.GITHUB_LATEST_API);
                urlConnection = (HttpsURLConnection) url.openConnection();
                BufferedReader br = new BufferedReader(new InputStreamReader(urlConnection.getInputStream()));

                String line;
                while ((line = br.readLine()) != null)
                    json.append(line);

            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            } finally {
                if (urlConnection != null)
                    urlConnection.disconnect();
            }

            try {
                JSONObject jroot = new JSONObject(json.toString());
                if (jroot.has("tag_name") && jroot.has("html_url") && jroot.has("assets")) {
                    String url = jroot.getString("html_url");
                    JSONArray jassets = jroot.getJSONArray("assets");
                    if (jassets.length() > 0) {
                        JSONObject jasset = jassets.getJSONObject(0);
                        if (jasset.has("name")) {
                            String version = jroot.getString("tag_name");
                            String name = jasset.getString("name");
                            Log.i(TAG, "Tag " + version + " name " + name + " url " + url);

                            Version current = new Version(Util.getSelfVersionName(ServiceSinkhole.this));
                            Version available = new Version(version);
                            if (current.compareTo(available) < 0) {
                                Log.i(TAG, "Update available from " + current + " to " + available);
                                showUpdateNotification(name, url);
                            } else
                                Log.i(TAG, "Up-to-date current version " + current);
                        }
                    }
                }
            } catch (JSONException ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        }

        private class StartFailedException extends IllegalStateException {
            public StartFailedException(String msg) {
                super(msg);
            }
        }
    }

    private final class LogHandler extends Handler {
        public int queue = 0;

        private static final int MAX_QUEUE = 250;

        public LogHandler(Looper looper) {
            super(looper);
        }

        public void queue(Packet packet) {
            Message msg = obtainMessage();
            msg.obj = packet;
            msg.what = MSG_PACKET;
            msg.arg1 = (last_connected ? (last_metered ? 2 : 1) : 0);
            msg.arg2 = (last_interactive ? 1 : 0);

            synchronized (this) {
                if (queue > MAX_QUEUE) {
                    Log.w(TAG, "Log queue full");
                    return;
                }

                sendMessage(msg);

                queue++;
            }
        }

        public void account(Usage usage) {
            Message msg = obtainMessage();
            msg.obj = usage;
            msg.what = MSG_USAGE;

            synchronized (this) {
                if (queue > MAX_QUEUE) {
                    Log.w(TAG, "Log queue full");
                    return;
                }

                sendMessage(msg);

                queue++;
            }
        }

        @Override
        public void handleMessage(Message msg) {
            try {
                switch (msg.what) {
                    case MSG_PACKET:
                        log((Packet) msg.obj, msg.arg1, msg.arg2 > 0);
                        break;

                    case MSG_USAGE:
                        usage((Usage) msg.obj);
                        break;

                    default:
                        Log.e(TAG, "Unknown log message=" + msg.what);
                }

                synchronized (this) {
                    queue--;
                }

            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        }

        private void log(Packet packet, int connection, boolean interactive) {
            // Get settings
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
            boolean log = prefs.getBoolean("log", false);
            boolean log_app = prefs.getBoolean("log_app", false);

            DatabaseHelper dh = DatabaseHelper.getInstance(ServiceSinkhole.this);

            // Get real name
            String dname = dh.getQName(packet.uid, packet.daddr);

            // Traffic log
            if (log)
                dh.insertLog(packet, dname, connection, interactive);

            // Application log
            if (log_app && packet.uid >= 0 &&
                    !(packet.uid == 0 && (packet.protocol == 6 || packet.protocol == 17) && packet.dport == 53)) {
                if (!(packet.protocol == 6 /* TCP */ || packet.protocol == 17 /* UDP */))
                    packet.dport = 0;
                if (dh.updateAccess(packet, dname, -1)) {
                    lock.readLock().lock();
                    if (!mapNotify.containsKey(packet.uid) || mapNotify.get(packet.uid))
                        showAccessNotification(packet.uid);
                    lock.readLock().unlock();
                }
            }
        }

        private void usage(Usage usage) {
            if (usage.Uid >= 0 && !(usage.Uid == 0 && usage.Protocol == 17 && usage.DPort == 53)) {
                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                boolean filter = prefs.getBoolean("filter", false);
                boolean log_app = prefs.getBoolean("log_app", false);
                boolean track_usage = prefs.getBoolean("track_usage", false);
                if (filter && log_app && track_usage) {
                    DatabaseHelper dh = DatabaseHelper.getInstance(ServiceSinkhole.this);
                    String dname = dh.getQName(usage.Uid, usage.DAddr);
                    Log.i(TAG, "Usage account " + usage + " dname=" + dname);
                    dh.updateUsage(usage, dname);
                }
            }
        }
    }

    private final class StatsHandler extends Handler {
        private boolean stats = false;
        private long when;

        private long t = -1;
        private long tx = -1;
        private long rx = -1;

        private List<Long> gt = new ArrayList<>();
        private List<Float> gtx = new ArrayList<>();
        private List<Float> grx = new ArrayList<>();

        private HashMap<Integer, Long> mapUidBytes = new HashMap<>();

        public StatsHandler(Looper looper) {
            super(looper);
        }

        @Override
        public void handleMessage(Message msg) {
            try {
                switch (msg.what) {
                    case MSG_STATS_START:
                        startStats();
                        break;

                    case MSG_STATS_STOP:
                        stopStats();
                        break;

                    case MSG_STATS_UPDATE:
                        updateStats();
                        break;

                    default:
                        Log.e(TAG, "Unknown stats message=" + msg.what);
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        }

        private void startStats() {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
            boolean enabled = (!stats && prefs.getBoolean("show_stats", false));
            Log.i(TAG, "Stats start enabled=" + enabled);
            if (enabled) {
                when = new Date().getTime();
                t = -1;
                tx = -1;
                rx = -1;
                gt.clear();
                gtx.clear();
                grx.clear();
                mapUidBytes.clear();
                stats = true;
                updateStats();
            }
        }

        private void stopStats() {
            Log.i(TAG, "Stats stop");
            stats = false;
            this.removeMessages(MSG_STATS_UPDATE);
            if (state == State.stats) {
                Log.d(TAG, "Stop foreground state=" + state.toString());
                stopForeground(true);
                state = State.none;
            } else
                NotificationManagerCompat.from(ServiceSinkhole.this).cancel(NOTIFY_TRAFFIC);
        }

        private void updateStats() {
            RemoteViews remoteViews = new RemoteViews(getPackageName(), R.layout.traffic);
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
            long frequency = Long.parseLong(prefs.getString("stats_frequency", "1000"));
            long samples = Long.parseLong(prefs.getString("stats_samples", "90"));
            boolean filter = prefs.getBoolean("filter", false);
            boolean show_top = prefs.getBoolean("show_top", false);
            int loglevel = Integer.parseInt(prefs.getString("loglevel", Integer.toString(Log.WARN)));

            // Schedule next update
            this.sendEmptyMessageDelayed(MSG_STATS_UPDATE, frequency);

            long ct = SystemClock.elapsedRealtime();

            // Cleanup
            while (gt.size() > 0 && ct - gt.get(0) > samples * 1000) {
                gt.remove(0);
                gtx.remove(0);
                grx.remove(0);
            }

            // Calculate network speed
            float txsec = 0;
            float rxsec = 0;
            long ttx = TrafficStats.getTotalTxBytes();
            long trx = TrafficStats.getTotalRxBytes();
            if (filter) {
                ttx -= TrafficStats.getUidTxBytes(Process.myUid());
                trx -= TrafficStats.getUidRxBytes(Process.myUid());
                if (ttx < 0)
                    ttx = 0;
                if (trx < 0)
                    trx = 0;
            }
            if (t > 0 && tx > 0 && rx > 0) {
                float dt = (ct - t) / 1000f;
                txsec = (ttx - tx) / dt;
                rxsec = (trx - rx) / dt;
                gt.add(ct);
                gtx.add(txsec);
                grx.add(rxsec);
            }

            // Calculate application speeds
            if (show_top) {
                if (mapUidBytes.size() == 0) {
                    for (ApplicationInfo ainfo : getPackageManager().getInstalledApplications(0))
                        if (ainfo.uid != Process.myUid())
                            mapUidBytes.put(ainfo.uid, TrafficStats.getUidTxBytes(ainfo.uid) + TrafficStats.getUidRxBytes(ainfo.uid));

                } else if (t > 0) {
                    TreeMap<Float, Integer> mapSpeedUid = new TreeMap<>(new Comparator<Float>() {
                        @Override
                        public int compare(Float value, Float other) {
                            return -value.compareTo(other);
                        }
                    });
                    float dt = (ct - t) / 1000f;
                    for (int uid : mapUidBytes.keySet()) {
                        long bytes = TrafficStats.getUidTxBytes(uid) + TrafficStats.getUidRxBytes(uid);
                        float speed = (bytes - mapUidBytes.get(uid)) / dt;
                        if (speed > 0) {
                            mapSpeedUid.put(speed, uid);
                            mapUidBytes.put(uid, bytes);
                        }
                    }

                    StringBuilder sb = new StringBuilder();
                    int i = 0;
                    for (float speed : mapSpeedUid.keySet()) {
                        if (i++ >= 3)
                            break;
                        if (speed < 1000 * 1000)
                            sb.append(getString(R.string.msg_kbsec, speed / 1000));
                        else
                            sb.append(getString(R.string.msg_mbsec, speed / 1000 / 1000));
                        sb.append(' ');
                        List<String> apps = Util.getApplicationNames(mapSpeedUid.get(speed), ServiceSinkhole.this);
                        sb.append(apps.size() > 0 ? apps.get(0) : "?");
                        sb.append("\r\n");
                    }
                    if (sb.length() > 0)
                        sb.setLength(sb.length() - 2);
                    remoteViews.setTextViewText(R.id.tvTop, sb.toString());
                }
            }

            t = ct;
            tx = ttx;
            rx = trx;

            // Create bitmap
            int height = Util.dips2pixels(96, ServiceSinkhole.this);
            int width = Util.dips2pixels(96 * 5, ServiceSinkhole.this);
            Bitmap bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);

            // Create canvas
            Canvas canvas = new Canvas(bitmap);
            canvas.drawColor(Color.TRANSPARENT);

            // Determine max
            float max = 0;
            long xmax = 0;
            float ymax = 0;
            for (int i = 0; i < gt.size(); i++) {
                long t = gt.get(i);
                float tx = gtx.get(i);
                float rx = grx.get(i);
                if (t > xmax)
                    xmax = t;
                if (tx > max)
                    max = tx;
                if (rx > max)
                    max = rx;
                if (tx > ymax)
                    ymax = tx;
                if (rx > ymax)
                    ymax = rx;
            }

            // Build paths
            Path ptx = new Path();
            Path prx = new Path();
            for (int i = 0; i < gtx.size(); i++) {
                float x = width - width * (xmax - gt.get(i)) / 1000f / samples;
                float ytx = height - height * gtx.get(i) / ymax;
                float yrx = height - height * grx.get(i) / ymax;
                if (i == 0) {
                    ptx.moveTo(x, ytx);
                    prx.moveTo(x, yrx);
                } else {
                    ptx.lineTo(x, ytx);
                    prx.lineTo(x, yrx);
                }
            }

            // Build paint
            Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
            paint.setStyle(Paint.Style.STROKE);

            // Draw scale line
            paint.setStrokeWidth(Util.dips2pixels(1, ServiceSinkhole.this));
            paint.setColor(ContextCompat.getColor(ServiceSinkhole.this, R.color.colorGrayed));
            float y = height / 2;
            canvas.drawLine(0, y, width, y, paint);

            // Draw paths
            paint.setStrokeWidth(Util.dips2pixels(2, ServiceSinkhole.this));
            paint.setColor(ContextCompat.getColor(ServiceSinkhole.this, R.color.colorSend));
            canvas.drawPath(ptx, paint);
            paint.setColor(ContextCompat.getColor(ServiceSinkhole.this, R.color.colorReceive));
            canvas.drawPath(prx, paint);

            // Update remote view
            remoteViews.setImageViewBitmap(R.id.ivTraffic, bitmap);
            if (txsec < 1000 * 1000)
                remoteViews.setTextViewText(R.id.tvTx, getString(R.string.msg_kbsec, txsec / 1000));
            else
                remoteViews.setTextViewText(R.id.tvTx, getString(R.string.msg_mbsec, txsec / 1000 / 1000));

            if (rxsec < 1000 * 1000)
                remoteViews.setTextViewText(R.id.tvRx, getString(R.string.msg_kbsec, rxsec / 1000));
            else
                remoteViews.setTextViewText(R.id.tvRx, getString(R.string.msg_mbsec, rxsec / 1000 / 1000));

            if (max < 1000 * 1000)
                remoteViews.setTextViewText(R.id.tvMax, getString(R.string.msg_kbsec, max / 2 / 1000));
            else
                remoteViews.setTextViewText(R.id.tvMax, getString(R.string.msg_mbsec, max / 2 / 1000 / 1000));

            // Show session/file count
            if (BuildConfig.DEBUG) {
                int[] count = jni_get_stats(jni_context);
                remoteViews.setTextViewText(R.id.tvSessions, count[0] + "/" + count[1] + "/" + count[2]);
                remoteViews.setTextViewText(R.id.tvFiles, count[3] + "/" + count[4]);
            } else {
                remoteViews.setTextViewText(R.id.tvSessions, "");
                remoteViews.setTextViewText(R.id.tvFiles, "");
            }
            remoteViews.setTextViewText(R.id.tvDns, DnsTelemetry.describe(ServiceSinkhole.this));

            // Show notification
            Intent main = new Intent(ServiceSinkhole.this, ActivityMain.class);
            PendingIntent pi = PendingIntentCompat.getActivity(ServiceSinkhole.this, 0, main, PendingIntent.FLAG_UPDATE_CURRENT);

            TypedValue tv = new TypedValue();
            getTheme().resolveAttribute(R.attr.colorPrimary, tv, true);
            NotificationCompat.Builder builder = new NotificationCompat.Builder(ServiceSinkhole.this, "protection");
            builder.setWhen(when)
                    .setSmallIcon(R.drawable.ic_equalizer_white_24dp)
                    .setContent(remoteViews)
                    .setContentIntent(pi)
                    .setColor(tv.data)
                    .setOngoing(true)
                    .setAutoCancel(false)
                    .setOnlyAlertOnce(true)
                    .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE);

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
                builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                        .setVisibility(NotificationCompat.VISIBILITY_PUBLIC);

            if (state == State.none || state == State.waiting) {
                if (state != State.none) {
                    Log.d(TAG, "Stop foreground state=" + state.toString());
                    stopForeground(true);
                }
                startForeground(NOTIFY_TRAFFIC, builder.build());
                state = State.stats;
                Log.d(TAG, "Start foreground state=" + state.toString());
            } else {
                if (Util.canNotify(ServiceSinkhole.this))
                    NotificationManagerCompat.from(ServiceSinkhole.this).notify(NOTIFY_TRAFFIC, builder.build());
            }
        }
    }

    public static List<InetAddress> getDns(Context context) {
        List<InetAddress> listDns = new ArrayList<>();
        List<String> sysDns = Util.getDefaultDNS(context);

        // Get custom DNS servers
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        boolean ip6 = prefs.getBoolean("ip6", true);
        boolean filter = prefs.getBoolean("filter", false);
        String vpnDns1 = prefs.getString("dns", null);
        String vpnDns2 = prefs.getString("dns2", null);
        // Encrypted upstream intercept: dummy addresses only work with the proxy up
        if (!DnsProxy.isRunning() && DnsCatalog.hasUpstream(context)) {
            Log.w(TAG, "DNS proxy not running, using system DNS");
            vpnDns1 = null;
            vpnDns2 = null;
        }
        Log.i(TAG, "DNS system=" + TextUtils.join(",", sysDns) + " config=" + vpnDns1 + "," + vpnDns2);

        if (vpnDns1 != null)
            try {
                InetAddress dns = InetAddress.getByName(vpnDns1);
                if (!(dns.isLoopbackAddress() || dns.isAnyLocalAddress()) &&
                        (ip6 || dns instanceof Inet4Address))
                    listDns.add(dns);
            } catch (Throwable ignored) {
            }

        if (vpnDns2 != null)
            try {
                InetAddress dns = InetAddress.getByName(vpnDns2);
                if (!(dns.isLoopbackAddress() || dns.isAnyLocalAddress()) &&
                        (ip6 || dns instanceof Inet4Address))
                    listDns.add(dns);
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }

        if (listDns.size() == 2)
            return listDns;

        for (String def_dns : sysDns)
            try {
                InetAddress ddns = InetAddress.getByName(def_dns);
                if (!listDns.contains(ddns) &&
                        !(ddns.isLoopbackAddress() || ddns.isAnyLocalAddress()) &&
                        (ip6 || ddns instanceof Inet4Address))
                    listDns.add(ddns);
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }

        // Remove local DNS servers when not routing LAN
        int count = listDns.size();
        boolean lan = prefs.getBoolean("lan", false);
        boolean use_hosts = prefs.getBoolean("use_hosts", false);
        if (lan && use_hosts && filter)
            try {
                List<Pair<InetAddress, Integer>> subnets = new ArrayList<>();
                subnets.add(new Pair<>(InetAddress.getByName("10.0.0.0"), 8));
                subnets.add(new Pair<>(InetAddress.getByName("172.16.0.0"), 12));
                subnets.add(new Pair<>(InetAddress.getByName("192.168.0.0"), 16));

                for (Pair<InetAddress, Integer> subnet : subnets) {
                    InetAddress hostAddress = subnet.first;
                    BigInteger host = new BigInteger(1, hostAddress.getAddress());

                    int prefix = subnet.second;
                    BigInteger mask = BigInteger.valueOf(-1).shiftLeft(hostAddress.getAddress().length * 8 - prefix);

                    for (InetAddress dns : new ArrayList<>(listDns))
                        if (hostAddress.getAddress().length == dns.getAddress().length) {
                            BigInteger ip = new BigInteger(1, dns.getAddress());

                            if (host.and(mask).equals(ip.and(mask))) {
                                Log.i(TAG, "Local DNS server host=" + hostAddress + "/" + prefix + " dns=" + dns);
                                listDns.remove(dns);
                            }
                        }
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }

        // Always set DNS servers
        if (listDns.size() == 0 || listDns.size() < count)
            try {
                listDns.add(InetAddress.getByName("8.8.8.8"));
                listDns.add(InetAddress.getByName("8.8.4.4"));
                if (ip6) {
                    listDns.add(InetAddress.getByName("2001:4860:4860::8888"));
                    listDns.add(InetAddress.getByName("2001:4860:4860::8844"));
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }

        Log.i(TAG, "Get DNS=" + TextUtils.join(",", listDns));

        return listDns;
    }

    @TargetApi(Build.VERSION_CODES.LOLLIPOP)
    private ParcelFileDescriptor startVPN(Builder builder) throws SecurityException {
        try {
            ParcelFileDescriptor pfd = builder.establish();

            // Set underlying network
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && false) {
                ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                Network active = (cm == null ? null : cm.getActiveNetwork());
                if (active != null) {
                    Log.i(TAG, "Setting underlying network=" + active + " " + cm.getNetworkInfo(active));
                    setUnderlyingNetworks(new Network[]{active});
                }
            }

            return pfd;
        } catch (SecurityException ex) {
            throw ex;
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            return null;
        }
    }

    private Builder getBuilder(List<Rule> listAllowed, List<Rule> listRule) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        boolean subnet = prefs.getBoolean("subnet", false);
        boolean tethering = prefs.getBoolean("tethering", false);
        boolean lan = prefs.getBoolean("lan", false);
        boolean ip6 = prefs.getBoolean("ip6", true);
        boolean filter = prefs.getBoolean("filter", false);
        boolean system = prefs.getBoolean("manage_system", false);

        // Lockdown ("Block connections without VPN"): route everything into
        // tun0 and let the native packet filter decide per UID. Android refuses
        // addAllowedApplication/addDisallowedApplication in this mode.
        boolean lockdown = false;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            try {
                lockdown = isLockdownEnabled();
            } catch (Throwable ex) {
                Log.w(TAG, "Lockdown state " + ex);
            }
        if (lockdown)
            Log.i(TAG, "Lockdown mode: full tunnel, no application exclusions");

        // Build VPN service
        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name));

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q)
            builder.setMetered(Util.isMeteredNetwork(this));

        // VPN address
        String vpn4 = prefs.getString("vpn4", "10.1.10.1");
        Log.i(TAG, "Using VPN4=" + vpn4);
        builder.addAddress(vpn4, 32);
        if (ip6) {
            String vpn6 = prefs.getString("vpn6", "fd00:1:fd00:1:fd00:1:fd00:1");
            Log.i(TAG, "Using VPN6=" + vpn6);
            builder.addAddress(vpn6, 128);
        }

        // DNS address. Always add DNS servers in filtering mode AND in
        // lockdown mode: under "Block connections without VPN" Android only
        // has the tunnel, so a builder without DNS servers breaks resolution
        // completely. (A dummy 10.255.255.2 intercept server was tried here
        // and REMOVED: the native engine does not answer queries addressed
        // to it under lockdown, which caused total DNS failure with
        // Always-On VPN. Real configured/carrier DNS servers are used.)
        boolean useDns = filter || lockdown || DnsCatalog.hasUpstream(this);
        int dnsCount = 0;
        if (useDns)
            for (InetAddress dns : getDns(ServiceSinkhole.this)) {
                if (ip6 || dns instanceof Inet4Address) {
                    Log.i(TAG, "Using DNS=" + dns);
                    builder.addDnsServer(dns);
                    dnsCount++;
                }
            }
        if (useDns && dnsCount == 0)
            try {
                builder.addDnsServer(InetAddress.getByName("1.1.1.1"));
                Log.i(TAG, "Fallback DNS 1.1.1.1 added (none configured)");
            } catch (Throwable ex) {
                Log.w(TAG, "fallback dns " + ex);
            }

        // Synchronous dummy fallback routes, established immediately with
        // the TUN interface. They carry no real traffic; they only ensure
        // the tunnel is fully established before resolver init completes.
        try {
            builder.addRoute("10.255.255.1", 32);
        } catch (Throwable ex) {
            Log.w(TAG, "dummy route v4 " + ex);
        }
        if (ip6)
            try {
                builder.addRoute("fd00::1", 128);
            } catch (Throwable ex) {
                Log.w(TAG, "dummy route v6 " + ex);
            }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
            try {
                ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                Network active = (cm == null ? null : cm.getActiveNetwork());
                LinkProperties props = (active == null ? null : cm.getLinkProperties(active));
                String domain = (props == null ? null : props.getDomains());
                if (domain != null) {
                    Log.i(TAG, "Using search domain=" + domain);
                    builder.addSearchDomain(domain);
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }

        // Subnet routing
        if (lockdown) {
            // Everything must enter the tunnel, otherwise lockdown drops it.
            try {
                builder.addRoute("0.0.0.0", 0);
                if (ip6)
                    builder.addRoute("::", 0);
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        } else if (subnet) {
            // Exclude IP ranges
            List<IPUtil.CIDR> listExclude = new ArrayList<>();
            listExclude.add(new IPUtil.CIDR("127.0.0.0", 8)); // localhost

            if (tethering && !lan) {
                // USB tethering 192.168.42.x
                // Wi-Fi tethering 192.168.43.x
                listExclude.add(new IPUtil.CIDR("192.168.42.0", 23));
                // Bluetooth tethering 192.168.44.x
                listExclude.add(new IPUtil.CIDR("192.168.44.0", 24));
                // Wi-Fi direct 192.168.49.x
                listExclude.add(new IPUtil.CIDR("192.168.49.0", 24));

                try {
                    Enumeration<NetworkInterface> nis = NetworkInterface.getNetworkInterfaces();
                    if (nis != null)
                        while (nis.hasMoreElements()) {
                            NetworkInterface ni = nis.nextElement();
                            if (ni != null && !ni.isLoopback() && ni.isUp() &&
                                    ni.getName() != null && ni.getName().startsWith("ap_br_wlan")) {
                                List<InterfaceAddress> ias = ni.getInterfaceAddresses();
                                if (ias != null)
                                    for (InterfaceAddress ia : ias)
                                        if (ia.getAddress() instanceof Inet4Address)
                                            listExclude.add(new IPUtil.CIDR(ia.getAddress().getHostAddress(), 24));
                            }
                        }
                } catch (Throwable ex) {
                    Log.e(TAG, ex.toString());
                }
            }

            if (lan) {
                // https://tools.ietf.org/html/rfc1918
                listExclude.add(new IPUtil.CIDR("10.0.0.0", 8));
                listExclude.add(new IPUtil.CIDR("172.16.0.0", 12));
                listExclude.add(new IPUtil.CIDR("192.168.0.0", 16));
            }

            if (!filter) {
                if (!DnsCatalog.hasUpstream(this))
                    for (InetAddress dns : getDns(ServiceSinkhole.this))
                        if (dns instanceof Inet4Address)
                            listExclude.add(new IPUtil.CIDR(dns.getHostAddress(), 32));

                String dns_specifier = Util.getPrivateDnsSpecifier(ServiceSinkhole.this);
                if (!TextUtils.isEmpty(dns_specifier))
                    try {
                        Log.i(TAG, "Resolving private dns=" + dns_specifier);
                        for (InetAddress pdns : InetAddress.getAllByName(dns_specifier))
                            if (pdns instanceof Inet4Address)
                                listExclude.add(new IPUtil.CIDR(pdns.getHostAddress(), 32));
                    } catch (Throwable ex) {
                        Log.e(TAG, ex.toString());
                    }
            }

            // https://en.wikipedia.org/wiki/Mobile_country_code
            Configuration config = getResources().getConfiguration();

            // T-Mobile Wi-Fi calling
            if (config.mcc == 310 && (config.mnc == 160 ||
                    config.mnc == 200 ||
                    config.mnc == 210 ||
                    config.mnc == 220 ||
                    config.mnc == 230 ||
                    config.mnc == 240 ||
                    config.mnc == 250 ||
                    config.mnc == 260 ||
                    config.mnc == 270 ||
                    config.mnc == 310 ||
                    config.mnc == 490 ||
                    config.mnc == 660 ||
                    config.mnc == 800)) {
                listExclude.add(new IPUtil.CIDR("66.94.2.0", 24));
                listExclude.add(new IPUtil.CIDR("66.94.6.0", 23));
                listExclude.add(new IPUtil.CIDR("66.94.8.0", 22));
                listExclude.add(new IPUtil.CIDR("208.54.0.0", 16));
            }

            // Verizon wireless calling
            if ((config.mcc == 310 &&
                    (config.mnc == 4 ||
                            config.mnc == 5 ||
                            config.mnc == 6 ||
                            config.mnc == 10 ||
                            config.mnc == 12 ||
                            config.mnc == 13 ||
                            config.mnc == 350 ||
                            config.mnc == 590 ||
                            config.mnc == 820 ||
                            config.mnc == 890 ||
                            config.mnc == 910)) ||
                    (config.mcc == 311 && (config.mnc == 12 ||
                            config.mnc == 110 ||
                            (config.mnc >= 270 && config.mnc <= 289) ||
                            config.mnc == 390 ||
                            (config.mnc >= 480 && config.mnc <= 489) ||
                            config.mnc == 590)) ||
                    (config.mcc == 312 && (config.mnc == 770))) {
                listExclude.add(new IPUtil.CIDR("66.174.0.0", 16)); // 66.174.0.0 - 66.174.255.255
                listExclude.add(new IPUtil.CIDR("66.82.0.0", 15)); // 69.82.0.0 - 69.83.255.255
                listExclude.add(new IPUtil.CIDR("69.96.0.0", 13)); // 69.96.0.0 - 69.103.255.255
                listExclude.add(new IPUtil.CIDR("70.192.0.0", 11)); // 70.192.0.0 - 70.223.255.255
                listExclude.add(new IPUtil.CIDR("97.128.0.0", 9)); // 97.128.0.0 - 97.255.255.255
                listExclude.add(new IPUtil.CIDR("174.192.0.0", 9)); // 174.192.0.0 - 174.255.255.255
                listExclude.add(new IPUtil.CIDR("72.96.0.0", 9)); // 72.96.0.0 - 72.127.255.255
                listExclude.add(new IPUtil.CIDR("75.192.0.0", 9)); // 75.192.0.0 - 75.255.255.255
                listExclude.add(new IPUtil.CIDR("97.0.0.0", 10)); // 97.0.0.0 - 97.63.255.255
            }

            // SFR MMS
            if (config.mnc == 10 && config.mcc == 208)
                listExclude.add(new IPUtil.CIDR("10.151.0.0", 24));

            // Broadcast
            listExclude.add(new IPUtil.CIDR("224.0.0.0", 3));

            Collections.sort(listExclude);

            try {
                InetAddress start = InetAddress.getByName("0.0.0.0");
                for (IPUtil.CIDR exclude : listExclude) {
                    Log.i(TAG, "Exclude " + exclude.getStart().getHostAddress() + "..." + exclude.getEnd().getHostAddress());
                    for (IPUtil.CIDR include : IPUtil.toCIDR(start, IPUtil.minus1(exclude.getStart())))
                        try {
                            builder.addRoute(include.address, include.prefix);
                        } catch (Throwable ex) {
                            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                        }
                    start = IPUtil.plus1(exclude.getEnd());
                }
                String end = (lan ? "255.255.255.254" : "255.255.255.255");
                for (IPUtil.CIDR include : IPUtil.toCIDR("224.0.0.0", end))
                    try {
                        builder.addRoute(include.address, include.prefix);
                    } catch (Throwable ex) {
                        Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    }
            } catch (UnknownHostException ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        } else
            builder.addRoute("0.0.0.0", 0);

        Log.i(TAG, "IPv6=" + ip6);
        if (ip6 && !lockdown)
            builder.addRoute("2000::", 3); // unicast

        // MTU
        int mtu = jni_get_mtu();
        Log.i(TAG, "MTU=" + mtu);
        builder.setMtu(mtu);

        // Add list of allowed applications
        // Never in lockdown mode: the system rejects these calls and internal
        // UID filtering is used instead.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP && !lockdown) {
            if (last_connected && !filter) {
                Map<String, Rule> mapDisallowed = new HashMap<>();
                for (Rule rule : listRule)
                    mapDisallowed.put(rule.packageName, rule);
                for (Rule rule : listAllowed)
                    mapDisallowed.remove(rule.packageName);
                for (String packageName : mapDisallowed.keySet())
                    try {
                        builder.addAllowedApplication(packageName);
                        Log.i(TAG, "Sinkhole " + packageName);
                    } catch (PackageManager.NameNotFoundException ex) {
                        Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    }
                if (mapDisallowed.size() == 0)
                    try {
                        builder.addAllowedApplication(getPackageName());
                    } catch (PackageManager.NameNotFoundException ex) {
                        Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    }
            } else if (filter) {
                try {
                    builder.addDisallowedApplication(getPackageName());
                } catch (PackageManager.NameNotFoundException ex) {
                    Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                }
                for (Rule rule : listRule)
                    if (!rule.apply || (!system && rule.system))
                        try {
                            Log.i(TAG, "Not routing " + rule.packageName);
                            builder.addDisallowedApplication(rule.packageName);
                        } catch (PackageManager.NameNotFoundException ex) {
                            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                        }
            }
        }

        // Build configure intent
        Intent configure = new Intent(this, ActivityMain.class);
        PendingIntent pi = PendingIntentCompat.getActivity(this, 0, configure, PendingIntent.FLAG_UPDATE_CURRENT);
        builder.setConfigureIntent(pi);

        return builder;
    }

    private void startNative(final ParcelFileDescriptor vpn, List<Rule> listAllowed, List<Rule> listRule) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
        boolean log = prefs.getBoolean("log", false);
        boolean log_app = prefs.getBoolean("log_app", false);
        boolean filter = prefs.getBoolean("filter", false);

        Log.i(TAG, "Start native log=" + log + "/" + log_app + " filter=" + filter);

        // Prepare rules
        if (filter) {
            prepareUidAllowed(listAllowed, listRule);
            prepareHostsBlocked();
            prepareFingerprintBlocked();
            prepareMalwareList();
            prepareUidIPFilters(null);
            startTlsFilter(prefs);
            prepareForwarding();
        } else {
            lock.writeLock().lock();
            mapUidAllowed.clear();
            mapUidKnown.clear();
            mapHostsBlocked.clear();
            mapMalware.clear();
            mapFingerprint.clear();
            mapUidIPFilters.clear();
            mapForward.clear();
            stopTlsFilter();
            lock.writeLock().unlock();
        }

        if (log_app)
            prepareNotify(listRule);
        else {
            lock.writeLock().lock();
            mapNotify.clear();
            lock.writeLock().unlock();
        }

        if (log || log_app || filter) {
            int prio = Integer.parseInt(prefs.getString("loglevel", Integer.toString(Log.WARN)));
            final int rcode = Integer.parseInt(prefs.getString("rcode", "3"));
            if (prefs.getBoolean("socks5_enabled", false))
                jni_socks5(
                        prefs.getString("socks5_addr", ""),
                        Integer.parseInt(prefs.getString("socks5_port", "0")),
                        prefs.getString("socks5_username", ""),
                        prefs.getString("socks5_password", ""));
            else
                jni_socks5("", 0, "", "");

            if (tunnelThread == null) {
                Log.i(TAG, "Starting tunnel thread context=" + jni_context);
                jni_start(jni_context, prio);

                tunnelThread = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        Log.i(TAG, "Running tunnel context=" + jni_context);
                        jni_run(jni_context, vpn.getFd(), mapForward.containsKey(53), rcode);
                        Log.i(TAG, "Tunnel exited");
                        tunnelThread = null;
                    }
                });
                //tunnelThread.setPriority(Thread.MAX_PRIORITY);
                tunnelThread.start();

                Log.i(TAG, "Started tunnel thread");
            }
        }
    }

    private void stopNative(ParcelFileDescriptor vpn) {
        Log.i(TAG, "Stop native");

        if (tunnelThread != null) {
            Log.i(TAG, "Stopping tunnel thread");

            jni_stop(jni_context);

            Thread thread = tunnelThread;
            while (thread != null && thread.isAlive()) {
                try {
                    Log.i(TAG, "Joining tunnel thread context=" + jni_context);
                    thread.join();
                } catch (InterruptedException ignored) {
                    Log.i(TAG, "Joined tunnel interrupted");
                }
                thread = tunnelThread;
            }
            tunnelThread = null;

            jni_clear(jni_context);

            Log.i(TAG, "Stopped tunnel thread");
        }
    }

    private void unprepare() {
        lock.writeLock().lock();
        mapUidAllowed.clear();
        mapUidKnown.clear();
        mapForegroundAllow.clear();
        mapHostsBlocked.clear();
        mapMalware.clear();
        mapFingerprint.clear();
        mapUidIPFilters.clear();
        mapForward.clear();
        stopTlsFilter();
        mapNotify.clear();
        lock.writeLock().unlock();
    }

    private void prepareUidAllowed(List<Rule> listAllowed, List<Rule> listRule) {
        lock.writeLock().lock();

        mapUidAllowed.clear();
        for (Rule rule : listAllowed)
            mapUidAllowed.put(rule.uid, true);

        mapUidKnown.clear();
        for (Rule rule : listRule)
            mapUidKnown.put(rule.uid, rule.uid);

        // Foreground only: apps that may always use the network
        mapForegroundAllow.clear();
        for (Rule rule : listRule)
            if (rule.lockdown)
                mapForegroundAllow.put(rule.uid, true);
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        if (prefs.getBoolean("fg_keep_essentials", true))
            for (String pkg : FG_ESSENTIALS) {
                int uid = getUidForPackage(pkg);
                if (uid >= 0)
                    mapForegroundAllow.put(uid, true);
            }

        lock.writeLock().unlock();
    }

    private int getUidForPackage(String pkg) {
        Integer cached = fgUidCache.get(pkg);
        if (cached != null)
            return cached;
        try {
            int uid = getPackageManager().getApplicationInfo(pkg, 0).uid;
            fgUidCache.put(pkg, uid);
            return uid;
        } catch (PackageManager.NameNotFoundException ignored) {
            return -1;
        }
    }

    private void restoreForeground() {
        if (!fg_enabled)
            return;
        try {
            SharedPreferences fg = getSharedPreferences("foreground", MODE_PRIVATE);
            String pkg = fg.getString("package", null);
            long time = fg.getLong("time", 0);
            if (pkg != null && System.currentTimeMillis() - time < 12 * 3600 * 1000L) {
                int uid = getUidForPackage(pkg);
                if (uid >= 0) {
                    fg_uid = uid;
                    fg_package = pkg;
                    Log.i(TAG, "Restored foreground=" + pkg + " uid=" + uid);
                }
            }
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }
    }

    private String detectForegroundPackage() {
        UsageStatsManager usm = (UsageStatsManager) getSystemService(Context.USAGE_STATS_SERVICE);
        if (usm == null)
            return null;
        long now = System.currentTimeMillis();
        long from = (fg_uid == -1 ? now - 60 * 60 * 1000L : now - 60 * 1000L);
        String pkg = null;
        long ts = 0;
        try {
            UsageEvents events = usm.queryEvents(from, now);
            if (events != null) {
                UsageEvents.Event event = new UsageEvents.Event();
                while (events.hasNextEvent()) {
                    events.getNextEvent(event);
                    // ACTIVITY_RESUMED (API 29+) is the same value as MOVE_TO_FOREGROUND
                    if (event.getEventType() == UsageEvents.Event.ACTIVITY_RESUMED &&
                            event.getTimeStamp() >= ts) {
                        ts = event.getTimeStamp();
                        pkg = event.getPackageName();
                    }
                }
            }
        } catch (Throwable ex) {
            Log.e(TAG, "Usage events " + ex + "\n" + Log.getStackTraceString(ex));
        }
        return pkg;
    }

    private boolean isTransientForeground(String pkg) {
        return ("android".equals(pkg) ||
                "com.android.systemui".equals(pkg) ||
                "com.android.permissioncontroller".equals(pkg) ||
                "com.google.android.permissioncontroller".equals(pkg) ||
                "com.android.packageinstaller".equals(pkg) ||
                "com.google.android.packageinstaller".equals(pkg) ||
                "com.miui.securitycenter".equals(pkg));
    }

    private long km_now = 0;

    private boolean hasActiveSessions() {
        try {
            if (jni_context == 0)
                return false;
            int[] stats = jni_get_stats(jni_context);
            return (stats != null && stats.length > 0 && stats[0] > 0);
        } catch (Throwable ex) {
            return false;
        }
    }

    private void pollForeground() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        boolean strict = prefs.getBoolean("fg_only", true);
        boolean ds = prefs.getBoolean("ds_enabled", true);
        fg_strict = strict;
        ds_enabled = ds;
        ds_metered = (ds && Util.isMeteredNetwork(this));
        ds_screen_keep = prefs.getBoolean("ds_screen_keep", true);
        try {
            int minutes = Integer.parseInt(prefs.getString("ds_recent", "10"));
            minutes = Math.max(0, Math.min(240, minutes));
            ds_recent_ms = minutes * 60 * 1000L;
        } catch (NumberFormatException ex) {
            ds_recent_ms = 10 * 60 * 1000L;
        }

        // Data plan (updated at most every 30 seconds)
        plan_enabled = prefs.getBoolean(DataPlan.PREF_ENABLED, false);
        plan_metered = (plan_enabled && Util.isMeteredNetwork(this));
        long planNow = SystemClock.elapsedRealtime();
        if (plan_enabled) {
            if (plan_last == 0 || planNow - plan_last >= 30000) {
                plan_last = planNow;
                updatePlan();
            }
        } else if (plan_level != DataPlan.LEVEL_OK || plan_text != null) {
            plan_level = DataPlan.LEVEL_OK;
            plan_text = null;
            plan_blocking = false;
            NotificationManagerCompat.from(this).cancel(NOTIFY_PLAN);
        }

        // Network profile (Wi-Fi, mobile, roaming)
        boolean wifi = Util.isWifiActive(this);
        boolean roaming = Util.isRoaming(this);
        fg_net_ok = (wifi ? prefs.getBoolean("fg_wifi", true) :
                (roaming ? prefs.getBoolean("fg_roaming", true) : prefs.getBoolean("fg_mobile", true)));

        // Charging exception
        boolean charging = (ds && prefs.getBoolean("ds_charge_relax", false) && isCharging());

        // Scheduled strict hours
        boolean window = false;
        if (prefs.getBoolean("ds_sched", false)) {
            try {
                int start = Integer.parseInt(prefs.getString("ds_sched_start", "9").trim());
                int end = Integer.parseInt(prefs.getString("ds_sched_end", "18").trim());
                int hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY);
                start = Math.max(0, Math.min(24, start));
                end = Math.max(0, Math.min(24, end));
                window = (start == end || (start < end ? (hour >= start && hour < end)
                        : (hour >= start || hour < end)));
            } catch (Throwable ex) {
                window = false;
            }
        }
        ds_window = window;
        ds_enabled = ((ds && !charging) || window);
        ds_metered = (ds_enabled && Util.isMeteredNetwork(this) && fg_net_ok);

        // Idle app hibernation
        long hibernate = 0;
        try {
            int days = Integer.parseInt(prefs.getString("ds_hibernate_days", "0").trim());
            days = Math.max(0, Math.min(365, days));
            hibernate = days * 24 * 3600 * 1000L;
        } catch (Throwable ignored) {
        }
        hibernate_ms = hibernate;

        panic = prefs.getBoolean("panic", false);
        pm_enabled = prefs.getBoolean("pm_enabled", false);
        nm_session = prefs.getBoolean(NetworkProfile.PREF_SESSION_EXEMPT, false);

        if (essentialUids.isEmpty())
            essentialUids = NetworkProfile.getEssentialUids(this);

        long nmNow = SystemClock.elapsedRealtime();
        if (nmNow - nm_last >= 30000L) {
            nm_last = nmNow;
            updateNetworkProfile();
        }

        // Bounded wake lock while sessions are active
        if (km_now == 0 || nmNow - km_now >= 15000L) {
            km_now = nmNow;
            Keepalive.tick(this, state == State.enforcing && hasActiveSessions());
        }

        boolean cd_on = !"off".equals(prefs.getString("cooldown_mode", "auto"));
        boolean any = (strict || ds || window || pm_enabled || cd_on);
        if (!any) {
            if (fg_enabled) {
                fg_enabled = false;
                fg_uid = -1;
                fg_package = null;
                fg_candidate = null;
                ds_ready = false;
                mapRecentUids = Collections.emptyMap();
                NotificationManagerCompat.from(this).cancel(NOTIFY_FOREGROUND);
                if (cd_active) {
                    cd_active = false;
                    cd_uid = -1;
                    NotificationManagerCompat.from(this).cancel(CooldownManager.NOTIFY_COOLDOWN);
                    Log.i(TAG, "Cooldown disabled");
                }
                Log.i(TAG, "Foreground and data saver disabled");
                if (vpn != null)
                    ServiceSinkhole.reload("foreground disabled", ServiceSinkhole.this, false);
            }
            return;
        }

        if (!fg_enabled) {
            fg_enabled = true;
            restoreForeground();
            Log.i(TAG, "Foreground/data saver monitor enabled");
        }

        // The data saver needs per-app filtering to cut individual apps
        if ((ds || window || pm_enabled) && !prefs.getBoolean("filter", false)) {
            prefs.edit().putBoolean("filter", true).putBoolean("filter_udp", true).apply();
            Log.i(TAG, "Data saver enabled filter");
            if (vpn != null)
                ServiceSinkhole.reload("data saver filter", ServiceSinkhole.this, false);
        }

        // Cooldown needs per-app filtering to cut individual apps
        if (cd_on && !prefs.getBoolean("filter", false)) {
            prefs.edit().putBoolean("filter", true).putBoolean("filter_udp", true).apply();
            Log.i(TAG, "Cooldown enabled filter");
            if (vpn != null)
                ServiceSinkhole.reload("cooldown filter", ServiceSinkhole.this, false);
        }

        // Both features need usage access to see which app is in use
        if (!Util.hasUsageAccess(this)) {
            if (fg_uid != -1 || ds_ready) {
                fg_uid = -1;
                fg_package = null;
                fg_candidate = null;
                ds_ready = false;
                mapRecentUids = Collections.emptyMap();
                if (vpn != null)
                    ServiceSinkhole.reload("foreground no usage access", ServiceSinkhole.this, false);
            }
            if (!fg_warned) {
                fg_warned = true;
                showForegroundUsageNotification();
            }
            return;
        }
        if (fg_warned) {
            fg_warned = false;
            NotificationManagerCompat.from(this).cancel(NOTIFY_FOREGROUND);
        }

        fg_interactive = Util.isInteractive(this);
        long now = SystemClock.elapsedRealtime();

        // Media playback and calls keep the previous app online
        boolean audio = isAudioActive();
        boolean call = isCallActive();
        if (fg_media_uid != -1 && !audio && !call)
            fg_media_uid = -1;

        // Count visible apps (split screen, picture in picture)
        updateVisibleForeground();

        // Thermal cooldown: decide whether to cool down, keep only the app on screen online
        updateCooldown(prefs);

        // Refresh the recently used apps
        if ((ds || hibernate_ms > 0) && now - ds_last_scan >= 15000)
            refreshRecentApps();

        // Unusual data use scan every 30 minutes
        if (prefs.getBoolean("alert_enabled", true) && now - alert_last >= 1800000L) {
            alert_last = now;
            notifyAlerts();
        }

        // Per-app daily limits
        if (ds_metered && now - cap_last >= 60000L) {
            cap_last = now;
            refreshCaps();
        }

        // Screen off: a new active session starts when the screen comes back
        if (!fg_interactive && !session_cleared) {
            session_cleared = true;
            synchronized (sessionUids) {
                sessionUids.clear();
            }
        } else if (fg_interactive)
            session_cleared = false;

        // Screen off
        if (!fg_interactive) {
            if (strict && !prefs.getBoolean("fg_screen_off", true)) {
                if (fg_uid != FG_NO_APP) {
                    fg_uid = FG_NO_APP;
                    fg_package = null;
                    fg_candidate = null;
                    Log.i(TAG, "Foreground only: screen off, blocking all");
                    refreshNotification();
                    if (vpn != null && prefs.getBoolean("fg_cut", true))
                        ServiceSinkhole.reload("foreground screen off", ServiceSinkhole.this, false);
                }
            } else if (!strict && fg_uid == FG_NO_APP) {
                fg_uid = -1;
                fg_package = null;
            }
            return;
        }

        String pkg = detectForegroundPackage();
        if (pkg == null || isTransientForeground(pkg))
            return;

        if (!pkg.equals(fg_candidate)) {
            fg_candidate = pkg;
            fg_candidate_since = now;
        }

        if (!pkg.equals(fg_package)) {
            int debounce;
            try {
                debounce = Integer.parseInt(prefs.getString("fg_debounce", "1"));
            } catch (NumberFormatException ex) {
                debounce = 1;
            }
            debounce = Math.max(0, Math.min(30, debounce)) * 1000;

            if (now - fg_candidate_since < debounce)
                return;

            int uid = getUidForPackage(pkg);
            if (uid < 0)
                return;

            String previous = fg_package;
            int previousUid = fg_uid;
            fg_uid = uid;
            fg_package = pkg;

            if (previousUid >= 0 && previousUid != uid) {
                int grace;
                try {
                    grace = Integer.parseInt(prefs.getString("fg_grace", "30"));
                } catch (NumberFormatException ex) {
                    grace = 30;
                }
                grace = Math.max(0, Math.min(600, grace));
                fg_hold_uid = previousUid;
                fg_hold_until = SystemClock.elapsedRealtime() + grace * 1000L;
                if (audio || call)
                    fg_media_uid = previousUid;
            }
            getSharedPreferences("foreground", MODE_PRIVATE).edit()
                    .putString("package", pkg)
                    .putLong("time", System.currentTimeMillis())
                    .apply();
            Log.i(TAG, "Foreground app=" + pkg + " uid=" + uid);

            boolean cut = (strict && prefs.getBoolean("fg_cut", true)) ||
                    (ds && prefs.getBoolean("ds_cut", true));
            if (cut && vpn != null && previous != null)
                ServiceSinkhole.reload("foreground app", ServiceSinkhole.this, false);
        }
    }

    private void refreshCaps() {
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
            Map<Integer, Long> caps = new HashMap<>();
            for (Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
                String key = entry.getKey();
                if (!key.startsWith("cap.") || !(entry.getValue() instanceof String))
                    continue;
                long mb;
                try {
                    mb = Long.parseLong(((String) entry.getValue()).trim());
                } catch (Throwable ex) {
                    continue;
                }
                if (mb <= 0)
                    continue;
                int uid = getUidForPackage(key.substring(4));
                if (uid >= 0)
                    caps.put(uid, mb * 1024 * 1024);
            }
            mapCapUid = caps;
            if (caps.isEmpty()) {
                mapCapToday = new HashMap<>();
                return;
            }

            NetworkStatsManager nsm = (NetworkStatsManager) getSystemService(Context.NETWORK_STATS_SERVICE);
            if (nsm == null)
                return;
            long now = System.currentTimeMillis();
            Map<Integer, Long> today = new HashMap<>();
            DataPlan.queryMobile(nsm, DataPlan.getSubscriberId(this),
                    DataPlan.getDayStart(now), now, today);
            mapCapToday = today;

            long day = DataPlan.getDayStart(now);
            SharedPreferences.Editor editor = prefs.edit();
            for (Map.Entry<Integer, Long> entry : caps.entrySet()) {
                int uid = entry.getKey();
                Long used = today.get(uid);
                if (used == null || used < entry.getValue())
                    continue;
                String key = "cap_warn." + uid + "." + day;
                if (prefs.getBoolean(key, false))
                    continue;
                editor.putBoolean(key, true);
                String[] packages = getPackageManager().getPackagesForUid(uid);
                if (packages != null && packages.length > 0)
                    notifyCap(packages[0], uid, used, entry.getValue());
            }
            editor.apply();
        } catch (Throwable ex) {
            Log.e(TAG, "Caps " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void notifyCap(String pkg, int uid, long used, long limit) {
        try {
            String label = getLabel(pkg);
            String text = getString(R.string.cap_reached,
                    label, DataPlan.formatBytes(limit));

            Intent block = new Intent(this, ActionReceiver.class)
                    .setAction(ActionReceiver.ACTION_BLOCK)
                    .putExtra(ActionReceiver.EXTRA_PACKAGE, pkg);
            PendingIntent pBlock = PendingIntentCompat.getBroadcast(
                    this, 4000 + uid, block, PendingIntent.FLAG_UPDATE_CURRENT);

            NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify")
                    .setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentTitle(getString(R.string.cap_title, label))
                    .setContentText(text)
                    .setStyle(new NotificationCompat.BigTextStyle()
                            .bigText(text + "\n" + getString(R.string.cap_today,
                                    DataPlan.formatBytes(used), DataPlan.formatBytes(limit))))
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                    .addAction(0, getString(R.string.alert_block), pBlock);
            NotificationManagerCompat.from(this).notify(4000 + uid, builder.build());
        } catch (Throwable ex) {
            Log.e(TAG, "Cap notification " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private boolean isCharging() {
        try {
            Intent battery = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (battery != null) {
                int status = battery.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
                return (status == BatteryManager.BATTERY_STATUS_CHARGING ||
                        status == BatteryManager.BATTERY_STATUS_FULL);
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Battery " + ex);
        }
        return false;
    }

    private void notifyAlerts() {
        try {
            List<SuspiciousScanner.Alert> alerts = SuspiciousScanner.scan(this);
            if (alerts.isEmpty())
                return;

            Collections.sort(alerts, new Comparator<SuspiciousScanner.Alert>() {
                @Override
                public int compare(SuspiciousScanner.Alert a, SuspiciousScanner.Alert b) {
                    int c = Integer.compare(b.score, a.score);
                    if (c != 0)
                        return c;
                    return Long.compare(b.today, a.today);
                }
            });

            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
            long now = System.currentTimeMillis();
            long day = DataPlan.getDayStart(now);
            long savedDay = prefs.getLong("alert_day", 0);
            Set<String> notified = new HashSet<>();
            if (savedDay == day) {
                String value = prefs.getString("alert_uids", "");
                if (value.length() > 0)
                    Collections.addAll(notified, value.split(","));
            }

            int count = 0;
            for (SuspiciousScanner.Alert alert : alerts) {
                if (count >= 3)
                    break;
                String key = Integer.toString(alert.uid);
                if (notified.contains(key))
                    continue;
                notified.add(key);
                count++;
                notifyAlert(alert);
            }

            prefs.edit()
                    .putLong("alert_day", day)
                    .putString("alert_uids", TextUtils.join(",", notified))
                    .apply();
        } catch (Throwable ex) {
            Log.e(TAG, "Alerts " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void notifyAlert(SuspiciousScanner.Alert alert) {
        try {
            StringBuilder detail = new StringBuilder(
                    getString(R.string.alert_text, alert.label, DataPlan.formatBytes(alert.today)));
            for (String flag : alert.flags)
                detail.append("\n• ").append(flag);

            Intent main = new Intent(this, ActivityData.class);
            PendingIntent pi = PendingIntentCompat.getActivity(
                    this, 1000 + alert.uid, main, PendingIntent.FLAG_UPDATE_CURRENT);

            Intent block = new Intent(this, ActionReceiver.class)
                    .setAction(ActionReceiver.ACTION_BLOCK)
                    .putExtra(ActionReceiver.EXTRA_PACKAGE, alert.packageName);
            PendingIntent pBlock = PendingIntentCompat.getBroadcast(
                    this, 2000 + alert.uid, block, PendingIntent.FLAG_UPDATE_CURRENT);

            Intent allow = new Intent(this, ActionReceiver.class)
                    .setAction(ActionReceiver.ACTION_ALLOW)
                    .putExtra(ActionReceiver.EXTRA_PACKAGE, alert.packageName);
            PendingIntent pAllow = PendingIntentCompat.getBroadcast(
                    this, 3000 + alert.uid, allow, PendingIntent.FLAG_UPDATE_CURRENT);

            NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify")
                    .setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentTitle(alert.label + " · " + getString(R.string.alert_title))
                    .setContentText(alert.flags.isEmpty() ? "" : alert.flags.get(0))
                    .setStyle(new NotificationCompat.BigTextStyle().bigText(detail.toString()))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                    .addAction(0, getString(R.string.alert_block), pBlock)
                    .addAction(0, getString(R.string.alert_allow), pAllow);
            NotificationManagerCompat.from(this).notify(1000 + alert.uid, builder.build());
        } catch (Throwable ex) {
            Log.e(TAG, "Alert notification " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private boolean isSessionUid(int uid) {
        synchronized (sessionUids) {
            return sessionUids.contains(uid);
        }
    }

    private boolean isBackgroundLimited(int uid) {
        if (uid < 2000 || uid == Process.myUid())
            return false;
        if (uid == fg_uid || uid == fg_media_uid)
            return false;
        if (essentialUids.contains(uid))
            return false;
        if (mapForegroundAllow.containsKey(uid))
            return false;
        if (nm_session && isSessionUid(uid))
            return false;
        if (uid == fg_hold_uid && SystemClock.elapsedRealtime() < fg_hold_until)
            return false;
        return true;
    }

    private void updateNetworkProfile() {
        try {
            NetworkProfile.Status status = NetworkProfile.getStatus(this);
            boolean oldLimit = nm_limit;
            boolean oldBlocked = nm_hotspot_blocked;

            nm_mode = status.mode;
            nm_capped = status.capped;
            nm_unlimited = status.unlimited;
            nm_limit = status.limitReached();
            nm_cap = status.cap;
            nm_used = status.used;
            nm_percent = status.percent;
            nm_hotspot_blocked = status.hotspotBlocked();
            nm_throttle = status.capped && status.limitReached() &&
                    NetworkProfile.ACTION_THROTTLE.equals(status.action);
            nm_metered_enforce = (NetworkProfile.MODE_METERED_4G.equals(status.mode) ||
                    status.fallbackMetered()) && status.metered;

            if (status.capped && status.cap > 0)
                nm_text = getString(R.string.nm_cap_notify_text,
                        DataPlan.formatBytes(status.used),
                        DataPlan.formatBytes(status.cap),
                        status.percent);
            else
                nm_text = null;

            if (oldLimit != nm_limit && vpn != null)
                ServiceSinkhole.reload("network limit", ServiceSinkhole.this, false);

            if (status.capped && status.level > 0)
                notifyNetworkCap(status);
            else
                NotificationManagerCompat.from(this).cancel(NOTIFY_NM);

            if (nm_hotspot_blocked) {
                long now = SystemClock.elapsedRealtime();
                if (now - hotspot_warn_last >= 3600000L) {
                    hotspot_warn_last = now;
                    notifyHotspot();
                }
            }

            if (oldBlocked != nm_hotspot_blocked)
                Log.i(TAG, "Hotspot blocked=" + nm_hotspot_blocked);

            refreshNotification();
        } catch (Throwable ex) {
            Log.e(TAG, "Network profile " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void notifyNetworkCap(NetworkProfile.Status status) {
        try {
            long cycle;
            try {
                cycle = DataPlan.getMonthStart(System.currentTimeMillis(),
                        NetworkProfile.getCycleDay(this));
            } catch (Throwable ex) {
                cycle = 0;
            }
            String key = "nm." + cycle + "." + status.level;
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
            if (key.equals(prefs.getString("nm_notified", null)))
                return;
            prefs.edit().putString("nm_notified", key).apply();

            String text = getString(R.string.nm_cap_notify_text,
                    DataPlan.formatBytes(status.used),
                    DataPlan.formatBytes(status.cap),
                    status.percent);
            String detail = text;
            if (status.limitReached())
                detail += "\n" + getString(NetworkProfile.ACTION_METERED.equals(status.action)
                        ? R.string.nm_cap_reached : R.string.nm_cap_throttled);

            Intent main = new Intent(this, ActivityNetwork.class);
            PendingIntent pi = PendingIntentCompat.getActivity(
                    this, NOTIFY_NM, main, PendingIntent.FLAG_UPDATE_CURRENT);

            NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify")
                    .setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentTitle(getString(R.string.nm_cap_notify_title))
                    .setContentText(text)
                    .setStyle(new NotificationCompat.BigTextStyle().bigText(detail))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_HIGH);
            NotificationManagerCompat.from(this).notify(NOTIFY_NM, builder.build());
        } catch (Throwable ex) {
            Log.e(TAG, "Cap notification " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void notifyHotspot() {
        try {
            Intent main = new Intent(this, ActivityNetwork.class);
            PendingIntent pi = PendingIntentCompat.getActivity(
                    this, NOTIFY_NM + 1, main, PendingIntent.FLAG_UPDATE_CURRENT);

            NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify")
                    .setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentTitle(getString(R.string.nm_hotspot_warn_title))
                    .setContentText(getString(R.string.nm_hotspot_warn_text))
                    .setStyle(new NotificationCompat.BigTextStyle()
                            .bigText(getString(R.string.nm_hotspot_warn_text)))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_DEFAULT);
            NotificationManagerCompat.from(this).notify(NOTIFY_NM + 1, builder.build());
        } catch (Throwable ex) {
            Log.e(TAG, "Hotspot notification " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void updatePlan() {
        DataPlan.Status status = DataPlan.getStatus(this);
        boolean blocking = status.blocking();
        plan_level = status.level;
        plan_action = status.action;
        plan_text = (status.level > DataPlan.LEVEL_OK ? status.text : null);

        if (blocking != plan_blocking) {
            plan_blocking = blocking;
            Log.i(TAG, "Data plan level=" + status.level + " blocking=" + blocking);
            if (vpn != null)
                ServiceSinkhole.reload("data plan", ServiceSinkhole.this, false);
        }

        if (status.level > DataPlan.LEVEL_OK)
            notifyPlan(status);
        else
            NotificationManagerCompat.from(this).cancel(NOTIFY_PLAN);

        refreshNotification();
    }

    private void notifyPlan(DataPlan.Status status) {
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
            String key = status.dayStart + ":" + status.weekStart + ":" + status.monthStart + ":" + status.level;
            if (key.equals(prefs.getString(DataPlan.PREF_NOTIFIED, null)))
                return;
            prefs.edit().putString(DataPlan.PREF_NOTIFIED, key).apply();

            int percent = (int) (status.limit > 0 ? 100L * status.used / status.limit : 0);
            String title = getString(status.level >= DataPlan.LEVEL_LIMIT ?
                    R.string.plan_limit_title : R.string.plan_warn_title);
            String text = getString(R.string.plan_notify_text,
                    DataPlan.formatBytes(status.used),
                    DataPlan.formatBytes(status.limit),
                    DataPlan.periodName(status.period),
                    percent);

            Intent main = new Intent(this, ActivityData.class);
            PendingIntent pi = PendingIntentCompat.getActivity(
                    this, NOTIFY_PLAN, main, PendingIntent.FLAG_UPDATE_CURRENT);
            Intent manage = new Intent(this, ActivitySettings.class)
                    .putExtra(ActivitySettings.EXTRA_SCREEN, "screen_plan");
            PendingIntent pManage = PendingIntentCompat.getActivity(
                    this, NOTIFY_PLAN + 100, manage, PendingIntent.FLAG_UPDATE_CURRENT);

            NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify")
                    .setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentTitle(title)
                    .setContentText(text)
                    .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .addAction(0, getString(R.string.plan_notify_manage), pManage);
            NotificationManagerCompat.from(this).notify(NOTIFY_PLAN, builder.build());
        } catch (Throwable ex) {
            Log.e(TAG, "Plan notification " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void refreshNotification() {
        if (vpn == null)
            return;
        String status = getForegroundStatusText();
        String key = (status == null ? "" : status) + "|" + (plan_text == null ? "" : plan_text);
        if (key.equals(notify_status_last))
            return;
        notify_status_last = key;
        updateEnforcingNotification(last_allowed, last_allowed + last_blocked);
    }

    private String getForegroundStatusText() {
        if (!fg_enabled)
            return null;
        if (!fg_interactive) {
            if (fg_package != null)
                return getString(R.string.notify_fg_screen_off_keep, getLabel(fg_package));
            return getString(R.string.notify_fg_screen_off);
        }
        if (fg_count <= 0)
            return getString(R.string.notify_fg_none);
        if (fg_count == 1 && fg_package != null)
            return getLabel(fg_package);
        String text = getString(R.string.notify_fg_many, fg_count);
        if (fg_names != null && fg_names.length() > 0)
            text += ": " + fg_names;
        return text;
    }

    private void updateVisibleForeground() {
        long now = System.currentTimeMillis();
        long from = (fg_events_ts <= 0 || fg_events_ts > now ? now - 10000 : fg_events_ts);
        UsageStatsManager usm = (UsageStatsManager) getSystemService(Context.USAGE_STATS_SERVICE);
        try {
            if (usm != null) {
                UsageEvents events = usm.queryEvents(from, now);
                if (events != null) {
                    UsageEvents.Event event = new UsageEvents.Event();
                    while (events.hasNextEvent()) {
                        events.getNextEvent(event);
                        String pkg = event.getPackageName();
                        if (pkg == null || isTransientForeground(pkg))
                            continue;
                        int type = event.getEventType();
                        if (type == UsageEvents.Event.ACTIVITY_RESUMED) {
                            fgVisible.add(pkg);
                            int uid = getUidForPackage(pkg);
                            if (uid >= 0)
                                synchronized (sessionUids) {
                                    sessionUids.add(uid);
                                }
                        }
                        else if (type == UsageEvents.Event.ACTIVITY_PAUSED ||
                                type == UsageEvents.Event.ACTIVITY_STOPPED)
                            fgVisible.remove(pkg);
                    }
                }
            }
        } catch (Throwable ex) {
            Log.w(TAG, "Foreground events " + ex);
        }
        fg_events_ts = now;

        if (fg_package != null)
            fgVisible.add(fg_package);

        // Guard against stale entries
        if (fgVisible.size() > 4 && fg_package != null) {
            fgVisible.clear();
            fgVisible.add(fg_package);
        }

        int count = fgVisible.size();
        StringBuilder names = new StringBuilder();
        for (String pkg : fgVisible) {
            if (names.length() > 0)
                names.append(", ");
            names.append(getLabel(pkg));
            if (names.length() > 60)
                break;
        }
        fg_count = count;
        fg_names = names.toString();
        refreshNotification();
    }

    private String getLabel(String pkg) {
        String label = fgLabels.get(pkg);
        if (label != null)
            return label;
        try {
            PackageManager pm = getPackageManager();
            label = pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString();
        } catch (Throwable ex) {
            label = pkg;
        }
        fgLabels.put(pkg, label);
        return label;
    }

    private boolean isAudioActive() {
        try {
            AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
            return (am != null && am.isMusicActive());
        } catch (Throwable ex) {
            return false;
        }
    }

    private boolean isCallActive() {
        try {
            AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
            if (am != null && (am.getMode() == AudioManager.MODE_IN_CALL ||
                    am.getMode() == AudioManager.MODE_IN_COMMUNICATION))
                return true;
        } catch (Throwable ignored) {
        }
        try {
            TelephonyManager tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
            return (tm != null && tm.getCallState() != TelephonyManager.CALL_STATE_IDLE);
        } catch (Throwable ex) {
            return false;
        }
    }

    private void refreshRecentApps() {
        long now = System.currentTimeMillis();
        ds_last_scan = SystemClock.elapsedRealtime();

        UsageStatsManager usm = (UsageStatsManager) getSystemService(Context.USAGE_STATS_SERVICE);
        if (usm == null) {
            ds_ready = false;
            return;
        }

        Map<Integer, Boolean> map = new HashMap<>();
        Map<Integer, Long> last = new HashMap<>();
        try {
            long from = now - 30 * 24 * 3600 * 1000L;
            List<UsageStats> stats = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, from, now);
            if (stats == null || stats.isEmpty()) {
                Log.w(TAG, "No usage stats for data saver");
                ds_ready = false;
                return;
            }
            for (UsageStats stat : stats) {
                int uid = getUidForPackage(stat.getPackageName());
                if (uid < 0)
                    continue;
                long used = stat.getLastTimeUsed();
                Long old = last.get(uid);
                if (old == null || used > old)
                    last.put(uid, used);
                if (used >= now - ds_recent_ms)
                    map.put(uid, true);
            }
            mapRecentUids = map;
            mapLastUsedUid.clear();
            mapLastUsedUid.putAll(last);
            ds_ready = true;
            Log.i(TAG, "Data saver recent apps=" + map.size() + " last used=" + last.size());
        } catch (Throwable ex) {
            ds_ready = false;
            Log.e(TAG, "Recent apps " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void updateCooldown(SharedPreferences prefs) {
        String mode = prefs.getString("cooldown_mode", "auto");
        boolean engage;

        if ("off".equals(mode)) {
            engage = false;
            cd_auto = false;
        } else if ("manual".equals(mode)) {
            engage = true;
        } else {
            // Smart mode: re-decide at most every two seconds
            long now = SystemClock.elapsedRealtime();
            if (now - cd_decide_last >= 2000) {
                cd_decide_last = now;
                cd_auto = decideCooldown(prefs);
            }
            engage = cd_auto;
        }

        // The app on screen stays online, nothing while the screen is off
        int want = (fg_interactive && fg_uid >= 0) ? fg_uid : -1;

        if (engage) {
            boolean starting = !cd_active;
            cd_active = true;
            cd_uid = want;

            long now = SystemClock.elapsedRealtime();
            if (starting) {
                float temp = CooldownManager.getBatteryTempC(this);
                int thermal = CooldownManager.getThermalStatus(this);
                Log.i(TAG, "Cooldown engaged temp=" + temp + " thermal=" + thermal + " allowed=" + cd_uid);
                if (prefs.getBoolean("cooldown_notify", true))
                    showCooldownNotification(temp, thermal);
                if (prefs.getBoolean("cooldown_kill", true)) {
                    cd_kill_last = now;
                    closeBackgroundApps();
                }
            } else if (prefs.getBoolean("cooldown_kill", true) &&
                    now - cd_kill_last >= 5 * 60 * 1000L) {
                cd_kill_last = now;
                closeBackgroundApps();
            }
        } else if (cd_active) {
            cd_active = false;
            cd_uid = -1;
            Log.i(TAG, "Cooldown released");
            NotificationManagerCompat.from(this).cancel(CooldownManager.NOTIFY_COOLDOWN);
        }
    }

    private boolean decideCooldown(SharedPreferences prefs) {
        // Snoozed from the notification: leave the phone alone for a while
        if (System.currentTimeMillis() < prefs.getLong("cooldown_snooze_until", 0))
            return false;

        float temp = CooldownManager.getBatteryTempC(this);
        int thermal = CooldownManager.getThermalStatus(this);
        int threshold;
        try {
            threshold = Integer.parseInt(prefs.getString("cooldown_threshold", "42"));
        } catch (NumberFormatException ex) {
            threshold = 42;
        }

        // Charging adds heat, so trigger a little earlier
        if (CooldownManager.isCharging(this))
            threshold -= 2;

        // Hysteresis: release a few degrees below the trigger point
        if (cd_active)
            return (temp < 0 || temp >= threshold - 4) || thermal >= 2;
        return (temp >= 0 && temp >= threshold) || thermal >= 3;
    }

    private void closeBackgroundApps() {
        final Set<Integer> keep = new HashSet<>(essentialUids);
        if (cd_uid >= 0)
            keep.add(cd_uid);
        if (fg_media_uid >= 0)
            keep.add(fg_media_uid);
        keep.add(Process.myUid());
        executor.submit(new Runnable() {
            @Override
            public void run() {
                CooldownManager.killBackgroundApps(ServiceSinkhole.this, keep);
            }
        });
    }

    private void showCooldownNotification(float temp, int thermal) {
        try {
            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
            boolean auto = "auto".equals(prefs.getString("cooldown_mode", "auto"));
            String app = (cd_uid >= 0 && fg_package != null ? getLabel(fg_package) : null);
            String text = (app == null
                    ? getString(R.string.notify_cooldown_all, temp)
                    : getString(R.string.notify_cooldown_app, temp, app));

            Intent main = new Intent(this, ActivitySettings.class)
                    .putExtra(ActivitySettings.EXTRA_SCREEN, "screen_cooldown");
            PendingIntent pi = PendingIntentCompat.getActivity(
                    this, CooldownManager.NOTIFY_COOLDOWN + 100, main, PendingIntent.FLAG_UPDATE_CURRENT);

            NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify")
                    .setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentTitle(getString(R.string.notify_cooldown_title))
                    .setContentText(text)
                    .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                    .setContentIntent(pi)
                    .setPriority(NotificationCompat.PRIORITY_HIGH);

            if (auto) {
                Intent snooze = new Intent(this, ActionReceiver.class)
                        .setAction(ActionReceiver.ACTION_COOLDOWN_SNOOZE);
                builder.addAction(0, getString(R.string.action_cooldown_snooze),
                        PendingIntentCompat.getBroadcast(this, CooldownManager.NOTIFY_COOLDOWN + 101,
                                snooze, PendingIntent.FLAG_UPDATE_CURRENT));
            }

            Intent off = new Intent(this, ActionReceiver.class)
                    .setAction(ActionReceiver.ACTION_COOLDOWN_OFF);
            builder.addAction(0, getString(R.string.action_cooldown_off),
                    PendingIntentCompat.getBroadcast(this, CooldownManager.NOTIFY_COOLDOWN + 102,
                            off, PendingIntent.FLAG_UPDATE_CURRENT));

            NotificationManagerCompat.from(this).notify(CooldownManager.NOTIFY_COOLDOWN, builder.build());
        } catch (Throwable ex) {
            Log.e(TAG, "Cooldown notification " + ex + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void showForegroundUsageNotification() {
        try {
            Intent intent = Util.getUsageAccessIntent(this);
            PendingIntent pi = PendingIntentCompat.getActivity(
                    this, NOTIFY_FOREGROUND, intent, PendingIntent.FLAG_UPDATE_CURRENT);
            NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify")
                    .setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentTitle(getString(R.string.notify_foreground_usage))
                    .setContentText(getString(R.string.notify_foreground_usage_text))
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setPriority(NotificationCompat.PRIORITY_DEFAULT);
            NotificationManagerCompat.from(this).notify(NOTIFY_FOREGROUND, builder.build());
        } catch (Throwable ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }
    }

    private void prepareHostsBlocked() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
        boolean use_hosts = prefs.getBoolean("filter", false) && prefs.getBoolean("use_hosts", false);
        File hosts = new File(getFilesDir(), "hosts.txt");
        if (!use_hosts || !hosts.exists() || !hosts.canRead()) {
            Log.i(TAG, "Hosts file use=" + use_hosts + " exists=" + hosts.exists());
            lock.writeLock().lock();
            mapHostsBlocked.clear();
            lock.writeLock().unlock();
            return;
        }

        boolean changed = (hosts.lastModified() != last_hosts_modified);
        if (!changed && mapHostsBlocked.size() > 0) {
            Log.i(TAG, "Hosts file unchanged");
            return;
        }
        last_hosts_modified = hosts.lastModified();

        lock.writeLock().lock();

        mapHostsBlocked.clear();

        int count = 0;
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader(hosts));
            String line;
            while ((line = br.readLine()) != null) {
                int hash = line.indexOf('#');
                if (hash >= 0)
                    line = line.substring(0, hash);
                line = line.trim();
                if (line.length() > 0) {
                    String[] words = line.split("\\s+");
                    if (words.length == 2) {
                        count++;
                        mapHostsBlocked.put(words[1].toLowerCase(Locale.ROOT), true);
                    } else
                        Log.i(TAG, "Invalid hosts file line: " + line);
                }
            }
            mapHostsBlocked.put("test.netguard.me", true);
            Log.i(TAG, count + " hosts read");
        } catch (IOException ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        } finally {
            if (br != null)
                try {
                    br.close();
                } catch (IOException exex) {
                    Log.e(TAG, exex.toString() + "\n" + Log.getStackTraceString(exex));
                }
        }

        lock.writeLock().unlock();
    }

    private void prepareFingerprintBlocked() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
        boolean use_fp = prefs.getBoolean("filter", false) && prefs.getBoolean("use_fingerprint", false);
        if (!use_fp) {
            Log.i(TAG, "Fingerprint list use=false");
            lock.writeLock().lock();
            mapFingerprint.clear();
            lock.writeLock().unlock();
            return;
        }

        lock.writeLock().lock();
        mapFingerprint.clear();
        int count = 0;
        BufferedReader br = null;
        try {
            br = new BufferedReader(new InputStreamReader(getAssets().open("fingerprint.txt")));
            String line;
            while ((line = br.readLine()) != null) {
                int hash = line.indexOf('#');
                if (hash >= 0)
                    line = line.substring(0, hash);
                line = line.trim().toLowerCase(Locale.ROOT);
                if (line.length() > 0) {
                    String[] words = line.split("\\s+");
                    mapFingerprint.put(words[words.length - 1], true);
                    count++;
                }
            }
            Log.i(TAG, count + " fingerprint hosts read");
        } catch (IOException ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        } finally {
            if (br != null)
                try {
                    br.close();
                } catch (IOException exex) {
                    Log.e(TAG, exex.toString() + "\n" + Log.getStackTraceString(exex));
                }
        }
        lock.writeLock().unlock();
    }

    private void prepareMalwareList() {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
        boolean malware = prefs.getBoolean("filter", false) && prefs.getBoolean("malware", false);
        File file = new File(getFilesDir(), "malware.txt");
        if (!malware || !file.exists() || !file.canRead()) {
            Log.i(TAG, "Malware use=" + malware + " exists=" + file.exists());
            lock.writeLock().lock();
            mapMalware.clear();
            lock.writeLock().unlock();
            return;
        }

        boolean changed = (file.lastModified() != last_malware_modified);
        if (!changed && mapMalware.size() > 0) {
            Log.i(TAG, "Malware unchanged");
            return;
        }
        last_malware_modified = file.lastModified();

        lock.writeLock().lock();

        mapMalware.clear();

        int count = 0;
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader(file));
            String line;
            while ((line = br.readLine()) != null) {
                int hash = line.indexOf('#');
                if (hash >= 0)
                    line = line.substring(0, hash);
                line = line.trim();
                if (line.length() > 0) {
                    String[] words = line.split("\\s+");
                    if (words.length > 1) {
                        count++;
                        mapMalware.put(words[1], true);
                    } else
                        Log.i(TAG, "Invalid malware file line: " + line);
                }
            }
            Log.i(TAG, count + " malware read");
        } catch (IOException ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        } finally {
            if (br != null)
                try {
                    br.close();
                } catch (IOException exex) {
                    Log.e(TAG, exex.toString() + "\n" + Log.getStackTraceString(exex));
                }
        }

        lock.writeLock().unlock();
    }

    private void prepareUidIPFilters(String dname) {
        SharedPreferences lockdown = getSharedPreferences("lockdown", Context.MODE_PRIVATE);

        lock.writeLock().lock();

        if (dname == null) {
            mapUidIPFilters.clear();
            if (!IAB.isPurchased(IAB.SKU_FILTER, ServiceSinkhole.this)) {
                lock.writeLock().unlock();
                return;
            }
        }

        try (Cursor cursor = DatabaseHelper.getInstance(ServiceSinkhole.this).getAccessDns(dname)) {
            int colUid = cursor.getColumnIndex("uid");
            int colVersion = cursor.getColumnIndex("version");
            int colProtocol = cursor.getColumnIndex("protocol");
            int colDAddr = cursor.getColumnIndex("daddr");
            int colResource = cursor.getColumnIndex("resource");
            int colDPort = cursor.getColumnIndex("dport");
            int colBlock = cursor.getColumnIndex("block");
            int colTime = cursor.getColumnIndex("time");
            int colTTL = cursor.getColumnIndex("ttl");
            while (cursor.moveToNext()) {
                int uid = cursor.getInt(colUid);
                int version = cursor.getInt(colVersion);
                int protocol = cursor.getInt(colProtocol);
                String daddr = cursor.getString(colDAddr);
                String dresource = (cursor.isNull(colResource) ? null : cursor.getString(colResource));
                int dport = cursor.getInt(colDPort);
                boolean block = (cursor.getInt(colBlock) > 0);
                long time = (cursor.isNull(colTime) ? new Date().getTime() : cursor.getLong(colTime));
                long ttl = (cursor.isNull(colTTL) ? 7 * 24 * 3600 * 1000L : cursor.getLong(colTTL));

                if (isLockedDown(last_metered)) {
                    String[] pkg = getPackageManager().getPackagesForUid(uid);
                    if (pkg != null && pkg.length > 0) {
                        if (!lockdown.getBoolean(pkg[0], false))
                            continue;
                    }
                }

                IPKey key = new IPKey(version, protocol, dport, uid);
                synchronized (mapUidIPFilters) {
                    if (!mapUidIPFilters.containsKey(key))
                        mapUidIPFilters.put(key, new HashMap());

                    try {
                        String name = (dresource == null ? daddr : dresource);
                        if (Util.isNumericAddress(name)) {
                            InetAddress iname = InetAddress.getByName(name);
                            if (version == 4 && !(iname instanceof Inet4Address))
                                continue;
                            if (version == 6 && !(iname instanceof Inet6Address))
                                continue;

                            boolean exists = mapUidIPFilters.get(key).containsKey(iname);
                            if (!exists || !mapUidIPFilters.get(key).get(iname).isBlocked()) {
                                IPRule rule = new IPRule(key, name + "/" + iname, block, time, ttl);
                                mapUidIPFilters.get(key).put(iname, rule);
                                if (exists)
                                    Log.w(TAG, "Address conflict " + key + " " + daddr + "/" + dresource);
                            } else if (exists) {
                                mapUidIPFilters.get(key).get(iname).updateExpires(time, ttl);
                                if (dname != null && ttl > 60 * 1000L)
                                    Log.w(TAG, "Address updated " + key + " " + daddr + "/" + dresource);
                            } else {
                                if (dname != null)
                                    Log.i(TAG, "Ignored " + key + " " + daddr + "/" + dresource + "=" + block);
                            }
                        } else
                            Log.w(TAG, "Address not numeric " + name);
                    } catch (UnknownHostException ex) {
                        Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                    }
                }
            }
        }

        lock.writeLock().unlock();
    }

    private void startTlsFilter(SharedPreferences prefs) {
        boolean want = prefs.getBoolean("https_filter", false) &&
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.N;
        if (want) {
            if (tlsFilter == null || !tlsFilter.isRunning()) {
                stopTlsFilter();
                tlsFilter = new TlsFilter(this);
                if (!tlsFilter.start()) {
                    Log.e(TAG, "HTTPS filter failed to start");
                    tlsFilter = null;
                }
            }
        } else
            stopTlsFilter();
    }

    private void stopTlsFilter() {
        if (tlsFilter != null) {
            tlsFilter.stop();
            tlsFilter = null;
        }
    }

    private void prepareForwarding() {
        lock.writeLock().lock();
        mapForward.clear();

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        if (prefs.getBoolean("filter", false)) {
            try (Cursor cursor = DatabaseHelper.getInstance(ServiceSinkhole.this).getForwarding()) {
                int colProtocol = cursor.getColumnIndex("protocol");
                int colDPort = cursor.getColumnIndex("dport");
                int colRAddr = cursor.getColumnIndex("raddr");
                int colRPort = cursor.getColumnIndex("rport");
                int colRUid = cursor.getColumnIndex("ruid");
                while (cursor.moveToNext()) {
                    Forward fwd = new Forward();
                    fwd.protocol = cursor.getInt(colProtocol);
                    fwd.dport = cursor.getInt(colDPort);
                    fwd.raddr = cursor.getString(colRAddr);
                    fwd.rport = cursor.getInt(colRPort);
                    fwd.ruid = cursor.getInt(colRUid);
                    mapForward.put(fwd.dport, fwd);
                    Log.i(TAG, "Forward " + fwd);
                }
            }
        }

        // Encrypted upstream (DoH/DoT): redirect all DNS to the local proxy
        String upstream = prefs.getString("dns_upstream_type", null);
        if (upstream != null && upstream.length() > 0 &&
                !mapForward.containsKey(53) && DnsProxy.isRunning()) {
            Forward fwd = new Forward();
            fwd.protocol = -1;
            fwd.dport = 53;
            fwd.raddr = DnsProxy.HOST;
            fwd.rport = DnsProxy.PORT;
            fwd.ruid = Integer.MIN_VALUE;
            mapForward.put(53, fwd);
            Log.i(TAG, "Encrypted DNS upstream " + upstream + " " +
                    prefs.getString("dns_upstream_value", "") + " -> " + fwd.raddr + "/" + fwd.rport);
        }

        // Apps exempted from HTTPS interception (uids)
        Set<String> https_apps = prefs.getStringSet("https_filter_apps", Collections.<String>emptySet());
        Set<Integer> https_uids = new HashSet<>();
        for (String uid : https_apps)
            try {
                https_uids.add(Integer.parseInt(uid));
            } catch (NumberFormatException ignored) {
            }
        httpsExempt = https_uids;

        // Local HTTPS filter: redirect TCP 443 to the TLS-terminating proxy
        if (prefs.getBoolean("https_filter", false) &&
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.N &&
                tlsFilter != null && tlsFilter.isRunning() &&
                !mapForward.containsKey(443)) {
            Forward fwd = new Forward();
            fwd.protocol = 6;
            fwd.dport = 443;
            fwd.raddr = TlsFilter.HOST;
            fwd.rport = TlsFilter.PORT;
            fwd.ruid = Process.myUid(); // never intercept our own connections
            mapForward.put(443, fwd);
            Log.i(TAG, "HTTPS filter " + fwd.raddr + "/" + fwd.rport +
                    " exempt=" + https_uids.size());
        }

        lock.writeLock().unlock();
    }

    private void prepareNotify(List<Rule> listRule) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        boolean notify = prefs.getBoolean("notify_access", false);
        boolean system = prefs.getBoolean("manage_system", false);

        lock.writeLock().lock();
        mapNotify.clear();
        for (Rule rule : listRule)
            mapNotify.put(rule.uid, notify && rule.notify && (system || !rule.system));
        lock.writeLock().unlock();
    }

    private boolean isLockedDown(boolean metered) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
        boolean lockdown = prefs.getBoolean("lockdown", false);
        boolean lockdown_wifi = prefs.getBoolean("lockdown_wifi", true);
        boolean lockdown_other = prefs.getBoolean("lockdown_other", true);
        if (metered ? !lockdown_other : !lockdown_wifi)
            lockdown = false;

        return lockdown;
    }

    private List<Rule> getAllowedRules(List<Rule> listRule) {
        List<Rule> listAllowed = new ArrayList<>();
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);

        // Check state
        boolean wifi = Util.isWifiActive(this);
        boolean metered = Util.isMeteredNetwork(this);
        boolean useMetered = prefs.getBoolean("use_metered", false);
        Set<String> ssidHomes = prefs.getStringSet("wifi_homes", new HashSet<String>());
        String ssidNetwork = Util.getWifiSSID(this);
        String generation = Util.getNetworkGeneration(this);
        boolean unmetered_2g = prefs.getBoolean("unmetered_2g", false);
        boolean unmetered_3g = prefs.getBoolean("unmetered_3g", false);
        boolean unmetered_4g = prefs.getBoolean("unmetered_4g", false);
        boolean roaming = Util.isRoaming(ServiceSinkhole.this);
        boolean national = prefs.getBoolean("national_roaming", false);
        boolean eu = prefs.getBoolean("eu_roaming", false);
        boolean tethering = prefs.getBoolean("tethering", false);
        boolean filter = prefs.getBoolean("filter", false);

        // Update connected state
        last_connected = Util.isConnected(ServiceSinkhole.this);

        boolean org_metered = metered;
        boolean org_roaming = roaming;

        // https://issuetracker.google.com/issues/70633700
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1)
            ssidHomes.clear();

        // Update metered state
        if (wifi && !useMetered)
            metered = false;
        if (wifi && ssidHomes.size() > 0 &&
                !(ssidHomes.contains(ssidNetwork) || ssidHomes.contains('"' + ssidNetwork + '"'))) {
            metered = true;
            Log.i(TAG, "!@home=" + ssidNetwork + " homes=" + TextUtils.join(",", ssidHomes));
        }
        if (unmetered_2g && "2G".equals(generation))
            metered = false;
        if (unmetered_3g && "3G".equals(generation))
            metered = false;
        if (unmetered_4g && "4G".equals(generation))
            metered = false;
        last_metered = metered;

        boolean lockdown = isLockedDown(last_metered);

        // Update roaming state
        if (roaming && eu)
            roaming = !Util.isEU(this);
        if (roaming && national)
            roaming = !Util.isNational(this);

        Log.i(TAG, "Get allowed" +
                " connected=" + last_connected +
                " wifi=" + wifi +
                " home=" + TextUtils.join(",", ssidHomes) +
                " network=" + ssidNetwork +
                " metered=" + metered + "/" + org_metered +
                " generation=" + generation +
                " roaming=" + roaming + "/" + org_roaming +
                " interactive=" + last_interactive +
                " tethering=" + tethering +
                " filter=" + filter +
                " lockdown=" + lockdown);

        if (last_connected)
            for (Rule rule : listRule) {
                boolean blocked = (metered ? rule.other_blocked : rule.wifi_blocked);
                boolean screen = (metered ? rule.screen_other : rule.screen_wifi);
                if ((!blocked || (screen && last_interactive)) &&
                        (!metered || !(rule.roaming && roaming)) &&
                        (!lockdown || rule.lockdown))
                    listAllowed.add(rule);
            }

        Log.i(TAG, "Allowed " + listAllowed.size() + " of " + listRule.size());
        return listAllowed;
    }

    private void stopVPN(ParcelFileDescriptor pfd) {
        Log.i(TAG, "Stopping");
        try {
            pfd.close();
        } catch (IOException ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }
    }

    // Called from native code
    private void nativeExit(String reason) {
        Log.w(TAG, "Native exit reason=" + reason);
        if (reason != null) {
            showErrorNotification(reason);

            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
            prefs.edit().putBoolean("enabled", false).apply();
            WidgetMain.updateWidgets(this);
        }
    }

    // Called from native code
    private void nativeError(int error, String message) {
        Log.w(TAG, "Native error " + error + ": " + message);
        showErrorNotification(message);
    }

    // Called from native code
    private void logPacket(Packet packet) {
        logHandler.queue(packet);
    }

    // Called from native code
    private void dnsResolved(ResourceRecord rr) {
        if (DatabaseHelper.getInstance(ServiceSinkhole.this).insertDns(rr)) {
            Log.i(TAG, "New IP " + rr);
            prepareUidIPFilters(rr.QName);
        }
        if (rr.uid > 0 && !TextUtils.isEmpty(rr.AName)) {
            lock.readLock().lock();
            boolean malware = (mapMalware.containsKey(rr.AName) && mapMalware.get(rr.AName));
            lock.readLock().unlock();

            if (malware) {
                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
                boolean notified = prefs.getBoolean("malware." + rr.uid, false);
                if (!notified) {
                    prefs.edit().putBoolean("malware." + rr.uid, true).apply();
                    notifyNewApplication(rr.uid, true);
                }
            }
        }
    }

    // Called from native code
    private boolean isDomainBlocked(String name) {
        if (name == null)
            return false;
        name = name.toLowerCase(Locale.ROOT);
        lock.readLock().lock();
        try {
            boolean blocked = isDomainListed(name);
            // Block subdomains of listed domains, but never single-label (TLD) names
            while (!blocked) {
                int dot = name.indexOf('.');
                if (dot < 0 || name.indexOf('.', dot + 1) < 0)
                    break;
                name = name.substring(dot + 1);
                blocked = isDomainListed(name);
            }
            return blocked;
        } finally {
            lock.readLock().unlock();
        }
    }

    private boolean isDomainListed(String name) {
        return (mapHostsBlocked.containsKey(name) && mapHostsBlocked.get(name)) ||
                (mapFingerprint.containsKey(name) && mapFingerprint.get(name));
    }

    // Called from native code
    @TargetApi(Build.VERSION_CODES.Q)
    private int getUidQ(int version, int protocol, String saddr, int sport, String daddr, int dport) {
        if (protocol != 6 /* TCP */ && protocol != 17 /* UDP */)
            return Process.INVALID_UID;

        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (cm == null)
            return Process.INVALID_UID;

        InetSocketAddress local = new InetSocketAddress(saddr, sport);
        InetSocketAddress remote = new InetSocketAddress(daddr, dport);

        Log.i(TAG, "Get uid local=" + local + " remote=" + remote);
        int uid = cm.getConnectionOwnerUid(protocol, local, remote);
        Log.i(TAG, "Get uid=" + uid);
        return uid;
    }

    private boolean isSupported(int protocol) {
        return (protocol == 1 /* ICMPv4 */ ||
                protocol == 58 /* ICMPv6 */ ||
                protocol == 6 /* TCP */ ||
                protocol == 17 /* UDP */);
    }

    // Called from native code
    private Allowed isAddressAllowed(Packet packet) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);

        lock.readLock().lock();

        boolean fg_enforce = (fg_strict && fg_uid != -1 && fg_net_ok);
        packet.allowed = false;
        if (prefs.getBoolean("filter", false)) {
            // https://android.googlesource.com/platform/system/core/+/master/include/private/android_filesystem_config.h
            if (packet.protocol == 17 /* UDP */ && !prefs.getBoolean("filter_udp", false) && !fg_enforce && !cd_active && !ds_enabled) {
                // Allow unfiltered UDP
                packet.allowed = true;
                Log.i(TAG, "Allowing UDP " + packet);
            } else if (packet.uid < 2000 &&
                    !last_connected && isSupported(packet.protocol) && false) {
                // Allow system applications in disconnected state
                packet.allowed = true;
                Log.w(TAG, "Allowing disconnected system " + packet);
            } else if ((packet.uid < 2000 || BuildConfig.PLAY_STORE_RELEASE) &&
                    !mapUidKnown.containsKey(packet.uid) && isSupported(packet.protocol)) {
                // Allow unknown (system) traffic
                packet.allowed = true;
                Log.w(TAG, "Allowing unknown system " + packet);
            } else if (packet.uid == Process.myUid()) {
                // Allow self
                packet.allowed = true;
                Log.w(TAG, "Allowing self " + packet);
            } else {
                boolean filtered = false;
                IPKey key = new IPKey(packet.version, packet.protocol, packet.dport, packet.uid);
                if (mapUidIPFilters.containsKey(key))
                    try {
                        InetAddress iaddr = InetAddress.getByName(packet.daddr);
                        Map<InetAddress, IPRule> map = mapUidIPFilters.get(key);
                        if (map != null && map.containsKey(iaddr)) {
                            IPRule rule = map.get(iaddr);
                            if (rule.isExpired())
                                Log.i(TAG, "DNS expired " + packet + " rule " + rule);
                            else {
                                filtered = true;
                                packet.allowed = !rule.isBlocked();
                                Log.i(TAG, "Filtering " + packet +
                                        " allowed=" + packet.allowed + " rule " + rule);
                            }
                        }
                    } catch (UnknownHostException ex) {
                        Log.w(TAG, "Allowed " + ex.toString() + "\n" + Log.getStackTraceString(ex));
                    }

                if (!filtered)
                    if (mapUidAllowed.containsKey(packet.uid))
                        packet.allowed = mapUidAllowed.get(packet.uid);
                    else
                        Log.w(TAG, "No rules for " + packet);
            }

            // Foreground only: allow just the app on screen
            if (packet.allowed && fg_enforce &&
                    packet.uid != fg_uid &&
                    packet.uid != Process.myUid() &&
                    packet.uid >= 2000 &&
                    !mapForegroundAllow.containsKey(packet.uid) &&
                    !essentialUids.contains(packet.uid) &&
                    !(nm_session && isSessionUid(packet.uid)) &&
                    packet.uid != fg_media_uid &&
                    !(packet.uid == fg_hold_uid && SystemClock.elapsedRealtime() < fg_hold_until)) {
                packet.allowed = false;
                Log.i(TAG, "Foreground only blocked uid=" + packet.uid + " foreground=" + fg_uid);
            }

            // Thermal cooldown: only the app on screen (and essentials) stay online
            if (packet.allowed && cd_active &&
                    packet.uid != cd_uid &&
                    packet.uid != fg_media_uid &&
                    packet.uid != Process.myUid() &&
                    packet.uid >= 2000 &&
                    !mapForegroundAllow.containsKey(packet.uid) &&
                    !essentialUids.contains(packet.uid) &&
                    !(nm_session && isSessionUid(packet.uid))) {
                packet.allowed = false;
                Log.i(TAG, "Cooldown blocked uid=" + packet.uid + " allowed=" + cd_uid);
            }

            // Smart data saver: on mobile data allow only active and recent apps
            if (packet.allowed && ds_enabled && ds_ready && ds_metered &&
                    packet.uid != Process.myUid() &&
                    packet.uid >= 2000 &&
                    !mapForegroundAllow.containsKey(packet.uid)) {
                boolean allow = (fg_interactive
                        ? (packet.uid == fg_uid ||
                           packet.uid == fg_media_uid ||
                           essentialUids.contains(packet.uid) ||
                           (nm_session && isSessionUid(packet.uid)) ||
                           (!ds_window && mapRecentUids.containsKey(packet.uid)) ||
                           (packet.uid == fg_hold_uid && SystemClock.elapsedRealtime() < fg_hold_until))
                        : (ds_screen_keep && (packet.uid == fg_uid || packet.uid == fg_media_uid)));
                if (!allow) {
                    packet.allowed = false;
                    Log.i(TAG, "Data saver blocked uid=" + packet.uid + " foreground=" + fg_uid);
                }
            }

            // Data plan limit reached
            if (packet.allowed && plan_blocking && plan_metered &&
                    packet.uid != Process.myUid() &&
                    packet.uid >= 2000) {
                boolean essential = mapForegroundAllow.containsKey(packet.uid);
                boolean allow;
                if ("whitelist".equals(plan_action))
                    allow = essential;
                else if ("strict".equals(plan_action))
                    allow = (packet.uid == fg_uid);
                else
                    allow = (packet.uid == fg_uid ||
                            essential ||
                            packet.uid == fg_media_uid ||
                            (packet.uid == fg_hold_uid && SystemClock.elapsedRealtime() < fg_hold_until));
                if (!allow) {
                    packet.allowed = false;
                    Log.i(TAG, "Data plan blocked uid=" + packet.uid + " level=" + plan_level);
                }
            }

            // Per-app daily mobile limit
            if (packet.allowed && ds_metered && !nm_unlimited &&
                    packet.uid != Process.myUid() &&
                    packet.uid >= 2000 &&
                    packet.uid != fg_uid) {
                Long cap = mapCapUid.get(packet.uid);
                Long used = mapCapToday.get(packet.uid);
                if (cap != null && cap > 0 && used != null && used >= cap) {
                    packet.allowed = false;
                    Log.i(TAG, "Daily cap blocked uid=" + packet.uid + " used=" + used);
                }
            }

            // Aggressive idle isolation / metered profile / 5G cap
            if (packet.allowed && (pm_enabled || nm_metered_enforce || nm_throttle) &&
                    isBackgroundLimited(packet.uid)) {
                packet.allowed = false;
                Log.i(TAG, "Background blocked uid=" + packet.uid +
                        " pm=" + pm_enabled + " metered=" + nm_metered_enforce +
                        " throttle=" + nm_throttle);
            }

            // Hibernate apps that have not been opened for a long time
            if (packet.allowed && hibernate_ms > 0 && ds_metered &&
                    packet.uid != Process.myUid() &&
                    packet.uid >= 2000 &&
                    packet.uid != fg_uid &&
                    !mapForegroundAllow.containsKey(packet.uid)) {
                Long last = mapLastUsedUid.get(packet.uid);
                if (last != null && last > 0 &&
                        System.currentTimeMillis() - last > hibernate_ms) {
                    packet.allowed = false;
                    Log.i(TAG, "Hibernate blocked uid=" + packet.uid);
                }
            }

            // Panic mode
            if (packet.allowed && panic &&
                    packet.uid != Process.myUid() &&
                    packet.uid >= 2000 &&
                    !mapForegroundAllow.containsKey(packet.uid)) {
                packet.allowed = false;
                Log.i(TAG, "Panic blocked uid=" + packet.uid);
            }
        }

        Allowed allowed = null;
        if (packet.allowed) {
            if (mapForward.containsKey(packet.dport)) {
                Forward fwd = mapForward.get(packet.dport);
                boolean https = (fwd.dport == 443 && fwd.rport == TlsFilter.PORT);
                if (https && packet.protocol == 17 /* UDP */) {
                    // QUIC would bypass the HTTPS filter: block it so apps fall back to TCP
                    Log.i(TAG, "HTTPS filter blocked QUIC uid=" + packet.uid);
                } else if (fwd.ruid == packet.uid || (https && httpsExempt.contains(packet.uid))) {
                    allowed = new Allowed();
                } else {
                    allowed = new Allowed(fwd.raddr, fwd.rport);
                    packet.data = "> " + fwd.raddr + "/" + fwd.rport;
                }
            } else
                allowed = new Allowed();
        }

        lock.readLock().unlock();

        if (prefs.getBoolean("log", false) || prefs.getBoolean("log_app", false))
            if (packet.protocol != 6 /* TCP */ || !"".equals(packet.flags))
                if (packet.uid != Process.myUid())
                    logPacket(packet);

        return allowed;
    }

    // Called from native code
    private void accountUsage(Usage usage) {
        logHandler.account(usage);
    }

    private BroadcastReceiver interactiveStateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(final Context context, final Intent intent) {
            Log.i(TAG, "Received " + intent);
            Util.logExtras(intent);

            executor.submit(new Runnable() {
                @Override
                public void run() {
                    AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
                    Intent i = new Intent(ACTION_SCREEN_OFF_DELAYED);
                    i.setPackage(context.getPackageName());
                    PendingIntent pi = PendingIntentCompat.getBroadcast(context, 0, i, PendingIntent.FLAG_UPDATE_CURRENT);
                    am.cancel(pi);

                    try {
                        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                        int delay;
                        try {
                            delay = Integer.parseInt(prefs.getString("screen_delay", "0"));
                        } catch (NumberFormatException ignored) {
                            delay = 0;
                        }
                        boolean interactive = Intent.ACTION_SCREEN_ON.equals(intent.getAction());

                        if (interactive || delay == 0) {
                            last_interactive = interactive;
                            reload("interactive state changed", ServiceSinkhole.this, true);
                        } else {
                            if (ACTION_SCREEN_OFF_DELAYED.equals(intent.getAction())) {
                                last_interactive = interactive;
                                reload("interactive state changed", ServiceSinkhole.this, true);
                            } else {
                                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M)
                                    am.set(AlarmManager.RTC_WAKEUP, new Date().getTime() + delay * 60 * 1000L, pi);
                                else
                                    am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, new Date().getTime() + delay * 60 * 1000L, pi);
                            }
                        }

                        // Start/stop stats
                        statsHandler.sendEmptyMessage(
                                Util.isInteractive(ServiceSinkhole.this) ? MSG_STATS_START : MSG_STATS_STOP);
                    } catch (Throwable ex) {
                        Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));

                        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M)
                            am.set(AlarmManager.RTC_WAKEUP, new Date().getTime() + 15 * 1000L, pi);
                        else
                            am.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, new Date().getTime() + 15 * 1000L, pi);
                    }
                }
            });
        }
    };

    private BroadcastReceiver userReceiver = new BroadcastReceiver() {
        @Override
        @TargetApi(Build.VERSION_CODES.JELLY_BEAN_MR1)
        public void onReceive(Context context, Intent intent) {
            Log.i(TAG, "Received " + intent);
            Util.logExtras(intent);

            user_foreground = Intent.ACTION_USER_FOREGROUND.equals(intent.getAction());
            Log.i(TAG, "User foreground=" + user_foreground + " user=" + (Process.myUid() / 100000));

            if (user_foreground) {
                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                if (prefs.getBoolean("enabled", false)) {
                    // Allow service of background user to stop
                    try {
                        Thread.sleep(3000);
                    } catch (InterruptedException ignored) {
                    }

                    start("foreground", ServiceSinkhole.this);
                }
            } else
                stop("background", ServiceSinkhole.this, true);
        }
    };

    private BroadcastReceiver idleStateReceiver = new BroadcastReceiver() {
        @Override
        @TargetApi(Build.VERSION_CODES.M)
        public void onReceive(Context context, Intent intent) {
            Log.i(TAG, "Received " + intent);
            Util.logExtras(intent);

            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            Log.i(TAG, "device idle=" + pm.isDeviceIdleMode());

            String action = intent.getAction();
            if ("android.intent.action.DREAMING_STARTED".equals(action) ||
                    "android.intent.action.DREAMING_STOPPED".equals(action)) {
                // AOD/dreaming transitions: refresh DNS quickly (throttled)
                // so resolution is healthy when the display wakes.
                SmartDnsEngine.maybeRun(ServiceSinkhole.this, "dreaming transition");
                return;
            }

            // Reload rules when coming from idle mode
            if (!pm.isDeviceIdleMode())
                reload("idle state changed", ServiceSinkhole.this, false);
        }
    };

    private BroadcastReceiver apStateReceiver = new BroadcastReceiver() {
        @Override
        @TargetApi(Build.VERSION_CODES.M)
        public void onReceive(Context context, Intent intent) {
            Log.i(TAG, "Received " + intent);
            Util.logExtras(intent);
            reload("AP state changed", ServiceSinkhole.this, false);
        }
    };

    private BroadcastReceiver connectivityChangedReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            // Filter VPN connectivity changes
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
                int networkType = intent.getIntExtra(ConnectivityManager.EXTRA_NETWORK_TYPE, ConnectivityManager.TYPE_DUMMY);
                if (networkType == ConnectivityManager.TYPE_VPN)
                    return;
            }

            // Reload rules
            Log.i(TAG, "Received " + intent);
            Util.logExtras(intent);
            reload("connectivity changed", ServiceSinkhole.this, false);
        }
    };

    ConnectivityManager.NetworkCallback networkMonitorCallback = new ConnectivityManager.NetworkCallback() {
        private String TAG = "NetGuard.Monitor";

        private Map<Network, Long> validated = new HashMap<>();

        // https://android.googlesource.com/platform/frameworks/base/+/master/services/core/java/com/android/server/connectivity/NetworkMonitor.java

        @Override
        public void onAvailable(Network network) {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkInfo ni = cm.getNetworkInfo(network);
            NetworkCapabilities capabilities = cm.getNetworkCapabilities(network);
            Log.i(TAG, "Available network " + network + " " + ni);
            Log.i(TAG, "Capabilities=" + capabilities);
            checkConnectivity(network, ni, capabilities);
        }

        @Override
        public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkInfo ni = cm.getNetworkInfo(network);
            Log.i(TAG, "New capabilities network " + network + " " + ni);
            Log.i(TAG, "Capabilities=" + capabilities);
            checkConnectivity(network, ni, capabilities);
        }

        @Override
        public void onLosing(Network network, int maxMsToLive) {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkInfo ni = cm.getNetworkInfo(network);
            Log.i(TAG, "Losing network " + network + " within " + maxMsToLive + " ms " + ni);
        }

        @Override
        public void onLost(Network network) {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkInfo ni = cm.getNetworkInfo(network);
            Log.i(TAG, "Lost network " + network + " " + ni);

            synchronized (validated) {
                validated.remove(network);
            }
        }

        @Override
        public void onUnavailable() {
            Log.i(TAG, "No networks available");
        }

        private void checkConnectivity(Network network, NetworkInfo ni, NetworkCapabilities capabilities) {
            if (isActiveNetwork(network) &&
                    ni != null && capabilities != null &&
                    ni.getDetailedState() != NetworkInfo.DetailedState.SUSPENDED &&
                    ni.getDetailedState() != NetworkInfo.DetailedState.BLOCKED &&
                    ni.getDetailedState() != NetworkInfo.DetailedState.DISCONNECTED &&
                    capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                    !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {

                synchronized (validated) {
                    if (validated.containsKey(network) &&
                            validated.get(network) + 20 * 1000 > new Date().getTime()) {
                        Log.i(TAG, "Already validated " + network + " " + ni);
                        return;
                    }
                }

                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                String host = prefs.getString("validate", "www.google.com");
                Log.i(TAG, "Validating " + network + " " + ni + " host=" + host);

                Socket socket = null;
                try {
                    socket = network.getSocketFactory().createSocket();
                    socket.connect(new InetSocketAddress(host, 443), 10000);
                    Log.i(TAG, "Validated " + network + " " + ni + " host=" + host);
                    synchronized (validated) {
                        validated.put(network, new Date().getTime());
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                        cm.reportNetworkConnectivity(network, true);
                        Log.i(TAG, "Reported " + network + " " + ni);
                    }
                } catch (IOException ex) {
                    Log.e(TAG, ex.toString());
                    Log.i(TAG, "No connectivity " + network + " " + ni);
                } finally {
                    if (socket != null)
                        try {
                            socket.close();
                        } catch (IOException ex) {
                            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                        }
                }
            }
        }
    };

    private PhoneStateListener phoneStateListener = new PhoneStateListener() {
        private String last_generation = null;

        @Override
        public void onDataConnectionStateChanged(int state, int networkType) {
            if (state == TelephonyManager.DATA_CONNECTED) {
                String current_generation = Util.getNetworkGeneration(ServiceSinkhole.this);
                Log.i(TAG, "Data connected generation=" + current_generation);

                if (last_generation == null || !last_generation.equals(current_generation)) {
                    Log.i(TAG, "New network generation=" + current_generation);
                    last_generation = current_generation;

                    SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                    if (prefs.getBoolean("unmetered_2g", false) ||
                            prefs.getBoolean("unmetered_3g", false) ||
                            prefs.getBoolean("unmetered_4g", false))
                        reload("data connection state changed", ServiceSinkhole.this, false);
                }
            }
        }
    };

    private BroadcastReceiver packageChangedReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            Log.i(TAG, "Received " + intent);
            Util.logExtras(intent);

            try {
                if (Intent.ACTION_PACKAGE_ADDED.equals(intent.getAction())) {
                    // Application added
                    Rule.clearCache(context);

                    if (!intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) {
                        // Show notification
                        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
                        if (IAB.isPurchased(IAB.SKU_NOTIFY, context) && prefs.getBoolean("install", true)) {
                            int uid = intent.getIntExtra(Intent.EXTRA_UID, -1);
                            notifyNewApplication(uid, false);
                        }
                    }

                    reload("package added", context, false);

                } else if (Intent.ACTION_PACKAGE_REMOVED.equals(intent.getAction())) {
                    // Application removed
                    Rule.clearCache(context);

                    if (intent.getBooleanExtra(Intent.EXTRA_DATA_REMOVED, false)) {
                        // Remove settings
                        String packageName = intent.getData().getSchemeSpecificPart();
                        Log.i(TAG, "Deleting settings package=" + packageName);
                        context.getSharedPreferences("wifi", Context.MODE_PRIVATE).edit().remove(packageName).apply();
                        context.getSharedPreferences("other", Context.MODE_PRIVATE).edit().remove(packageName).apply();
                        context.getSharedPreferences("screen_wifi", Context.MODE_PRIVATE).edit().remove(packageName).apply();
                        context.getSharedPreferences("screen_other", Context.MODE_PRIVATE).edit().remove(packageName).apply();
                        context.getSharedPreferences("roaming", Context.MODE_PRIVATE).edit().remove(packageName).apply();
                        context.getSharedPreferences("lockdown", Context.MODE_PRIVATE).edit().remove(packageName).apply();
                        context.getSharedPreferences("apply", Context.MODE_PRIVATE).edit().remove(packageName).apply();
                        context.getSharedPreferences("notify", Context.MODE_PRIVATE).edit().remove(packageName).apply();

                        int uid = intent.getIntExtra(Intent.EXTRA_UID, 0);
                        if (uid > 0) {
                            DatabaseHelper dh = DatabaseHelper.getInstance(context);
                            dh.clearLog(uid);
                            dh.clearAccess(uid, false);

                            NotificationManagerCompat.from(context).cancel(uid); // installed notification
                            NotificationManagerCompat.from(context).cancel(uid + 10000); // access notification
                        }
                    }

                    reload("package deleted", context, false);
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }
        }
    };

    public void notifyNewApplication(int uid, boolean malware) {
        if (uid < 0)
            return;
        if (uid == Process.myUid())
            return;

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        try {
            // Get application name
            List<String> names = Util.getApplicationNames(uid, this);
            if (names.size() == 0)
                return;
            String name = TextUtils.join(", ", names);

            // Get application info
            PackageManager pm = getPackageManager();
            String[] packages = pm.getPackagesForUid(uid);
            if (packages == null || packages.length < 1)
                throw new PackageManager.NameNotFoundException(Integer.toString(uid));
            boolean internet = Util.hasInternet(uid, this);

            // Build notification
            Intent main = new Intent(this, ActivityMain.class);
            main.putExtra(ActivityMain.EXTRA_REFRESH, true);
            main.putExtra(ActivityMain.EXTRA_SEARCH, Integer.toString(uid));
            PendingIntent pi = PendingIntentCompat.getActivity(this, uid, main, PendingIntent.FLAG_UPDATE_CURRENT);

            TypedValue tv = new TypedValue();
            getTheme().resolveAttribute(R.attr.colorPrimary, tv, true);
            NotificationCompat.Builder builder = new NotificationCompat.Builder(this,
                    malware ? "malware" : "notify");
            builder.setSmallIcon(R.drawable.ic_nm_shield_white)
                    .setContentIntent(pi)
                    .setColor(tv.data)
                    .setAutoCancel(true);

            if (malware)
                builder.setContentTitle(name)
                        .setContentText(getString(R.string.msg_malware, name));
            else {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
                    builder.setContentTitle(name)
                            .setContentText(getString(R.string.msg_installed_n));
                else
                    builder.setContentTitle(getString(R.string.app_name))
                            .setContentText(getString(R.string.msg_installed, name));
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
                builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                        .setVisibility(NotificationCompat.VISIBILITY_SECRET);

            // Get defaults
            SharedPreferences prefs_wifi = getSharedPreferences("wifi", Context.MODE_PRIVATE);
            SharedPreferences prefs_other = getSharedPreferences("other", Context.MODE_PRIVATE);
            boolean wifi = prefs_wifi.getBoolean(packages[0], prefs.getBoolean("whitelist_wifi", true));
            boolean other = prefs_other.getBoolean(packages[0], prefs.getBoolean("whitelist_other", true));

            // Build Wi-Fi action
            Intent riWifi = new Intent(this, ServiceSinkhole.class);
            riWifi.putExtra(ServiceSinkhole.EXTRA_COMMAND, ServiceSinkhole.Command.set);
            riWifi.putExtra(ServiceSinkhole.EXTRA_NETWORK, "wifi");
            riWifi.putExtra(ServiceSinkhole.EXTRA_UID, uid);
            riWifi.putExtra(ServiceSinkhole.EXTRA_PACKAGE, packages[0]);
            riWifi.putExtra(ServiceSinkhole.EXTRA_BLOCKED, !wifi);

            PendingIntent piWifi = PendingIntentCompat.getService(this, uid, riWifi, PendingIntent.FLAG_UPDATE_CURRENT);
            NotificationCompat.Action wAction = new NotificationCompat.Action.Builder(
                    wifi ? R.drawable.wifi_on : R.drawable.wifi_off,
                    getString(wifi ? R.string.title_allow_wifi : R.string.title_block_wifi),
                    piWifi
            ).build();
            builder.addAction(wAction);

            // Build mobile action
            Intent riOther = new Intent(this, ServiceSinkhole.class);
            riOther.putExtra(ServiceSinkhole.EXTRA_COMMAND, ServiceSinkhole.Command.set);
            riOther.putExtra(ServiceSinkhole.EXTRA_NETWORK, "other");
            riOther.putExtra(ServiceSinkhole.EXTRA_UID, uid);
            riOther.putExtra(ServiceSinkhole.EXTRA_PACKAGE, packages[0]);
            riOther.putExtra(ServiceSinkhole.EXTRA_BLOCKED, !other);
            PendingIntent piOther = PendingIntentCompat.getService(this, uid + 10000, riOther, PendingIntent.FLAG_UPDATE_CURRENT);
            NotificationCompat.Action oAction = new NotificationCompat.Action.Builder(
                    other ? R.drawable.other_on : R.drawable.other_off,
                    getString(other ? R.string.title_allow_other : R.string.title_block_other),
                    piOther
            ).build();
            builder.addAction(oAction);

            // Show notification
            if (internet) {
                if (Util.canNotify(this))
                    NotificationManagerCompat.from(this).notify(uid, builder.build());
            } else {
                NotificationCompat.BigTextStyle expanded = new NotificationCompat.BigTextStyle(builder);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
                    expanded.bigText(getString(R.string.msg_installed_n));
                else
                    expanded.bigText(getString(R.string.msg_installed, name));
                expanded.setSummaryText(getString(R.string.title_internet));
                if (Util.canNotify(this))
                    NotificationManagerCompat.from(this).notify(uid, expanded.build());
            }

        } catch (PackageManager.NameNotFoundException ex) {
            Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
        }
    }

    @Override
    public void onCreate() {
        Log.i(TAG, "Create version=" + Util.getSelfVersionName(this) + "/" + Util.getSelfVersionCode(this));
        service_running = true;
        startForeground(NOTIFY_WAITING, getWaitingNotification());

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);

        // Persistent protection: wake lock helper, reboot-safe watchdog job
        Keepalive.ensure(this);

        // Local DNS proxy for encrypted (DoH/DoT) upstream resolvers
        dnsProxy = new DnsProxy(this);
        dnsProxy.start();

        if (jni_context != 0) {
            Log.w(TAG, "Create with context=" + jni_context);
            jni_stop(jni_context);
            synchronized (jni_lock) {
                jni_done(jni_context);
                jni_context = 0;
            }
        }

        // Native init
        jni_context = jni_init(Build.VERSION.SDK_INT);
        Log.i(TAG, "Created context=" + jni_context);
        boolean pcap = prefs.getBoolean("pcap", false);
        setPcap(pcap, this);

        prefs.registerOnSharedPreferenceChangeListener(this);

        Util.setTheme(this);
        super.onCreate();

        HandlerThread commandThread = new HandlerThread(getString(R.string.app_name) + " command", Process.THREAD_PRIORITY_FOREGROUND);
        HandlerThread logThread = new HandlerThread(getString(R.string.app_name) + " log", Process.THREAD_PRIORITY_BACKGROUND);
        HandlerThread statsThread = new HandlerThread(getString(R.string.app_name) + " stats", Process.THREAD_PRIORITY_BACKGROUND);
        commandThread.start();
        logThread.start();
        statsThread.start();

        commandLooper = commandThread.getLooper();
        logLooper = logThread.getLooper();
        statsLooper = statsThread.getLooper();

        commandHandler = new CommandHandler(commandLooper);
        logHandler = new LogHandler(logLooper);
        statsHandler = new StatsHandler(statsLooper);

        // Foreground only monitor
        fg_enabled = prefs.getBoolean("fg_only", true);
        restoreForeground();
        fgThread = new HandlerThread(getString(R.string.app_name) + " foreground", Process.THREAD_PRIORITY_BACKGROUND);
        fgThread.start();
        fgHandler = new Handler(fgThread.getLooper());
        fgHandler.post(fgPoll);

        // Listen for user switches
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.JELLY_BEAN_MR1) {
            IntentFilter ifUser = new IntentFilter();
            ifUser.addAction(Intent.ACTION_USER_BACKGROUND);
            ifUser.addAction(Intent.ACTION_USER_FOREGROUND);
            ContextCompat.registerReceiver(this, userReceiver, ifUser, ContextCompat.RECEIVER_NOT_EXPORTED);
            registeredUser = true;
        }

        // Listen for idle mode state changes
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            IntentFilter ifIdle = new IntentFilter();
            ifIdle.addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
            ifIdle.addAction("android.intent.action.DREAMING_STARTED");
            ifIdle.addAction("android.intent.action.DREAMING_STOPPED");
            ContextCompat.registerReceiver(this, idleStateReceiver, ifIdle, ContextCompat.RECEIVER_NOT_EXPORTED);
            registeredIdleState = true;
        }

        IntentFilter ifAp = new IntentFilter();
        ifAp.addAction("android.net.wifi.WIFI_AP_STATE_CHANGED");
        ContextCompat.registerReceiver(this, apStateReceiver, ifAp, ContextCompat.RECEIVER_NOT_EXPORTED);
        registeredApState = true;

        // Listen for added/removed applications
        IntentFilter ifPackage = new IntentFilter();
        ifPackage.addAction(Intent.ACTION_PACKAGE_ADDED);
        ifPackage.addAction(Intent.ACTION_PACKAGE_REMOVED);
        ifPackage.addDataScheme("package");
        ContextCompat.registerReceiver(this, packageChangedReceiver, ifPackage, ContextCompat.RECEIVER_NOT_EXPORTED);
        registeredPackageChanged = true;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M)
            try {
                listenNetworkChanges();
            } catch (Throwable ex) {
                Log.w(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
                listenConnectivityChanges();
            }
        else
            listenConnectivityChanges();

        // Monitor networks
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        cm.registerNetworkCallback(
                new NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(),
                networkMonitorCallback);

        // Setup house holding
        Intent alarmIntent = new Intent(this, ServiceSinkhole.class);
        alarmIntent.setAction(ACTION_HOUSE_HOLDING);
        PendingIntent pi;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
            pi = PendingIntentCompat.getForegroundService(this, 0, alarmIntent, PendingIntent.FLAG_UPDATE_CURRENT);
        else
            pi = PendingIntentCompat.getService(this, 0, alarmIntent, PendingIntent.FLAG_UPDATE_CURRENT);

        AlarmManager am = (AlarmManager) getSystemService(Context.ALARM_SERVICE);
        am.setInexactRepeating(AlarmManager.RTC, SystemClock.elapsedRealtime() + 60 * 1000, AlarmManager.INTERVAL_HALF_DAY, pi);
    }

    @TargetApi(Build.VERSION_CODES.LOLLIPOP)
    private void listenNetworkChanges() {
        // Listen for network changes
        Log.i(TAG, "Starting listening to network changes");
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        NetworkRequest.Builder builder = new NetworkRequest.Builder();
        builder.addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        builder.addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);

        ConnectivityManager.NetworkCallback nc = new ConnectivityManager.NetworkCallback() {
            private Network last_active = null;
            private Network last_network = null;
            private Boolean last_connected = null;
            private Boolean last_metered = null;
            private String last_generation = null;
            private List<InetAddress> last_dns = null;

            @Override
            public void onAvailable(Network network) {
                Log.i(TAG, "Available network=" + network);
                if (!isActiveNetwork(network))
                    return;

                last_active = network;
                last_connected = Util.isConnected(ServiceSinkhole.this);
                last_metered = Util.isMeteredNetwork(ServiceSinkhole.this);
                reload("network available", ServiceSinkhole.this, false);
                SmartDnsEngine.maybeRun(ServiceSinkhole.this, "network available");
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                Log.i(TAG, "Changed properties=" + network + " props=" + linkProperties);
                if (!isActiveNetwork(network))
                    return;

                // Make sure the right DNS servers are being used
                List<InetAddress> dns = linkProperties.getDnsServers();
                SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                        ? !same(last_dns, dns)
                        : prefs.getBoolean("reload_onconnectivity", false)) {
                    Log.i(TAG, "Changed link properties=" + linkProperties +
                            "DNS cur=" + TextUtils.join(",", dns) +
                            "DNS prv=" + (last_dns == null ? null : TextUtils.join(",", last_dns)));
                    last_dns = dns;
                    reload("link properties changed", ServiceSinkhole.this, false);
                }
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities networkCapabilities) {
                Log.i(TAG, "Changed capabilities=" + network + " caps=" + networkCapabilities);
                if (!isActiveNetwork(network))
                    return;

                boolean connected = Util.isConnected(ServiceSinkhole.this);
                boolean metered = Util.isMeteredNetwork(ServiceSinkhole.this);
                String generation = Util.getNetworkGeneration(ServiceSinkhole.this);
                Log.i(TAG, "Connected=" + connected + "/" + last_connected +
                        " unmetered=" + metered + "/" + last_metered +
                        " generation=" + generation + "/" + last_generation);

                String reason = null;

                if (reason == null && !Objects.equals(network, last_network))
                    reason = "Network changed";

                if (reason == null && last_connected != null && !last_connected.equals(connected))
                    reason = "Connected state changed";

                if (reason == null && last_metered != null && !last_metered.equals(metered))
                    reason = "Unmetered state changed";

                if (reason == null && last_generation != null && !last_generation.equals(generation)) {
                    SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
                    if (prefs.getBoolean("unmetered_2g", false) ||
                            prefs.getBoolean("unmetered_3g", false) ||
                            prefs.getBoolean("unmetered_4g", false))
                        reason = "Generation changed";
                }

                if (reason != null)
                    reload(reason, ServiceSinkhole.this, false);

                last_network = network;
                last_connected = connected;
                last_metered = metered;
                last_generation = generation;
            }

            @Override
            public void onLost(Network network) {
                Log.i(TAG, "Lost network=" + network + " active=" + isActiveNetwork(network));
                if (last_active == null || !last_active.equals(network))
                    return;

                last_active = null;
                last_connected = Util.isConnected(ServiceSinkhole.this);
                reload("network lost", ServiceSinkhole.this, false);
            }

            boolean same(List<InetAddress> last, List<InetAddress> current) {
                if (last == null || current == null)
                    return false;
                if (last == null || last.size() != current.size())
                    return false;

                for (int i = 0; i < current.size(); i++)
                    if (!last.get(i).equals(current.get(i)))
                        return false;

                return true;
            }
        };
        cm.registerNetworkCallback(builder.build(), nc);
        networkCallback = nc;
    }

    private void listenConnectivityChanges() {
        // Listen for connectivity updates
        Log.i(TAG, "Starting listening to connectivity changes");
        IntentFilter ifConnectivity = new IntentFilter();
        ifConnectivity.addAction(ConnectivityManager.CONNECTIVITY_ACTION);
        ContextCompat.registerReceiver(this, connectivityChangedReceiver, ifConnectivity, ContextCompat.RECEIVER_NOT_EXPORTED);
        registeredConnectivityChanged = true;

        // Listen for phone state changes
        Log.i(TAG, "Starting listening to service state changes");
        TelephonyManager tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
        if (tm != null) {
            tm.listen(phoneStateListener, PhoneStateListener.LISTEN_DATA_CONNECTION_STATE);
            phone_state = true;
        }
    }

    private Network getActiveNetwork() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null)
            return null;

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Network active = cm.getActiveNetwork();
            if (active == null) {
                Log.i(TAG, "getActiveNetwork: no active network");
                return null;
            }

            NetworkCapabilities caps = cm.getNetworkCapabilities(active);
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
                return active;
            else
                Log.w(TAG, "getActiveNetwork: active network is VPN");

        }

        NetworkInfo ani = cm.getActiveNetworkInfo();
        if (ani == null)
            return null;

        Network[] networks = cm.getAllNetworks();
        for (Network network : networks) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(network);
            Log.i(TAG, "getActiveNetwork: network=" + network + " caps=" + caps);
            if (caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
                continue;

            NetworkInfo ni = cm.getNetworkInfo(network);
            if (ni == null)
                continue;
            if (ni.getType() == ani.getType() &&
                    ni.getSubtype() == ani.getSubtype()) {
                Log.i(TAG, "getActiveNetwork: returning network=" + network);
                return network;
            }
        }

        Log.i(TAG, "getActiveNetwork: no active network found");
        return null;
    }

    private boolean isActiveNetwork(Network network) {
        return (network != null && network.equals(getActiveNetwork()));
    }

    @Override
    public void onSharedPreferenceChanged(SharedPreferences prefs, String name) {
        if ("theme".equals(name)) {
            Log.i(TAG, "Theme changed");
            Util.setTheme(this);
            if (state != State.none) {
                Log.d(TAG, "Stop foreground state=" + state.toString());
                stopForeground(true);
            }
            if (state == State.enforcing)
                startForeground(NOTIFY_ENFORCING, getEnforcingNotification(-1, -1, -1));
            else if (state != State.none)
                startForeground(NOTIFY_WAITING, getWaitingNotification());
            Log.d(TAG, "Start foreground state=" + state.toString());
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (state == State.enforcing)
            startForeground(NOTIFY_ENFORCING, getEnforcingNotification(-1, -1, -1));
        else
            startForeground(NOTIFY_WAITING, getWaitingNotification());

        Log.i(TAG, "Received " + intent);
        Util.logExtras(intent);

        // Check for set command
        if (intent != null && intent.hasExtra(EXTRA_COMMAND) &&
                intent.getSerializableExtra(EXTRA_COMMAND) == Command.set) {
            set(intent);
            return START_STICKY;
        }

        // Keep awake
        getLock(this).acquire();

        // Get state
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        boolean enabled = prefs.getBoolean("enabled", false);

        // Handle service restart
        if (intent == null) {
            Log.i(TAG, "Restart");

            // Recreate intent
            intent = new Intent(this, ServiceSinkhole.class);
            intent.putExtra(EXTRA_COMMAND, enabled ? Command.start : Command.stop);
        }

        if (ACTION_HOUSE_HOLDING.equals(intent.getAction()))
            intent.putExtra(EXTRA_COMMAND, Command.householding);
        if (ACTION_WATCHDOG.equals(intent.getAction()))
            intent.putExtra(EXTRA_COMMAND, Command.watchdog);

        Command cmd = (Command) intent.getSerializableExtra(EXTRA_COMMAND);
        if (cmd == null)
            intent.putExtra(EXTRA_COMMAND, enabled ? Command.start : Command.stop);
        String reason = intent.getStringExtra(EXTRA_REASON);
        Log.i(TAG, "Start intent=" + intent + " command=" + cmd + " reason=" + reason +
                " vpn=" + (vpn != null) + " user=" + (Process.myUid() / 100000));

        commandHandler.queue(intent);

        return START_STICKY;
    }

    private void set(Intent intent) {
        // Get arguments
        int uid = intent.getIntExtra(EXTRA_UID, 0);
        String network = intent.getStringExtra(EXTRA_NETWORK);
        String pkg = intent.getStringExtra(EXTRA_PACKAGE);
        boolean blocked = intent.getBooleanExtra(EXTRA_BLOCKED, false);
        Log.i(TAG, "Set " + pkg + " " + network + "=" + blocked);

        // Get defaults
        SharedPreferences settings = PreferenceManager.getDefaultSharedPreferences(ServiceSinkhole.this);
        boolean default_wifi = settings.getBoolean("whitelist_wifi", true);
        boolean default_other = settings.getBoolean("whitelist_other", true);

        // Update setting
        SharedPreferences prefs = getSharedPreferences(network, Context.MODE_PRIVATE);
        if (blocked == ("wifi".equals(network) ? default_wifi : default_other))
            prefs.edit().remove(pkg).apply();
        else
            prefs.edit().putBoolean(pkg, blocked).apply();

        // Apply rules
        ServiceSinkhole.reload("notification", ServiceSinkhole.this, false);

        // Update notification
        notifyNewApplication(uid, false);

        // Update UI
        Intent ruleset = new Intent(ActivityMain.ACTION_RULES_CHANGED);
        LocalBroadcastManager.getInstance(ServiceSinkhole.this).sendBroadcast(ruleset);
    }

    @Override
    public void onRevoke() {
        Log.i(TAG, "Revoke");

        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);

        // Disable firewall (will result in stop command)
        prefs.edit().putBoolean("enabled", false).apply();

        // Feedback
        showDisabledNotification();
        WidgetMain.updateWidgets(this);

        super.onRevoke();
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        Log.i(TAG, "Task removed");
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
        if (prefs.getBoolean("enabled", false) && Keepalive.isEnabled(this)) {
            Log.i(TAG, "Scheduling restart after task removal");
            Keepalive.scheduleRestart(this, 2000);
        }
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        Log.i(TAG, "Trim memory level=" + level);
        if (level >= 10) {
            // Drop rebuildable caches, never the VPN itself
            mapRecentUids = Collections.emptyMap();
            notify_status_last = null;
        }
    }

    @Override
    public void onLowMemory() {
        Log.w(TAG, "Low memory");
        mapRecentUids = Collections.emptyMap();
        notify_status_last = null;
        super.onLowMemory();
    }

    @Override
    public void onDestroy() {
        service_running = false;
        if (dnsProxy != null) {
            dnsProxy.stop();
            dnsProxy = null;
        }
        stopTlsFilter();
        synchronized (this) {
            Log.i(TAG, "Destroy");
            if (fgHandler != null) {
                fgHandler.removeCallbacksAndMessages(null);
                fgHandler = null;
            }
            if (fgThread != null) {
                fgThread.quitSafely();
                fgThread = null;
            }
            commandLooper.quit();
            logLooper.quit();
            statsLooper.quit();

            for (Command command : Command.values())
                commandHandler.removeMessages(command.ordinal());
            releaseLock(this);

            // Registered in command loop
            if (registeredInteractiveState) {
                unregisterReceiver(interactiveStateReceiver);
                registeredInteractiveState = false;
            }
            if (callStateListener != null) {
                TelephonyManager tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
                tm.listen(callStateListener, PhoneStateListener.LISTEN_NONE);
                callStateListener = null;
            }

            // Register in onCreate
            if (registeredUser) {
                unregisterReceiver(userReceiver);
                registeredUser = false;
            }
            if (registeredIdleState) {
                unregisterReceiver(idleStateReceiver);
                registeredIdleState = false;
            }
            if (registeredApState) {
                unregisterReceiver(apStateReceiver);
                registeredApState = false;
            }
            if (registeredPackageChanged) {
                unregisterReceiver(packageChangedReceiver);
                registeredPackageChanged = false;
            }

            if (networkCallback != null) {
                unlistenNetworkChanges();
                networkCallback = null;
            }
            if (registeredConnectivityChanged) {
                unregisterReceiver(connectivityChangedReceiver);
                registeredConnectivityChanged = false;
            }

            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            cm.unregisterNetworkCallback(networkMonitorCallback);

            if (phone_state) {
                TelephonyManager tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
                tm.listen(phoneStateListener, PhoneStateListener.LISTEN_NONE);
                phone_state = false;
            }

            try {
                if (vpn != null) {
                    stopNative(vpn);
                    stopVPN(vpn);
                    vpn = null;
                    unprepare();
                }
            } catch (Throwable ex) {
                Log.e(TAG, ex.toString() + "\n" + Log.getStackTraceString(ex));
            }

            Log.i(TAG, "Destroy context=" + jni_context);
            synchronized (jni_lock) {
                jni_done(jni_context);
                jni_context = 0;
            }

            SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(this);
            prefs.unregisterOnSharedPreferenceChangeListener(this);

            Keepalive.release();
            if (prefs.getBoolean("enabled", false) && Keepalive.isEnabled(this)) {
                Log.i(TAG, "Service destroyed while enabled, scheduling restart");
                Keepalive.scheduleRestart(this, 5000);
                Keepalive.scheduleWatchdog(this);
            }
        }

        super.onDestroy();
    }

    @TargetApi(Build.VERSION_CODES.LOLLIPOP)
    private void unlistenNetworkChanges() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        cm.unregisterNetworkCallback((ConnectivityManager.NetworkCallback) networkCallback);
    }

    private Notification getEnforcingNotification(int allowed, int blocked, int hosts) {
        Intent main = new Intent(this, ActivityMain.class);
        PendingIntent pi = PendingIntentCompat.getActivity(this, 0, main, PendingIntent.FLAG_UPDATE_CURRENT);

        TypedValue tv = new TypedValue();
        getTheme().resolveAttribute(R.attr.colorPrimary, tv, true);
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "protection");
        builder.setSmallIcon(isLockedDown(last_metered) ? R.drawable.ic_lock_outline_white_24dp : R.drawable.ic_nm_shield_white)
                .setContentIntent(pi)
                .setColor(tv.data)
                .setOngoing(true)
                .setAutoCancel(false)
                .setOnlyAlertOnce(true)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
            builder.setContentTitle(getString(R.string.msg_started));
        else
            builder.setContentTitle(getString(R.string.app_name))
                    .setContentText(getString(R.string.msg_started));

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
            builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                    .setVisibility(NotificationCompat.VISIBILITY_SECRET)
                    .setPriority(NotificationCompat.PRIORITY_MIN);

        if (allowed >= 0)
            last_allowed = allowed;
        else
            allowed = last_allowed;
        if (blocked >= 0)
            last_blocked = blocked;
        else
            blocked = last_blocked;
        if (hosts >= 0)
            last_hosts = hosts;
        else
            hosts = last_hosts;

        if (allowed >= 0 || blocked >= 0 || hosts >= 0) {
            String counts = (Util.isPlayStoreInstall(this)
                    ? getString(R.string.msg_packages, allowed, blocked)
                    : getString(R.string.msg_hosts, allowed, blocked, hosts));
            String status = getForegroundStatusText();
            if (plan_text != null)
                status = (status == null ? plan_text : getString(R.string.notify_status_join, status, plan_text));
            if (nm_text != null)
                status = (status == null ? nm_text : getString(R.string.notify_status_join, status, nm_text));

            builder.setContentText(status == null ? counts : status);

            StringBuilder big = new StringBuilder(counts);
            if (status != null)
                big.append("\n").append(status);

            NotificationCompat.BigTextStyle notification = new NotificationCompat.BigTextStyle(builder);
            notification.bigText(big.toString());
            return notification.build();
        } else
            return builder.build();
    }

    private void updateEnforcingNotification(int allowed, int total) {
        // Update notification
        Notification notification = getEnforcingNotification(allowed, total - allowed, mapHostsBlocked.size());
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Util.canNotify(this))
            nm.notify(NOTIFY_ENFORCING, notification);
    }

    private Notification getWaitingNotification() {
        Intent main = new Intent(this, ActivityMain.class);
        PendingIntent pi = PendingIntentCompat.getActivity(this, 0, main, PendingIntent.FLAG_UPDATE_CURRENT);

        TypedValue tv = new TypedValue();
        getTheme().resolveAttribute(R.attr.colorPrimary, tv, true);
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "protection");
        builder.setSmallIcon(R.drawable.ic_nm_shield_white)
                .setContentIntent(pi)
                .setColor(tv.data)
                .setOngoing(true)
                .setAutoCancel(false)
                .setOnlyAlertOnce(true)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
            builder.setContentTitle(getString(R.string.msg_waiting));
        else
            builder.setContentTitle(getString(R.string.app_name))
                    .setContentText(getString(R.string.msg_waiting));

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
            builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                    .setVisibility(NotificationCompat.VISIBILITY_SECRET)
                    .setPriority(NotificationCompat.PRIORITY_MIN);

        return builder.build();
    }

    private void showDisabledNotification() {
        Intent main = new Intent(this, ActivityMain.class);
        PendingIntent pi = PendingIntentCompat.getActivity(this, 0, main, PendingIntent.FLAG_UPDATE_CURRENT);

        TypedValue tv = new TypedValue();
        getTheme().resolveAttribute(R.attr.colorOff, tv, true);
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify");
        builder.setSmallIcon(R.drawable.ic_error_white_24dp)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(getString(R.string.msg_revoked))
                .setContentIntent(pi)
                .setColor(tv.data)
                .setOngoing(false)
                .setAutoCancel(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
            builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                    .setVisibility(NotificationCompat.VISIBILITY_SECRET);

        NotificationCompat.BigTextStyle notification = new NotificationCompat.BigTextStyle(builder);
        notification.bigText(getString(R.string.msg_revoked));

        if (Util.canNotify(this))
            NotificationManagerCompat.from(this).notify(NOTIFY_DISABLED, notification.build());
    }

    private void showAutoStartNotification() {
        Intent main = new Intent(this, ActivityMain.class);
        main.putExtra(ActivityMain.EXTRA_APPROVE, true);
        PendingIntent pi = PendingIntentCompat.getActivity(this, NOTIFY_AUTOSTART, main, PendingIntent.FLAG_UPDATE_CURRENT);

        TypedValue tv = new TypedValue();
        getTheme().resolveAttribute(R.attr.colorOff, tv, true);
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify");
        builder.setSmallIcon(R.drawable.ic_error_white_24dp)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(getString(R.string.msg_autostart))
                .setContentIntent(pi)
                .setColor(tv.data)
                .setOngoing(false)
                .setAutoCancel(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
            builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                    .setVisibility(NotificationCompat.VISIBILITY_SECRET);

        NotificationCompat.BigTextStyle notification = new NotificationCompat.BigTextStyle(builder);
        notification.bigText(getString(R.string.msg_autostart));

        if (Util.canNotify(this))
            NotificationManagerCompat.from(this).notify(NOTIFY_AUTOSTART, notification.build());
    }

    private void showErrorNotification(String message) {
        Intent main = new Intent(this, ActivityMain.class);
        PendingIntent pi = PendingIntentCompat.getActivity(this, 0, main, PendingIntent.FLAG_UPDATE_CURRENT);

        TypedValue tv = new TypedValue();
        getTheme().resolveAttribute(R.attr.colorOff, tv, true);
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify");
        builder.setSmallIcon(R.drawable.ic_error_white_24dp)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(getString(R.string.msg_error, message))
                .setContentIntent(pi)
                .setColor(tv.data)
                .setOngoing(false)
                .setAutoCancel(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
            builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                    .setVisibility(NotificationCompat.VISIBILITY_SECRET);

        NotificationCompat.BigTextStyle notification = new NotificationCompat.BigTextStyle(builder);
        notification.bigText(getString(R.string.msg_error, message));
        notification.setSummaryText(message);

        if (Util.canNotify(this))
            NotificationManagerCompat.from(this).notify(NOTIFY_ERROR, notification.build());
    }

    private void showAccessNotification(int uid) {
        List<String> apps = Util.getApplicationNames(uid, ServiceSinkhole.this);
        if (apps.size() == 0)
            return;
        String name = TextUtils.join(", ", apps);

        Intent main = new Intent(ServiceSinkhole.this, ActivityMain.class);
        main.putExtra(ActivityMain.EXTRA_SEARCH, Integer.toString(uid));
        PendingIntent pi = PendingIntentCompat.getActivity(ServiceSinkhole.this, uid + 10000, main, PendingIntent.FLAG_UPDATE_CURRENT);

        TypedValue tv = new TypedValue();
        getTheme().resolveAttribute(R.attr.colorOn, tv, true);
        int colorOn = tv.data;
        getTheme().resolveAttribute(R.attr.colorOff, tv, true);
        int colorOff = tv.data;

        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "access");
        builder.setSmallIcon(R.drawable.ic_cloud_upload_white_24dp)
                .setGroup("AccessAttempt")
                .setContentIntent(pi)
                .setColor(colorOff)
                .setOngoing(false)
                .setAutoCancel(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
            builder.setContentTitle(name)
                    .setContentText(getString(R.string.msg_access_n));
        else
            builder.setContentTitle(getString(R.string.app_name))
                    .setContentText(getString(R.string.msg_access, name));

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
            builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                    .setVisibility(NotificationCompat.VISIBILITY_SECRET);

        DateFormat df = new SimpleDateFormat("dd HH:mm");

        NotificationCompat.InboxStyle notification = new NotificationCompat.InboxStyle(builder);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N)
            notification.addLine(getString(R.string.msg_access_n));
        else {
            String sname = getString(R.string.msg_access, name);
            int pos = sname.indexOf(name);
            Spannable sp = new SpannableString(sname);
            sp.setSpan(new StyleSpan(Typeface.BOLD), pos, pos + name.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
            notification.addLine(sp);
        }

        long since = 0;
        PackageManager pm = getPackageManager();
        String[] packages = pm.getPackagesForUid(uid);
        if (packages != null && packages.length > 0)
            try {
                since = pm.getPackageInfo(packages[0], 0).firstInstallTime;
            } catch (PackageManager.NameNotFoundException ignored) {
            }

        try (Cursor cursor = DatabaseHelper.getInstance(ServiceSinkhole.this).getAccessUnset(uid, 7, since)) {
            int colDAddr = cursor.getColumnIndex("daddr");
            int colTime = cursor.getColumnIndex("time");
            int colAllowed = cursor.getColumnIndex("allowed");
            while (cursor.moveToNext()) {
                StringBuilder sb = new StringBuilder();
                sb.append(df.format(cursor.getLong(colTime))).append(' ');

                String daddr = cursor.getString(colDAddr);
                if (Util.isNumericAddress(daddr))
                    try {
                        daddr = InetAddress.getByName(daddr).getHostName();
                    } catch (UnknownHostException ignored) {
                    }
                sb.append(daddr);

                int allowed = cursor.getInt(colAllowed);
                if (allowed >= 0) {
                    int pos = sb.indexOf(daddr);
                    Spannable sp = new SpannableString(sb);
                    ForegroundColorSpan fgsp = new ForegroundColorSpan(allowed > 0 ? colorOn : colorOff);
                    sp.setSpan(fgsp, pos, pos + daddr.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    notification.addLine(sp);
                } else
                    notification.addLine(sb);
            }
        }

        if (Util.canNotify(this))
            NotificationManagerCompat.from(this).notify(uid + 10000, notification.build());
    }

    private void showUpdateNotification(String name, String url) {
        Intent download = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        PendingIntent pi = PendingIntentCompat.getActivity(this, 0, download, PendingIntent.FLAG_UPDATE_CURRENT);

        TypedValue tv = new TypedValue();
        getTheme().resolveAttribute(R.attr.colorPrimary, tv, true);
        NotificationCompat.Builder builder = new NotificationCompat.Builder(this, "notify");
        builder.setSmallIcon(R.drawable.ic_nm_shield_white)
                .setContentTitle(name)
                .setContentText(getString(R.string.msg_update))
                .setContentIntent(pi)
                .setColor(tv.data)
                .setOngoing(false)
                .setAutoCancel(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP)
            builder.setCategory(NotificationCompat.CATEGORY_STATUS)
                    .setVisibility(NotificationCompat.VISIBILITY_SECRET);

        if (Util.canNotify(this))
            NotificationManagerCompat.from(this).notify(NOTIFY_UPDATE, builder.build());
    }

    private void removeWarningNotifications() {
        NotificationManagerCompat.from(this).cancel(NOTIFY_DISABLED);
        NotificationManagerCompat.from(this).cancel(NOTIFY_AUTOSTART);
        NotificationManagerCompat.from(this).cancel(NOTIFY_ERROR);
    }

    private class Builder extends VpnService.Builder {
        private Network activeNetwork;
        private NetworkInfo networkInfo;
        private int mtu;
        private List<String> listAddress = new ArrayList<>();
        private List<String> listRoute = new ArrayList<>();
        private List<InetAddress> listDns = new ArrayList<>();
        private List<String> listAllowed = new ArrayList<>();
        private List<String> listDisallowed = new ArrayList<>();

        private Builder() {
            super();
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            activeNetwork = (Build.VERSION.SDK_INT < Build.VERSION_CODES.M ? null : cm.getActiveNetwork());
            networkInfo = cm.getActiveNetworkInfo();
        }

        @Override
        public VpnService.Builder setMtu(int mtu) {
            this.mtu = mtu;
            super.setMtu(mtu);
            return this;
        }

        @Override
        public Builder addAddress(String address, int prefixLength) {
            listAddress.add(address + "/" + prefixLength);
            super.addAddress(address, prefixLength);
            return this;
        }

        @Override
        public Builder addRoute(String address, int prefixLength) {
            listRoute.add(address + "/" + prefixLength);
            super.addRoute(address, prefixLength);
            return this;
        }

        @Override
        public Builder addRoute(InetAddress address, int prefixLength) {
            listRoute.add(address.getHostAddress() + "/" + prefixLength);
            super.addRoute(address, prefixLength);
            return this;
        }

        @Override
        public Builder addDnsServer(InetAddress address) {
            listDns.add(address);
            super.addDnsServer(address);
            return this;
        }

        @Override
        public VpnService.Builder addAllowedApplication(String packageName) throws PackageManager.NameNotFoundException {
            listAllowed.add(packageName);
            return super.addAllowedApplication(packageName);
        }

        @Override
        public Builder addDisallowedApplication(String packageName) throws PackageManager.NameNotFoundException {
            listDisallowed.add(packageName);
            super.addDisallowedApplication(packageName);
            return this;
        }

        @Override
        public boolean equals(Object obj) {
            Builder other = (Builder) obj;

            if (other == null)
                return false;

            if (!Objects.equals(this.activeNetwork, other.activeNetwork))
                return false;

            if (this.networkInfo == null || other.networkInfo == null ||
                    this.networkInfo.getType() != other.networkInfo.getType())
                return false;

            if (this.mtu != other.mtu)
                return false;

            if (this.listAddress.size() != other.listAddress.size())
                return false;

            if (this.listRoute.size() != other.listRoute.size())
                return false;

            if (this.listDns.size() != other.listDns.size())
                return false;

            if (this.listAllowed.size() != other.listAllowed.size())
                return false;

            if (this.listDisallowed.size() != other.listDisallowed.size())
                return false;

            for (String address : this.listAddress)
                if (!other.listAddress.contains(address))
                    return false;

            for (String route : this.listRoute)
                if (!other.listRoute.contains(route))
                    return false;

            for (InetAddress dns : this.listDns)
                if (!other.listDns.contains(dns))
                    return false;

            for (String pkg : this.listAllowed)
                if (!other.listAllowed.contains(pkg))
                    return false;

            for (String pkg : this.listDisallowed)
                if (!other.listDisallowed.contains(pkg))
                    return false;

            return true;
        }
    }

    private class IPKey {
        int version;
        int protocol;
        int dport;
        int uid;

        public IPKey(int version, int protocol, int dport, int uid) {
            this.version = version;
            this.protocol = protocol;
            // Only TCP (6) and UDP (17) have port numbers
            this.dport = (protocol == 6 || protocol == 17 ? dport : 0);
            this.uid = uid;
        }

        @Override
        public boolean equals(Object obj) {
            if (!(obj instanceof IPKey))
                return false;
            IPKey other = (IPKey) obj;
            return (this.version == other.version &&
                    this.protocol == other.protocol &&
                    this.dport == other.dport &&
                    this.uid == other.uid);
        }

        @Override
        public int hashCode() {
            return (version << 40) | (protocol << 32) | (dport << 16) | uid;
        }

        @Override
        public String toString() {
            return "v" + version + " p" + protocol + " port=" + dport + " uid=" + uid;
        }
    }

    private class IPRule {
        private IPKey key;
        private String name;
        private boolean block;
        private long time;
        private long ttl;

        public IPRule(IPKey key, String name, boolean block, long time, long ttl) {
            this.key = key;
            this.name = name;
            this.block = block;
            this.time = time;
            this.ttl = ttl;
        }

        public boolean isBlocked() {
            return this.block;
        }

        public boolean isExpired() {
            return System.currentTimeMillis() > (this.time + this.ttl * 2);
        }

        public void updateExpires(long time, long ttl) {
            this.time = time;
            this.ttl = ttl;
        }

        @Override
        public boolean equals(Object obj) {
            IPRule other = (IPRule) obj;
            return (this.block == other.block &&
                    this.time == other.time &&
                    this.ttl == other.ttl);
        }

        @Override
        public String toString() {
            return this.key + " " + this.name;
        }
    }

    public static void run(String reason, Context context) {
        Intent intent = new Intent(context, ServiceSinkhole.class);
        intent.putExtra(EXTRA_COMMAND, Command.run);
        intent.putExtra(EXTRA_REASON, reason);
        try {
            ContextCompat.startForegroundService(context, intent);
        } catch (Throwable ex) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    ex instanceof ForegroundServiceStartNotAllowedException)
                try {
                    context.startService(intent);
                } catch (Throwable exex) {
                    Log.e(TAG, exex + "\n" + Log.getStackTraceString(exex));
                }
        }
    }

    public static void start(String reason, Context context) {
        Intent intent = new Intent(context, ServiceSinkhole.class);
        intent.putExtra(EXTRA_COMMAND, Command.start);
        intent.putExtra(EXTRA_REASON, reason);
        try {
            ContextCompat.startForegroundService(context, intent);
        } catch (Throwable ex) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    ex instanceof ForegroundServiceStartNotAllowedException)
                try {
                    context.startService(intent);
                } catch (Throwable exex) {
                    Log.e(TAG, exex + "\n" + Log.getStackTraceString(exex));
                }
        }
    }

    public static void reload(String reason, Context context, boolean interactive) {
        SharedPreferences prefs = PreferenceManager.getDefaultSharedPreferences(context);
        if (prefs.getBoolean("enabled", false)) {
            Intent intent = new Intent(context, ServiceSinkhole.class);
            intent.putExtra(EXTRA_COMMAND, Command.reload);
            intent.putExtra(EXTRA_REASON, reason);
            intent.putExtra(EXTRA_INTERACTIVE, interactive);
            try {
                ContextCompat.startForegroundService(context, intent);
            } catch (Throwable ex) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                        ex instanceof ForegroundServiceStartNotAllowedException)
                    try {
                        context.startService(intent);
                    } catch (Throwable exex) {
                        Log.e(TAG, exex + "\n" + Log.getStackTraceString(exex));
                    }
            }
        }
    }

    public static void stop(String reason, Context context, boolean vpnonly) {
        Intent intent = new Intent(context, ServiceSinkhole.class);
        intent.putExtra(EXTRA_COMMAND, Command.stop);
        intent.putExtra(EXTRA_REASON, reason);
        intent.putExtra(EXTRA_TEMPORARY, vpnonly);
        try {
            ContextCompat.startForegroundService(context, intent);
        } catch (Throwable ex) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    ex instanceof ForegroundServiceStartNotAllowedException)
                try {
                    context.startService(intent);
                } catch (Throwable exex) {
                    Log.e(TAG, exex + "\n" + Log.getStackTraceString(exex));
                }
        }
    }

    public static void reloadStats(String reason, Context context) {
        Intent intent = new Intent(context, ServiceSinkhole.class);
        intent.putExtra(EXTRA_COMMAND, Command.stats);
        intent.putExtra(EXTRA_REASON, reason);
        try {
            ContextCompat.startForegroundService(context, intent);
        } catch (Throwable ex) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    ex instanceof ForegroundServiceStartNotAllowedException)
                try {
                    context.startService(intent);
                } catch (Throwable exex) {
                    Log.e(TAG, exex + "\n" + Log.getStackTraceString(exex));
                }
        }
    }
}
