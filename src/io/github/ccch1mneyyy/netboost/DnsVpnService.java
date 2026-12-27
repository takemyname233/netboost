package io.github.ccch1mneyyy.netboost;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.widget.Toast;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A DNS-only VpnService. Only the tiny virtual DNS subnet is routed into the
 * TUN device; all other app traffic keeps using the phone's normal network.
 * DNS queries are answered by the smart local resolver (plain DNS racing plus
 * DoH). Both UDP and TCP DNS are handled so truncated answers can retry.
 */
public class DnsVpnService extends VpnService {
    public static final String ACTION_START = "io.github.ccch1mneyyy.netboost.action.START";
    public static final String ACTION_STOP = "io.github.ccch1mneyyy.netboost.action.STOP";
    public static final String ACTION_SET_MODE = "io.github.ccch1mneyyy.netboost.action.SET_MODE";
    public static final String ACTION_CLEAR_CACHE = "io.github.ccch1mneyyy.netboost.action.CLEAR_CACHE";
    public static final String EXTRA_ENCRYPTED = "encrypted";
    public static final String PREFS = "netboost";
    public static final String PREF_ENCRYPTED = "encrypted";

    private static final String TAG = "NetBoostVpn";
    private static final String CHANNEL_ID = "netboost_vpn";
    private static final int NOTIFICATION_ID = 1001;
    private static final int DNS_IP = NetPackets.ipv4(10, 111, 222, 2);
    private static final int TUN_IP = NetPackets.ipv4(10, 111, 222, 1);
    private static final int TCP_SYN_RECEIVED = 1;
    private static final int TCP_ESTABLISHED = 2;
    private static final int TCP_CHUNK = 512;
    private static final long TCP_IDLE_MS = 30000;
    private static final AtomicInteger THREAD_NUMBER = new AtomicInteger(1);

    private static volatile DnsVpnService instance;

    private final Object writeLock = new Object();
    private final Object tcpLock = new Object();
    private final Map<Long, TcpConn> tcpConnections = new HashMap<Long, TcpConn>();
    private final Random random = new Random();
    private volatile boolean running;
    private ParcelFileDescriptor tun;
    private FileInputStream tunInput;
    private FileOutputStream tunOutput;
    private Thread readerThread;
    private ExecutorService workers;
    private ExecutorService upstreamPool;
    private SmartResolver resolver;
    private boolean encryptedMode;
    private Handler mainHandler;
    private long lastTcpCleanup;

    private static final class TcpConn {
        long key;
        int clientIp;
        int clientPort;
        long clientNext;
        long serverSeq;
        int state;
        boolean resolving;
        volatile boolean closed;
        boolean finReceived;
        long lastActive;
        final java.io.ByteArrayOutputStream inBuf = new java.io.ByteArrayOutputStream();
        final ArrayDeque<byte[]> queue = new ArrayDeque<byte[]>();
        TcpConn(long key, int clientIp, int clientPort) {
            this.key = key;
            this.clientIp = clientIp;
            this.clientPort = clientPort;
        }
    }

    public static boolean isRunning() {
        DnsVpnService s = instance;
        return s != null && s.running;
    }

    public static boolean isEncryptedMode() {
        DnsVpnService s = instance;
        return s != null && s.encryptedMode;
    }

    public static SmartResolver.Stats getStatsSnapshot() {
        DnsVpnService s = instance;
        if (s == null) return null;
        SmartResolver r = s.resolver;
        return r == null ? null : r.snapshot();
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        mainHandler = new Handler(Looper.getMainLooper());
        ensureNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopVpn();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_SET_MODE.equals(action)) {
            encryptedMode = intent.getBooleanExtra(EXTRA_ENCRYPTED, false);
            SmartResolver r = resolver;
            if (r != null) r.setMode(encryptedMode ? SmartResolver.MODE_ENCRYPTED : SmartResolver.MODE_SMART);
            if (running) {
                updateNotification("DNS 加速运行中 · " + modeLabel());
                return START_STICKY;
            }
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_CLEAR_CACHE.equals(action)) {
            SmartResolver r = resolver;
            if (r != null) r.clearCache();
            if (running) return START_STICKY;
            stopSelf();
            return START_NOT_STICKY;
        }

        // ACTION_START, and also the null-intent restart from the system.
        startForeground(NOTIFICATION_ID, buildNotification(running ? "DNS 加速运行中 · " + modeLabel() : "正在启动 DNS 加速"));
        if (!running) {
            encryptedMode = getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(PREF_ENCRYPTED, false);
            boolean ok = startVpn(encryptedMode ? SmartResolver.MODE_ENCRYPTED : SmartResolver.MODE_SMART);
            if (!ok) {
                stopVpn();
                stopForeground(true);
                stopSelf();
                return START_NOT_STICKY;
            }
        } else {
            updateNotification("DNS 加速运行中 · " + modeLabel());
        }
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        // Another VPN took over, or the user revoked consent in Settings.
        stopVpn();
        stopForeground(true);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        stopVpn();
        if (instance == this) instance = null;
        super.onDestroy();
    }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (nm == null) return;
        NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                getString(R.string.notification_channel_name), NotificationManager.IMPORTANCE_LOW);
        channel.setDescription(getString(R.string.notification_channel_description));
        channel.setShowBadge(false);
        nm.createNotificationChannel(channel);
    }

    private String modeLabel() {
        return encryptedMode ? "加密优先" : "智能 DNS";
    }

    private int flags() {
        return PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        open.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent contentIntent = PendingIntent.getActivity(this, 1, open, flags());
        Intent stop = new Intent(this, DnsVpnService.class);
        stop.setAction(ACTION_STOP);
        PendingIntent stopIntent = PendingIntent.getService(this, 2, stop, flags());
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        builder.setSmallIcon(R.drawable.ic_stat_netboost)
                .setContentTitle("网络加速器")
                .setContentText(text)
                .setContentIntent(contentIntent)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .addAction(android.R.drawable.ic_menu_close_clear_cancel, "停止", stopIntent);
        return builder.build();
    }

    private void updateNotification(String text) {
        if (!running) return;
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(NOTIFICATION_ID, buildNotification(text));
        } catch (Exception ignored) {}
    }

    private List<String> underlyingDns() {
        List<String> out = new ArrayList<String>();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return out;
            Network active = cm.getActiveNetwork();
            LinkProperties lp = active == null ? null : cm.getLinkProperties(active);
            if (lp != null) {
                for (InetAddress a : lp.getDnsServers()) {
                    if (a instanceof Inet4Address) out.add(a.getHostAddress());
                }
            }
        } catch (Exception ignored) {}
        return out;
    }

    private boolean startVpn(int mode) {
        stopVpn();
        Builder builder = new Builder();
        builder.setSession("Net Boost DNS");
        builder.setMtu(1500);
        builder.addAddress("10.111.222.1", 30);
        builder.addDnsServer("10.111.222.2");
        builder.addRoute("10.111.222.0", 30);
        Intent open = new Intent(this, MainActivity.class);
        builder.setConfigureIntent(PendingIntent.getActivity(this, 3, open, flags()));
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException e) {
            toast("无法排除本应用，已取消启动");
            return false;
        }
        try {
            tun = builder.establish();
        } catch (SecurityException e) {
            toast("需要先授权 VPN，请回到应用重新点开启");
            return false;
        } catch (Exception e) {
            toast("系统拒绝了 VPN 请求，可能已有其他 VPN 或网络策略限制");
            return false;
        }
        if (tun == null) {
            toast("无法建立 VPN，可能已有其他 VPN 正在使用");
            return false;
        }
        try {
            tunInput = new FileInputStream(tun.getFileDescriptor());
            tunOutput = new FileOutputStream(tun.getFileDescriptor());
            workers = Executors.newFixedThreadPool(4, daemonFactory("netboost-dns"));
            upstreamPool = Executors.newFixedThreadPool(12, daemonFactory("netboost-up"));
            SmartResolver.SocketProtector protector = new SmartResolver.SocketProtector() {
                @Override public boolean protect(DatagramSocket socket) {
                    return DnsVpnService.this.protect(socket);
                }
            };
            resolver = new SmartResolver(protector, underlyingDns(), upstreamPool);
            resolver.setMode(mode == SmartResolver.MODE_ENCRYPTED ? SmartResolver.MODE_ENCRYPTED : SmartResolver.MODE_SMART);
            encryptedMode = mode == SmartResolver.MODE_ENCRYPTED;
            resolver.warmUp();
            running = true;
            readerThread = new Thread(new Runnable() {
                @Override public void run() { readLoop(); }
            }, "netboost-tun");
            readerThread.setDaemon(true);
            readerThread.start();
            updateNotification("DNS 加速运行中 · " + modeLabel());
            return true;
        } catch (Exception e) {
            stopVpn();
            toast("无法启动本地 DNS 服务");
            return false;
        }
    }

    private void stopVpn() {
        running = false;
        resolver = null;
        workers = shutdown(workers);
        upstreamPool = shutdown(upstreamPool);
        Thread r = readerThread;
        readerThread = null;
        if (r != null) r.interrupt();
        ParcelFileDescriptor oldTun = tun;
        tun = null;
        tunInput = null;
        tunOutput = null;
        if (oldTun != null) {
            try { oldTun.close(); } catch (Exception ignored) {}
        }
        synchronized (tcpLock) {
            for (TcpConn c : tcpConnections.values()) c.closed = true;
            tcpConnections.clear();
        }
    }

    private ExecutorService shutdown(ExecutorService pool) {
        if (pool != null) {
            try { pool.shutdownNow(); } catch (Exception ignored) {}
        }
        return null;
    }

    private ThreadFactory daemonFactory(final String prefix) {
        return new ThreadFactory() {
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r, prefix + "-" + THREAD_NUMBER.getAndIncrement());
                t.setDaemon(true);
                return t;
            }
        };
    }

    private void toast(final String text) {
        if (mainHandler == null) {
            Toast.makeText(getApplicationContext(), text, Toast.LENGTH_SHORT).show();
            return;
        }
        mainHandler.post(new Runnable() {
            @Override public void run() {
                Toast.makeText(getApplicationContext(), text, Toast.LENGTH_SHORT).show();
            }
        });
    }

    private void readLoop() {
        byte[] buffer = new byte[32768];
        while (running) {
            int n;
            try {
                FileInputStream in = tunInput;
                if (in == null) break;
                n = in.read(buffer);
            } catch (IOException e) {
                if (running) mainHandler.post(new Runnable() {
                    @Override public void run() {
                        if (running) {
                            stopVpn();
                            stopForeground(true);
                            stopSelf();
                        }
                    }
                });
                break;
            }
            if (n <= 0) continue;
            try {
                handlePacket(buffer, n);
            } catch (Exception ignored) {
                // A malformed packet must never stop the DNS tunnel.
            }
            long now = System.currentTimeMillis();
            if (now - lastTcpCleanup > 10000) {
                lastTcpCleanup = now;
                cleanupTcp(now);
            }
        }
    }

    private void handlePacket(byte[] packet, int length) {
        NetPackets.Ipv4 ip = NetPackets.parseIpv4(packet, length);
        if (ip == null || ip.dstIp != DNS_IP) return;
        if (ip.protocol == NetPackets.PROTO_UDP) handleUdp(packet, ip);
        else if (ip.protocol == NetPackets.PROTO_TCP) handleTcp(packet, ip);
    }

    private void handleUdp(byte[] packet, NetPackets.Ipv4 ip) {
        NetPackets.Udp udp = NetPackets.parseUdp(packet, ip);
        if (udp == null || udp.dstPort != 53) return;
        final byte[] queryBytes = Arrays.copyOfRange(packet, udp.payloadOffset, udp.payloadOffset + udp.payloadLength);
        final DnsWire.Query query = DnsWire.parseQuery(queryBytes);
        if (query == null) return;
        final int clientIp = ip.srcIp;
        final int clientPort = udp.srcPort;
        final SmartResolver res = resolver;
        final ExecutorService pool = workers;
        if (res == null || pool == null) return;
        try {
            pool.execute(new Runnable() {
                @Override public void run() {
                    byte[] response;
                    try {
                        response = res.resolve(queryBytes);
                    } catch (SmartResolver.DnsFailure e) {
                        response = DnsWire.makeErrorResponse(queryBytes, query, e.rcode);
                    } catch (Exception e) {
                        return;
                    }
                    if (!running) return;
                    int max = Math.min(1400, query.hasOpt ? query.udpPayloadSize : 512);
                    if (max < 512) max = 512;
                    byte[] wire = response.length > max ? DnsWire.makeTruncatedResponse(queryBytes, query) : response;
                    sendUdp(clientIp, clientPort, wire);
                }
            });
        } catch (RejectedExecutionException ignored) {}
    }

    private void sendUdp(int clientIp, int clientPort, byte[] dns) {
        writePacket(NetPackets.buildUdpPacket(DNS_IP, clientIp, 53, clientPort, dns));
    }

    private void sendTcpPacket(int clientIp, int clientPort, long seq, long ack, int flags, byte[] payload) {
        writePacket(NetPackets.buildTcpPacket(DNS_IP, clientIp, 53, clientPort, seq, ack, flags, 65535, payload));
    }

    private void handleTcp(byte[] packet, NetPackets.Ipv4 ip) {
        NetPackets.Tcp tcp = NetPackets.parseTcp(packet, ip);
        if (tcp == null) return;
        if (tcp.dstPort != 53) {
            // Let opportunistic DoT probes (TCP/853) fail fast so the resolver
            // falls back to our UDP DNS instead of waiting for a timeout.
            if ((tcp.flags & NetPackets.TCP_SYN) != 0) {
                long ack = (tcp.seq + 1) & 0xffffffffL;
                writePacket(NetPackets.buildTcpPacket(DNS_IP, ip.srcIp, tcp.dstPort, tcp.srcPort, 0, ack, NetPackets.TCP_RST | NetPackets.TCP_ACK, 0, null));
            }
            return;
        }
        long key = tcpKey(ip.srcIp, tcp.srcPort);
        long now = System.currentTimeMillis();
        TcpConn existing;
        synchronized (tcpLock) { existing = tcpConnections.get(key); }
        if ((tcp.flags & NetPackets.TCP_RST) != 0) {
            if (existing != null) closeConn(existing);
            return;
        }
        if ((tcp.flags & NetPackets.TCP_SYN) != 0) {
            if (existing != null) closeConn(existing);
            TcpConn conn = new TcpConn(key, ip.srcIp, tcp.srcPort);
            conn.clientNext = (tcp.seq + 1) & 0xffffffffL;
            long isn = random.nextInt() & 0xffffffffL;
            conn.serverSeq = (isn + 1) & 0xffffffffL;
            conn.state = TCP_SYN_RECEIVED;
            conn.lastActive = now;
            synchronized (tcpLock) { tcpConnections.put(key, conn); }
            sendTcpPacket(conn.clientIp, conn.clientPort, isn, conn.clientNext, NetPackets.TCP_SYN | NetPackets.TCP_ACK, null);
            return;
        }
        if (existing == null) return;
        TcpConn conn = existing;
        synchronized (conn) {
            if (conn.closed) return;
            conn.lastActive = now;
            if ((tcp.flags & NetPackets.TCP_ACK) != 0 && conn.state == TCP_SYN_RECEIVED) conn.state = TCP_ESTABLISHED;
            if (tcp.payloadLength > 0 && tcp.payloadOffset + tcp.payloadLength <= packet.length) {
                long diff = (tcp.seq - conn.clientNext) & 0xffffffffL;
                if (diff == 0) {
                    conn.inBuf.write(packet, tcp.payloadOffset, tcp.payloadLength);
                    conn.clientNext = (conn.clientNext + tcp.payloadLength) & 0xffffffffL;
                    if (conn.inBuf.size() > 80000) {
                        closeConn(conn);
                        return;
                    }
                    sendTcpPacket(conn.clientIp, conn.clientPort, conn.serverSeq, conn.clientNext, NetPackets.TCP_ACK, null);
                    extractFrames(conn);
                } else {
                    sendTcpPacket(conn.clientIp, conn.clientPort, conn.serverSeq, conn.clientNext, NetPackets.TCP_ACK, null);
                }
            }
            if ((tcp.flags & NetPackets.TCP_FIN) != 0) {
                conn.clientNext = (conn.clientNext + 1) & 0xffffffffL;
                conn.finReceived = true;
                maybeFinish(conn);
            }
        }
    }

    private long tcpKey(int clientIp, int clientPort) {
        return (((long) clientIp & 0xffffffffL) << 16) | (clientPort & 0xffffL);
    }

    private void extractFrames(TcpConn conn) {
        byte[] all = conn.inBuf.toByteArray();
        conn.inBuf.reset();
        int off = 0;
        while (all.length - off >= 2) {
            int len = ((all[off] & 0xff) << 8) | (all[off + 1] & 0xff);
            if (len <= 0 || len > 65535) {
                closeConn(conn);
                return;
            }
            if (all.length - off < 2 + len) break;
            conn.queue.add(Arrays.copyOfRange(all, off + 2, off + 2 + len));
            off += 2 + len;
        }
        if (off < all.length) conn.inBuf.write(all, off, all.length - off);
        pump(conn);
    }

    private void pump(final TcpConn conn) {
        if (conn.closed) return;
        if (conn.resolving || conn.queue.isEmpty()) {
            maybeFinish(conn);
            return;
        }
        final byte[] queryBytes = conn.queue.removeFirst();
        final SmartResolver res = resolver;
        final ExecutorService pool = workers;
        if (res == null || pool == null) return;
        conn.resolving = true;
        try {
            pool.execute(new Runnable() {
                @Override public void run() {
                    final DnsWire.Query query = DnsWire.parseQuery(queryBytes);
                    byte[] response;
                    if (query == null) {
                        response = DnsWire.makeErrorResponse(queryBytes, null, DnsWire.RCODE_FORMERR);
                    } else {
                        try {
                            response = res.resolve(queryBytes);
                        } catch (SmartResolver.DnsFailure e) {
                            response = DnsWire.makeErrorResponse(queryBytes, query, e.rcode);
                        } catch (Exception e) {
                            response = DnsWire.makeErrorResponse(queryBytes, query, DnsWire.RCODE_SERVFAIL);
                        }
                    }
                    synchronized (conn) {
                        conn.resolving = false;
                        if (conn.closed || !running) return;
                        sendTcpDns(conn, response);
                        if (conn.finReceived && conn.queue.isEmpty()) {
                            sendTcpPacket(conn.clientIp, conn.clientPort, conn.serverSeq, conn.clientNext, NetPackets.TCP_FIN | NetPackets.TCP_ACK, null);
                            closeConn(conn);
                            return;
                        }
                        pump(conn);
                    }
                }
            });
        } catch (RejectedExecutionException e) {
            conn.resolving = false;
        }
    }

    private void sendTcpDns(TcpConn conn, byte[] dns) {
        int total = dns.length + 2;
        byte[] framed = new byte[total];
        framed[0] = (byte) ((dns.length >> 8) & 0xff);
        framed[1] = (byte) (dns.length & 0xff);
        System.arraycopy(dns, 0, framed, 2, dns.length);
        int off = 0;
        while (off < framed.length) {
            int len = Math.min(TCP_CHUNK, framed.length - off);
            byte[] chunk = Arrays.copyOfRange(framed, off, off + len);
            int flags = NetPackets.TCP_ACK | (off + len >= framed.length ? NetPackets.TCP_PSH : 0);
            sendTcpPacket(conn.clientIp, conn.clientPort, conn.serverSeq, conn.clientNext, flags, chunk);
            conn.serverSeq = (conn.serverSeq + len) & 0xffffffffL;
            off += len;
        }
    }

    private void maybeFinish(TcpConn conn) {
        if (conn.closed) return;
        if (conn.finReceived && !conn.resolving && conn.queue.isEmpty()) {
            sendTcpPacket(conn.clientIp, conn.clientPort, conn.serverSeq, conn.clientNext, NetPackets.TCP_FIN | NetPackets.TCP_ACK, null);
            closeConn(conn);
        }
    }

    private void closeConn(TcpConn conn) {
        synchronized (conn) {
            if (conn.closed) return;
            conn.closed = true;
            synchronized (tcpLock) {
                if (tcpConnections.get(conn.key) == conn) tcpConnections.remove(conn.key);
            }
        }
    }

    private void cleanupTcp(long now) {
        List<TcpConn> snapshot;
        synchronized (tcpLock) { snapshot = new ArrayList<TcpConn>(tcpConnections.values()); }
        for (TcpConn conn : snapshot) {
            synchronized (conn) {
                if (!conn.closed && !conn.resolving && now - conn.lastActive > TCP_IDLE_MS) closeConn(conn);
            }
        }
    }

    private void writePacket(byte[] packet) {
        if (!running) return;
        synchronized (writeLock) {
            if (!running) return;
            FileOutputStream out = tunOutput;
            if (out == null) return;
            try { out.write(packet); } catch (Exception ignored) {}
        }
    }
}
