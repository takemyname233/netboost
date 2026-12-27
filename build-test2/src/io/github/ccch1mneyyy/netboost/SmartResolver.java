package io.github.ccch1mneyyy.netboost;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Smart local DNS resolver: plain UDP race against the network's own resolvers,
 * encrypted DNS racing in as a hedge, a TTL-aware cache, and automatic fallback.
 * All sockets that talk to plain upstreams are protected from the VPN loop.
 */
public final class SmartResolver {
    public static final int MODE_SMART = 0;
    public static final int MODE_ENCRYPTED = 1;

    public interface SocketProtector {
        boolean protect(DatagramSocket socket);
    }

    public static final class DnsFailure extends Exception {
        public final int rcode;
        public DnsFailure(int rcode, String message) {
            super(message);
            this.rcode = rcode;
        }
    }

    public static final class Stats {
        public long queries;
        public long cacheHits;
        public long udpWins;
        public long dohWins;
        public long failures;
        public int cacheEntries;
        public int mode;
        public int lastLatencyMs;
    }

    private static final int MAX_CACHE_ENTRIES = 600;
    private static final long OVERALL_TIMEOUT_MS = 1600;
    private static final long SMART_HEDGE_MS = 200;
    private static final long ENCRYPTED_HEDGE_MS = 700;
    private static final int UDP_TIMEOUT_MS = 1500;
    private static final int UDP_BUFFER = 8192;
    private static final int MAX_UDP_RACE = 3;

    private final SocketProtector protector;
    private final ExecutorService upstreamPool;
    private volatile List<InetAddress> udpServers = new ArrayList<InetAddress>();
    private volatile int mode = MODE_SMART;
    private final AtomicInteger nextId = new AtomicInteger(new Random().nextInt(65536));
    private final AtomicLong queries = new AtomicLong();
    private final AtomicLong cacheHits = new AtomicLong();
    private final AtomicLong udpWins = new AtomicLong();
    private final AtomicLong dohWins = new AtomicLong();
    private final AtomicLong failures = new AtomicLong();
    private volatile int lastLatencyMs = -1;
    private final LinkedHashMap<String, CacheEntry> cache = new LinkedHashMap<String, CacheEntry>(64, 0.75f, true);

    private static final class CacheEntry {
        byte[] raw;
        long expiresAt;
    }

    private static final class Result {
        final byte[] raw;
        final DnsWire.Response info;
        final boolean fromDoh;
        Result(byte[] raw, DnsWire.Response info, boolean fromDoh) {
            this.raw = raw;
            this.info = info;
            this.fromDoh = fromDoh;
        }
    }

    public SmartResolver(SocketProtector protector, List<String> systemDns, ExecutorService upstreamPool) {
        this.protector = protector;
        this.upstreamPool = upstreamPool;
        setSystemDns(systemDns);
    }

    public void setMode(int mode) {
        this.mode = mode == MODE_ENCRYPTED ? MODE_ENCRYPTED : MODE_SMART;
    }

    /** Builds the HTTPS connections in the background so the first real query
     *  does not have to pay the full DNS + TCP + TLS setup cost. */
    public void warmUp() {
        for (int provider = 0; provider < DohClient.PROVIDER_HOSTS.length; provider++) {
            final int index = provider;
            try {
                upstreamPool.execute(new Runnable() {
                    @Override public void run() {
                        try {
                            byte[] q = DnsWire.buildQuery("www.baidu.com", DnsWire.TYPE_A, 0, 1232, false);
                            DohClient.query(index, q, 3000, 3000);
                        } catch (Exception ignored) {}
                    }
                });
            } catch (RuntimeException ignored) {}
        }
    }

    public int getMode() {
        return mode;
    }

    public void setSystemDns(List<String> systemDns) {
        Set<InetAddress> set = new LinkedHashSet<InetAddress>();
        if (systemDns != null) {
            for (String raw : systemDns) {
                if (raw == null) continue;
                try {
                    InetAddress a = InetAddress.getByName(raw.trim());
                    if (a instanceof Inet4Address && !a.isLoopbackAddress() && !a.isAnyLocalAddress()) set.add(a);
                } catch (Exception ignored) {}
            }
        }
        try { set.add(InetAddress.getByName("223.5.5.5")); } catch (Exception ignored) {}
        try { set.add(InetAddress.getByName("119.29.29.29")); } catch (Exception ignored) {}
        udpServers = new ArrayList<InetAddress>(set);
    }

    public byte[] resolve(byte[] queryBytes) throws DnsFailure {
        DnsWire.Query query = DnsWire.parseQuery(queryBytes);
        if (query == null) throw new DnsFailure(DnsWire.RCODE_FORMERR, "bad DNS query");
        queries.incrementAndGet();
        String key = DnsWire.cacheKey(query);
        if (query.rd && !query.cd) {
            CacheEntry entry = cacheGet(key);
            if (entry != null) {
                cacheHits.incrementAndGet();
                return DnsWire.setId(entry.raw, query.id);
            }
        }

        long started = System.nanoTime();
        long hedgeAt = started + TimeUnit.MILLISECONDS.toNanos(mode == MODE_ENCRYPTED ? ENCRYPTED_HEDGE_MS : SMART_HEDGE_MS);
        long deadline = started + TimeUnit.MILLISECONDS.toNanos(OVERALL_TIMEOUT_MS);
        boolean encrypted = mode == MODE_ENCRYPTED;
        BlockingQueue<Result> results = new LinkedBlockingQueue<Result>();

        if (encrypted) startDoh(query, queryBytes, results);
        else startUdp(query, queryBytes, results);
        boolean secondaryStarted = false;

        while (true) {
            long now = System.nanoTime();
            if (!secondaryStarted && now >= hedgeAt) {
                if (encrypted) startUdp(query, queryBytes, results);
                else startDoh(query, queryBytes, results);
                secondaryStarted = true;
            }
            if (now >= deadline) break;
            long until = secondaryStarted ? deadline : Math.min(deadline, hedgeAt);
            long waitNanos = until - now;
            if (waitNanos <= 0) continue;
            Result result = null;
            try {
                result = results.poll(waitNanos, TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (result == null) continue;
            int elapsed = (int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started));
            lastLatencyMs = elapsed;
            if (result.fromDoh) dohWins.incrementAndGet(); else udpWins.incrementAndGet();
            if (query.rd && !query.cd) cachePut(key, result);
            return DnsWire.setId(result.raw, query.id);
        }
        failures.incrementAndGet();
        throw new DnsFailure(DnsWire.RCODE_SERVFAIL, "all DNS upstreams timed out");
    }

    private void startUdp(final DnsWire.Query query, final byte[] queryBytes, final BlockingQueue<Result> results) {
        List<InetAddress> snapshot = udpServers;
        if (snapshot == null || snapshot.isEmpty()) return;
        int servers = Math.min(MAX_UDP_RACE, snapshot.size());
        for (int i = 0; i < servers; i++) {
            final InetAddress server = snapshot.get(i);
            final int id = nextId.getAndIncrement() & 0xffff;
            final byte[] taskQuery = DnsWire.setId(queryBytes, id);
            try {
                upstreamPool.execute(new Runnable() {
                    @Override public void run() {
                        Result r = udpQuery(server, taskQuery, query, id);
                        if (r != null) results.offer(r);
                    }
                });
            } catch (RuntimeException ignored) {}
        }
    }

    private Result udpQuery(InetAddress server, byte[] query, DnsWire.Query parsed, int id) {
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            if (protector != null && !protector.protect(socket)) return null;
            socket.setSoTimeout(UDP_TIMEOUT_MS);
            DatagramPacket out = new DatagramPacket(query, query.length, server, 53);
            long started = System.nanoTime();
            socket.send(out);
            byte[] buf = new byte[UDP_BUFFER];
            DatagramPacket in = new DatagramPacket(buf, buf.length);
            socket.receive(in);
            if (in.getLength() < 12) return null;
            byte[] raw = new byte[in.getLength()];
            System.arraycopy(in.getData(), in.getOffset(), raw, 0, in.getLength());
            DnsWire.Response info = DnsWire.parseResponse(raw, id, parsed);
            if (info == null) return null;
            return new Result(raw, info, false);
        } catch (Exception ignored) {
            return null;
        } finally {
            if (socket != null) {
                try { socket.close(); } catch (Exception ignored) {}
            }
        }
    }

    private void startDoh(final DnsWire.Query query, final byte[] queryBytes, final BlockingQueue<Result> results) {
        final byte[] taskQuery = DnsWire.setId(queryBytes, 0);
        for (int provider = 0; provider < DohClient.PROVIDER_HOSTS.length; provider++) {
            final int index = provider;
            try {
                upstreamPool.execute(new Runnable() {
                    @Override public void run() {
                        try {
                            byte[] raw = DohClient.query(index, taskQuery, 1300, 1700);
                            DnsWire.Response info = DnsWire.parseResponse(raw, 0, query);
                            if (info != null) results.offer(new Result(raw, info, true));
                        } catch (IOException ignored) {
                        } catch (RuntimeException ignored) {}
                    }
                });
            } catch (RuntimeException ignored) {}
        }
    }

    private synchronized CacheEntry cacheGet(String key) {
        CacheEntry entry = cache.get(key);
        if (entry == null) return null;
        if (entry.expiresAt <= System.currentTimeMillis()) {
            cache.remove(key);
            return null;
        }
        return entry;
    }

    private synchronized void cachePut(String key, Result result) {
        boolean negative = result.info.answerCount == 0 || result.info.rcode == DnsWire.RCODE_NXDOMAIN;
        int ttl = result.info.minTtl;
        if (ttl < 0) ttl = negative ? 15 : 30;
        if (negative) ttl = Math.max(5, Math.min(30, ttl));
        else ttl = Math.max(5, Math.min(600, ttl));
        CacheEntry entry = new CacheEntry();
        entry.raw = result.raw;
        entry.expiresAt = System.currentTimeMillis() + ttl * 1000L;
        cache.put(key, entry);
        while (cache.size() > MAX_CACHE_ENTRIES) {
            String oldest = cache.keySet().iterator().next();
            cache.remove(oldest);
        }
    }

    public synchronized void clearCache() {
        cache.clear();
    }

    public synchronized int getCacheSize() {
        return cache.size();
    }

    public Stats snapshot() {
        Stats s = new Stats();
        s.queries = queries.get();
        s.cacheHits = cacheHits.get();
        s.udpWins = udpWins.get();
        s.dohWins = dohWins.get();
        s.failures = failures.get();
        s.cacheEntries = getCacheSize();
        s.mode = mode;
        s.lastLatencyMs = lastLatencyMs;
        return s;
    }
}
