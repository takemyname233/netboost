package io.github.ccch1mneyyy.netboost;

import java.net.DatagramSocket;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;

public class ResolverTest {
    public static void main(String[] args) throws Exception {
        String[] system = args.length > 0 ? args : new String[]{"223.5.5.5", "119.29.29.29"};
        ExecutorService pool = Executors.newFixedThreadPool(12, new ThreadFactory() {
            @Override public Thread newThread(Runnable r) {
                Thread t = new Thread(r, "resolver-test");
                t.setDaemon(true);
                return t;
            }
        });
        SmartResolver.SocketProtector noVpn = new SmartResolver.SocketProtector() {
            @Override public boolean protect(DatagramSocket socket) { return true; }
        };
        SmartResolver resolver = new SmartResolver(noVpn, Arrays.asList(system), pool);

        byte[] q = DnsWire.buildQuery("www.baidu.com", DnsWire.TYPE_A, 0x4242, 1232, false);
        DnsWire.Query pq = DnsWire.parseQuery(q);
        long t = System.nanoTime();
        byte[] r1 = resolver.resolve(q);
        long ms1 = (System.nanoTime() - t) / 1000000L;
        DnsWire.Response pr1 = DnsWire.parseResponse(r1, 0x4242, pq);
        check(pr1 != null && pr1.answerCount > 0, "smart resolve");
        System.out.println("smart first " + ms1 + "ms answers=" + pr1.answerCount + " ttl=" + pr1.minTtl);

        t = System.nanoTime();
        byte[] r2 = resolver.resolve(q);
        long ms2 = (System.nanoTime() - t) / 1000000L;
        check(Arrays.equals(r1, r2), "cache same answer");
        System.out.println("smart cache " + ms2 + "ms");

        byte[] nx = DnsWire.buildQuery("no-such-name-netboost-test-987654.example", DnsWire.TYPE_A, 0x7777, 1232, false);
        DnsWire.Query pnx = DnsWire.parseQuery(nx);
        byte[] nr = resolver.resolve(nx);
        DnsWire.Response pnr = DnsWire.parseResponse(nr, 0x7777, pnx);
        check(pnr != null && pnr.rcode == DnsWire.RCODE_NXDOMAIN, "nxdomain");
        System.out.println("nxdomain answers=" + pnr.answerCount + " ttl=" + pnr.minTtl);

        resolver.setMode(SmartResolver.MODE_ENCRYPTED);
        resolver.clearCache();
        byte[] qe = DnsWire.buildQuery("www.qq.com", DnsWire.TYPE_AAAA, 0x2222, 1232, false);
        DnsWire.Query pqe = DnsWire.parseQuery(qe);
        t = System.nanoTime();
        byte[] re = resolver.resolve(qe);
        long mse = (System.nanoTime() - t) / 1000000L;
        DnsWire.Response pre = DnsWire.parseResponse(re, 0x2222, pqe);
        check(pre != null && pre.answerCount > 0, "encrypted resolve");
        System.out.println("encrypted first " + mse + "ms answers=" + pre.answerCount);

        SmartResolver.Stats s = resolver.snapshot();
        System.out.println("stats q=" + s.queries + " hits=" + s.cacheHits + " udp=" + s.udpWins + " doh=" + s.dohWins + " fail=" + s.failures + " cache=" + s.cacheEntries + " last=" + s.lastLatencyMs);
        resolver.clearCache();
        check(resolver.getCacheSize() == 0, "clear cache");
        pool.shutdownNow();
        System.out.println("RESOLVER TESTS PASSED");
    }

    private static void check(boolean c, String n) {
        if (!c) throw new AssertionError(n);
    }
}
