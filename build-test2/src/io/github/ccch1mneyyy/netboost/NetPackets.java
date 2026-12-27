package io.github.ccch1mneyyy.netboost;

import java.util.concurrent.atomic.AtomicInteger;

/** IPv4/UDP/TCP packet parsing and construction for the local DNS VPN. */
public final class NetPackets {
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;
    public static final int TCP_URG = 0x20;

    private static final AtomicInteger IP_ID = new AtomicInteger(1);

    private NetPackets() {}

    public static final class Ipv4 {
        public int srcIp;
        public int dstIp;
        public int protocol;
        public int payloadOffset;
        public int payloadLength;
        public int totalLength;
    }

    public static final class Udp {
        public int srcPort;
        public int dstPort;
        public int payloadOffset;
        public int payloadLength;
    }

    public static final class Tcp {
        public int srcPort;
        public int dstPort;
        public long seq;
        public long ack;
        public int flags;
        public int window;
        public int headerLength;
        public int payloadOffset;
        public int payloadLength;
    }

    public static int ipv4(int a, int b, int c, int d) {
        return ((a & 0xff) << 24) | ((b & 0xff) << 16) | ((c & 0xff) << 8) | (d & 0xff);
    }

    public static String ipString(int ip) {
        return ((ip >>> 24) & 0xff) + "." + ((ip >>> 16) & 0xff) + "." + ((ip >>> 8) & 0xff) + "." + (ip & 0xff);
    }

    private static int u8(byte[] b, int p) {
        return b[p] & 0xff;
    }

    private static int u16(byte[] b, int p) {
        return ((b[p] & 0xff) << 8) | (b[p + 1] & 0xff);
    }

    private static int readInt(byte[] b, int p) {
        return ((b[p] & 0xff) << 24) | ((b[p + 1] & 0xff) << 16) | ((b[p + 2] & 0xff) << 8) | (b[p + 3] & 0xff);
    }

    private static void writeInt(byte[] b, int p, int v) {
        b[p] = (byte) (v >>> 24);
        b[p + 1] = (byte) (v >>> 16);
        b[p + 2] = (byte) (v >>> 8);
        b[p + 3] = (byte) v;
    }

    public static Ipv4 parseIpv4(byte[] packet, int length) {
        if (packet == null || length < 20) return null;
        int version = (u8(packet, 0) >> 4) & 0xf;
        if (version != 4) return null;
        int ihl = (u8(packet, 0) & 0xf) * 4;
        if (ihl < 20 || ihl > length) return null;
        int total = u16(packet, 2);
        if (total < ihl || total > length) total = length;
        int frag = u16(packet, 6);
        if ((frag & 0x1fff) != 0 || (frag & 0x2000) != 0) return null; // fragments are not expected here
        Ipv4 ip = new Ipv4();
        ip.srcIp = readInt(packet, 12);
        ip.dstIp = readInt(packet, 16);
        ip.protocol = u8(packet, 9);
        ip.payloadOffset = ihl;
        ip.payloadLength = total - ihl;
        ip.totalLength = total;
        return ip;
    }

    public static Udp parseUdp(byte[] packet, Ipv4 ip) {
        if (packet == null || ip == null || ip.payloadLength < 8) return null;
        int p = ip.payloadOffset;
        int length = u16(packet, p + 4);
        if (length < 8 || length > ip.payloadLength) return null;
        Udp udp = new Udp();
        udp.srcPort = u16(packet, p);
        udp.dstPort = u16(packet, p + 2);
        udp.payloadOffset = p + 8;
        udp.payloadLength = length - 8;
        return udp;
    }

    public static Tcp parseTcp(byte[] packet, Ipv4 ip) {
        if (packet == null || ip == null || ip.payloadLength < 20) return null;
        int p = ip.payloadOffset;
        int dataOffset = ((u8(packet, p + 12) >> 4) & 0xf) * 4;
        if (dataOffset < 20 || dataOffset > ip.payloadLength) return null;
        Tcp tcp = new Tcp();
        tcp.srcPort = u16(packet, p);
        tcp.dstPort = u16(packet, p + 2);
        tcp.seq = readInt(packet, p + 4) & 0xffffffffL;
        tcp.ack = readInt(packet, p + 8) & 0xffffffffL;
        tcp.flags = u8(packet, p + 13);
        tcp.window = u16(packet, p + 14);
        tcp.headerLength = dataOffset;
        tcp.payloadOffset = p + dataOffset;
        tcp.payloadLength = ip.payloadLength - dataOffset;
        return tcp;
    }

    private static int checksumSum(byte[] data, int off, int length, int initial) {
        int sum = initial;
        int i = off;
        int end = off + length;
        while (i + 1 < end) {
            sum += ((data[i] & 0xff) << 8) | (data[i + 1] & 0xff);
            i += 2;
        }
        if (i < end) sum += (data[i] & 0xff) << 8;
        return sum;
    }

    private static int finishChecksum(int sum) {
        while ((sum >>> 16) != 0) sum = (sum & 0xffff) + (sum >>> 16);
        return (~sum) & 0xffff;
    }

    private static int pseudoHeaderSum(int srcIp, int dstIp, int protocol, int length) {
        int sum = 0;
        sum += (srcIp >>> 16) & 0xffff;
        sum += srcIp & 0xffff;
        sum += (dstIp >>> 16) & 0xffff;
        sum += dstIp & 0xffff;
        sum += protocol & 0xff;
        sum += length & 0xffff;
        return sum;
    }

    private static byte[] ipHeader(int srcIp, int dstIp, int protocol, int totalLength, int id) {
        byte[] ip = new byte[20];
        ip[0] = 0x45;
        ip[1] = 0;
        ip[2] = (byte) (totalLength >>> 8);
        ip[3] = (byte) totalLength;
        ip[4] = (byte) (id >>> 8);
        ip[5] = (byte) id;
        ip[6] = 0;
        ip[7] = 0;
        ip[8] = 64;
        ip[9] = (byte) protocol;
        writeInt(ip, 12, srcIp);
        writeInt(ip, 16, dstIp);
        int csum = finishChecksum(checksumSum(ip, 0, 20, 0));
        ip[10] = (byte) (csum >>> 8);
        ip[11] = (byte) csum;
        return ip;
    }

    public static byte[] buildUdpPacket(int srcIp, int dstIp, int srcPort, int dstPort, byte[] payload) {
        int plen = payload == null ? 0 : payload.length;
        int udpLen = 8 + plen;
        byte[] udp = new byte[udpLen];
        udp[0] = (byte) (srcPort >>> 8);
        udp[1] = (byte) srcPort;
        udp[2] = (byte) (dstPort >>> 8);
        udp[3] = (byte) dstPort;
        udp[4] = (byte) (udpLen >>> 8);
        udp[5] = (byte) udpLen;
        if (plen > 0) System.arraycopy(payload, 0, udp, 8, plen);
        int csum = finishChecksum(checksumSum(udp, 0, udpLen, pseudoHeaderSum(srcIp, dstIp, PROTO_UDP, udpLen)));
        if (csum == 0) csum = 0xffff;
        udp[6] = (byte) (csum >>> 8);
        udp[7] = (byte) csum;
        int id = IP_ID.getAndIncrement() & 0xffff;
        byte[] ip = ipHeader(srcIp, dstIp, PROTO_UDP, 20 + udpLen, id);
        byte[] out = new byte[20 + udpLen];
        System.arraycopy(ip, 0, out, 0, 20);
        System.arraycopy(udp, 0, out, 20, udpLen);
        return out;
    }

    public static byte[] buildTcpPacket(int srcIp, int dstIp, int srcPort, int dstPort,
                                        long seq, long ack, int flags, int window, byte[] payload) {
        int plen = payload == null ? 0 : payload.length;
        byte[] tcp = new byte[20 + plen];
        tcp[0] = (byte) (srcPort >>> 8);
        tcp[1] = (byte) srcPort;
        tcp[2] = (byte) (dstPort >>> 8);
        tcp[3] = (byte) dstPort;
        writeInt(tcp, 4, (int) seq);
        writeInt(tcp, 8, (int) ack);
        tcp[12] = 0x50;
        tcp[13] = (byte) (flags & 0x3f);
        tcp[14] = (byte) (window >>> 8);
        tcp[15] = (byte) window;
        if (plen > 0) System.arraycopy(payload, 0, tcp, 20, plen);
        int csum = finishChecksum(checksumSum(tcp, 0, 20 + plen, pseudoHeaderSum(srcIp, dstIp, PROTO_TCP, 20 + plen)));
        tcp[16] = (byte) (csum >>> 8);
        tcp[17] = (byte) csum;
        int id = IP_ID.getAndIncrement() & 0xffff;
        byte[] ip = ipHeader(srcIp, dstIp, PROTO_TCP, 40 + plen, id);
        byte[] out = new byte[40 + plen];
        System.arraycopy(ip, 0, out, 0, 20);
        System.arraycopy(tcp, 0, out, 20, 20 + plen);
        return out;
    }
}
