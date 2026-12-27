package io.github.ccch1mneyyy.netboost;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Arrays;

public class PureNetworkTest {
    public static void main(String[] args) throws Exception {
        // DNS query construction/parsing
        byte[] qBytes = DnsWire.buildQuery("www.baidu.com", DnsWire.TYPE_A, 0x1234, 1232, false);
        DnsWire.Query q = DnsWire.parseQuery(qBytes);
        check(q != null, "query parsed");
        check(q.id == 0x1234, "query id");
        check("www.baidu.com".equals(q.question.name), "qname");
        check(q.question.type == DnsWire.TYPE_A, "qtype");
        check(q.hasOpt && q.udpPayloadSize == 1232 && !q.doBit, "edns");
        check(DnsWire.parseQuery(DnsWire.setId(qBytes, 0x1234)) != null, "id copy");

        // Real UDP round trip: 223.5.5.5 A query.
        DatagramSocket socket = new DatagramSocket();
        socket.setSoTimeout(3000);
        DatagramPacket out = new DatagramPacket(qBytes, qBytes.length, InetAddress.getByName("223.5.5.5"), 53);
        socket.send(out);
        byte[] buf = new byte[4096];
        DatagramPacket in = new DatagramPacket(buf, buf.length);
        socket.receive(in);
        socket.close();
        byte[] raw = Arrays.copyOf(in.getData(), in.getLength());
        DnsWire.Response resp = DnsWire.parseResponse(raw, 0x1234, q);
        check(resp != null, "real response validated");
        check(resp.rcode == 0, "rcode noerror");
        check(resp.answerCount > 0, "has answers");
        check(resp.minTtl >= 0, "ttl parsed");

        // Truncation is not accepted
        byte[] tc = raw.clone();
        tc[2] = (byte) (tc[2] | 0x02);
        check(DnsWire.parseResponse(tc, 0x1234, q) == null, "tc rejected");
        // Wrong id is rejected
        check(DnsWire.parseResponse(raw, 0x9999, q) == null, "wrong id rejected");
        // Error response echoes the question and is valid as a query failure fallback
        byte[] err = DnsWire.makeErrorResponse(qBytes, q, DnsWire.RCODE_SERVFAIL);
        check(((err[2] & 0xff) & 0x80) != 0, "error QR set");
        check((err[3] & 0xf) == DnsWire.RCODE_SERVFAIL, "error rcode");
        check((err[5] & 0xff) == 1, "error qdcount");
        DnsWire.Query errQuery = new DnsWire.Query();
        errQuery.question = q.question; errQuery.questionEnd = q.questionEnd;

        // UDP packet build/parse
        int src = NetPackets.ipv4(10, 111, 222, 2);
        int dst = NetPackets.ipv4(10, 111, 222, 1);
        byte[] udpPacket = NetPackets.buildUdpPacket(src, dst, 53, 40000, qBytes);
        NetPackets.Ipv4 ip = NetPackets.parseIpv4(udpPacket, udpPacket.length);
        check(ip != null && ip.protocol == NetPackets.PROTO_UDP, "udp ip parsed");
        check(ip.srcIp == src && ip.dstIp == dst, "udp ips");
        NetPackets.Udp udp = NetPackets.parseUdp(udpPacket, ip);
        check(udp != null && udp.srcPort == 53 && udp.dstPort == 40000, "udp ports");
        check(udp.payloadLength == qBytes.length, "udp payload len");
        check(Arrays.equals(Arrays.copyOfRange(udpPacket, udp.payloadOffset, udp.payloadOffset + udp.payloadLength), qBytes), "udp payload");
        check(verifyIpChecksum(udpPacket), "udp ip checksum");
        check(verifyTransportChecksum(udpPacket, ip, NetPackets.PROTO_UDP, udp.payloadOffset - 8, udp.payloadLength + 8), "udp checksum");

        // TCP packet build/parse
        byte[] payload = "hello".getBytes("US-ASCII");
        byte[] syn = NetPackets.buildTcpPacket(src, dst, 53, 40000, 123456789L, 42L, NetPackets.TCP_SYN | NetPackets.TCP_ACK, 65535, new byte[0]);
        NetPackets.Ipv4 synIp = NetPackets.parseIpv4(syn, syn.length);
        NetPackets.Tcp synTcp = NetPackets.parseTcp(syn, synIp);
        check(synTcp.flags == (NetPackets.TCP_SYN | NetPackets.TCP_ACK), "tcp flags");
        check(synTcp.seq == 123456789L && synTcp.ack == 42L, "tcp seqack");
        check(verifyIpChecksum(syn), "tcp ip checksum");
        check(verifyTransportChecksum(syn, synIp, NetPackets.PROTO_TCP, synIp.payloadOffset, synIp.payloadLength), "tcp syn checksum");
        byte[] data = NetPackets.buildTcpPacket(NetPackets.ipv4(10,111,222,1), NetPackets.ipv4(10,111,222,2), 40000, 53, 7L, 8L, NetPackets.TCP_PSH | NetPackets.TCP_ACK, 65535, payload);
        NetPackets.Ipv4 dataIp = NetPackets.parseIpv4(data, data.length);
        NetPackets.Tcp dataTcp = NetPackets.parseTcp(data, dataIp);
        check(dataTcp.payloadLength == payload.length, "tcp payload len");
        check(Arrays.equals(Arrays.copyOfRange(data, dataTcp.payloadOffset, dataTcp.payloadOffset + dataTcp.payloadLength), payload), "tcp payload");
        check(verifyTransportChecksum(data, dataIp, NetPackets.PROTO_TCP, dataIp.payloadOffset, dataIp.payloadLength), "tcp data checksum");
        check(dataTcp.srcPort == 40000 && dataTcp.dstPort == 53, "tcp ports");

        System.out.println("PURE NETWORK TESTS PASSED");
    }

    private static void check(boolean cond, String name) {
        if (!cond) throw new AssertionError(name);
    }

    private static boolean verifyIpChecksum(byte[] packet) {
        int sum = 0;
        for (int i = 0; i < 20; i += 2) sum += ((packet[i] & 0xff) << 8) | (packet[i + 1] & 0xff);
        while ((sum >>> 16) != 0) sum = (sum & 0xffff) + (sum >>> 16);
        return (sum & 0xffff) == 0xffff;
    }

    private static boolean verifyTransportChecksum(byte[] packet, NetPackets.Ipv4 ip, int proto, int off, int len) {
        int sum = 0;
        for (int i = 12; i < 20; i += 2) sum += ((packet[i] & 0xff) << 8) | (packet[i + 1] & 0xff);
        sum += proto & 0xff;
        sum += len & 0xffff;
        int i = ip.payloadOffset;
        int end = ip.payloadOffset + ip.payloadLength;
        while (i + 1 < end) { sum += ((packet[i] & 0xff) << 8) | (packet[i + 1] & 0xff); i += 2; }
        if (i < end) sum += (packet[i] & 0xff) << 8;
        while ((sum >>> 16) != 0) sum = (sum & 0xffff) + (sum >>> 16);
        return (sum & 0xffff) == 0xffff;
    }
}
