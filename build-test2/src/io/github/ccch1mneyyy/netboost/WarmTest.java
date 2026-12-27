package io.github.ccch1mneyyy.netboost;
import java.net.DatagramSocket;
import java.util.Arrays;
import java.util.concurrent.*;
public class WarmTest {
 public static void main(String[] a) throws Exception {
  ExecutorService pool=Executors.newFixedThreadPool(12);
  SmartResolver r=new SmartResolver(new SmartResolver.SocketProtector(){public boolean protect(DatagramSocket s){return true;}}, Arrays.asList("223.5.5.5","119.29.29.29"), pool);
  r.warmUp(); Thread.sleep(3500);
  r.setMode(SmartResolver.MODE_ENCRYPTED);
  byte[] q=DnsWire.buildQuery("www.qq.com", DnsWire.TYPE_AAAA, 0x2222, 1232, false);
  DnsWire.Query pq=DnsWire.parseQuery(q);
  for (int i=0;i<3;i++) {
   r.clearCache(); long t=System.nanoTime(); byte[] resp=r.resolve(q); long ms=(System.nanoTime()-t)/1000000L;
   DnsWire.Response pr=DnsWire.parseResponse(resp,0x2222,pq);
   System.out.println("encrypted "+i+" "+ms+"ms answers="+pr.answerCount);
  }
  SmartResolver.Stats s=r.snapshot(); System.out.println("q="+s.queries+" udp="+s.udpWins+" doh="+s.dohWins+" fail="+s.failures);
  pool.shutdownNow();
 }
}
