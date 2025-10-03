define(
  $PRIVATE_IF napt-eth1,
  $PUBLIC_IF  napt-eth2
);

// Device elements
from_private :: FromDevice($PRIVATE_IF, SNIFFER false, METHOD LINUX);
to_private   :: ToDevice($PRIVATE_IF, METHOD LINUX);
from_public  :: FromDevice($PUBLIC_IF, SNIFFER false, METHOD LINUX);
to_public    :: ToDevice($PUBLIC_IF, METHOD LINUX);

// ARPQuerier elements
arpq_priv :: ARPQuerier(10.0.0.1, $PRIVATE_IF);
arpq_pub  :: ARPQuerier(100.0.0.1, $PUBLIC_IF);

// ARPResponder elements
arp_responder_private :: ARPResponder(10.0.0.1 $PRIVATE_IF);
arp_responder_public  :: ARPResponder(100.0.0.1 $PUBLIC_IF);

// Queues
q_priv :: Queue(10000);
q_pub  :: Queue(10000);

// NAT configuration
nat_patterns :: IPRewriterPatterns(nat_pattern 100.0.0.1 1024-65535 - -);
icmp_nat     :: ICMPPingRewriter(pattern nat_pattern 0 1, pass 1);

// IPRewriter elements for outbound and inbound traffic
tcp_rw :: IPRewriter(pattern 100.0.0.1 1024-65535 - - 0 1);

// --- Private Side Processing ---
from_private
  -> c1 :: Classifier(12/0806, 12/0800, -); // ARP, IP, Others

// ARP packets
c1[0]
  -> arp_class_priv :: Classifier(20/0001, 20/0002); // ARP Request, ARP Reply


arp_class_priv[0] -> arp_responder_private -> q_priv;
arp_class_priv[1] -> [1]arpq_priv; // Connect ARP replies to ARPQuerier input 1

// IP packets
c1[1]
  -> Strip(14)
  -> CheckIPHeader
  -> ipc_priv :: IPClassifier(proto icmp, proto tcp, -);
ipc_priv[0] -> [0]icmp_nat; // ICMP packets to NAT
ipc_priv[1] -> [0]tcp_rw;
ipc_priv[2] -> Discard;     // Drop non-ICMP packetsv

// Other packets
c1[2] -> Discard;

// --- Public Side Processing ---
from_public
  -> c2 :: Classifier(12/0806, 12/0800, -); // ARP, IP, Others

// ARP packets
c2[0]
  -> arp_class_pub :: Classifier(20/0001, 20/0002); // ARP Request, ARP Reply
arp_class_pub[0] -> arp_responder_public -> q_pub;
arp_class_pub[1] -> [1]arpq_pub; // Connect ARP replies to ARPQuerier input 1

// IP packets
c2[1]
  -> Strip(14)
  -> CheckIPHeader
  -> ipc_pub :: IPClassifier(proto icmp, proto tcp, -);
ipc_pub[0] -> [1]icmp_nat; // ICMP packets to NAT
ipc_pub[1] -> [0]tcp_rw;
ipc_pub[2] -> Discard;     // Drop non-ICMP packets

// Other packets
c2[2] -> Discard;

// --- NAT Output Processing ---
icmp_nat[0]
  -> arpq_pub
  -> q_pub
  -> to_public;

icmp_nat[1]
  -> arpq_priv
  -> q_priv
  -> to_private;

tcp_rw[0] -> GetIPAddress(16) -> CheckIPHeader -> SetTCPChecksum -> arpq_pub -> q_pub -> to_public;
tcp_rw[1] -> GetIPAddress(16) -> CheckIPHeader -> SetTCPChecksum -> arpq_priv -> q_priv -> to_private;