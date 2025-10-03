define(
  $PORT1 lb1-eth1,
  $PORT2 lb1-eth2
);

Script(print "Starting lb1 on $PORT1 and $PORT2");

// === Statistics ===
from_ids, from_sw3, to_ids, to_sw3 :: AverageCounter;

ARPreq_ids, ARPres_ids, IP_ids, ICMP_ids, TCP_ids, Drop_ids_eth, Drop_ids_ip :: Counter;
ARPreq_sw3, ARPres_sw3, IP_sw3, TCP_sw3, Drop_sw3_eth, Drop_sw3_ip :: Counter;

// === Interfaces ===
fd1 :: FromDevice($PORT1, SNIFFER false, METHOD LINUX, PROMISC true);
fd2 :: FromDevice($PORT2, SNIFFER false, METHOD LINUX, PROMISC true);

td1 :: Queue -> to_ids -> ToDevice($PORT1, METHOD LINUX);
td2 :: Queue -> to_sw3 -> ToDevice($PORT2, METHOD LINUX);

// === Packet Classifiers ===
c_ids :: Classifier(
  12/0806 20/0001, // ARP request
  12/0806 20/0002, // ARP reply
  12/0800,         // IP
  -               // Other
);

c_sw3 :: Classifier(
  12/0806 20/0001, // ARP request
  12/0806 20/0002, // ARP reply
  12/0800,         // IP
  -               // Other
);

ipclass_ids :: IPClassifier(icmp type echo, tcp, -);
ipclass_sw3 :: IPClassifier(tcp, -);

// === ARP Handling ===
arpresponder_ids :: ARPResponder(100.0.0.45 $PORT1);
arpresponder_sw3 :: ARPResponder(100.0.0.45 100.0.0.0/24 $PORT2);

arpquerier_ids :: ARPQuerier(100.0.0.45, $PORT1);
arpquerier_sw3 :: ARPQuerier(100.0.0.45, $PORT2);

// === Load Balancing ===
mapper :: RoundRobinIPMapper(
  - - 100.0.0.40 - 0 1,
  - - 100.0.0.41 - 0 1,
  - - 100.0.0.42 - 0 1
);
rewriter :: IPRewriter(mapper);

// === IDS → LLM ===
fd1 -> from_ids -> c_ids;
c_ids[0] -> ARPreq_ids -> arpresponder_ids -> td1;
c_ids[1] -> ARPres_ids -> [1]arpquerier_ids;
c_ids[2] -> IP_ids -> Strip(14) -> CheckIPHeader -> ipclass_ids;

ipclass_ids[0] -> ICMP_ids
  -> ICMPPingResponder
  -> GetIPAddress(16) -> CheckIPHeader -> SetIPChecksum
  -> [0]arpquerier_ids -> td1;

ipclass_ids[1] -> TCP_ids
  -> rewriter[0] -> GetIPAddress(16) -> CheckIPHeader -> SetIPChecksum -> SetTCPChecksum
  -> [0]arpquerier_sw3 -> td2;

ipclass_ids[2] -> Drop_ids_ip -> Discard;
c_ids[3] -> Drop_ids_eth -> Discard;

// === LLM → IDS ===
fd2 -> from_sw3 -> c_sw3;
c_sw3[0] -> ARPreq_sw3 -> arpresponder_sw3 -> td2;
c_sw3[1] -> ARPres_sw3 -> [1]arpquerier_sw3;
c_sw3[2] -> IP_sw3 -> Strip(14) -> CheckIPHeader -> ipclass_sw3;

ipclass_sw3[0] -> TCP_sw3
  -> rewriter[1] -> GetIPAddress(16) -> CheckIPHeader -> SetIPChecksum -> SetTCPChecksum
  -> [0]arpquerier_ids -> td1;

ipclass_sw3[1] -> Drop_sw3_ip -> Discard;
c_sw3[3] -> Drop_sw3_eth -> Discard;
