// --- IDS MODULE FOR IK2221 ---
// Port assignment: input (sw2) = $IN, output (lb1) = $OUT, inspector = $INSP
define($IN ids-eth1, $OUT ids-eth3, $INSP ids-eth2)

Script(print "NFV IDS: input=$IN, output=$OUT, inspector=$INSP")

// Counters for flows
cnt_in, cnt_out, cnt_insp :: AverageCounter;
eth_arp_in, eth_ip_in, eth_drop_in, http_tcp_in, http_other_in :: Counter;
http_get_in, http_post_in, http_put_in, http_flagged_in, http_putflagged_in, http_putsafe_in :: Counter;
eth_arp_out, eth_ip_out, eth_drop_out :: Counter;

// Packet sources and sinks
src_in :: FromDevice($IN, SNIFFER false, METHOD LINUX, PROMISC true);
src_out :: FromDevice($OUT, SNIFFER false, METHOD LINUX, PROMISC true);
src_insp :: FromDevice($INSP, SNIFFER false, METHOD LINUX, PROMISC true);

sink_in :: Queue -> ToDevice($IN, METHOD LINUX);
sink_out :: Queue -> ToDevice($OUT, METHOD LINUX);
sink_insp :: Queue -> ToDevice($INSP, METHOD LINUX);

// Layer-2 (EtherType) demux
EthTypeIn, EthTypeOut :: Classifier(
    12/0806,  // ARP
    12/0800,  // IP
    -
);

// IP protocol (ICMP/HTTP/Other TCP/Other IP)
ProtoIn :: IPClassifier(
    psh,
    -
);

// HTTP method classifier
HttpVerb :: Classifier(
    52/47455420,        // GET
    52/504F535420,      // POST
    52/505554202F20,    // PUT
    -,                  // else
);

// PUT attack pattern classifier
PutAttack :: Classifier(
    0/636174202f6574632f706173737764, // cat /etc/passwd
    0/636174202f7661722f6c6f672f,     // cat /var/log/
    0/494e53455254,                   // INSERT
    0/555044415445,                   // UPDATE
    0/44454c455445,                   // DELETE
    -,                                // Clean PUT
);

http_search :: Search("\r\n\r\n")

// --- Main input flow from SW2 ---
src_in -> cnt_in -> EthTypeIn;

EthTypeIn[0] -> eth_arp_in -> sink_out; // ARP to LB
EthTypeIn[1] -> eth_ip_in -> Strip(14) -> CheckIPHeader -> ProtoIn;
EthTypeIn[2] -> eth_drop_in -> Discard;

// Only TCP PUSH packets are HTTP, rest bypass
ProtoIn[0] -> http_tcp_in -> HttpVerb;
ProtoIn[1] -> http_other_in -> Unstrip(14) -> sink_out;

// --- HTTP filtering pipeline ---
// GET: allowed to LB
HttpVerb[0] -> http_get_in -> Unstrip(14) -> sink_out;
// POST: flagged for inspector
HttpVerb[1] -> http_post_in -> Unstrip(14) -> sink_insp;
// PUT: check for attacks
HttpVerb[2] -> http_put_in -> http_search;

// All other HTTP: flagged for inspector
HttpVerb[3] -> http_flagged_in -> Unstrip(14) -> sink_insp;

// Search for start of HTTP body (PUT payload)
http_search[0] -> PutAttack;
http_search[1] -> Unstrip(14) -> sink_insp;

// PUT attack patterns: send to inspector, safe PUT to LB
PutAttack[0] -> UnstripAnno() -> Unstrip(14) -> http_putflagged_in -> sink_insp;
PutAttack[1] -> UnstripAnno() -> Unstrip(14) -> http_putflagged_in -> sink_insp;
PutAttack[2] -> UnstripAnno() -> Unstrip(14) -> http_putflagged_in -> sink_insp;
PutAttack[3] -> UnstripAnno() -> Unstrip(14) -> http_putflagged_in -> sink_insp;
PutAttack[4] -> UnstripAnno() -> Unstrip(14) -> http_putflagged_in -> sink_insp;
PutAttack[5] -> http_putsafe_in -> UnstripAnno() -> Unstrip(14) -> sink_out;

// --- Reverse direction (LB1 to SW2) ---
src_out -> cnt_out -> EthTypeOut;
EthTypeOut[0] -> eth_arp_out -> sink_in;
EthTypeOut[1] -> eth_ip_out -> sink_in;
EthTypeOut[2] -> eth_drop_out -> Discard;

// Inspector port (only used for incoming capture)
src_insp -> cnt_insp -> Discard;
