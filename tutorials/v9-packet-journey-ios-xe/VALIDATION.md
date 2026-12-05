# IKEv2 Packet Journey on Cisco IOS XE: validation checklist

This tutorial is a **port**. The packets are the real captures of a strongSwan 6.1.0 lab
(two Linux peers and a transit router), decoded by tshark 4.2.2. They are unchanged.
Everything around them (interface names, capture tool, explanations) is written as it is
expected to look on Cisco 8000 Series routers (C8235-G2, IOS XE). Nothing here has been
checked on real routers yet. Every statement marked *Expected on IOS XE · to validate* is a
prediction.

## Renamed in this port

| In the strongSwan lab | In this port |
|---|---|
| R1 `r1-g1` | R1 `TwoGigabitEthernet0/0/0` (`Tw0/0/0`) |
| R2 `r2-g1` (toward R1, capture point) | R2 `TwoGigabitEthernet0/0/0` |
| R2 `r2-g2` (toward R3) | R2 `TwoGigabitEthernet0/0/1` |
| R3 `r3-g1` | R3 `TwoGigabitEthernet0/0/0` |
| dumpcap on `r2-g1`, `.pcapng` | Embedded Packet Capture on R2 `Tw0/0/0`, exported `.pcap` |
| Frame line "on interface r2-g1, id 0" | no interface on the Frame line, no Interface id / Section number lines (a `.pcap` export has neither) |

Not renamed, because they are inside the packets: the addresses (198.51.100.0/30,
203.0.113.0/30, 10.1.0.0/24, 10.3.0.0/24), the identities (`r1.lab.example`,
`r3.lab.example`), SPIs, sizes, ports and every payload.

## Capture on the real routers

Build R1 – R2 – R3 as in the ML-KEM lab (classical first, then hybrid ML-KEM-768). On R2:

```
monitor capture PJ interface TwoGigabitEthernet0/0/0 both
monitor capture PJ match any
monitor capture PJ start
! bring the tunnel up from R1, ping through it, trigger a CHILD SA and an IKE SA rekey
monitor capture PJ stop
monitor capture PJ export bootflash:pj-hybrid.pcap
```

Cisco documents `interface … both` and export in PCAP format, with `tftp://` in its examples. Check `match any` and
the `bootflash:` target on your release. The default packet length is not truncated, so large IKE messages are captured whole.

## Compare, frame by frame, and record

Status after a web search (December 2026): **published** = shown by Cisco's own output from real
IOS XE routers; **source** = settled by a standard or the analyzer's code; **open** = nothing
published yet, needs your capture.

| # | What to check | This journey (strongSwan capture) | Expected on IOS XE | Status |
|---|---|---|---|---|
| 1 | UDP port for IKE | 4500 after IKE_SA_INIT | 500 throughout (no NAT) | **published**: `10.0.12.1/500` ↔ `10.0.23.2/500`, READY [P9] |
| 1b | ESP encapsulation | ESP in UDP 4500, non-ESP marker | IP protocol 50 | open: follows from no NAT-T, no capture published |
| 2 | NAT detection payloads | source hash deliberately wrong | both hashes match | open (consistent with port 500 above) |
| 3 | IKE_INTERMEDIATE fragmentation | 1,249-byte message split in 2 (MTU 1,280) | not split with `mtu 1400` | **published**: "MTU in use: 1372 bytes" [P9, P10]; ML-KEM IKE_INTERMEDIATE = 2 frames, 2,548 B [P10] |
| 4 | Setup bytes and round trips | classical 1,172 B / 2; hybrid 3,809 B / 3 | 3 round trips with ML-KEM | **published** for IKE_SA_INIT (2 frames, ~1.1 KB) and IKE_INTERMEDIATE [P10]; IKE_AUTH with PSK open (P10 used certificates) |
| 5 | Notify payloads, vendor IDs | MOBIKE_SUPPORTED, REDIRECT_SUPPORTED, … | IOS XE's own set | open |
| 6 | Identities | FQDN `r1.lab.example` / `r3.lab.example` | as configured | configuration, not a protocol fact |
| 7 | Rekeys | CREATE_CHILD_SA + IKE_FOLLOWUP_KE, ML-KEM again | same, if IOS XE rekeys with ML-KEM | open: no published rekey capture |
| 8 | ML-KEM sizes | key 1,184 B, ciphertext 1,088 B | identical | **source**: FIPS 203; P10 also quotes 1,184 B |
| 9 | Exchange types in Wireshark 4.2 | Unknown (43), Unknown (44) | identical | **source**: analyzer, not router |
| 10 | Frame line of the EPC export | (now) no interface named | no interface named | **source**: Wireshark 4.2 adds the interface only for pcapng [WS] |
| 11 | Interface names | `Tw0/0/0`, `Tw0/0/1` | same | **published** as abbreviations in P9's topology; the full name `TwoGigabitEthernet` is not spelled out in any official page found |

Note: Cisco's own bench (P9) put the addresses on VLAN interfaces (`Vlan12`, `Vlan23`) behind the
`Tw` ports. This port follows the ML-KEM lab, which uses routed interfaces instead.

Sources:
- [P9] Julio Gomez, *Post-Quantum Key Exchange on Cisco Routers, IPsec Series Part 9*, Cisco Blogs, C8235-G2, IOS XE 26.2: https://blogs.cisco.com/developer/post-quantum-key-exchange-on-cisco-routers-ipsec-series-part-9
- [P10] Julio Gomez, *ML-DSA Certificates on Cisco Routers, IPsec Series Part 10*, Cisco Blogs: https://blogs.cisco.com/developer/ml-dsa-certificates-on-cisco-routers-ipsec-series-part-10
- [EPC] Cisco, Embedded Packet Capture, IOS XE 17.x: https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/ntw-servs/b-network-services/m_nm-packet-capture-xe.html and https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-embedded-packet-capture/116045-productconfig-epc-00.html
- [WS] Wireshark 4.2 source, `epan/dissectors/packet-frame.c` and `wiretap/libpcap.c`: https://gitlab.com/wireshark/wireshark/-/tree/release-4.2
- Cisco, Quantum-Ready Migration Guide (ML-KEM from IOS XE 26.1.1 on Cisco 8000 Series, `crypto ikev2 fragmentation mtu 1400`): https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/Quantum-Ready-Migration-Guide.html

When a row is confirmed or corrected, update the matching note in `js/journey-steps.js`,
`js/guide.js` or the frame notes in `js/captures.js`, or replace the captures with the real IOS XE ones.
