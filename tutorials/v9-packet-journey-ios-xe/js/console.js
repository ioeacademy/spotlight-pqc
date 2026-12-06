/* console.js — Console tab: the consoles of R1 and R3, driven by the captured packets.
   Read-only. The routers have no model of their own: every show command is computed from the frames the
   replay has reached, debug lines are printed as each frame crosses a router, and ping / clear move the replay
   (window.JOURNEY_REPLAY, js/journey.js). The consoles, the topology and the capture always show the same events.
   The text is formatted as IOS XE prints it; the values (addresses, SPIs, ports, sizes, times) are the capture's. */
(function () {
  'use strict';
  const R = window.JOURNEY_REPLAY;
  if (!R) return;
  const $ = (s) => document.querySelector(s);
  const DEVS = ['R1', 'R3'];
  const WAN = 'TwoGigabitEthernet0/0/0';
  const QUICK_LAB = { classic: 'Quick lab · Classic IKEv2 VPN', hybrid: 'Quick lab · Post-Quantum VPN (ML-KEM)' };
  const QUICK_URL = { classic: '../v5-quickstart/?track=classic', hybrid: '../v5-quickstart/?track=pqc' };
  const SC_NAME = { classic: 'Classical', hybrid: 'Hybrid PQC' };
  const DEV = {
    R1: { role: 'Initiator', ip: '198.51.100.1', gw: '198.51.100.2', peer: '203.0.113.2', lo: '10.1.0.1', lan: '10.1.0.0', peerLan: '10.3.0.0', peerWan: '203.0.113.0', wanNet: '198.51.100.0', id: 'r1.lab.example', peerId: 'r3.lab.example', peerName: 'R3' },
    R3: { role: 'Responder', ip: '203.0.113.2', gw: '203.0.113.1', peer: '198.51.100.1', lo: '10.3.0.1', lan: '10.3.0.0', peerLan: '10.1.0.0', peerWan: '198.51.100.0', wanNet: '203.0.113.0', id: 'r3.lab.example', peerId: 'r1.lab.example', peerName: 'R1' },
  };
  const PING = 'ping 10.3.0.1 source Loopback1';
  const hyb = () => R.sc() === 'hybrid';
  const NAMES = () => (hyb() ? 'PQC' : 'CLASSIC');
  const pad = (s, n) => String(s).padEnd(n);

  /* ═══════════════ The capture, read frame by frame ═══════════════ */
  const EXCH = { 34: 'IKE_SA_INIT', 35: 'IKE_AUTH', 36: 'CREATE_CHILD_SA', 37: 'INFORMATIONAL', 43: 'IKE_INTERMEDIATE', 44: 'IKE_FOLLOWUP_KE' };
  const NOTIFY = { 16438: 'INTERMEDIATE_EXCHANGE_SUPPORTED', 16441: 'ADDITIONAL_KEY_EXCHANGE' };   // newer than Wireshark 4.2's table
  const PAY = { 'Security Association': 'SA', 'Key Exchange': 'KE', 'Nonce': 'N', 'Identification - Initiator': 'IDi', 'Identification - Responder': 'IDr',
    'Authentication': 'AUTH', 'Traffic Selector - Initiator': 'TSi', 'Traffic Selector - Responder': 'TSr', 'Delete': 'DELETE', 'Vendor ID': 'VID',
    'Certificate': 'CERT', 'Certificate Request': 'CERTREQ', 'Configuration': 'CFG' };
  function walk(ns, fn) { for (const n of ns || []) { fn(n); walk(n[5], fn); } }
  function field(ns, key) { let v = null; walk(ns, (n) => { if (v === null && n[4] === key) v = n[0]; }); return v; }
  const val = (s) => (s == null ? null : s.slice(s.indexOf(':') + 1).trim());
  // the payloads of an IKE message, in order, as IOS names them in its debug ("SA KE N NOTIFY(...)")
  function payloads(ns, out = []) {
    for (const n of ns || []) {
      if (n[4] === 'isakmp.typepayload') {
        const t = n[0].replace(/^Payload: /, '');
        if (/\(53\)/.test(t)) { out.push('SKF'); payloads(n[5], out); continue; }
        if (/\(46\)/.test(t)) { payloads(n[5], out); continue; }
        if (/^(Proposal|Transform)/.test(t)) continue;
        if (/^Notify/.test(t)) {
          const num = (/\((\d+)\)\s*$/.exec(field(n[5], 'isakmp.notify.msgtype') || '') || [])[1];
          let name = t.split(' - ').slice(1).join(' - ');
          if (/RESERVED/.test(name)) name = NOTIFY[num] || num;
          out.push(`NOTIFY(${name})`);
          continue;
        }
        const base = t.replace(/\s*\(\d+\).*$/, '');
        out.push(PAY[base] || base);
      } else if (n[5]) payloads(n[5], out);
    }
    return out;
  }
  const factOf = (m, label) => ((m.facts || []).find((f) => f[0] === label) || [])[1];
  const mac = (s) => { const h = String(s).replace(/[^0-9a-f]/gi, ''); return `${h.slice(0, 4)}.${h.slice(4, 8)}.${h.slice(8, 12)}`; };
  const CACHE = {};
  function infos() {
    const sc = R.sc();
    if (CACHE[sc]) return CACHE[sc];
    const out = [];
    let ctx = null, spi0 = null;
    R.frames().forEach((m, i) => {
      const d = R.data(i, false), k = R.data(i, true), tree = d.tree;
      const f = { i, n: m.n, kind: m.kind, dir: m.dir, len: m.len, t: +d.row[1], m, fx: m.fx || {} };
      const utc = /(\w{3}) (\d+), (\d{4}) (\d\d:\d\d:\d\d\.\d{3})/.exec(val(field(tree, 'frame.time_utc')) || '');
      f.stamp = utc ? `*${utc[1]} ${utc[2].padStart(2)} ${utc[4]}` : '*';
      f.epoch = Number(val(field(tree, 'frame.time_epoch')) || 0);
      if (m.kind === 'ARP') {
        f.arp = { op: /request/.test(field(tree, 'arp.opcode') || '') ? 'req' : 'rep',
          sha: mac(val(field(tree, 'arp.src.hw_mac'))), spa: val(field(tree, 'arp.src.proto_ipv4')), tpa: val(field(tree, 'arp.dst.proto_ipv4')), tha: mac(val(field(tree, 'arp.dst.hw_mac'))) };
      } else {
        f.src = val(field(tree, 'ip.src')); f.dst = val(field(tree, 'ip.dst'));
        f.ipLen = parseInt(val(field(tree, 'ip.len')), 10);
        f.sport = parseInt(val(field(tree, 'udp.srcport')), 10); f.dport = parseInt(val(field(tree, 'udp.dstport')), 10);
      }
      if (m.kind === 'ESP') {
        f.spi = (val(field(tree, 'esp.spi')) || '').split(' ')[0];
        f.seq = parseInt(val(field(tree, 'esp.sequence')), 10);
        f.req = m.dir === 'R1>R3';
        f.innerLen = parseInt((/\((\d+) bytes\)/.exec(field(k.tree, 'esp.contained_data') || '') || [])[1], 10) || 84;
      } else if (m.kind !== 'ARP') {
        f.ispi = val(field(tree, 'isakmp.ispi')); f.rspi = val(field(tree, 'isakmp.rspi'));
        f.exch = EXCH[(/\((\d+)\)/.exec(field(tree, 'isakmp.exchangetype') || '') || [])[1]] || m.kind;
        f.resp = /Response: Response/.test(field(tree, 'isakmp.flag_r') || '');
        f.mid = parseInt(val(field(tree, 'isakmp.messageid')), 16);
        const fn = val(field(tree, 'isakmp.frag.number')), ft = val(field(tree, 'isakmp.frag.total'));
        f.frag = fn ? [+fn, +ft] : null;
        f.pay = payloads(k.tree);
        if (!spi0) spi0 = f.ispi;
        f.saId = f.ispi === spi0 ? 1 : 2;
        // which SA a CREATE_CHILD_SA (and what follows it) is about: only a CHILD SA rekey carries TSi
        if (f.exch === 'CREATE_CHILD_SA' && !f.resp) ctx = f.pay.includes('TSi') ? 'child' : 'ike';
        if (f.exch === 'IKE_SA_INIT') ctx = null;
        f.ctx = ctx;
      }
      out.push(f);
    });
    CACHE[sc] = out;
    return out;
  }
  const findFact = (label) => { for (const f of infos()) { const v = factOf(f.m, label); if (v) return v; } return null; };
  const hex8 = (s) => String(s || '').replace(/^0x/i, '').toUpperCase().padStart(8, '0');
  const spiLong = (s) => (s ? `0x${hex8(s)}(${parseInt(s, 16)})` : '0x0(0)');

  /* the event at which a router handles frame i: it sends it at the first hop and receives it at the last */
  function handledAt(dev, i) {
    const [a, b] = R.frames()[i].dir.split('>');
    if (a === dev) return R.first(i);
    if (b === dev) return R.last(i);
    return -1;
  }

  /* ═══════════════ A router's state at replay event e, rebuilt from the frames it has handled ═══════════════ */
  function stateAt(dev, e) {
    const F = infos(), st = { arp: {}, ike: null, child: null, enc: 0, dec: 0, x: {} };
    for (const f of F) {
      const h = handledAt(dev, f.i);
      if (h < 0 || h > e) continue;
      const sent = f.dir.startsWith(dev + '>');
      if (f.arp) { st.arp[f.arp.spa] = f.arp.sha; continue; }
      if (f.kind === 'ESP') { if (sent) st.enc++; else st.dec++; continue; }
      // exchange statistics: one per message (a fragmented message counts once, at its last fragment)
      if (!f.frag || f.frag[0] === f.frag[1]) {
        const c = st.x[f.exch] || (st.x[f.exch] = [0, 0, 0, 0]);
        c[(sent ? 0 : 2) + (f.resp ? 1 : 0)]++;
      }
      if (f.exch === 'IKE_SA_INIT' && !f.resp) st.ike = { id: 1, state: 'neg', ispi: f.ispi, rspi: '0000000000000000', mid: 0, algs: false, mlkem: false, port: f.sport };
      if (!st.ike) continue;
      if (f.ispi === st.ike.ispi) { st.ike.port = sent ? f.sport : f.dport; if (!f.resp) st.ike.mid = Math.max(st.ike.mid, f.mid); }
      if (f.exch === 'IKE_SA_INIT' && f.resp) { st.ike.rspi = f.rspi; st.ike.algs = true; }
      if (f.exch === 'IKE_INTERMEDIATE' && f.resp) st.ike.mlkem = true;
      if (f.exch === 'IKE_AUTH' && f.resp) {
        st.ike.state = 'ready'; st.ike.tUp = f.t;
        st.child = { inn: findFact(`${dev}'s inbound ESP SPI`), out: findFact(`${DEV[dev].peerName}'s inbound ESP SPI`), t: f.t, n: 1 };
      }
      if (f.fx.child === 'rekeyed') st.child = { inn: findFact(`New SPI from ${dev}`), out: findFact(`New SPI from ${DEV[dev].peerName}`), t: f.t, n: st.child.n + 1 };
      if (f.fx.ike === 'rekeyed') st.ike = { id: 2, state: 'ready', ispi: findFact('New IKE SPI from R1'), rspi: findFact('New IKE SPI from R3'), tUp: f.t, mid: -1, algs: true, mlkem: hyb(), port: st.ike.port };
    }
    if (st.ike) st.ike.next = st.ike.mid + 1;
    return st;
  }
  const now = () => { const e = R.e(); return e >= 0 ? infos()[R.events()[e].fi].t : 0; };
  const age = (t) => Math.max(0, Math.floor(now() - t));

  /* ═══════════════ show commands ═══════════════ */
  function showIkeSa(dev, detailed) {
    const s = stateAt(dev, R.e()).ike, D = DEV[dev];
    if (!s) return [];
    const init = dev === 'R1', ready = s.state === 'ready';
    const out = [' IPv4 Crypto IKEv2  SA ', '', 'Tunnel-id Local                 Remote                fvrf/ivrf            Status ',
      `${pad(s.id, 10)}${pad(D.ip + '/' + s.port, 22)}${pad(D.peer + '/' + s.port, 22)}${pad('none/none', 21)}${ready ? 'READY' : 'IN-NEG'}  `,
      s.algs ? '      Encr: AES-GCM, keysize: 256, PRF: SHA384, Hash: None, DH Grp:31, Auth sign: PSK, Auth verify: PSK'
        : '      Encr: Unknown - 0, PRF: Unknown - 0, Hash: None, DH Grp:0, Auth sign: Unknown - 0, Auth verify: Unknown - 0'];
    if (s.mlkem) out.push('      PQC Key Exchange: ML-KEM-768');
    out.push(`      Life/Active Time: 86400/${ready ? age(s.tUp) : 0} sec`, '      CE id: 0, Session-id: 1');
    const loc = init ? s.ispi : s.rspi, rem = init ? s.rspi : s.ispi;
    out.push(`      Local spi: ${String(loc).toUpperCase()}       Remote spi: ${String(rem).toUpperCase()}`);
    if (!detailed) return [...out, '', ' IPv6 Crypto IKEv2  SA ', ''];
    const n = s.next, req = Math.max(0, n - 1);
    out.push(`      Status Description: ${ready ? 'Negotiation done' : 'Negotiation in progress'}`,
      `      Local id: ${D.id}`, `      Remote id: ${D.peerId}`,
      `      Local req msg id:  ${pad(init ? req : 0, 15)}Remote req msg id:  ${init ? 0 : req}`,
      `      Local next msg id: ${pad(init ? n : 0, 15)}Remote next msg id: ${init ? 0 : n}`,
      `      Local req queued:  ${pad(init ? req : 0, 15)}Remote req queued:  ${init ? 0 : req}`,
      '      Local window:      1              Remote window:      1',
      '      DPD configured for 0 seconds, retry 0',
      '      IETF Std Fragmentation  enabled.',
      '      Dynamic Route Update: disabled');
    if (s.mlkem) out.push('      Quantum-safe Encryption using PQC: ML-KEM-768');
    out.push('      IETF Std Fragmentation MTU in use: 1248 bytes.',
      '      Extended Authentication not configured.',
      s.port === 4500 ? `      NAT-T is detected ${init ? 'inside' : 'outside'}` : '      NAT-T is not detected',
      '      Cisco Trust Security SGT is disabled',
      `      Initiator of SA : ${init ? 'Yes' : 'No'}`, '', ' IPv6 Crypto IKEv2  SA ', '');
    return out;
  }
  function showIpsecSa(dev) {
    const st = stateAt(dev, R.e()), D = DEV[dev], c = st.child, port = st.ike ? st.ike.port : 500, init = dev === 'R1';
    const left = c ? Math.max(0, 3600 - age(c.t)) : 0;
    const out = [`interface: ${WAN}`, `    Crypto map tag: ${NAMES()}-MAP, local addr ${D.ip}`, '', '   protected vrf: (none)',
      `   local  ident (addr/mask/prot/port): (${D.lan}/255.255.255.0/0/0)`, `   remote ident (addr/mask/prot/port): (${D.peerLan}/255.255.255.0/0/0)`,
      `   current_peer ${D.peer} port ${port}`, '     PERMIT, flags={origin_is_acl,}',
      `    #pkts encaps: ${st.enc}, #pkts encrypt: ${st.enc}, #pkts digest: ${st.enc}`,
      `    #pkts decaps: ${st.dec}, #pkts decrypt: ${st.dec}, #pkts verify: ${st.dec}`,
      '    #pkts compressed: 0, #pkts decompressed: 0', '    #pkts not compressed: 0, #pkts compr. failed: 0', '    #pkts not decompressed: 0, #pkts decompress failed: 0',
      '    #send errors 0, #recv errors 0', '',
      `     local crypto endpt.: ${D.ip}, remote crypto endpt.: ${D.peer}`,
      `     plaintext mtu 1438, path mtu 1500, ip mtu 1500, ip mtu idb ${WAN}`,
      `     current outbound spi: ${c ? spiLong(c.out) : '0x0(0)'}`,
      `     PFS (Y/N): Y, DH group: group31${hyb() ? ', PQC Key Exchange: ML-KEM-768' : ''}`, ''];
    const conn = c ? 2000 + 2 * c.n : 0;
    const block = (spi, id) => [`      spi: ${spiLong(spi)}`, '        transform: esp-gcm 256 ,', `        in use settings ={Tunnel${port === 4500 ? ' UDP-Encaps' : ''}, }`,
      `        conn id: ${id}, flow_id: CSR:${id - 2000}, sibling_flags FFFFFFFF8000${init ? '4' : '0'}048, crypto map: ${NAMES()}-MAP, initiator : ${init ? 'True' : 'False'}`,
      `        sa timing: remaining key lifetime (k/sec): (4607999/${left})`, '        IV size: 8 bytes', '        replay detection support: Y', '        Status: ACTIVE(ACTIVE)', ''];
    out.push('     inbound esp sas:', ...(c ? block(c.inn, conn) : ['']), '     inbound ah sas:', '', '     inbound pcp sas:', '',
      '     outbound esp sas:', ...(c ? block(c.out, conn - 1) : ['']), '     outbound ah sas:', '', '     outbound pcp sas:');
    return out;
  }
  function showSession(dev, detail) {
    const st = stateAt(dev, R.e()), D = DEV[dev], s = st.ike, up = s && s.state === 'ready';
    const flow = `  IPSEC FLOW: permit ip ${D.lan}/255.255.255.0 ${D.peerLan}/255.255.255.0 `;
    const out = ['Crypto session current status', ''];
    if (detail) out.push('Code: C - IKE Configuration mode, D - Dead Peer Detection', 'K - Keepalives, N - NAT-traversal, T - cTCP encapsulation',
      'X - IKE Extended Authentication, F - IKE Fragmentation', 'R - IKE Auto Reconnect, U - IKE Dynamic Route Update',
      'S - SIP VPN, E - Stronger IKE Encryption Enforced', 'Q - Quantum-safe Encryption', '');
    out.push(`Interface: ${WAN}`);
    if (!up) {
      return [...out, `Session status: ${s ? 'DOWN-NEGOTIATING' : 'DOWN'}`, `Peer: ${D.peer} port ${s ? s.port : 500}${detail ? ' fvrf: (none) ivrf: (none)' : ''}`,
        flow, '        Active SAs: 0, origin: crypto map', ''];
    }
    const a = age(s.tUp);
    out.push(`Profile: ${NAMES()}-PROFILE`);
    if (detail) out.push(`Uptime: 00:00:${String(a).padStart(2, '0')}`);
    out.push('Session status: UP-ACTIVE', `Peer: ${D.peer} port ${s.port}${detail ? ' fvrf: (none) ivrf: (none)' : ''}`);
    if (detail) out.push(`      Phase1_id: ${D.peerId}`, '      Desc: (none)');
    out.push('  Session ID: 1', `  IKEv2 SA: local ${D.ip}/${s.port} remote ${D.peer}/${s.port} Active `);
    if (detail) out.push(`          Capabilities:F${s.port === 4500 ? 'N' : ''}${s.mlkem ? 'Q' : ''} connid:${s.id} lifetime:23:59:${String(60 - Math.min(60, a + 1)).padStart(2, '0')}`);
    out.push(flow, `        Active SAs: ${st.child ? 2 : 0}, origin: crypto map`);
    if (detail && st.child) {
      const left = Math.max(0, 3600 - age(st.child.t));
      out.push(`        Inbound:  #pkts dec'ed ${st.dec} drop 0 life (KB/Sec) 4607999/${left}`, `        Outbound: #pkts enc'ed ${st.enc} drop 0 life (KB/Sec) 4607999/${left}`);
    }
    return [...out, ''];
  }
  function showStatsExchange(dev) {
    const x = stateAt(dev, R.e()).x, dash = '-'.repeat(74);
    const rows = ['IKE_SA_INIT', 'IKE_INTERMEDIATE', 'IKE_AUTH', 'CREATE_CHILD_SA', 'IKE_FOLLOWUP_KE', 'INFORMATIONAL'].filter((n) => x[n]);
    return [dash, 'EXCHANGE/NOTIFY                 TX(REQ)    TX(RES)    RX(REQ)    RX(RES)', '', 'EXCHANGES', '',
      ...rows.map((n) => n.padEnd(30) + x[n].map((v) => String(v).padStart(11)).join('').slice(2)), dash];
  }
  function showProposal() {
    return [` IKEv2 proposal: ${NAMES()}-PROPOSAL `, '     Encryption : AES-GCM-256', '     Integrity  : none', '     PRF        : SHA384',
      '     DH Group   : CURVE_25519', ...(hyb() ? ['     PQC Key Exchange: ML-KEM-768'] : [])];
  }
  function runningConfig(dev) {
    const D = DEV[dev], N = NAMES();
    const cfg = ['Building configuration...', '', '', '!',
      '! Rebuilt from the captured packets: algorithms, identities, traffic selectors and addresses',
      '! are the ones negotiated in the capture. The pre-shared key is not in the capture.', '!',
      'version 26.2', `hostname ${dev}`, '!',
      `crypto ikev2 proposal ${N}-PROPOSAL `, ' encryption aes-gcm-256', ' prf sha384', ' group 31', ...(hyb() ? [' pqc mlkem768'] : []), '!',
      `crypto ikev2 policy ${N}-POLICY `, ` proposal ${N}-PROPOSAL`, '!',
      `crypto ikev2 keyring ${N}-KEYRING`, ` peer ${D.peerName}`, `  address ${D.peer}`, '  pre-shared-key <not in the capture>', ' !', '!',
      `crypto ikev2 profile ${N}-PROFILE`, ` match identity remote fqdn ${D.peerId}`, ` identity local fqdn ${D.id}`,
      ' authentication remote pre-share', ' authentication local pre-share', ` keyring local ${N}-KEYRING`, '!',
      'crypto ikev2 fragmentation mtu 1280', '!',
      `crypto ipsec transform-set ${N}-TS esp-gcm 256 `, ' mode tunnel', '!',
      `crypto map ${N}-MAP 10 ipsec-isakmp `, ` set peer ${D.peer}`, ` set transform-set ${N}-TS `, ` set pfs group31${hyb() ? ' pqc mlkem768' : ''}`,
      ` set ikev2-profile ${N}-PROFILE`, ` match address ${N}-TRAFFIC`, '!',
      'interface Loopback1', ` description Inside network ${D.lan}/24`, ` ip address ${D.lo} 255.255.255.0`, '!',
      `interface ${WAN}`, ' description WAN to R2', ` ip address ${D.ip} 255.255.255.252`, ` crypto map ${N}-MAP`, '!',
      'interface TwoGigabitEthernet0/0/1', ' no ip address', ' shutdown', '!',
      `ip route ${D.peerLan} 255.255.255.0 ${D.gw}`, `ip route ${D.peerWan} 255.255.255.252 ${D.gw}`, '!',
      `ip access-list extended ${N}-TRAFFIC`, ` 10 permit ip ${D.lan} 0.0.0.255 ${D.peerLan} 0.0.0.255`, '!', 'end'];
    cfg[2] = `Current configuration : ${cfg.slice(3).join('\n').length + 1} bytes`;
    return cfg;
  }
  function showIpIntBrief(dev) {
    const D = DEV[dev], r = (a, b, s, p) => `${pad(a, 24)}${pad(b, 16)}YES NVRAM  ${pad(s, 22)}${p}`;
    return [`${pad('Interface', 24)}${pad('IP-Address', 16)}OK? Method Status                Protocol`,
      r(WAN, D.ip, 'up', 'up'), r('TwoGigabitEthernet0/0/1', 'unassigned', 'administratively down', 'down'), r('Loopback1', D.lo, 'up', 'up')];
  }
  function showIpRoute(dev) {
    const D = DEV[dev], r1 = dev === 'R1';
    const ten = [`C        ${D.lan}/24 is directly connected, Loopback1`, `L        ${D.lo}/32 is directly connected, Loopback1`, `S        ${D.peerLan}/24 [1/0] via ${D.gw}`];
    if (!r1) ten.unshift(ten.pop());
    const wan = [`      ${D.wanNet.replace(/\.0$/, '.0')}/24 is variably subnetted, 2 subnets, 2 masks`, `C        ${D.wanNet}/30 is directly connected, ${WAN}`, `L        ${D.ip}/32 is directly connected, ${WAN}`];
    const other = [`      ${D.peerWan}/30 is subnetted, 1 subnets`, `S        ${D.peerWan} [1/0] via ${D.gw}`];
    return ['Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP', '       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area',
      '       * - candidate default, U - per-user static route, o - ODR', '', 'Gateway of last resort is not set', '',
      '      10.0.0.0/8 is variably subnetted, 3 subnets, 2 masks', ...ten, ...(r1 ? [...wan, ...other] : [...other, ...wan])];
  }
  function showArp(dev) {
    const hdr = 'Protocol  Address          Age (min)  Hardware Addr   Type   Interface';
    if (dev === 'R3') return [hdr, '% R3\'s ARP exchanges are on link R2–R3, which this capture (EPC on R2 Tw0/0/0) does not include.'];
    const D = DEV[dev], self = (infos().find((f) => f.arp && f.arp.spa === D.ip) || {}).arp;
    const row = (ip, a, m) => `Internet  ${pad(ip, 17)}${pad(a, 11)}${pad(m, 16)}ARPA   ${WAN}`;
    const out = [hdr];
    if (self) out.push(row(D.ip, '-', self.sha));
    for (const [ip, m] of Object.entries(stateAt(dev, R.e()).arp)) if (ip !== D.ip) out.push(row(ip, '0', m));
    return out;
  }
  function showClock() {
    const F = infos(), e = R.e(), f = e >= 0 ? F[R.events()[e].fi] : F[0];
    const d = new Date(f.epoch * 1000);
    const day = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][d.getUTCDay()];
    return [`*${f.stamp.slice(f.stamp.lastIndexOf(' ') + 1)} UTC ${day} ${f.stamp.slice(1, 4)} ${d.getUTCDate()} ${d.getUTCFullYear()}`];
  }
  function showDebugging(dev) {
    const d = T[dev].dbg, out = [];
    if (d.ikev2) out.push('IKEv2:', `  IKEv2 ${d.ikev2} debugging is on`);
    if (d.ipsec) out.push('Cryptographic Subsystem:', '  Crypto IPSEC debugging is on');
    if (d.ipPacket || d.icmp) out.push('Generic IP:', ...(d.icmp ? ['  ICMP packet debugging is on'] : []), ...(d.ipPacket ? ['  IP packet debugging is on'] : []));
    if (d.arp) out.push('ARP:', '  ARP packet debugging is on');
    return out;
  }

  /* ═══════════════ debug output, printed as the replay crosses each router ═══════════════ */
  // returns blocks of lines; the first line of each block gets the frame's timestamp
  function dbgLines(dev, f, send) {
    const d = T[dev].dbg, D = DEV[dev], out = [];
    if (f.arp) {
      if (!d.arp) return out;
      const a = f.arp;
      if (send && a.op === 'req') out.push([`IP ARP: creating incomplete entry for IP address: ${a.tpa} interface ${WAN}`], [`IP ARP: sent req src ${a.spa} ${a.sha},`, `                 dst ${a.tpa} 0000.0000.0000 ${WAN}`]);
      else if (send) out.push([`IP ARP: sent rep src ${a.spa} ${a.sha},`, `                 dst ${a.tpa} ${a.tha} ${WAN}`]);
      else out.push([`IP ARP: rcvd ${a.op} src ${a.spa} ${a.sha}, dst ${a.tpa} ${WAN}`]);
      return out;
    }
    if (f.kind === 'ESP') {
      const [s, t] = f.req ? [DEV.R1.lo, DEV.R3.lo] : [DEV.R3.lo, DEV.R1.lo];
      if (d.ipPacket) out.push([send ? `IP: s=${s} (local), d=${t} (${WAN}), len ${f.innerLen}, sending` : `IP: s=${s} (${WAN}), d=${t}, len ${f.innerLen}, rcvd 3`]);
      if (d.icmp && !f.req) out.push([`ICMP: echo reply ${send ? 'sent' : 'rcvd'}, src ${s}, dst ${t}, topology BASE, dscp 0 topoid 0`]);
      return out;
    }
    if (d.ipPacket) out.push([send ? `IP: s=${f.src} (local), d=${f.dst} (${WAN}), len ${f.ipLen}, sending` : `IP: s=${f.src} (${WAN}), d=${f.dst}, len ${f.ipLen}, rcvd 3`]);
    if (d.ikev2) {
      const P = `IKEv2:(SESSION ID = 1,SA ID = ${f.saId}):`;
      const say = (...msgs) => msgs.forEach((x) => out.push([P + x]));
      const pkt = () => out.push([
        send ? `${P}Sending Packet [To ${f.dst}:${f.dport}/From ${f.src}:${f.sport}/VRF i0:f0] ` : `${P}Received Packet [From ${f.src}:${f.sport}/To ${f.dst}:${f.dport}/VRF i0:f0] `,
        `Initiator SPI : ${f.ispi.toUpperCase()} - Responder SPI : ${f.rspi.toUpperCase()} Message id: ${f.mid}`,
        `IKEv2 ${f.exch} Exchange ${f.resp ? 'RESPONSE' : 'REQUEST'} ${f.frag ? `(fragment ${f.frag[0]} of ${f.frag[1]})` : ''}`,
        'Payload contents: ', ` ${f.pay.join(' ')} `]);
      const what = f.ctx === 'child' ? 'the CHILD SA' : 'the IKE SA', newSa = f.ctx === 'child' ? 'New CHILD SA' : 'New IKE SA';
      const H = hyb(), kex = H ? 'X25519 + ML-KEM-768' : 'X25519', KE = /INTERMEDIATE|FOLLOWUP/.test(f.exch);
      const sel = `Selected proposal: AES-GCM-256 / SHA384 / Group 31${H ? ' + ML-KEM-768' : ''}`;
      const del = `${f.resp ? 'delete confirmed' : `DELETE of the old ${f.ctx === 'child' ? 'ESP SA' : 'IKE SA'}`}`;
      if (send) {
        if (f.exch === 'IKE_SA_INIT' && !f.resp) say('Generating IKE_SA_INIT message', `IKE Proposal: 1, SPI size: 0 (initial negotiation), Num. transforms: ${H ? 4 : 3}`, `   AES-GCM-256   SHA384   Curve25519/Group 31${H ? '   ML-KEM-768 (additional key exchange 1)' : ''}`);
        else if (f.exch === 'IKE_SA_INIT') say('Generating IKE_SA_INIT message');
        else if (KE && !f.resp && f.frag && f.frag[0] === 1) say(`Generating ${f.exch} message${f.exch === 'IKE_FOLLOWUP_KE' ? ` for the rekey of ${what}` : ''}`, 'ML-KEM-768 public key: 1184 bytes', `Message larger than the fragmentation MTU (1248 bytes): sending ${f.frag[1]} fragments`);
        else if (KE && f.resp) say(`Generating ${f.exch} message`, 'ML-KEM-768 ciphertext: 1088 bytes');
        else if (f.exch === 'IKE_AUTH' && !f.resp) say('Generating IKE_AUTH message', `Constructing IDi payload: '${D.id}' of type 'FQDN'`, 'Get auth method: PSK');
        else if (f.exch === 'IKE_AUTH') say('Generating IKE_AUTH message', `Constructing IDr payload: '${D.id}' of type 'FQDN'`);
        else if (f.exch === 'CREATE_CHILD_SA') say(`Generating CREATE_CHILD_SA message: rekey of ${what}${f.resp ? '' : `, new key exchange ${H ? 'X25519 (ML-KEM-768 follows in IKE_FOLLOWUP_KE)' : 'X25519'}`}`);
        else if (f.exch === 'INFORMATIONAL') say(`Generating INFORMATIONAL message: ${del}`);
        pkt();
        if (f.exch === 'IKE_AUTH' && f.resp) say(`Session with IKE ID PAIR (${D.id}, ${D.peerId}) is UP`);
        if (KE && f.resp) say(`${f.exch === 'IKE_INTERMEDIATE' ? 'IKE SA' : newSa} keys derived from ${kex}`);
        if (f.exch === 'CREATE_CHILD_SA' && f.resp && !H) say(`${newSa} keys derived from X25519`);
      } else {
        pkt();
        if (f.frag && f.frag[0] < f.frag[1]) { say(`Fragment ${f.frag[0]} of ${f.frag[1]} received, waiting for the rest of the message`); return out; }
        if (f.frag) say(`All ${f.frag[1]} fragments received: message reassembled`);
        if (f.exch === 'IKE_SA_INIT' && !f.resp) say('Processing IKE_SA_INIT message', 'NAT detected: the peer\'s source address hash does not match, the peer is behind NAT', sel);
        else if (f.exch === 'IKE_SA_INIT') say('Processing IKE_SA_INIT message', 'NAT-T in use: the rest of the exchange moves to UDP 4500', ...(H ? ['Additional key exchange 1 (ML-KEM-768) pending: starting IKE_INTERMEDIATE'] : []));
        else if (KE && !f.resp) say(`Processing ${f.exch} message`, 'ML-KEM-768: encapsulating a shared secret to the peer\'s public key');
        else if (KE) say(`Processing ${f.exch} message`, 'ML-KEM-768: ciphertext decapsulated', `${f.exch === 'IKE_INTERMEDIATE' ? 'IKE SA' : newSa} keys derived from ${kex}`);
        else if (f.exch === 'IKE_AUTH' && !f.resp) say('Processing IKE_AUTH message', `Searching policy based on peer's identity '${D.peerId}' of type 'FQDN'`, 'Verification of peer\'s authentication data PASSED');
        else if (f.exch === 'IKE_AUTH') say('Processing IKE_AUTH message', 'Verification of peer\'s authentication data PASSED', `Session with IKE ID PAIR (${D.id}, ${D.peerId}) is UP`);
        else if (f.exch === 'CREATE_CHILD_SA') say(`Processing CREATE_CHILD_SA message: rekey of ${what}`, ...(f.resp && H ? ['Additional key exchange 1 (ML-KEM-768) pending: starting IKE_FOLLOWUP_KE'] : f.resp ? [`${newSa} keys derived from X25519`] : []));
        else if (f.exch === 'INFORMATIONAL') say(`Processing INFORMATIONAL message: ${del}`);
      }
    }
    if (d.ipsec) {
      const at = handledAt(dev, f.i), st = stateAt(dev, at), prev = stateAt(dev, at - 1);
      if (st.child && (!prev.child || prev.child.inn !== st.child.inn)) {
        const c = st.child, conn = 2000 + 2 * c.n;
        for (const [spi, dst, id] of [[c.inn, D.ip, conn], [c.out, D.peer, conn - 1]]) {
          out.push(['IPSEC(create_sa): sa created,', `  (sa) sa_dest= ${dst}, sa_proto= 50, `, `    sa_spi= ${spiLong(spi)}, `, `    sa_trans= esp-gcm 256 , sa_conn_id= ${id}`,
            '    sa_lifetime(k/sec)= (4608000/3600),', `  (identity) local= ${D.ip}:0, remote= ${D.peer}:0,`, `    local_proxy= ${D.lan}/255.255.255.0/256/0,`, `    remote_proxy= ${D.peerLan}/255.255.255.0/256/0`]);
        }
      }
      // the delete of the replaced CHILD SA: R3 acts on the request, R1 on the response
      if (!send && f.exch === 'INFORMATIONAL' && f.ctx === 'child' && (dev === 'R3' ? !f.resp : f.resp)) {
        const esp = infos().filter((x) => x.kind === 'ESP' && x.i < f.i);
        for (const x of [esp.find((y) => y.req), esp.find((y) => !y.req)].filter(Boolean)) {
          out.push(['IPSEC(delete_sa): deleting SA,', `  (sa) sa_dest= ${x.req ? DEV.R3.ip : DEV.R1.ip}, sa_proto= 50, `, `    sa_spi= ${spiLong(x.spi)}`]);
        }
      }
    }
    return out;
  }

  /* ═══════════════ consoles ═══════════════ */
  const T = {};
  let built = false, maxed = null, ping = null, mover = null;
  const move = (k, e) => { mover = k; try { R.jump(e); } finally { mover = null; } };
  const visible = () => $('#t-con') && $('#t-con').classList.contains('active');
  const TS_RE = /^(\*\w{3}\s+\d+ [\d:.]+:)\s?(.*)$/s;
  function line(k, text, cls) {
    const d = document.createElement('div'); d.className = 'ln' + (cls ? ' ' + cls : '');
    const m = cls === 'debug' ? TS_RE.exec(text) : null;
    if (m) { const a = document.createElement('span'); a.className = 'ts'; a.textContent = m[1]; d.append(a, ' ' + m[2]); }
    else if (cls === 'cmd') { const a = document.createElement('span'); a.className = 'pr'; a.textContent = `${k}#`; d.append(a, text); }
    else d.textContent = text;
    T[k].lines.appendChild(d);
    if (T[k].lines.childElementCount > 2500) T[k].lines.firstChild.remove();
    if (!visible()) $('#tab-con').classList.add('has-unread');
    return d;
  }
  // a line with clickable parts: strings, {cmd, dev} (runs a command), {frame, text} (opens it in Capture), {href, text}
  function note(k, parts, cls = 'term-banner') {
    const d = line(k, '', cls);
    for (const p of parts) {
      if (typeof p === 'string') { d.append(p); continue; }
      const b = document.createElement(p.href ? 'a' : 'button');
      b.textContent = p.cmd || p.text;
      if (p.href) { b.href = p.href; b.target = '_blank'; b.rel = 'noopener'; }
      else { b.type = 'button'; b.className = 'con-cmd'; if (p.cmd) { b.dataset.cmd = p.cmd; b.dataset.dev = p.dev || k; } else b.dataset.frame = p.frame; }
      d.append(b);
    }
    return d;
  }
  const scroll = (k) => { T[k].out.scrollTop = T[k].out.scrollHeight; };
  const print = (k, lines) => { for (const l of lines) line(k, l, /^%/.test(l) ? 'err' : ''); };
  const TRY = {
    R1: ['debug crypto ikev2', PING, 'show crypto ikev2 sa detailed', 'show crypto ipsec sa', 'clear crypto session'],
    R3: ['debug crypto ikev2', 'show crypto session detail', 'clear crypto sa', 'show crypto ikev2 stats exchange', 'show running-config | section crypto map'],
  };
  function banner(k) {
    const s = R.sc();
    line(k, `${k} con0 · Cisco C8235-G2, IOS XE · ${DEV[k].role} · ${SC_NAME[s]} capture`, 'term-banner');
    note(k, ['Read-only: this router replays the captured packets. show and debug follow the replay; ping and clear move it. To configure a VPN yourself, use the ',
      { href: QUICK_URL[s], text: QUICK_LAB[s] }, '.']);
    line(k, 'Values come from the capture, including UDP 4500: NAT traversal was forced in the recording. Without NAT, IOS XE stays on UDP 500.', 'term-banner');
    line(k, 'Type "?" for help. Tab completes, ↑/↓ recall history, Ctrl+C stops a running ping.', 'term-banner');
    const tr = note(k, ['Try: ']);
    tr.classList.add('con-try');
    TRY[k].forEach((c, i) => { if (i) tr.append(' · '); const b = document.createElement('button'); b.type = 'button'; b.className = 'con-cmd'; b.textContent = c; b.dataset.cmd = c; b.dataset.dev = k; tr.append(b); });
    line(k, '', '');
  }

  /* ---------- the command grammar: IOS-style abbreviations, ? help and Tab completion ---------- */
  const HELP = {
    show: 'Show running system information', ping: 'Send echo messages', clear: 'Reset functions', debug: 'Debugging functions (see also \'undebug\')',
    undebug: 'Disable debugging functions (see also \'debug\')', no: 'Disable debugging functions', configure: 'Enter configuration mode (read-only lab)', terminal: 'Set terminal line parameters',
    traceroute: 'Trace route to destination', enable: 'Turn on privileged commands',
    crypto: 'Encryption module', ikev2: 'IKEv2 information', sa: 'Security associations', detailed: 'Detailed IKEv2 SA information', ipsec: 'IPSEC information', session: 'Crypto session information',
    detail: 'Detailed information', stats: 'IKEv2 statistics', exchange: 'IKEv2 exchange statistics', proposal: 'IKEv2 proposals', 'running-config': 'Current operating configuration',
    ip: 'IP information', interface: 'IP interface status and configuration', brief: 'Brief summary of IP status and configuration', route: 'IP routing table', arp: 'ARP table',
    clock: 'Display the system clock', debugging: 'State of each debugging option', packet: 'Packet debugging', icmp: 'ICMP transactions', all: 'All debugging',
    length: 'Set number of lines on a screen', monitor: 'Copy debug output to the current terminal line', 'A.B.C.D': 'Destination address', '<0-512>': 'Number of lines on screen (0 for no pausing)',
  };
  const CMDS = [];
  const add = (p, fn) => CMDS.push({ t: p.split(' '), fn });
  add('show crypto ikev2 sa', (k) => showIkeSa(k, false));
  add('show crypto ikev2 sa detailed', (k) => showIkeSa(k, true));
  add('show crypto ikev2 stats exchange', showStatsExchange);
  add('show crypto ikev2 proposal', showProposal);
  add('show crypto ipsec sa', showIpsecSa);
  add('show crypto session', (k) => showSession(k, false));
  add('show crypto session detail', (k) => showSession(k, true));
  add('show running-config', runningConfig);
  add('show ip interface brief', showIpIntBrief);
  add('show ip route', showIpRoute);
  add('show arp', showArp);
  add('show clock', showClock);
  add('show debugging', showDebugging);
  add('ping A.B.C.D ...', doPing);
  add('clear crypto session', (k) => doClear(k, 'session'));
  add('clear crypto ikev2 sa', (k) => doClear(k, 'ikev2'));
  add('clear crypto sa', (k) => doClear(k, 'sa'));
  add('traceroute A.B.C.D', () => [`% Not in this capture: it holds no traceroute. The only traffic through the tunnel is the ping from ${DEV.R1.lo} to ${DEV.R3.lo}.`]);
  add('enable', () => []);
  add('configure', () => []);   // answered before parsing; listed for ? help
  add('terminal length <0-512>', () => []);
  add('terminal monitor', () => []);
  const DBG = { 'crypto ikev2': ['ikev2', 'default', 'IKEv2 default debugging is'], 'crypto ikev2 packet': ['ikev2', 'packet', 'IKEv2 packet debugging is'],
    'crypto ipsec': ['ipsec', true, 'Crypto IPSEC debugging is'], 'ip packet': ['ipPacket', true, 'IP packet debugging is'], 'ip icmp': ['icmp', true, 'ICMP packet debugging is'],
    'arp': ['arp', true, 'ARP packet debugging is'] };
  for (const [w, [key, v, msg]] of Object.entries(DBG)) {
    add('debug ' + w, (k) => { T[k].dbg[key] = v; return [msg + ' on']; });
    add('undebug ' + w, (k) => { T[k].dbg[key] = false; return [msg + ' off']; });
    add('no debug ' + w, (k) => { T[k].dbg[key] = false; return [msg + ' off']; });
  }
  for (const p of ['undebug all', 'no debug all']) add(p, (k) => { T[k].dbg = {}; return ['All possible debugging has been turned off']; });
  CMDS.forEach((c) => { c.rest = c.t[c.t.length - 1] === '...'; if (c.rest) c.t.pop(); });

  const isKw = (t) => !(t === 'A.B.C.D' || /^<\d+-\d+>$/.test(t));
  function tokOk(pt, tok) {
    if (pt === 'A.B.C.D') return /^\d{1,3}(\.\d{1,3}){3}$/.test(tok);
    if (/^<\d+-\d+>$/.test(pt)) return /^\d+$/.test(tok);
    return pt.startsWith(tok.toLowerCase());
  }
  // narrow the commands to those matching the tokens; an exact keyword wins over the abbreviations it shares
  function narrow(toks, strict) {
    let cands = CMDS.slice();
    for (let p = 0; p < toks.length; p++) {
      const tok = toks[p].toLowerCase();
      const m = cands.filter((c) => (p < c.t.length ? tokOk(c.t[p], tok) : c.rest));
      if (!m.length) return { err: 'invalid', at: p };
      const kws = [...new Set(m.filter((c) => p < c.t.length && isKw(c.t[p])).map((c) => c.t[p]))];
      if (kws.includes(tok)) cands = m.filter((c) => p >= c.t.length || !isKw(c.t[p]) || c.t[p] === tok);
      else if (kws.length > 1 && strict) return { err: 'ambiguous' };
      else cands = m;
    }
    return { cands };
  }
  function parse(input) {
    const toks = input.trim().split(/\s+/).filter(Boolean);
    const r = narrow(toks, true);
    if (r.err) return { ...r, toks };
    const done = r.cands.filter((c) => c.t.length === toks.length || (c.rest && c.t.length <= toks.length));
    return done.length ? { c: done[0], toks } : { err: 'incomplete', toks };
  }
  function help(raw) {
    const ends = raw === '' || /\s$/.test(raw);
    const toks = raw.trim().split(/\s+/).filter(Boolean);
    const fixed = ends ? toks : toks.slice(0, -1), part = ends ? '' : toks[toks.length - 1].toLowerCase();
    const r = narrow(fixed, false);
    if (r.err) return ['% Unrecognized command'];
    const p = fixed.length, cands = r.cands;
    const next = [...new Set(cands.filter((c) => p < c.t.length && (!part || (isKw(c.t[p]) && c.t[p].startsWith(part)))).map((c) => c.t[p]))];
    if (!ends) return next.length ? [next.join('  '), ''] : ['% Unrecognized command'];
    const out = next.map((w) => `  ${pad(w, 18)}${HELP[w] || ''}`);
    if (cands.some((c) => c.rest && c.t.length <= p)) out.push(`  ${pad('source', 18)}Specify source address or name`, `  ${pad('repeat', 18)}Specify repeat count`, `  ${pad('size', 18)}Specify datagram size`);
    if (cands.some((c) => c.t.length === p || (c.rest && c.t.length <= p))) out.push('  <cr>');
    return out.length ? [...out, ''] : ['% Unrecognized command'];
  }
  function complete(raw) {
    if (/\s$/.test(raw) || !raw.trim()) return raw;
    const toks = raw.trim().split(/\s+/), last = toks.pop().toLowerCase(), p = toks.length;
    const r = narrow(toks, false);
    if (r.err) return raw;
    const w = [...new Set(r.cands.filter((c) => p < c.t.length && isKw(c.t[p]) && c.t[p].startsWith(last)).map((c) => c.t[p]))];
    return w.length === 1 ? raw.replace(/\S+$/, w[0]) + ' ' : raw;
  }

  /* ---------- pipes: | include, exclude, begin, section ---------- */
  function pipe(lines, spec) {
    const m = /^\s*(\S+)\s*(.*)$/.exec(spec || '');
    if (!m) return ['% Incomplete command.'];
    const op = m[1].toLowerCase();
    let re; try { re = new RegExp(m[2].trim()); } catch (e) { return ['% Invalid regular expression']; }
    if ('include'.startsWith(op)) return lines.filter((l) => re.test(l));
    if ('exclude'.startsWith(op)) return lines.filter((l) => !re.test(l));
    if ('begin'.startsWith(op)) { const i = lines.findIndex((l) => re.test(l)); return i < 0 ? [] : lines.slice(i); }
    if ('section'.startsWith(op)) {
      const out = []; let on = false;
      for (const l of lines) { if (/^\S/.test(l)) on = l !== '!' && re.test(l); if (on) out.push(l); }
      return out;
    }
    return ['% Invalid input detected after the pipe.'];
  }

  const CONFIG_WORDS = /^(interface|int|crypto|ip|router|hostname|tunnel|set|match|access-list|exit|end)$/i;
  function readOnly(k) {
    const s = R.sc();
    line(k, '% Read-only lab: R1 and R3 replay the real packets captured in this journey.', 'err');
    line(k, '% Use these consoles to explore the details of the IKEv2 negotiation: show, debug, ping and clear.', 'err');
    note(k, ['% To build the configuration yourself, use the ', { href: QUICK_URL[s], text: QUICK_LAB[s] }, ' or the other tutorials.'], 'err');
  }

  // commands run one at a time per console, in the order they were entered
  function submit(k, raw) { T[k].queue = T[k].queue.then(() => run(k, raw)).catch((e) => console.error(e)); return T[k].queue; }
  async function run(k, raw) {
    line(k, raw, 'cmd');
    if (raw.trim()) { T[k].hist.push(raw); if (T[k].hist.length > 50) T[k].hist.shift(); }
    T[k].hi = -1;
    const bar = raw.indexOf('|'), cmd = bar < 0 ? raw : raw.slice(0, bar), spec = bar < 0 ? undefined : raw.slice(bar + 1);
    if (!cmd.trim()) return scroll(k);
    if (/^\s*conf/i.test(cmd)) { readOnly(k); line(k, '', ''); return scroll(k); }
    const r = parse(cmd);
    if (r.err === 'invalid') {
      const off = cmd.search(/\S/) + r.toks.slice(0, r.at).reduce((n, t) => n + t.length + 1, 0);
      line(k, ' '.repeat(off + k.length + 1) + '^', 'err');
      line(k, "% Invalid input detected at '^' marker.", 'err');
      if (CONFIG_WORDS.test(r.toks[0])) readOnly(k);
    } else if (r.err === 'ambiguous') line(k, `% Ambiguous command:  "${cmd.trim()}"`, 'err');
    else if (r.err === 'incomplete') line(k, '% Incomplete command.', 'err');
    else {
      let res = r.c.fn(k, r.toks);
      if (res && typeof res.then === 'function') res = await res;
      print(k, spec !== undefined ? pipe(res || [], spec) : res || []);
    }
    line(k, '', '');
    scroll(k);
  }

  /* ---------- ping: replays the captured echoes ---------- */
  function espRuns() {
    const runs = [];
    infos().forEach((f) => { if (f.kind !== 'ESP') return; const r = runs[runs.length - 1]; if (r && r.end === f.i - 1) r.end = f.i; else runs.push({ start: f.i, end: f.i }); });
    return runs;
  }
  const frameSpan = (a, b) => ({ frame: a, text: a === b ? `frame #${a + 1}` : `frames #${a + 1}–#${b + 1}` });
  const busy = (k, on) => { T[k].busy = on; T[k].label.classList.toggle('busy', on); };
  async function doPing(k, toks) {
    const dst = toks[1], opts = {};
    for (let i = 2; i < toks.length - 1; i++) {
      const w = toks[i].toLowerCase();
      const o = ['source', 'repeat', 'size', 'timeout'].find((x) => w.length > 1 && x.startsWith(w));
      if (o) { opts[o] = toks[i + 1]; i++; }
    }
    if (k === 'R3') {
      line(k, `% Not in this capture: every ping in the recording is started by R1 (${DEV.R1.lo} → ${DEV.R3.lo}); R3 only answers.`, 'err');
      note(k, ['Try on R1: ', { cmd: PING, dev: 'R1' }]);
      return [];
    }
    if (dst !== DEV.R3.lo) { line(k, `% Not in this capture: its only pings go from ${DEV.R1.lo} to ${DEV.R3.lo}, encrypted in ESP.`, 'err'); note(k, ['Try: ', { cmd: PING }]); return []; }
    const srcOk = opts.source && (/^lo\w*1$/i.test(opts.source) || opts.source === DEV.R1.lo);
    if (!srcOk) {
      line(k, `% Not in this capture. Without "source Loopback1" the ping leaves from ${DEV.R1.ip}, outside the protected traffic`, 'err');
      line(k, `% (${DEV.R1.lan}/24 → ${DEV.R3.lan}/24 in ${NAMES()}-TRAFFIC), so it would not be encrypted. The captured pings come from Loopback1.`, 'err');
      note(k, ['Try: ', { cmd: PING }]);
      return [];
    }
    const runs = espRuns(), e = R.e();
    let run = runs.find((g) => R.last(g.end) > e), rewound = false;
    if (!run) { run = runs[runs.length - 1]; rewound = true; }
    const up = !!stateAt('R1', e).child, before = R.first(run.start) - 1;
    busy(k, true);
    if (rewound) { note(k, ['No more pings after this point of the capture: replaying its last echoes again (', frameSpan(run.start, run.end), ').']); move(k, before); }
    else if (up && e < before) { note(k, ['Skipping ahead to the next captured ping (', frameSpan(run.start, run.end), ').']); move(k, before); }
    else if (!up) note(k, ['The tunnel is not up at this point of the capture: the replay plays the negotiation first, then the echoes (', frameSpan(e < 0 ? 0 : R.events()[e].fi + 1, run.end), ').']);
    const reqs = infos().filter((f) => f.kind === 'ESP' && f.req && f.i >= run.start && f.i <= run.end && R.first(f.i) > R.e());
    const n = reqs.length, size = reqs[0] ? reqs[0].innerLen : 84;
    if ((opts.repeat && +opts.repeat !== n) || (opts.size && +opts.size !== size)) line(k, `(the capture holds ${n} echoes of ${size} bytes here: those are replayed)`, 'term-banner');
    print(k, ['Type escape sequence to abort.', `Sending ${n}, ${size}-byte ICMP Echos to ${dst}, timeout is 2 seconds:`, `Packet sent with a source address of ${DEV.R1.lo} `]);
    ping = { k, ok: 0, rtt: [], bang: null };
    scroll(k);
    await R.playTo(R.last(run.end));
    const p = ping; ping = null;
    if (!p.bang) line(k, '', '');
    const rt = p.rtt.length ? `, round-trip min/avg/max = ${Math.min(...p.rtt)}/${Math.round(p.rtt.reduce((a, b) => a + b, 0) / p.rtt.length)}/${Math.max(...p.rtt)} ms` : '';
    line(k, `Success rate is ${n ? Math.floor(100 * p.ok / n) : 0} percent (${p.ok}/${n})${rt}`, '');
    if (p.ok < n) line(k, '(stopped before every echo was replayed)', 'term-banner');
    else note(k, ['Replayed: ', frameSpan(run.start, run.end), '. Round trips come from the capture timestamps.']);
    busy(k, false);
    return [];
  }
  function onPingEvent(x) {
    // R1 receives an echo reply: one "!"
    const ev = R.events()[x], f = infos()[ev.fi];
    if (!ping || f.kind !== 'ESP' || f.req || !ev.last) return;
    const req = infos().filter((y) => y.kind === 'ESP' && y.req && y.seq === f.seq && y.i < f.i).pop();
    ping.ok++;
    ping.rtt.push(Math.max(1, Math.round((f.t - (req ? req.t : f.t)) * 1000)));
    if (!ping.bang || T[ping.k].lines.lastChild !== ping.bang) ping.bang = line(ping.k, '', '');
    ping.bang.textContent += '!';
  }

  /* ---------- clear: rewinds the replay, or plays the CHILD SA rekey ---------- */
  async function doClear(k, what) {
    const e = R.e();
    if (what !== 'sa') {
      move(k, -1);
      line(k, 'Replay rewound to the start of the capture: no IKE or IPsec SA on R1 or R3.', 'term-banner');
      note(k, [`With a crypto map, the next packet that matches ${NAMES()}-TRAFFIC starts the negotiation. On R1: `, { cmd: PING, dev: 'R1' }]);
      return [];
    }
    if (!stateAt(k, e).child) { line(k, 'No IPsec SA at this point of the capture: the first one comes up with IKE_AUTH.', 'term-banner'); note(k, ['Bring the tunnel up on R1: ', { cmd: PING, dev: 'R1' }]); return []; }
    const req = infos().find((f) => f.exch === 'CREATE_CHILD_SA' && !f.resp && f.ctx === 'child');
    const ph = R.phaseRange(req.m.phase);
    line(k, 'On a real router this deletes the IPsec SAs, and the next packet negotiates new ones. The capture holds a rekey of', 'term-banner');
    note(k, ['the CHILD SA instead (CREATE_CHILD_SA with REKEY_SA): replaying it, ', frameSpan(ph.frames[0], ph.frames[ph.frames.length - 1]), '.']);
    busy(k, true); scroll(k);
    if (e !== ph.first - 1) move(k, ph.first - 1);
    await R.playTo(ph.last);
    busy(k, false);
    return [];
  }

  /* ---------- the replay moved: print what each router saw ---------- */
  const anyDbg = (k) => Object.values(T[k].dbg).some(Boolean);
  const frameOf = (e) => (e < 0 ? 'the start' : 'frame #' + (R.events()[e].fi + 1));
  R.on((msg) => {
    if (!built) return;
    if (msg.type === 'scenario') {
      for (const k of DEVS) { line(k, `--- The capture switched to ${SC_NAME[msg.sc]}. ${k} now replays it. ---`, 'term-banner'); line(k, '', ''); scroll(k); }
      return;
    }
    const { from, to, how } = msg;
    if (to < from) {
      for (const k of DEVS) if (anyDbg(k) && k !== mover) { line(k, `(replay moved back to ${frameOf(to)})`, 'term-banner'); scroll(k); }
      return;
    }
    if (how === 'jump' && to - from > 1) {
      for (const k of DEVS) if (anyDbg(k) && k !== mover) { line(k, `(replay jumped ahead to ${frameOf(to)}: debug lines are printed while it plays or steps)`, 'term-banner'); scroll(k); }
      return;
    }
    for (let x = from + 1; x <= to; x++) {
      const ev = R.events()[x], f = infos()[ev.fi];
      for (const k of DEVS) {
        if (!anyDbg(k)) continue;
        const send = ev.j === 0 && ev.to === k, recv = ev.last && ev.j > 0 && ev.to === k;
        if (send || recv) for (const block of dbgLines(k, f, send)) block.forEach((l, i) => line(k, i ? l : `${f.stamp}: ${l}`, 'debug'));
      }
      onPingEvent(x);
    }
    for (const k of DEVS) scroll(k);
  });

  /* ---------- keys ---------- */
  function onKey(k, e) {
    const t = T[k], inp = t.inp;
    if (t.busy) {
      // Ctrl+C or Ctrl+Shift+6 (the IOS escape sequence) stops a running ping or replay
      if (e.ctrlKey && /^[c6^]$/i.test(e.key)) R.stop();
      if (e.key !== 'Tab') e.preventDefault();
      return;
    }
    if (e.key === 'Enter') { e.preventDefault(); const v = inp.value; inp.value = ''; submit(k, v); }
    else if (e.key === '?') { e.preventDefault(); line(k, inp.value + '?', 'cmd'); print(k, help(inp.value)); scroll(k); }
    else if (e.key === 'Tab') { e.preventDefault(); inp.value = complete(inp.value); }
    else if (e.key === 'ArrowUp') {
      e.preventDefault(); if (!t.hist.length) return;
      if (t.hi === -1) { t.draft = inp.value; t.hi = t.hist.length; }
      t.hi = Math.max(0, t.hi - 1); inp.value = t.hist[t.hi];
    } else if (e.key === 'ArrowDown') {
      e.preventDefault(); if (t.hi === -1) return;
      t.hi++; if (t.hi >= t.hist.length) { t.hi = -1; inp.value = t.draft; } else inp.value = t.hist[t.hi];
    } else if (e.ctrlKey && /^c$/i.test(e.key) && !String(window.getSelection())) { e.preventDefault(); line(k, inp.value + '^C', 'cmd'); inp.value = ''; scroll(k); }
  }
  async function onPaste(k, e) {
    const txt = (e.clipboardData || window.clipboardData).getData('text');
    if (!/\n/.test(txt)) return;
    e.preventDefault();
    const lines = txt.replace(/\r/g, '').split('\n'), rest = lines.pop();
    for (const l of lines) if (l.trim()) await submit(k, l.trim());
    T[k].inp.value = rest;
  }

  /* ---------- view ---------- */
  function build() {
    const pane = $('#t-con');
    if (!pane) return;
    pane.textContent = '';
    for (const k of DEVS) {
      const D = DEV[k];
      const col = document.createElement('div'); col.className = 'con'; col.dataset.dev = k;
      col.innerHTML = `<div class="con-head"><b>${k}</b><span class="con-role">${D.role} · ${D.ip}</span>
          <button type="button" class="con-max" aria-pressed="false" title="Show only ${k}" aria-label="Show only ${k}">⤢</button></div>
        <div class="con-out"><div class="con-lines"></div><label class="term-input"><span>${k}#</span><input spellcheck="false" autocomplete="off" autocapitalize="off" aria-label="${k} console input"></label></div>`;
      pane.appendChild(col);
      T[k] = { col, out: col.querySelector('.con-out'), lines: col.querySelector('.con-lines'), label: col.querySelector('.term-input'), inp: col.querySelector('input'),
        hist: [], hi: -1, draft: '', dbg: {}, busy: false, queue: Promise.resolve() };
      T[k].inp.addEventListener('keydown', (e) => onKey(k, e));
      T[k].inp.addEventListener('paste', (e) => onPaste(k, e));
      T[k].out.addEventListener('click', (e) => {
        const b = e.target.closest('.con-cmd');
        if (b && b.dataset.frame !== undefined) { R.showFrame(+b.dataset.frame); return; }
        if (b) { const d = b.dataset.dev || k; if (!T[d].busy) { if (maxed && maxed !== d) setMax(null); submit(d, b.dataset.cmd); } return; }
        if (!String(window.getSelection())) T[k].inp.focus({ preventScroll: true });
      });
      col.querySelector('.con-max').addEventListener('click', () => setMax(maxed === k ? null : k));
      banner(k);
    }
    $('#con-clear').addEventListener('click', () => { for (const k of DEVS) { T[k].lines.textContent = ''; banner(k); } });
    built = true;
    $('#tab-con').classList.remove('has-unread');
  }
  function setMax(k) {
    maxed = k;
    $('#t-con').classList.toggle('one', !!k);
    for (const d of DEVS) {
      T[d].col.classList.toggle('max', d === k);
      const b = T[d].col.querySelector('.con-max');
      b.setAttribute('aria-pressed', String(d === k));
      b.textContent = d === k ? '⤡' : '⤢';
      b.title = b.ariaLabel = d === k ? 'Show R1 and R3' : `Show only ${d}`;
    }
    if (k) { scroll(k); T[k].inp.focus({ preventScroll: true }); }
  }

  window.JOURNEY_CONSOLE = {
    show() {
      if (!built) build();
      $('#tab-con').classList.remove('has-unread');
      for (const k of DEVS) scroll(k);
      T[maxed || 'R1'].inp.focus({ preventScroll: true });
    },
    scenario() { },   // the consoles follow the replay's own scenario announcement
  };
  // built at once, so debug output is collected even before the tab is first opened
  build();
})();
