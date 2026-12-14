### v0.0.10 (2026-12-14)

- Switch to AGPL (@hannesm, @dinosaure, @reynir, [!93][93])
- Pass the name of the unikernel to our stack (@hannesm, [!94][94])
- Fix how we pick a random port for DNS (@hannesm, [!95][95])
- Send exactly what the user specified (with `off` and `len`) when we use
  `UDP.sendto` (only IPv4) (@hannesm, [!97][97])
- Upgrade our tests and our unikernels (@dinosaure, [!99][99]
- Upgrade our CI (@dinosaure, [!100][100])
- Fix our NDPv6 algorithm according the RFC (@hhugo, @dinosaure, [#5][gh5])
- Use a _direct_ TCP connection for our echo example (@martijnhoekstra,
  [#6][gh6], [#8][gh8])
- Fix how we blit fragmented IPv4 packets (@dinosaure, @martijnhoekstra,
  [!101][101] and [#7][gh7])
- Add `IPv6.forward` (@dinosaure, [!102][102])
- Retransmit a IPv6/RS when we don't have any response (@hhugo, @dinosaure,
  [#9][gh9])
- Add an expiration on errored IPv6 path (@hhugo, @dinosaure, [#11][gh11])
- Fix again our NDPv6 algorithm and confirm a route from a solicited NA (@hhugo,
  @dinosaure, [#12][gh12])
- Fix again our NDPv6 algorithm and fill pending packets for a `next_hop` and
  not the real destination (@hhugo, @dinosaure, [#13][gh13])
- Respond to a IPv6/NS with a correct NA and our cache (@hhugo, @dinosaure,
  [#14][gh14])
- Fix again our NDPv6 algorithm when we received a NA/override:false packet
  (@hhugo, @dinosaure, [#16][gh16]
- Fix again our NDPv6 algorithm: a solicited NA should confirm our entry
  (@hhugo, @dinosaure, [#17][gh17])
- Handle `?src` argument for `UDP.recvfrom` (@hannesm, @dinosaure, [!98][98])
- Support for GRO/GSO/TSO (@dinosaure, [!91][91])
- Delete useless functions (spotted by @hhugo, @hannesm, @dinosaure,
  [!104][104], see also [#20][gh20])
- Fix some typos (spotted by @hhugo, @hannesm, @dinosaure, [!105][105], see also
  [#20][gh20])
- Take into account IPv4 options (spotted by @hhugo, @hannesm, @dinosaure,
  [!106][106], [#21][gh21])
- Fix how we merge `?host` and `?ip` into our TLS configuration (spotted by
  @hhugo, @hannesm, @dinosaure, [#18][gh18])
- Fix our transitive Routers state on our `tick` loop (spotted by @hhugo,
  @dinosaure, [!107][107], [#20][gh20])
- Fix how we store our internal decrypted strings of our SSH flow (spotted by
  @hhugo, @hannesm, @dinosaure, [!108][108], [#22][gh22])

[gh5]: https://github.com/robur-coop/mnet/pull/5
[gh6]: https://github.com/robur-coop/mnet/pull/6
[gh7]: https://github.com/robur-coop/mnet/pull/7
[gh8]: https://github.com/robur-coop/mnet/pull/8
[gh9]: https://github.com/robur-coop/mnet/pull/9
[gh11]: https://github.com/robur-coop/mnet/pull/11
[gh12]: https://github.com/robur-coop/mnet/pull/12
[gh13]: https://github.com/robur-coop/mnet/pull/13
[gh14]: https://github.com/robur-coop/mnet/pull/14
[gh16]: https://github.com/robur-coop/mnet/pull/16
[gh17]: https://github.com/robur-coop/mnet/pull/17
[gh18]: https://github.com/robur-coop/mnet/pull/18
[gh20]: https://github.com/robur-coop/mnet/pull/20
[gh21]: https://github.com/robur-coop/mnet/pull/21
[gh22]: https://github.com/robur-coop/mnet/pull/22
[91]: https://git.robur.coop/robur/mnet/pulls/91
[93]: https://git.robur.coop/robur/mnet/pulls/93
[94]: https://git.robur.coop/robur/mnet/pulls/94
[95]: https://git.robur.coop/robur/mnet/pulls/95
[97]: https://git.robur.coop/robur/mnet/pulls/97
[98]: https://git.robur.coop/robur/mnet/pulls/98
[99]: https://git.robur.coop/robur/mnet/pulls/99
[100]: https://git.robur.coop/robur/mnet/pulls/100
[101]: https://git.robur.coop/robur/mnet/pulls/101
[102]: https://git.robur.coop/robur/mnet/pulls/102
[105]: https://git.robur.coop/robur/mnet/pulls/105
[106]: https://git.robur.coop/robur/mnet/pulls/106
[107]: https://git.robur.coop/robur/mnet/pulls/107
[108]: https://git.robur.coop/robur/mnet/pulls/108

### v0.0.9 (2026-10-14)

- Drop invalid DNS packets when its len is less than 2 (@dinosaure, [!88][88])
- Add `UDP.{un,}bind` to keep UDP packet even if we don't to `recvfrom`
  (@dinosaure, @hannesm, [!89][89])

[88]: https://git.robur.coop/robur/mnet/pulls/88
[89]: https://git.robur.coop/robur/mnet/pulls/89

### v0.0.8 (2026-10-07)

- Upgrade to `utcp.0.0.8` (@dinosaure, [!70][70])
- Be sure that `Mnet_{ssh,tls}` don't emit effects when we close the connection
  (@dinosaure, [!70][70])
  * Also fix `Mnet_ssh.close` to use `write_without_interruption in all
    situation (@dinosaure, [c552a4a][c552a4a])
  * Inhibit possible exception when we send EOF through SSH (@dinosaure,
    [c2fc7fe][c2fc7fe])
- Send back the exit-code through SSH (@dinosaure, [!71][71])
- Intervene `write_{,without_}interruption` on `mnet-tls` (@dinosaure, fix
  [!70][70], [876adfa][876adfa])
- Avoid an exception leak on `mnet-dhcp` (@dinosaure, [!72][72])
- Fix `mnet-happy-eyeballs` and don't lose some events when we timeout
  (@dinosaure, [!73][73])
- Fix a possible exception when we decode ARPv4 packets (@dinosaure, [!74][74])
- Only use unprivileged ports for DNS packets (@dinosaure, [!76][76])
- Don't fill our ropes/diet with unknown datas when we receive fragments
  (@dinosaure, [!77][77])
- Fix a possible exception when we decode IPv4 packets (@dinosaure, [!78][78])
- Fix a possible exception when we decode DNS packets (@dinosaure, [!79][79])
- Remove an assert false on our UDP stack (@dinosaure, [!80][80])
- Be able to read/write TOS flags on IPv4 packets (@dinosaure, [!81][81])
- Optimize a bit when we write Ethernet frame (@dinosaure, [!82][82])
- Update to `awa.0.7.0` (@hannesm, [!83][83])
- Remove `bin` dependency to generate smaller unikernels (@dinosaure, [!84][84])
- Improve `Mnet_cli.stack` and returns directly a `'a Mkernel.arg` instead of
  arguments (@dinosaure, [!85][85])
- Come back to the CLI for logs as Mirage (and remove the `re` dependency)
  (@dinosaure, [!86][86])

[70]: https://git.robur.coop/robur/mnet/pulls/70
[71]: https://git.robur.coop/robur/mnet/pulls/71
[72]: https://git.robur.coop/robur/mnet/pulls/72
[73]: https://git.robur.coop/robur/mnet/pulls/73
[74]: https://git.robur.coop/robur/mnet/pulls/74
[75]: https://git.robur.coop/robur/mnet/pulls/75
[76]: https://git.robur.coop/robur/mnet/pulls/76
[77]: https://git.robur.coop/robur/mnet/pulls/77
[78]: https://git.robur.coop/robur/mnet/pulls/78
[79]: https://git.robur.coop/robur/mnet/pulls/79
[80]: https://git.robur.coop/robur/mnet/pulls/80
[81]: https://git.robur.coop/robur/mnet/pulls/81
[82]: https://git.robur.coop/robur/mnet/pulls/82
[83]: https://git.robur.coop/robur/mnet/pulls/83
[84]: https://git.robur.coop/robur/mnet/pulls/84
[85]: https://git.robur.coop/robur/mnet/pulls/85
[86]: https://git.robur.coop/robur/mnet/pulls/86
[c552a4a]: https://git.robur.coop/robur/mnet/commit/c552a4a5dffcff8d7d0a6b4a07abfb3575f7db7c
[c2fc7fe]: https://git.robur.coop/robur/mnet/commit/c2fc7fe8d6d5a887dfaa16178eb4d4a7f89212b3

### v0.0.7 (2026-09-08)

- Use the last version of `bin` (@dinosaure, [!67][67])
- Rename `mnet.ke` (conflict with `ke`) to `mnet.ring` (@dinosaure, [!68][68])

[67]: https://git.robur.coop/robur/mnet/pulls/67
[68]: https://git.robur.coop/robur/mnet/pulls/68

### v0.0.6 (2026-09-03)

- Add `TCP.read_bigarray` (@dinosaure, [!62][62])
- Add documentation on `mnet.ke` and improve it (@dinosaure, @hannesm,
  [!63][63], [!64][64])
- Fix memory usage of `mnet` (@dinosaure, spotted by @hannesm, [!65][65])

[62]: https://git.robur.coop/robur/mnet/pulls/62
[63]: https://git.robur.coop/robur/mnet/pulls/63
[64]: https://git.robur.coop/robur/mnet/pulls/64
[65]: https://git.robur.coop/robur/mnet/pulls/65

### v0.0.5 (2026-08-28)

- We can close multiple times a TCP connection (@dinosaure, @hannesm,
  [!47][47])
- Use warning names instead of numbers (@hannesm, [!46][46])
- Remove doublon about Ethernet.mac{,addr} (spotted by @hannesm, @dinosaure,
  [!48][48])
- Fix how we select our router on IPv6 (@reynir, [!51][51])
- Upgrade `mnet` with `mkernel.0.0.4` (@hannesm, [!53][53])
- Use `Mkernel.finally` to finalize our daemon (@dinosaure, @reynir, [!54][54])
- Sync OPAM files with dune dependencies (@hannesm, [!55][55])
- Move command-line helpers to their own packages (@hannesm, @dinosaure,
  [!56][56])
- Introduce the new module `Mnet_dhcp.Or_static` which mix DHCP and our TCP/IP
  stack (@reynir, @hannesm, [!52][52])
- Be able to specify its own IPv6 gateway (instead of get them from RA)
  (@reynir, @hannesm, [!50][50])
- Improve the API of `Mnet.TCP` and provide a buffered flow and a direct flow

  **breaking change**
  `TCP.get` is renamed to `TCP.read` and
  `TCP.{really_,}read` to `TCP.{really_,}input`.

  (@dinosaure, @hannesm, [!58][58])
- Improve a bit our `mnet-dns` implementation and our interface (@dinosaure,
  [!59][59])

[46]: https://git.robur.coop/robur/mnet/pulls/46
[47]: https://git.robur.coop/robur/mnet/pulls/47
[48]: https://git.robur.coop/robur/mnet/pulls/48
[50]: https://git.robur.coop/robur/mnet/pulls/50
[51]: https://git.robur.coop/robur/mnet/pulls/51
[52]: https://git.robur.coop/robur/mnet/pulls/52
[53]: https://git.robur.coop/robur/mnet/pulls/53
[54]: https://git.robur.coop/robur/mnet/pulls/54
[55]: https://git.robur.coop/robur/mnet/pulls/55
[56]: https://git.robur.coop/robur/mnet/pulls/56
[58]: https://git.robur.coop/robur/mnet/pulls/58
[59]: https://git.robur.coop/robur/mnet/pulls/59

### v0.0.4 (2026-07-30)

- Add the support of DHCP and the new package `mnet-dhcp` (@dinosaure, @reynir,
  [!34][34])
- Add a basic implementation of the SSH client (@dinosaure, [!33][33])
- Fix the compilation for OCaml 5.5 (@dinosaure, @kit-ty-kate, [!36][36],
  [#3][g3])
- Use `Miou.Mutex.protect` when we want to signal a `Notify.t` value
  (@dinosaure, [!35][35])
- Replace our internal `Bstr.t` by bytes when it's about buffering on the TCP 
  stack (@dinosaure, [!38][38])
- Use the new interface of `utcp.0.0.6` (@dinosaure, [!38][38])
- Add `?ip` on `Mnet_tls.client_of_fd` (@hannesm, [!40][40])
- Add a hard limit for incoming passive TCP connections (@dinosaure, @hannesm,
  [!42][42])
- Improve throughput for `mnet-tls` (@dinosaure, @hannesm, [!39][39])
- Fix how we handle active connection and use `utcp.0.0.7` (@dinosaure,
  @hannesm, [!43][43])

[34]: https://git.robur.coop/robur/mnet/pulls/34
[33]: https://git.robur.coop/robur/mnet/pulls/33
[36]: https://git.robur.coop/robur/mnet/pulls/36
[g3]: https://github.com/robur-coop/mnet/issues/3
[38]: https://git.robur.coop/robur/mnet/pulls/38
[40]: https://git.robur.coop/robur/mnet/pulls/40
[42]: https://git.robur.coop/robur/mnet/pulls/42
[39]: https://git.robur.coop/robur/mnet/pulls/39
[43]: https://git.robur.coop/robur/mnet/pulls/43

### v0.0.3 (2026-06-09)

- Minor simplification of `mnet-tls` about handshake (@hannesm, [!28][28])
- Improve `mnet-cli` (add `setup_logs`) (@dinosaure, [!30][30])
- Be able to return the TCP daemon (and be able to kill it)
  (@dinosaure, [!31][30])
- Add a new `mnet-ssh` package which implements SSH for unikernels
  (@dinosaure, [!29][29])

[28]: https://git.robur.coop/robur/mnet/pulls/28
[29]: https://git.robur.coop/robur/mnet/pulls/29
[30]: https://git.robur.coop/robur/mnet/pulls/30
[31]: https://git.robur.coop/robur/mnet/pulls/31

### v0.0.2 (2026-05-06)

- Improve our unikernel example and our resolver, it's able to take a
  domain-name as an argument (@hannesm, [!14][14])
- Improve our IPv4 routing (@hannes, @reynir, @dinosaure, [!16][16])
- Improve `mnet-cli` and add titles for some options (@dinosaure, [!17][17])
- Catch exceptions when we read on TCP and/or TLS connections for DNS packets
  (@dinosaure, [!18][18])
- Fix how we try to instantiate a connection to nameservers (@dinosaure,
  @hannesm, [!19][19])
- Fix how we push new happy-eyeballs actions (@dinosaure, [!20][20])
- Add options for happy-eyeballs (@dinosaure, [!22][22])
- Fix our `mnet-tls` implementation and pass a flow after its handshake even if
  the flow was closed (on read and write side) (@dinosaure, [!23][23])
- Try to send TCP packets from our TCP timer directly without interruptions
  instead of push it into our queue (@dinosaure, [!24][24])
- Be able to resolve domain-name into our happy-eyeballs implementation
  (@dinosaure, [!25][25])
- Fix our `mnet-dns` implementation:
  + we fix how we read DNS packet from TCP and/or TLS connections
  + we fix how we try to instantiate a new connection to nameservers

  (@dinosaure, [!26][26])

[14]: https://git.robur.coop/robur/mnet/pulls/14
[16]: https://git.robur.coop/robur/mnet/pulls/16
[17]: https://git.robur.coop/robur/mnet/pulls/17
[18]: https://git.robur.coop/robur/mnet/pulls/18
[19]: https://git.robur.coop/robur/mnet/pulls/19
[20]: https://git.robur.coop/robur/mnet/pulls/20
[22]: https://git.robur.coop/robur/mnet/pulls/22
[23]: https://git.robur.coop/robur/mnet/pulls/23
[24]: https://git.robur.coop/robur/mnet/pulls/24
[25]: https://git.robur.coop/robur/mnet/pulls/25
[26]: https://git.robur.coop/robur/mnet/pulls/26

### v0.0.1 (2026-02-17)

- First public release of `mnet`
