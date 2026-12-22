(* NOTE: the write paths use [Mkernel.Net.Offload.mem], which only exists on
   Solo5, so we only check the range of [~ttl]. *)

module SBstr = Slice_bstr
open Test

let mac_a = Macaddr.of_string_exn "02:00:00:00:00:0a"
let mac_b = Macaddr.of_string_exn "02:00:00:00:00:0b"
let cidr_a = Ipaddr.V4.Prefix.of_string_exn "10.0.0.10/24"
let cidr_b = Ipaddr.V4.Prefix.of_string_exn "10.0.0.11/24"
let mdns_v4 = Ipaddr.V4.of_string_exn "224.0.0.251"
let mdns_v6 = Ipaddr.V6.of_string_exn "ff02::fb"
let other_v4 = Ipaddr.V4.of_string_exn "224.0.0.252"
let net : Mkernel.Net.t = Obj.magic 0

let device () =
  let swr () ?off:_ ?len:_ _ = () in
  let srd () ?off:_ ?len:_ _ = Miou.yield (); 0 in
  Ethernet.External { device= (); swr; srd }

type node = {
    ipv4: IPv4.t
  ; udp: Mnet.UDP.state
  ; delivered: int ref
  ; kill: unit -> unit
}

let node ~mac ~cidr =
  let hypercalls = device () in
  let ethd, eth = Result.get_ok (Ethernet.create ~hypercalls mac net) in
  let ipaddr = Ipaddr.V4.Prefix.address cidr in
  let arpd, arp = Result.get_ok (ARPv4.create ~ipaddr eth) in
  let ipv4 = Result.get_ok (IPv4.create eth arp ~cidr ()) in
  let ipv6, ipv6d = Result.get_ok (IPv6.create eth IPv6.EUI64) in
  let udp = Mnet.UDP.create ipv4 ipv6 in
  let delivered = ref 0 in
  let handler ((hdr, _) as pkt) =
    if hdr.IPv4.protocol = 17 then begin
      incr delivered;
      Mnet.UDP.handler_ipv4 udp pkt
    end
  in
  IPv4.set_handler ipv4 handler;
  let kill () = IPv6.kill ipv6d; ARPv4.kill arpd; Ethernet.kill ethd in
  { ipv4; udp; delivered; kill }

let with_node ~mac ~cidr fn =
  let node = node ~mac ~cidr in
  Fun.protect ~finally:node.kill @@ fun () -> fn node

let udpv4_frame ~src ~dst ~src_port ~dst_port payload =
  let udp_len = 8 + String.length payload in
  let ip_len = 20 + udp_len in
  let buf = Bytes.make (14 + ip_len) '\000' in
  Bytes.blit_string
    (Macaddr.to_octets (Ipaddr.V4.multicast_to_mac dst))
    0 buf 0 6;
  Bytes.blit_string (Macaddr.to_octets mac_a) 0 buf 6 6;
  Bytes.set_uint16_be buf 12 0x0800;
  Bytes.set_uint8 buf 14 0x45;
  Bytes.set_uint16_be buf (14 + 2) ip_len;
  Bytes.set_uint8 buf (14 + 8) 255;
  Bytes.set_uint8 buf (14 + 9) 17;
  Bytes.set_int32_be buf (14 + 12) (Ipaddr.V4.to_int32 src);
  Bytes.set_int32_be buf (14 + 16) (Ipaddr.V4.to_int32 dst);
  let chk = Utcp.Checksum.digest_string ~off:14 ~len:20 (Bytes.to_string buf) in
  Bytes.set_uint16_be buf (14 + 10) chk;
  Bytes.set_uint16_be buf 34 src_port;
  Bytes.set_uint16_be buf 36 dst_port;
  Bytes.set_uint16_be buf 38 udp_len;
  Bytes.blit_string payload 0 buf 42 (String.length payload);
  Bytes.to_string buf

let input node frame =
  let bstr = Bstr.of_string frame in
  let hdr, payload =
    Result.get_ok (Ethernet.Packet.decode bstr ~len:(String.length frame))
  in
  let pkt =
    {
      Ethernet.src= Some hdr.Ethernet.Packet.src
    ; dst= hdr.Ethernet.Packet.dst
    ; protocol= Ethernet.IPv4
    ; payload
    }
  in
  IPv4.input node.ipv4 pkt

let invalid_arg fn =
  match fn () with _ -> false | exception Invalid_argument _ -> true

let test00 =
  let description = {text|Joining and leaving IPv4 multicast groups|text} in
  Test.test ~title:"test00" ~description @@ fun () ->
  Miou.run @@ fun () ->
  with_node ~mac:mac_a ~cidr:cidr_a @@ fun a ->
  check (IPv4.groups a.ipv4 = []);
  IPv4.join a.ipv4 mdns_v4;
  IPv4.join a.ipv4 mdns_v4;
  check (IPv4.groups a.ipv4 = [ mdns_v4 ]);
  IPv4.leave a.ipv4 mdns_v4;
  IPv4.leave a.ipv4 mdns_v4;
  check (IPv4.groups a.ipv4 = []);
  check
    (invalid_arg (fun () ->
         IPv4.join a.ipv4 (Ipaddr.V4.of_string_exn "10.0.0.1")));
  check
    (invalid_arg (fun () ->
         Mnet.UDP.join a.udp (Ipaddr.of_string_exn "fe80::1")));
  let dst = Ipaddr.V4 mdns_v4 in
  check
    (invalid_arg (fun () -> Mnet.UDP.sendto a.udp ~dst ~port:5353 ~ttl:256 "x"));
  check
    (invalid_arg (fun () -> Mnet.UDP.sendto a.udp ~dst ~port:5353 ~ttl:(-1) "x"))

let test01 =
  let description =
    {text|Only joined IPv4 multicast groups are delivered|text}
  in
  Test.test ~title:"test01" ~description @@ fun () ->
  Miou.run @@ fun () ->
  with_node ~mac:mac_b ~cidr:cidr_b @@ fun b ->
  let src = Ipaddr.V4.Prefix.address cidr_a in
  let send dst payload =
    udpv4_frame ~src ~dst ~src_port:5353 ~dst_port:5353 payload
  in
  Mnet.UDP.bind b.udp ~port:5353;
  (* not joined: dropped by the IPv4 layer *)
  input b (send mdns_v4 "dropped");
  check (!(b.delivered) = 0);
  (* joined *)
  Mnet.UDP.join b.udp (Ipaddr.V4 mdns_v4);
  input b (send mdns_v4 "hello");
  check (!(b.delivered) = 1);
  let buf = Bytes.create 16 in
  let len, (peer, port) = Mnet.UDP.recvfrom b.udp ~port:5353 buf in
  check (Bytes.sub_string buf 0 len = "hello");
  check (Ipaddr.compare peer (Ipaddr.V4 src) = 0);
  check (port = 5353);
  (* another group is still dropped *)
  input b (send other_v4 "dropped");
  check (!(b.delivered) = 1);
  (* left *)
  Mnet.UDP.leave b.udp (Ipaddr.V4 mdns_v4);
  input b (send mdns_v4 "dropped");
  check (!(b.delivered) = 1)

let test02 =
  let description =
    {text|A Link-Local source is used for link-scope multicast|text}
  in
  Test.test ~title:"test02" ~description @@ fun () ->
  let s = 1_000_000_000 in
  let prefix = Ipaddr.V6.Prefix.of_string_exn "2001:db8::/64" in
  let t, _ =
    IPv6.NDPv6.make ~now:0 ~lmtu:1500 ~mac:mac_a (IPv6.NDPv6.Static prefix)
  in
  let t, _ = IPv6.NDPv6.tick t ~now:(2 * s) `Tick in
  let link = Ipaddr.V6.Prefix.link in
  let global = IPv6.NDPv6.src t (Ipaddr.V6.of_string_exn "2001:db8::1") in
  check (Ipaddr.V6.Prefix.mem global prefix);
  check (Ipaddr.V6.Prefix.mem (IPv6.NDPv6.src t mdns_v6) link);
  check (Ipaddr.V6.Prefix.mem (IPv6.NDPv6.src t Ipaddr.V6.link_nodes) link);
  check
    (Ipaddr.V6.Prefix.mem
       (IPv6.NDPv6.src t (Ipaddr.V6.of_string_exn "fe80::1"))
       link)

let () =
  let ({ Test.directory } as runner) =
    Test.runner (Filename.concat (Sys.getcwd ()) "_tests")
  in
  Format.printf "Run tests into %s\n%!" directory;
  let run name test =
    Format.printf "%s: %!" name;
    Test.run runner test;
    Format.printf "ok\n%!"
  in
  run "test00" test00; run "test01" test01; run "test02" test02
