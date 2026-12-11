open Test

(* An IPv4 packet with [opt] as options. *)
let packet ?(opt = "") payload =
  let hdr = 20 + String.length opt in
  let buf = Bytes.make hdr '\000' in
  Bytes.set_uint8 buf 0 (0x40 lor (hdr / 4));
  Bytes.set_uint16_be buf 2 (hdr + String.length payload);
  Bytes.blit_string opt 0 buf 20 (String.length opt);
  let chk = Utcp.Checksum.digest_string ~off:0 ~len:hdr (Bytes.to_string buf) in
  Bytes.set_uint16_be buf 10 chk;
  Slice_bstr.of_string (Bytes.to_string buf ^ payload)

let payload_of slice =
  let pkt, payload = Result.get_ok (IPv4.Packet.decode slice) in
  let len = IPv4.Packet.payload_length pkt in
  Slice_bstr.sub_string payload ~off:0 ~len

let test00 =
  let description = {text|The payload of a packet with options|text} in
  Test.test ~title:"test00" ~description @@ fun () ->
  check (payload_of (packet "hello") = "hello");
  check (payload_of (packet ~opt:"\001\001\001\001" "hello") = "hello")

let () =
  let ({ Test.directory } as runner) =
    Test.runner (Filename.concat (Sys.getcwd ()) "_tests")
  in
  Format.printf "Run tests into %s\n%!" directory;
  Format.printf "test01: %!";
  Test.run runner test00;
  Format.printf "ok\n%!"
