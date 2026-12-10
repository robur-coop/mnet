module SBstr = Slice_bstr
open Test

module Key = struct
  type t = int

  let equal = Int.equal
  let hash = Hashtbl.hash
end

module F = Fragments.Make (Key)

let s = 1_000_000_000
let key = 42

let fragment t ~now ~off ~last str =
  let len = String.length str in
  F.insert ~now t key ~off ~len ~last (SBstr.of_string str)

let payload = function
  | Some (_, Fragments.Slice slice) -> Some (SBstr.to_string slice)
  | Some (_, Fragments.String str) -> Some str
  | None -> None

let test00 =
  let description =
    {text|An unfragmented packet is not a fragment of a cached entry|text}
  in
  Test.test ~title:"test00" ~description @@ fun () ->
  let t = F.create () in
  check (fragment t ~now:0 ~off:8 ~last:false "x" = None);
  (* while the entry is fresh, and once it is too old *)
  let pkt = fragment t ~now:s ~off:0 ~last:true "hello" in
  check (payload pkt = Some "hello");
  let pkt = fragment t ~now:(11 * s) ~off:0 ~last:true "hello" in
  check (payload pkt = Some "hello")

let test01 =
  let description = {text|Fragments are still reassembled|text} in
  Test.test ~title:"test01" ~description @@ fun () ->
  let t = F.create () in
  check (fragment t ~now:0 ~off:0 ~last:false "01234567" = None);
  (* an unfragmented packet in between does not disturb the entry *)
  let pkt = fragment t ~now:0 ~off:0 ~last:true "hello" in
  check (payload pkt = Some "hello");
  let pkt = fragment t ~now:s ~off:8 ~last:true "89" in
  check (payload pkt = Some "0123456789")

let () =
  let tests = [ test00; test01 ] in
  let ({ Test.directory } as runner) =
    Test.runner (Filename.concat (Sys.getcwd ()) "_tests")
  in
  let run idx test =
    let idx = succ idx in
    Format.printf "test%02d: %!" idx;
    Test.run runner test;
    Format.printf "ok\n%!"
  in
  Format.printf "Run tests into %s\n%!" directory;
  List.iteri run tests
