module R = IPv6__Routers
open Test

let s = 1_000_000_000
let gateway = Ipaddr.V6.of_string_exn "fe80::1"
let router = Ipaddr.V6.of_string_exn "fe80::2"
let all_nodes = Ipaddr.V6.link_nodes

let ra ~lifetime =
  {
    R.RA.current_hop_limit= 64
  ; preference= 0
  ; router_lifetime= lifetime
  ; reachable_time= None
  ; retrans_timer= None
  ; slla= None
  ; lmtu= None
  ; prefix= []
  }

let test00 =
  let description = {text|An expired router is removed, others are kept|text} in
  Test.test ~title:"test00" ~description @@ fun () ->
  let t = R.make ~gateway 16 in
  let _, t = R.tick t ~now:0 (`RA (router, all_nodes, ra ~lifetime:10)) in
  let deleted, t = R.tick t ~now:(5 * s) `Tick in
  check (deleted = []);
  check (R.mem t router && R.mem t gateway);
  let deleted, t = R.tick t ~now:(20 * s) `Tick in
  check (deleted = [ router ]);
  check ((not (R.mem t router)) && R.mem t gateway);
  let deleted, _ = R.tick t ~now:(21 * s) `Tick in
  check (deleted = [])

let () =
  let tests = [ test00 ] in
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
