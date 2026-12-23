type conns = unit -> int

let _1s = 1_000_000_000
let _1us = 1_000
let sndbuf = 256 and rcvbuf = 256 (* NOTE(dinosaure): see also [TCP.ml], must be in-sync. *)
let heap = Mkernel.heap_size ()
let word = 8 (* 64-bit machine *)
let worst_conn = (sndbuf * 1024) + (rcvbuf * 1024) + (rcvbuf * 1024)
(* NOTE(dinosaure): [worst_conn] is when:
   - the [sndbuf] of the TCP/IP connection is full
   - the [rcvbuf] of the TCP/IP connection is full
   - the application holds a copy of [rcvbuf]
 *)
let average_conn = 128 * 1024
let stacks : conns list ref = ref []
let register conns = stacks := conns :: !stacks
let unregister conns = stacks := List.filter (( != ) conns) !stacks
let conns () = List.fold_left (fun acc fn -> acc + fn ()) 0 !stacks

let available () =
  let { Mkernel.Stats.free_words; _ } = Mkernel.Stats.malloc () in
  free_words * word

let reclaim =
  let next = ref 0 in
  fun () ->
    let t0 = Mkernel.clock_monotonic () in
    if t0 >= !next then begin
      Gc.compact ();
      let t1 = Mkernel.clock_monotonic () in
      next := t1 + (4 * (t1 - t0))
    end

let ensure threshold =
  let enough () =
    let available = available () in
    (* NOTE(dinosaure):
       - [available >= threshold] is [true] when we have enough for current
         connections (the usual case)
       - [available / worst_conn >= conns ()] is [true] when we have enough to
         keep the same number of active connections in the worst case. We do
         such test when we are below the [threshold]. *)
    available >= threshold
    || available / worst_conn >= conns () in
  if not (enough ())
  then begin reclaim (); enough () end
  else true

let accept_conn =
  let since = ref 0
  and conns_accepted = ref 0 in
  fun () ->
    let now = Mkernel.clock_monotonic () in
    if now - !since >= _1s
    then begin since := now; conns_accepted := 0 end;
    let reserved = !conns_accepted * average_conn in
    let accepted = ensure ((heap / 2) + reserved) in
    if accepted then incr conns_accepted;
    accepted

let accept_data =
  let next = ref 0 in
  fun ~len ->
    (* NOTE(dinosaure): it's an **empirical** margin for our application. *)
    if not (ensure (heap / 3))
    then begin
      let now = Mkernel.clock_monotonic () in
      (* NOTE(dinosaure): here, we would like to test if our application
         consumed our previous segment (if we assume that we should consume 1
         byte of this previous segment per 1us). If it's [true], we continue to
         accept and set a new approximative deadline for the current segment of
         [len] bytes. In the worst scenario, we limit our incoming throughput
         to ~1MB/s. We can not refuse everything: a segment can be the missing
         one and we must accept some. *)
      let accepted = now >= !next in
      if accepted then next := now + (len * _1us);
      accepted
    end else true

let relieve () = ignore (ensure (heap / 3))
