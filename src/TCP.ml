exception Net_unreach
exception Closed_by_peer
exception Connection_refused

[@@@warning "-duplicate-definitions"]

module Notify = struct
  type 'a t = {
      queue: 'a Queue.t
    ; mutex: Miou.Mutex.t
    ; condition: Miou.Condition.t
  }

  let create () =
    {
      queue= Queue.create ()
    ; mutex= Miou.Mutex.create ()
    ; condition= Miou.Condition.create ()
    }

  let signal value t =
    Miou.Mutex.protect t.mutex @@ fun () ->
    (* NOTE(dinosaure): our [Miou.Mutex.protect] is not really here to protect
       (we use only one core) but much more to signal the [Miou.Condition.wait].
       Otherwise, we don't really signal. *)
    Queue.push value t.queue;
    Miou.Condition.signal t.condition

  let await t =
    Miou.Mutex.protect t.mutex @@ fun () ->
    while Queue.is_empty t.queue do
      Miou.Condition.wait t.condition t.mutex
    done;
    Queue.pop t.queue
end

let src = Logs.Src.create "mnet.tcp"

module Log = (val Logs.src_log src : Logs.LOG)

type limit = Unlimited | Fixed of int | Dynamic
type w = (unit, [ `Eof | `Msg of string ]) result Notify.t

type state = {
    mutable tcp: w Utcp.state
  ; ipv4: IPv4.t
  ; ipv6: IPv6.t
  ; eth: Ethernet.t
  ; queue: Utcp.output Queue.t
  ; outs: (Ipaddr.t * Ipaddr.t * Utcp.Segment.t) Queue.t
  ; accept: (int, accept) Hashtbl.t
  ; listened: (int, unit) Hashtbl.t
  ; limit: limit
  ; mutex: Miou.Mutex.t
  ; condition: Miou.Condition.t
  ; kill: bool ref
}

and accept =
  | Await of direct flow Miou.Computation.t
  | Pending of direct flow Queue.t

and 'k flow = { state: state; tags: Logs.Tag.set; flow: Utcp.flow; kind: 'k }
and buffer = Ring.t
and direct = Direct

and 'k kind =
  | Buffer : { len: int; limit: int option } -> buffer kind
  | Direct : direct kind

let connections (t : state) = Utcp.num_connections t.tcp

(* NOTE(dinosaure): on [read]/[write], we probably can save a bit of memory space,
   so we call [Mem.relieve] (only on the [Dynamic] mode) to help us to accept more
   incoming TCP/IP connections and segments. *)
let relieve (t : state) =
  match t.limit with Dynamic -> Mem.relieve () | Unlimited | Fixed _ -> ()

let[@inline always] now () =
  let now = Mkernel.clock_monotonic () in
  Mtime.of_uint64_ns (Int64.of_int now)

let encode state =
  let offloads = Ethernet.offloads state.eth in
  if Mkernel.Net.Offload.(mem tx_csum offloads) then
    Utcp.Segment.encode_and_partial_checksum_into
  else Utcp.Segment.encode_and_checksum_into

let write_without_interruption_ipv4 state (src, dst, seg) =
  let len = Utcp.Segment.length seg in
  let enc = encode state in
  let fn bstr =
    let cs = Cstruct.of_bigarray bstr in
    let src = Ipaddr.V4 src and dst = Ipaddr.V4 dst in
    enc (now ()) cs ~src ~dst seg
  in
  let pkt = IPv4.Writer.tcp state.ipv4 ~len fn in
  match IPv4.attempt_to_discover_destination state.ipv4 dst with
  | None ->
      Log.debug (fun m -> m "A packet is kept in our internal queue");
      Queue.push (Ipaddr.V4 src, Ipaddr.V4 dst, seg) state.outs
  | Some macaddr ->
      IPv4.write_directly state.ipv4 src (dst, macaddr) ~protocol:6 pkt

let write_ipv4 state (src, dst, seg) =
  let len = Utcp.Segment.length seg in
  let enc = encode state in
  let fn bstr =
    let cs = Cstruct.of_bigarray bstr in
    let src = Ipaddr.V4 src and dst = Ipaddr.V4 dst in
    enc (now ()) cs ~src ~dst seg
  in
  let pkt = IPv4.Writer.tcp state.ipv4 ~len fn in
  match IPv4.write state.ipv4 ~src dst ~protocol:6 pkt with
  | Ok () -> ()
  | Error `Route_not_found ->
      Log.err (fun m -> m "%a is unreachable" Ipaddr.V4.pp dst);
      raise Net_unreach

let write_ipv6 state (src, dst, seg) =
  let len = Utcp.Segment.length seg in
  let enc = encode state in
  let fn bstr =
    let cs = Cstruct.of_bigarray ~off:0 ~len bstr in
    let src = Ipaddr.V6 src and dst = Ipaddr.V6 dst in
    enc (now ()) cs ~src ~dst seg
  in
  match IPv6.write_directly state.ipv6 ~src dst ~protocol:6 ~len fn with
  | Ok () -> ()
  | Error `Packet_too_big ->
      Log.warn (fun m ->
          m "%a: packet too big (PMTU updated), relying on retransmission"
            Ipaddr.V6.pp dst)
  | Error (`Destination_unreachable _) ->
      Log.err (fun m -> m "%a is unreachable" Ipaddr.V6.pp dst);
      raise Net_unreach

let write_ip state (src, dst, seg) =
  match (src, dst) with
  | Ipaddr.V4 src, Ipaddr.V4 dst -> write_ipv4 state (src, dst, seg)
  | Ipaddr.V6 src, Ipaddr.V6 dst -> write_ipv6 state (src, dst, seg)
  | Ipaddr.V4 _, Ipaddr.V6 _ ->
      failwith "Impossible to write an IPv6 packet from an IPv4 host"
  | Ipaddr.V6 _, Ipaddr.V4 _ ->
      failwith "Impossible to write an IPv4 packet from an IPv6 host"

let write_without_interruption_ip state (src, dst, seg) =
  match (src, dst) with
  | Ipaddr.V4 src, Ipaddr.V4 dst ->
      write_without_interruption_ipv4 state (src, dst, seg)
  | Ipaddr.V6 src, Ipaddr.V6 dst -> write_ipv6 state (src, dst, seg)
  | Ipaddr.V4 _, Ipaddr.V6 _ ->
      failwith "Impossible to write an IPv6 packet from an IPv4 host"
  | Ipaddr.V6 _, Ipaddr.V4 _ ->
      failwith "Impossible to write an IPv4 packet from an IPv6 host"

let rec read (t : _ flow) =
  relieve t.state;
  match Utcp.recv t.state.tcp (now ()) t.flow with
  | Ok (tcp, [], c, segs) -> begin
      t.state.tcp <- tcp;
      List.iter (write_ip t.state) segs;
      match Notify.await c with
      | Ok () ->
          begin match Utcp.recv t.state.tcp (now ()) t.flow with
          | Ok (tcp, [], _c, segs) ->
              t.state.tcp <- tcp;
              List.iter (write_ip t.state) segs;
              read t
          | Ok (tcp, data, _c, segs) ->
              t.state.tcp <- tcp;
              List.iter (write_ip t.state) segs;
              Ok data
          | Error `Not_found -> Error `Refused
          | Error (`Bad_state (err, _state)) ->
              Log.err (fun m ->
                  m ~tags:t.tags "%a is under a bad state: %s" Utcp.pp_flow
                    t.flow err);
              Error `Refused
          | Error `Eof -> Error `Eof
          | Error (`Msg msg) ->
              Log.err (fun m ->
                  m ~tags:t.tags "%a error while read (second recv): %s"
                    Utcp.pp_flow t.flow msg);
              Error `Refused
          end
      | Error `Eof -> Error `Eof
      | Error (`Msg msg) ->
          Log.err (fun m ->
              m ~tags:t.tags "%a error from computation while recv: %s"
                Utcp.pp_flow t.flow msg);
          Error `Refused
    end
  | Ok (tcp, data, _c, segs) ->
      t.state.tcp <- tcp;
      List.iter (write_ip t.state) segs;
      Ok data
  | Error `Eof -> Error `Eof
  | Error (`Msg msg) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a error while read: %s" Utcp.pp_flow t.flow msg);
      Error `Refused
  | Error `Not_found -> Error `Refused
  | Error (`Bad_state (err, _state)) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a is under a bad state: %s" Utcp.pp_flow t.flow err);
      Error `Refused

let input (t : buffer flow) ?(off = 0) ?len buf =
  let len = match len with Some len -> len | None -> Bytes.length buf - off in
  if Ring.length t.kind = 0 then
    Result.iter (List.iter (Ring.push t.kind)) (read t);
  let len = Ring.peek_into_bytes t.kind ~off ~len buf in
  Ring.unsafe_shift t.kind len;
  len

let peek_into_bstr ke bstr ~off ~len =
  let dst_off = ref off and dst_len = ref len in
  let fn src ~off:src_off ~len:src_len =
    if !dst_len > 0 then begin
      let len = Int.min !dst_len src_len in
      Bstr.blit_from_bytes src ~src_off bstr ~dst_off:!dst_off ~len;
      dst_off := !dst_off + len;
      dst_len := !dst_len - len
    end
  in
  Ring.peek_into ke fn; !dst_off - off

let rec blit_into_bstr t bstr dst_off remaining = function
  | [] -> dst_off
  | str :: rest ->
      let len = String.length str in
      if len <= remaining then begin
        Bstr.blit_from_string str ~src_off:0 bstr ~dst_off ~len;
        blit_into_bstr t bstr (dst_off + len) (remaining - len) rest
      end
      else begin
        Bstr.blit_from_string str ~src_off:0 bstr ~dst_off ~len:remaining;
        Ring.push t.kind (String.sub str remaining (len - remaining));
        List.iter (Ring.push t.kind) rest;
        dst_off + remaining
      end

let read_bigarray (t : buffer flow) ?(off = 0) ?len bstr =
  let len = match len with Some len -> len | None -> Bstr.length bstr - off in
  if off < 0 || len < 0 || off > Bstr.length bstr - len then
    invalid_arg "TCP.read_bigarray";
  if Ring.length t.kind > 0 then begin
    let len = peek_into_bstr t.kind bstr ~off ~len in
    Ring.unsafe_shift t.kind len;
    len
  end
  else
    match read t with
    | Ok strs -> blit_into_bstr t bstr off len strs - off
    | Error _ -> 0

let rec really_input (t : buffer flow) off len buf =
  let len' = input t ~off ~len buf in
  if len' = 0 then raise End_of_file
  else if len - len' > 0 then really_input t (off + len') (len - len') buf

let really_input (t : buffer flow) ?(off = 0) ?len buf =
  let len = match len with None -> Bytes.length buf - off | Some len -> len in
  if off < 0 || len < 0 || off > Bytes.length buf - len then
    invalid_arg "TCP.really_input";
  if len > 0 then really_input t off len buf

let rec write t str off len =
  relieve t.state;
  match Utcp.send t.state.tcp (now ()) t.flow ~off ~len str with
  | Error `Not_found -> raise Connection_refused
  | Error (`Bad_state (err, _state)) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a is under bad state: %s" Utcp.pp_flow t.flow err);
      raise Closed_by_peer
  | Error (`Msg msg) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a error while write: %s" Utcp.pp_flow t.flow msg);
      raise Closed_by_peer
  | Ok (tcp, bytes_sent, c, segs) -> begin
      t.state.tcp <- tcp;
      List.iter (write_ip t.state) segs;
      Log.debug (fun m -> m ~tags:t.tags "write %d byte(s)" bytes_sent);
      if bytes_sent < len then
        let result = Notify.await c in
        match result with
        | Error `Eof -> raise Closed_by_peer
        | Error (`Msg msg) ->
            Log.err (fun m ->
                m ~tags:t.tags "%a error from condition while sending: %s"
                  Utcp.pp_flow t.flow msg);
            raise Closed_by_peer
        | Ok () ->
            if len - bytes_sent > 0 then
              write t str (off + bytes_sent) (len - bytes_sent)
    end

let write t ?(off = 0) ?len str =
  let default = String.length str - off in
  let len = Option.value ~default len in
  write t str off len

let write_without_interruption t ?(off = 0) ?len str =
  let default = String.length str - off in
  let len = Option.value ~default len in
  match Utcp.force_enqueue t.state.tcp (now ()) t.flow ~off ~len str with
  | Ok tcp -> t.state.tcp <- tcp
  | Error `Not_found -> raise Connection_refused
  | Error (`Bad_state (err, _state)) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a is under a bad state: %s" Utcp.pp_flow t.flow err);
      raise Connection_refused
  | Error (`Msg msg) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a error while write: %s" Utcp.pp_flow t.flow msg);
      raise Closed_by_peer

let _eof = Error `Eof
let _ok = Ok ()

let close t =
  match Utcp.close t.state.tcp (now ()) t.flow with
  | Ok (tcp, cs, segs) ->
      t.state.tcp <- tcp;
      List.iter (Notify.signal _eof) cs;
      List.iter (write_without_interruption_ip t.state) segs
      (* TODO(dinosaure): You should wait until the connection status is
         [Fin_wait_1], [Fin_wait_2], or [Closing] to be sure that the
         connection has been properly terminated.
         NOTE(dinosaure): we also must not emit effects here if we would
         like to use [Mnet.TCP.close] as a finalizer with [Miou.Ownership]. *)
  | Error (`Not_found | `Bad_state _) -> ()
  | Error (`Msg msg) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a error in close: %s" Utcp.pp_flow t.flow msg)

let shutdown t mode =
  match Utcp.shutdown t.state.tcp (now ()) t.flow mode with
  | Ok (tcp, cs, segs) ->
      t.state.tcp <- tcp;
      List.iter (Notify.signal _eof) cs;
      List.iter (write_ip t.state) segs
  | Error (`Msg msg) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a error in shutdown: %s" Utcp.pp_flow t.flow msg)
  | Error `Not_found -> ()
  | Error (`Bad_state (err, _state)) ->
      Log.err (fun m ->
          m ~tags:t.tags "%a is under a bad state: %s" Utcp.pp_flow t.flow err)

let peers { flow; _ } = Utcp.peers flow
let tags { tags; _ } = tags

let has_payload cs =
  let data_offset = (Cstruct.get_uint8 cs 12 lsr 4) * 4 in
  Cstruct.length cs > data_offset

let admit state ~src cs =
  if Cstruct.length cs < 14 then true (* not TCP *)
  else
    let flags = Cstruct.get_uint8 cs 13 in
    let is_initial_syn = flags land 0x02 <> 0 && flags land 0x10 = 0 in
    let local_port = Cstruct.BE.get_uint16 cs 2 in
    let connections () = connections state in
    let ignored reason =
      let remote_port = Cstruct.BE.get_uint16 cs 0 in
      Log.warn (fun m ->
          m "SYN from %a:%d to *:%d silently ignored (%s, %d active flow(s))"
            Ipaddr.pp src remote_port local_port reason (connections ()));
      false
    in
    match state.limit with
    | Unlimited -> true
    | Fixed max ->
        (not is_initial_syn)
        || (not (Hashtbl.mem state.listened local_port))
        || connections () < max
        || ignored "max flows reached"
    | Dynamic when is_initial_syn ->
        (not (Hashtbl.mem state.listened local_port))
        || Mem.accept_conn ()
        || ignored "not enough memory"
    | Dynamic ->
        (* NOTE(dinosaure): segments without payload must always be handled:
           they acknowledge what we sent and allow us to release memory. *)
        (not (has_payload cs))
        || Mem.accept_data ~len:(Cstruct.length cs)
        || begin
          Log.debug (fun m ->
              m "Segment from %a ignored (not enough memory)" Ipaddr.pp src);
          false
        end

let handler state ~reassembled src dst payload =
  Log.debug (fun m -> m "New TCP packet (%a -> %a)" Ipaddr.pp src Ipaddr.pp dst);
  let cs = Cstruct.of_bigarray payload in
  let offloads = Ethernet.offloads state.eth in
  let validate_checksum =
    (* NOTE(dinosaure): we must verify the checksum if we have a reassembled
       packet or if [rx_csum] is not set for the given net device. *)
    reassembled = true
    || Mkernel.Net.Offload.(mem rx_csum offloads) = false
  in
  Log.debug (fun m ->
      m "@[<hov>%a@]" (Hxd_string.pp Hxd.default) (Cstruct.to_string cs));
  if admit state ~src cs then begin
    let tcp, evs, segs =
      Utcp.handle_buf ~validate_checksum state.tcp (now ()) ~src ~dst cs
    in
    state.tcp <- tcp;
    let fn = function
      | `Established (flow, `Passive) ->
          let (_, src_port), (ipaddr, port) = Utcp.peers flow in
          Log.debug (fun m ->
              m "established connection with %a:%d" Ipaddr.pp ipaddr port);
          let tags = IPv4.tags state.ipv4 Logs.Tag.empty in
          let tags = Logs.Tag.add Mnet_tags.tcp (ipaddr, port) tags in
          let flow = { state; tags; flow; kind= Direct } in
          begin match Hashtbl.find state.accept src_port with
          | Await c ->
              Hashtbl.remove state.accept src_port;
              Log.debug (fun m ->
                  m "transmit the new incoming TCP connection to the handler");
              ignore (Miou.Computation.try_return c flow)
          | Pending q ->
              if Queue.length q < 1024 then Queue.push flow q
                (* TODO(dinosaure): we only accept 1024 pending established
                   connections. We should respond to the client if we reach
                   this limit.
                   XXX(hannes): not convinced by this hard limit. *)
          | exception Not_found ->
              let q = Queue.create () in
              Queue.push flow q;
              Hashtbl.add state.accept src_port (Pending q)
          end
      | `Established (flow, `Active c) ->
          Notify.signal _ok c;
          Log.debug (fun m -> m "connection established (%a)" Utcp.pp_flow flow)
      | `Received (_, what, c) ->
          let ev = match what with `Eof -> _eof | `Data -> _ok in
          Notify.signal ev c
      | `Send (_, c) -> Notify.signal _ok c
      | `Drop (_, cs) -> List.iter (Notify.signal _eof) cs
    in
    List.iter fn evs;
    Log.debug (fun m -> m "%d segment(s) produced" (List.length segs));
    let fn out =
      try write_without_interruption_ip state out
      with _ -> Queue.push out state.queue
    in
    List.iter fn segs
  end

exception Timeout

let with_timeout ts fn =
  let prm0 = Miou.async @@ fun () -> Mkernel.sleep ts; raise Timeout in
  let prm1 = Miou.async @@ fn in
  match Miou.await_first [ prm0; prm1 ] with
  | Error Timeout -> `Timeout
  | Error exn -> raise exn
  | Ok value -> value

let or_killed (state : state) () =
  Miou.Mutex.protect state.mutex @@ fun () ->
  while not !(state.kill) do
    Miou.Condition.wait state.condition state.mutex
  done;
  `Kill

let rec transfer state acc =
  match Queue.pop state.queue with
  | exception Queue.Empty -> acc
  | out -> transfer state (out :: acc)

let rec daemon state n =
  match with_timeout 100_000_000 (or_killed state) with
  | `Kill ->
      let handler's_outs = transfer state [] in
      let pending_outs = List.of_seq (Queue.to_seq state.outs) in
      let _tcp, _drop, outs = Utcp.timer state.tcp (now ()) in
      let outs = List.rev_append pending_outs outs in
      let outs = List.rev_append handler's_outs outs in
      Log.debug (fun m ->
          m "Write %d remaining TCP packet(s)" (List.length outs));
      let fn out =
        try write_ip state out with Net_unreach -> () | _exn -> ()
      in
      List.iter fn outs
  | `Timeout ->
      let handler's_outs = transfer state [] in
      let pending_outs = List.of_seq (Queue.to_seq state.outs) in
      Queue.clear state.outs;
      let tcp, drops, outs = Utcp.timer state.tcp (now ()) in
      state.tcp <- tcp;
      let outs = List.rev_append pending_outs outs in
      let outs = List.rev_append handler's_outs outs in
      let fn out =
        Log.debug (fun m -> m "write new TCP packet from daemon");
        try write_ip state out with
        | Net_unreach ->
            let _, dst, _ = out in
            Log.err (fun m -> m "Network unreachable for %a" Ipaddr.pp dst)
        | exn ->
            let src, dst, _ = out in
            Log.err (fun m ->
                m "Unexpected exception (%a -> %a): %s" Ipaddr.pp src Ipaddr.pp
                  dst (Printexc.to_string exn))
      in
      List.iter fn outs;
      let fn (_id, err, rcv, snd) =
        let err =
          match err with
          | `Retransmission_exceeded -> `Msg "retransmission exceeded"
          | `Timer_2msl -> `Eof
          | `Timer_connection_established -> `Eof
          | `Timer_fin_wait_2 -> `Eof
        in
        let err = Error err in
        Notify.signal err rcv; Notify.signal err snd
      in
      List.iter fn drops;
      daemon state (n + 1)

type listen = Listen of int [@@unboxed]

let cast : type k. k kind -> direct flow -> k flow =
 fun kind flow ->
  match kind with
  | Direct -> flow
  | Buffer { len; limit } -> { flow with kind= Ring.create ~limit len }

(* TODO(dinosaure): clean-up [state.accept] if [accept] is cancelled. *)
let accept : type k. kind:k kind -> state -> listen -> k flow =
 fun ~kind state (Listen port) ->
  if not (Hashtbl.mem state.listened port) then
    Fmt.invalid_arg "*:%d is not bound" port;
  match Hashtbl.find state.accept port with
  | exception Not_found ->
      Log.debug (fun m -> m "Add waiter for *:%d" port);
      let c = Miou.Computation.create () in
      Hashtbl.add state.accept port (Await c);
      Miou.Computation.await_exn c |> cast kind
  | Await c ->
      Log.debug (fun m -> m "Waiter already exists for *:%d" port);
      Miou.Computation.await_exn c |> cast kind
  | Pending q -> begin
      Log.debug (fun m ->
          m "Pending established connections (%d)" (Queue.length q));
      match (Queue.pop q, kind) with
      | exception Queue.Empty ->
          let c = Miou.Computation.create () in
          Hashtbl.replace state.accept port (Await c);
          Miou.Computation.await_exn c |> cast kind
      | flow, Direct -> flow
      | flow, Buffer { len; limit } ->
          { flow with kind= Ring.create ~limit len }
    end

let listen state port =
  let tcp = Utcp.start_listen state.tcp port in
  state.tcp <- tcp;
  Hashtbl.replace state.listened port ();
  Listen port

let unlisten state (Listen port) =
  let tcp = Utcp.stop_listen state.tcp port in
  state.tcp <- tcp;
  Hashtbl.remove state.listened port

type daemon = {
    condition: Miou.Condition.t
  ; mutex: Miou.Mutex.t
  ; prm: unit Miou.t
  ; kill: bool ref
  ; connections: unit -> int
}

let limit_of_max = function
  | Some None -> Unlimited
  | Some (Some max) -> Fixed max
  | None when Mem.heap = 0 -> Unlimited
  | None -> Dynamic

let create ~name eth ?max ipv4 ipv6 =
  let mtu = Ethernet.mtu eth in
  let offloads = Ethernet.offloads eth in
  let max_frame = Ethernet.max_frame eth in
  let tso = Int.min 65535 (max_frame - 14) in
  let tso_v4 = if Mkernel.Net.Offload.(mem tx_tso4 offloads) then tso else 0 in
  let tso_v6 = 0 in
  let sndbuf = 256 * 1024
  and rcvbuf = 256 * 1024 in
  (* NOTE(dinosaure): [sndbuf]/[rcvbuf] values were decided when we introduced
     offload support (checksum and segmentation) to be able to have a good
     throughput. It seems that these values are ok but we definitely should
     take a look again. TODO! *)
  let tcp =
    Utcp.empty ~mtu ~tso_v4 ~tso_v6 ~sndbuf ~rcvbuf Notify.create name
  in
  let accept = Hashtbl.create 0x10 in
  let mutex = Miou.Mutex.create () in
  let condition = Miou.Condition.create () in
  let kill = ref false in
  let state =
    {
      tcp
    ; eth
    ; ipv4
    ; ipv6
    ; queue= Queue.create ()
    ; mutex
    ; condition
    ; accept
    ; listened= Hashtbl.create 0x7ff
    ; limit= limit_of_max max
    ; outs= Queue.create ()
    ; kill
    }
  in
  let prm = Miou.async (fun () -> daemon state 0) in
  let connections () = connections state in
  Mem.register connections;
  let daemon = { condition; mutex; prm; kill; connections } in
  (daemon, state)

let kill (daemon : daemon) =
  let finally () = Mem.unregister daemon.connections in
  Fun.protect ~finally @@ fun () ->
  begin
    Miou.Mutex.protect daemon.mutex @@ fun () ->
    daemon.kill := true;
    Miou.Condition.broadcast daemon.condition
  end;
  Miou.await_exn daemon.prm

let connect : type k. kind:k kind -> state -> Ipaddr.t * int -> k flow =
 fun ~kind state (dst, dst_port) ->
  let src =
    match dst with
    | Ipaddr.V4 dst -> Ipaddr.V4 (IPv4.src state.ipv4 ~dst)
    | Ipaddr.V6 dst -> Ipaddr.V6 (IPv6.src state.ipv6 ~dst)
  in
  let tags = IPv4.tags state.ipv4 Logs.Tag.empty in
  let tags = Logs.Tag.add Mnet_tags.tcp (dst, dst_port) tags in
  let tcp, flow, c, seg =
    match Utcp.connect ~src ~dst ~dst_port state.tcp (now ()) with
    | Ok (tcp, flow, c, seg) -> (tcp, flow, c, seg)
    | Error (`Msg _msg) -> raise Connection_refused
  in
  state.tcp <- tcp;
  write_ip state seg;
  Log.debug (fun m -> m ~tags "Waiting for a TCP handshake");
  let kind : k =
    match kind with
    | Buffer { len; limit } -> Ring.create ~limit len
    | Direct -> Direct
  in
  match Notify.await c with
  | Ok () -> { state; flow; tags; kind }
  | Error `Eof ->
      Log.err (fun m ->
          m ~tags "%a error established connection (timeout)" Utcp.pp_flow flow);
      raise Connection_refused
  | Error (`Msg msg) ->
      Log.err (fun m ->
          m ~tags "%a error established connection: %s" Utcp.pp_flow flow msg);
      raise Connection_refused

let unsafe_to_bufferize ?(limit = Some 0x2000) len =
  cast (Buffer { len; limit })

let buffer ?(limit = Some 0x2000) len = Buffer { len; limit }
let direct : direct kind = Direct
