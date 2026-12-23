(** A memory policy for TCP/IP stacks.

    It's easy to exhaust the memory when we have many incoming TCP/IP
    connections. This module provides a policy to accept or not new incoming
    TCP/IP connections and new incoming TCP/IP segments according to the state
    of the memory (our OCaml garbage collector and our C heap). The goal is to
    avoid an [Out_of_memory] exception as far as possible. However, it concerns
    only our TCP/IP stack: the application side (like HTTP, SSH or TLS) is
    {b not} really taken into account per TCP/IP connections. *)

type conns = unit -> int
(** [conns] is a function which returns the current number of connections of a
    TCP/IP stack. *)

val heap : int
(** [heap] is the size of the heap in bytes *)

(** {2 Registration.}

    When a new TCP/IP stack is allocated, we must {!val:register} its counter
    of active connections {!type:conns}. And when we kill this TCP/IP stack,
    we also need to {!val:unregister} it. *)

val register : conns -> unit
val unregister : conns -> unit

(** {2 TCP/IP connections and memory.} *)

val accept_conn : unit -> bool
(** [accept_conn ()] returns [true] if the unikernel has enough memory to
    handle a new TCP/IP connection. In that case, it also reserves some memory
    for it, so it must be called only once per received [SYN]. *)

val accept_data : len:int -> bool
(** [accept_data ~len] returns [true] if the unikernel has enough memory to
    keep the incoming data (before the application side uses it). Even if
    available memory is small, it still accepts a few segments. *)

val relieve : unit -> unit
(** [relieve ()] calls a [Gc.compact] if needed (and not too often). *)
