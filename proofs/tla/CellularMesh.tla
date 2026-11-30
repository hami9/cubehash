---------------------------- MODULE CellularMesh ----------------------------
(***************************************************************************)
(* Two CellularMesh peers over an asynchronous network that reorders,      *)
(* duplicates and delays without bound (`net` only grows, except when a    *)
(* rollback provably destroys the packet).                                 *)
(*                                                                         *)
(* A MAC-protected packet is accepted only by a peer holding the same      *)
(* chain state, so keys are modelled by the full history `chain`.          *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
  Senders,          \* subset of {"a","b"} allowed to send
  Hoppers,          (* subset of {"a","b"} allowed to start an epoch hop *)
  MaxSeq, MaxEpoch, MaxSends,
  Guard,            \* TRUE: receive refuses while a transition is pending (the fix)
  GuardHop,         \* TRUE: the RX epoch hop refuses as well (the fix)
  FreeRollback      \* TRUE: rollback at any time; FALSE: only if the packet is destroyed first

VARIABLES st, net, sends
vars == <<st, net, sends>>

P == {"a", "b"}
Other(p) == IF p = "a" THEN "b" ELSE "a"
None == [tag |-> "none"]

(* Chain entries: message ids are below 100; a hop started by p is HopId(p, e), because each side
   uses its own fresh ephemeral key. *)
HopId(p, e) == (IF p = "a" THEN 100 ELSE 200) + e
Msgs(c) == SelectSeq(c, LAMBDA x : x < 100)

Init ==
  /\ st = [p \in P |-> [seq |-> 0, epoch |-> 0, chain |-> <<>>, pend |-> None]]
  /\ net = {}
  /\ sends = 0

Pkt(p, id) == [tag |-> "pkt", from |-> p, id |-> id, seq |-> st[p].seq + 1,
               epoch |-> st[p].epoch, chain |-> st[p].chain]

BeginSend(p) ==
  /\ p \in Senders /\ sends < MaxSends /\ st[p].seq < MaxSeq
  /\ st[p].pend = None
  /\ sends' = sends + 1
  /\ st' = [st EXCEPT ![p].pend = Pkt(p, sends + 1)]
  /\ net' = net \cup {Pkt(p, sends + 1)}

(* receive_authenticated / decrypt_zero_oracle success path *)
Receive(p) ==
  \E m \in net :
    /\ m.tag = "pkt" /\ m.from = Other(p)
    /\ m.seq = st[p].seq + 1 /\ m.epoch = st[p].epoch /\ m.chain = st[p].chain
    /\ Guard => st[p].pend = None
    /\ st' = [st EXCEPT ![p].seq = m.seq, ![p].chain = Append(@, m.id)]
    /\ net' = net \cup {[tag |-> "ack", from |-> p, id |-> m.id]}
    /\ UNCHANGED sends

CommitAck(p) ==
  /\ st[p].pend # None
  /\ [tag |-> "ack", from |-> Other(p), id |-> st[p].pend.id] \in net
  /\ st' = [st EXCEPT ![p].seq = st[p].pend.seq,
                      ![p].chain = Append(@, st[p].pend.id),
                      ![p].pend = None]
  /\ UNCHANGED <<net, sends>>

Rollback(p) ==
  /\ st[p].pend # None
  /\ \/ FreeRollback /\ UNCHANGED net
     \/ /\ ~FreeRollback
        /\ [tag |-> "ack", from |-> Other(p), id |-> st[p].pend.id] \notin net
        /\ net' = net \ {st[p].pend}
  /\ st' = [st EXCEPT ![p].pend = None]
  /\ UNCHANGED sends

HopTx(p) ==
  /\ p \in Hoppers /\ st[p].epoch < MaxEpoch /\ st[p].pend = None
  /\ LET e == st[p].epoch + 1 IN
       /\ st' = [st EXCEPT ![p].epoch = e, ![p].chain = Append(@, HopId(p, e))]
       /\ net' = net \cup {[tag |-> "hop", from |-> p, epoch |-> e]}
  /\ UNCHANGED sends

HopRx(p) ==
  \E m \in net :
    /\ m.tag = "hop" /\ m.from = Other(p) /\ m.epoch = st[p].epoch + 1
    /\ GuardHop => st[p].pend = None
    /\ st' = [st EXCEPT ![p].epoch = m.epoch, ![p].chain = Append(@, HopId(m.from, m.epoch))]
    /\ UNCHANGED <<net, sends>>

Next == \E p \in P : BeginSend(p) \/ Receive(p) \/ CommitAck(p) \/ Rollback(p)
                       \/ HopTx(p) \/ HopRx(p)

Spec == Init /\ [][Next]_vars
Fair == Spec /\ \A p \in P : WF_vars(Receive(p)) /\ WF_vars(CommitAck(p)) /\ WF_vars(HopRx(p))

----------------------------------------------------------------------------
TypeOK == \A p \in P : st[p].seq \in 0..MaxSeq /\ st[p].epoch \in 0..MaxEpoch

(* pending.next_sequence = sequence + 1, staged on the current state *)
PendingInv == \A p \in P : st[p].pend # None =>
  /\ st[p].pend.seq = st[p].seq + 1
  /\ st[p].pend.epoch = st[p].epoch
  /\ st[p].pend.chain = st[p].chain

(* every message id is applied at most once *)
NoReplay == \A p \in P : \A i, j \in 1..Len(st[p].chain) :
  i # j => st[p].chain[i] # st[p].chain[j]

(* peers at the same point hold the same keys *)
KeyAgreement ==
  (st["a"].seq = st["b"].seq /\ st["a"].epoch = st["b"].epoch) => st["a"].chain = st["b"].chain

(* a peer is at most one message behind, and then it still holds the matching pending; hops may
   have been added to the chain since *)
NoDesync == \A p \in P : LET q == Other(p) IN
  st[p].seq > st[q].seq =>
    /\ st[p].seq = st[q].seq + 1
    /\ st[q].pend # None
    /\ Msgs(st[p].chain)[Len(Msgs(st[p].chain))] = st[q].pend.id

Monotone == [][\A p \in P : st'[p].seq \in {st[p].seq, st[p].seq + 1}
                         /\ st'[p].epoch >= st[p].epoch]_vars

(* without rollback every send is eventually resolved *)
Resolves == \A p \in P : (st[p].pend # None) ~> (st[p].pend = None)
=============================================================================
