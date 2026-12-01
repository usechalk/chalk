------------------------------ MODULE AdUsernameAllocation ------------------------------
(***************************************************************************)
(* Login-name and DN allocation for new directory accounts, on Active    *)
(* Directory (sAMAccountName, CN=<display name>) and on OpenLDAP (uid,    *)
(* uid=<login>).                                                           *)
(*                                                                         *)
(* Models: generate_sam_account_name and allocate_dn                       *)
(* (crates/ad-sync/src/username.rs), the naming tables of DirectoryFlavor *)
(* (crates/ad-sync/src/flavor.rs), and the create loop in AdSyncEngine    *)
(* (crates/ad-sync/src/sync.rs) that retries a create the directory       *)
(* refused as already taken, with the refused name added to the taken     *)
(* set.                                                                    *)
(*                                                                         *)
(* A name is the first initial plus the family name (lowercased, letters  *)
(* and digits only), or FallbackBase when that is empty; it is truncated  *)
(* to MaxSamLen; on a collision the smallest counter n >= FirstSuffix     *)
(* whose candidate (base truncated to make room, then n) is free wins.    *)
(* Collisions are checked case-insensitively against every name Chalk     *)
(* manages; names of accounts Chalk did not create are invisible to it    *)
(* until a create is refused. AD refuses a taken sAMAccountName anywhere  *)
(* in the domain itself; OpenLDAP enforces no uid uniqueness, so the      *)
(* client searches for the uid before the add and treats a hit as taken. *)
(* Where the RDN is the display name (AD) it becomes "display (sam)" when *)
(* that DN is taken (or a create was refused); where the RDN is the login *)
(* (OpenLDAP) it is unique whenever the login is.                         *)
(*                                                                         *)
(* Abstractions: names are already lowercased; one run at a time          *)
(* (DirectorySyncRun); the users are visited in any order; the flavour is *)
(* fixed for a behaviour and TLC explores both.                            *)
(* Properties: no two accounts (Chalk's or anyone's) share a login name   *)
(* or a DN; every name is 1..MaxSamLen characters; a user gives up after  *)
(* MaxCreateAttempts refusals; the allocator agrees with the literal      *)
(* AllocationCases the Rust test also checks; every user is eventually    *)
(* created when fewer than MaxCreateAttempts of their candidates are      *)
(* hidden.                                                                 *)
(***************************************************************************)
\* @covers crates/ad-sync/src/username.rs
\* @covers crates/ad-sync/src/sync.rs
\* @covers crates/ad-sync/src/flavor.rs
EXTENDS Naturals, FiniteSets, Sequences, TLC

\* ---- Conformance definitions: literal, and read by the Rust tests --------
MaxSamLen         == 20
FirstSuffix       == 2
FallbackBase      == "user"
MaxCreateAttempts == 5
\* <<given initial, family, taken names, expected sAMAccountName>>
AllocationCases ==
    { <<"j", "doe", {}, "jdoe">>,
      <<"j", "doe", {"jdoe"}, "jdoe2">>,
      <<"j", "doe", {"jdoe", "jdoe2", "jdoe3"}, "jdoe4">>,
      <<"a", "bartholomewsonstein", {}, "abartholomewsonstein">>,
      <<"a", "bartholomewsonstein", {"abartholomewsonstein"}, "abartholomewsonstei2">>,
      <<"a", "bartholomewsonsteiner", {}, "abartholomewsonstein">>,
      <<"", "", {}, "user">>,
      <<"", "", {"user"}, "user2">>,
      <<"j", "doe", {"jdoe", "jdoe2", "jdoe3", "jdoe4", "jdoe5", "jdoe6", "jdoe7", "jdoe8", "jdoe9"}, "jdoe10">> }
\* Naming, per directory flavour (DirectoryFlavor): the login attribute, the
\* RDN attribute, whether the server itself refuses a login held anywhere,
\* and whether the client searches for the login before an add.
LoginAttr               == [active_directory |-> "sAMAccountName", openldap |-> "uid"]
RdnAttr                 == [active_directory |-> "CN", openldap |-> "uid"]
ServerRefusesTakenLogin == [active_directory |-> TRUE, openldap |-> FALSE]
SearchesLoginFirst      == [active_directory |-> FALSE, openldap |-> TRUE]

\* ---- The allocator --------------------------------------------------------
Take(s, k) == IF Len(s) <= k THEN s ELSE SubSeq(s, 1, k)
Base(g, f) == IF Take(g, 1) \o f = "" THEN FallbackBase ELSE Take(g, 1) \o f
Candidate(b, n) ==
    IF n < FirstSuffix THEN Take(b, MaxSamLen)
    ELSE Take(b, MaxSamLen - Len(ToString(n))) \o ToString(n)
\* Counters beyond this never matter in a finite model.
MaxCounter == 30
Allocate(g, f, taken) ==
    LET b == Base(g, f)
        free == {n \in {1} \cup (FirstSuffix..MaxCounter) : Candidate(b, n) \notin taken}
    IN Candidate(b, CHOOSE n \in free : \A m \in free : n <= m)

ASSUME \A c \in AllocationCases : Allocate(c[1], c[2], c[3]) = c[4]

\* ---- The create loop -----------------------------------------------------
\* The scenario: two "John Doe"s in one OU (same base name, same CN), a user
\* with no usable name at all, and a user whose CN collides with an account
\* Chalk did not create; an unmanaged account also holds "jdoe2".
Users   == {"u1", "u2", "u3", "u4"}
Given   == [u \in Users |-> CASE u = "u1" -> "j" [] u = "u2" -> "j" [] u = "u3" -> "" [] u = "u4" -> "j"]
Family  == [u \in Users |-> CASE u = "u1" -> "doe" [] u = "u2" -> "doe" [] u = "u3" -> "" [] u = "u4" -> "smith"]
Display == [u \in Users |-> CASE u = "u1" -> "John Doe" [] u = "u2" -> "John Doe" [] u = "u3" -> "-" [] u = "u4" -> "Jane Smith"]
OuOf    == [u \in Users |-> "o1"]
HiddenSams == {"jdoe2"}
HiddenDns  == {<<"o1", "CN", "Jane Smith">>}

VARIABLES kind,      \* the directory flavour: fixed for the behaviour
          sam,       \* user -> allocated login name, or "" while not created
          dn,        \* user -> allocated DN <<ou, rdn attribute, rdn value>>, or <<>> while not created
          refused,   \* user -> names the directory refused for this user (this run)
          attempts,  \* user -> create attempts so far
          gaveUp     \* users that hit MaxCreateAttempts

vars == <<kind, sam, dn, refused, attempts, gaveUp>>

TypeOK ==
    /\ kind \in DOMAIN RdnAttr
    /\ sam \in [Users -> STRING]
    /\ dn \in [Users -> Seq(STRING)]
    /\ attempts \in [Users -> 0..MaxCreateAttempts]
    /\ gaveUp \subseteq Users

Init ==
    /\ kind \in DOMAIN RdnAttr
    /\ sam = [u \in Users |-> ""]
    /\ dn = [u \in Users |-> <<>>]
    /\ refused = [u \in Users |-> {}]
    /\ attempts = [u \in Users |-> 0]
    /\ gaveUp = {}

Created == {u \in Users : sam[u] # ""}
ManagedSams == {sam[u] : u \in Created}
ManagedDns == {dn[u] : u \in Created}

\* allocate_dn: an RDN that is the login is unique with it. Otherwise the
\* display name, unless that DN is already taken by a managed account or this
\* user has had a create refused.
AllocDn(u, s) ==
    IF RdnAttr[kind] = LoginAttr[kind] THEN <<OuOf[u], RdnAttr[kind], s>>
    ELSE IF <<OuOf[u], RdnAttr[kind], Display[u]>> \notin ManagedDns /\ refused[u] = {}
    THEN <<OuOf[u], RdnAttr[kind], Display[u]>>
    ELSE <<OuOf[u], RdnAttr[kind], Display[u] \o " (" \o s \o ")">>

\* A login held by an account Chalk did not create is refused, by the server
\* or by the client's search before the add.
LoginRefused(s) ==
    s \in HiddenSams /\ (ServerRefusesTakenLogin[kind] \/ SearchesLoginFirst[kind])

TryCreate(u) ==
    /\ u \notin Created \cup gaveUp
    /\ UNCHANGED kind
    /\ LET s == Allocate(Given[u], Family[u], ManagedSams \cup refused[u])
           d == AllocDn(u, s)
       IN /\ attempts' = [attempts EXCEPT ![u] = attempts[u] + 1]
          /\ IF LoginRefused(s) \/ d \in HiddenDns \/ d \in ManagedDns
             THEN \* taken: remember the refusal and retry
                  /\ refused' = [refused EXCEPT ![u] = refused[u] \cup {s}]
                  /\ gaveUp' = IF attempts[u] + 1 >= MaxCreateAttempts
                               THEN gaveUp \cup {u} ELSE gaveUp
                  /\ UNCHANGED <<sam, dn>>
             ELSE /\ sam' = [sam EXCEPT ![u] = s]
                  /\ dn' = [dn EXCEPT ![u] = d]
                  /\ UNCHANGED <<refused, gaveUp>>

\* Every user created or given up on: the run moves on.
Done == Created \cup gaveUp = Users /\ UNCHANGED vars

Next == (\E u \in Users : TryCreate(u)) \/ Done

Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

\* ---- Safety ---------------------------------------------------------------
SamsUnique ==
    /\ \A u, v \in Created : u # v => sam[u] # sam[v]
    /\ ManagedSams \cap HiddenSams = {}

DnsUnique ==
    /\ \A u, v \in Created : u # v => dn[u] # dn[v]
    /\ ManagedDns \cap HiddenDns = {}

SamsWellFormed == \A u \in Created : 1 <= Len(sam[u]) /\ Len(sam[u]) <= MaxSamLen

AttemptsBounded == \A u \in Users : attempts[u] <= MaxCreateAttempts

\* ---- Liveness -------------------------------------------------------------
EveryoneCreated == <>(\A u \in Users : u \in Created)
=============================================================================
