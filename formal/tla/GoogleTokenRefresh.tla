------------------------------ MODULE GoogleTokenRefresh ------------------------------
(***************************************************************************)
(* The access-token cache behind every Google client: GoogleTokenSource in *)
(* crates/google-sync/src/token.rs, the GoogleAuth snapshot facade over it *)
(* (auth.rs), and its use by `chalk google-sync` (cli/commands).           *)
(*                                                                         *)
(* Several tasks share one source. token(): a lock-free fast path returns  *)
(* the cached token while now + skew < expiry; otherwise take the single-  *)
(* flight exchange lock, re-check, and exchange (which can fail). A        *)
(* request whose token Google rejects (401: expired or revoked) asks the   *)
(* source to drop the token it was rejected with, then retries once.       *)
(*                                                                         *)
(* Abstractions: one tick = the expiry skew (60s); token lifetimes are     *)
(* Google's to choose and are a model constant; versions are opaque.       *)
(* Properties: a token is never handed out already expired; exchanges are  *)
(* single-flight and only happen when the cache is stale; a rejection      *)
(* never discards a newer token nobody was rejected with; every request    *)
(* finishes.                                                               *)
(***************************************************************************)
\* @covers crates/google-sync/src/token.rs
\* @covers crates/google-sync/src/auth.rs
\* @covers crates/cli/src/commands/google_sync.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
DefaultExpirySkewSeconds == 60
AssertionLifetimeSeconds == 3600
TickSeconds == 60
\* 401 recovery: one invalidate-and-retry per call (backoff.rs).
MaxAuthRetries == 1

SkewTicks == DefaultExpirySkewSeconds \div TickSeconds

CONSTANTS Clients, Lifetime, MaxVersions, MaxRequests, MaxTime

VARIABLES now, cache, minted, expOf, revoked, lockHolder, pc, held,
          authRetried, done, servedExpired, needlessExchange, discardedGood
vars == <<now, cache, minted, expOf, revoked, lockHolder, pc, held,
          authRetried, done, servedExpired, needlessExchange, discardedGood>>

Versions == 1..MaxVersions
NoToken == 0

\* CachedToken::is_fresh: strictly before expiry minus the skew.
Fresh(v) == v # NoToken /\ now + SkewTicks < expOf[v]
\* Google accepts a token until it expires, unless it was revoked.
Accepted(v) == now < expOf[v] /\ v \notin revoked

Init ==
    /\ now = 0
    /\ cache = NoToken
    /\ minted = 0
    /\ expOf = [v \in Versions |-> 0]
    /\ revoked = {}
    /\ lockHolder = "none"
    /\ pc = [c \in Clients |-> "idle"]
    /\ held = [c \in Clients |-> NoToken]
    /\ authRetried = [c \in Clients |-> FALSE]
    /\ done = [c \in Clients |-> 0]
    /\ servedExpired = FALSE
    /\ needlessExchange = FALSE
    /\ discardedGood = FALSE

Hand(c, v) ==
    /\ held' = [held EXCEPT ![c] = v]
    /\ servedExpired' = (servedExpired \/ now >= expOf[v])
    /\ pc' = [pc EXCEPT ![c] = "have"]

Begin(c) ==
    /\ pc[c] = "idle"
    /\ done[c] < MaxRequests
    /\ pc' = [pc EXCEPT ![c] = "fast"]
    /\ authRetried' = [authRetried EXCEPT ![c] = FALSE]
    /\ UNCHANGED <<now, cache, minted, expOf, revoked, lockHolder, held, done,
                   servedExpired, needlessExchange, discardedGood>>

\* cached_if_fresh() under the read lock.
FastPath(c) ==
    /\ pc[c] = "fast"
    /\ IF Fresh(cache)
          THEN Hand(c, cache)
          ELSE /\ pc' = [pc EXCEPT ![c] = "lockwait"]
               /\ UNCHANGED <<held, servedExpired>>
    /\ UNCHANGED <<now, cache, minted, expOf, revoked, lockHolder, authRetried,
                   done, needlessExchange, discardedGood>>

Lock(c) ==
    /\ pc[c] = "lockwait"
    /\ lockHolder = "none"
    /\ lockHolder' = c
    /\ pc' = [pc EXCEPT ![c] = "recheck"]
    /\ UNCHANGED <<now, cache, minted, expOf, revoked, held, authRetried, done,
                   servedExpired, needlessExchange, discardedGood>>

\* The re-check under the exchange lock that collapses N refreshes into one.
Recheck(c) ==
    /\ pc[c] = "recheck"
    /\ IF Fresh(cache)
          THEN /\ Hand(c, cache)
               /\ lockHolder' = "none"
          ELSE /\ pc' = [pc EXCEPT ![c] = "exchanging"]
               /\ UNCHANGED <<held, servedExpired, lockHolder>>
    /\ UNCHANGED <<now, cache, minted, expOf, revoked, authRetried, done,
                   needlessExchange, discardedGood>>

Exchange(c) ==
    /\ pc[c] = "exchanging"
    /\ minted < MaxVersions
    /\ LET v == minted + 1 IN
         /\ minted' = v
         /\ expOf' = [expOf EXCEPT ![v] = now + Lifetime]
         /\ cache' = v
         /\ needlessExchange' = (needlessExchange \/ Fresh(cache))
         /\ held' = [held EXCEPT ![c] = v]
         /\ servedExpired' = (servedExpired \/ now >= now + Lifetime)
         /\ pc' = [pc EXCEPT ![c] = "have"]
    /\ lockHolder' = "none"
    /\ UNCHANGED <<now, revoked, authRetried, done, discardedGood>>

\* The token endpoint refuses or is unreachable: token() errors, the call
\* fails without sending anything.
ExchangeFails(c) ==
    /\ pc[c] = "exchanging"
    /\ lockHolder' = "none"
    /\ pc' = [pc EXCEPT ![c] = "idle"]
    /\ done' = [done EXCEPT ![c] = done[c] + 1]
    /\ UNCHANGED <<now, cache, minted, expOf, revoked, held, authRetried,
                   servedExpired, needlessExchange, discardedGood>>

Send(c) ==
    /\ pc[c] = "have"
    /\ IF Accepted(held[c])
          THEN /\ pc' = [pc EXCEPT ![c] = "idle"]
               /\ done' = [done EXCEPT ![c] = done[c] + 1]
          ELSE /\ pc' = [pc EXCEPT ![c] = "rejected"]
               /\ UNCHANGED done
    /\ UNCHANGED <<now, cache, minted, expOf, revoked, lockHolder, held,
                   authRetried, servedExpired, needlessExchange, discardedGood>>

\* 401: drop the cached token if it is still the one Google rejected
\* (TokenProvider::invalidate_rejected), then retry once (RetryExecutor).
\* History: invalidate() used to clear the cache unconditionally. TLC found
\* the trace where task 1's token expires in flight, task 2 refreshes, and
\* task 1's late 401 then throws away task 2's brand-new token, forcing a
\* second exchange per expiry (NoGoodTokenDiscarded violated).
OnRejected(c) ==
    /\ pc[c] = "rejected"
    /\ IF ~authRetried[c]
          THEN /\ cache' = IF cache = held[c] THEN NoToken ELSE cache
               /\ discardedGood' = (discardedGood \/
                      (cache' = NoToken /\ cache # NoToken /\ cache # held[c]
                       /\ Accepted(cache)))
               /\ authRetried' = [authRetried EXCEPT ![c] = TRUE]
               /\ pc' = [pc EXCEPT ![c] = "fast"]
               /\ UNCHANGED done
          ELSE /\ pc' = [pc EXCEPT ![c] = "idle"]
               /\ done' = [done EXCEPT ![c] = done[c] + 1]
               /\ UNCHANGED <<cache, authRetried, discardedGood>>
    /\ UNCHANGED <<now, minted, expOf, revoked, lockHolder, held,
                   servedExpired, needlessExchange>>

\* An administrator rotates the key, or Google revokes a token early.
Revoke ==
    /\ \E v \in 1..minted :
         /\ v \notin revoked
         /\ revoked' = revoked \cup {v}
    /\ UNCHANGED <<now, cache, minted, expOf, lockHolder, pc, held,
                   authRetried, done, servedExpired, needlessExchange,
                   discardedGood>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<cache, minted, expOf, revoked, lockHolder, pc, held,
                   authRetried, done, servedExpired, needlessExchange,
                   discardedGood>>

ClientStep(c) ==
    Begin(c) \/ FastPath(c) \/ Lock(c) \/ Recheck(c) \/ Exchange(c)
    \/ ExchangeFails(c) \/ Send(c) \/ OnRejected(c)

Next == Tick \/ Revoke \/ \E c \in Clients : ClientStep(c)

Fairness ==
    \A c \in Clients :
        /\ WF_vars(FastPath(c) \/ Recheck(c) \/ Exchange(c) \/ ExchangeFails(c)
                   \/ Send(c) \/ OnRejected(c))
        /\ SF_vars(Lock(c))

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
    /\ now \in 0..MaxTime
    /\ cache \in {NoToken} \cup Versions
    /\ minted \in 0..MaxVersions
    /\ revoked \subseteq Versions
    /\ lockHolder \in Clients \cup {"none"}
    /\ pc \in [Clients -> {"idle", "fast", "lockwait", "recheck", "exchanging",
                           "have", "rejected"}]
    /\ held \in [Clients -> {NoToken} \cup Versions]
    /\ done \in [Clients -> 0..MaxRequests]

\* A caller is never handed a token that has already expired.
NeverHandsOutExpired == ~servedExpired

\* At most one exchange is in flight, and only the lock holder runs it.
SingleFlight ==
    /\ Cardinality({c \in Clients : pc[c] \in {"recheck", "exchanging"}}) <= 1
    /\ \A c \in Clients : pc[c] \in {"recheck", "exchanging"} => lockHolder = c

\* An exchange never replaces a token that was still fresh.
NoNeedlessExchange == ~needlessExchange

\* A rejection drops only the token it was rejected with: a fresher token
\* another task already obtained survives.
NoGoodTokenDiscarded == ~discardedGood

EveryRequestFinishes == \A c \in Clients : (pc[c] # "idle") ~> (pc[c] = "idle")
=============================================================================
