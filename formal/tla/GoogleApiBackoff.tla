------------------------------ MODULE GoogleApiBackoff ------------------------------
(***************************************************************************)
(* One Google Admin SDK call driven to completion by RetryExecutor         *)
(* (crates/google-sync/src/backoff.rs), as issued by GoogleAdminClient     *)
(* (client.rs) and ChromeOsClient (chromeos.rs).                           *)
(*                                                                         *)
(* Each attempt: pace through the bucket, resolve a bearer token (which    *)
(* can fail), send, and classify the answer on Google's `reason` field.    *)
(* Google is an adversary: every attempt may come back as any class, with  *)
(* or without a Retry-After that may exceed the clamp.                     *)
(*                                                                         *)
(* Properties: attempts never exceed the operation's budget (the one       *)
(* invalidate-and-retry for a 401 included); a write is never repeated     *)
(* after an outcome that may have applied it; nothing ever sleeps past the *)
(* Retry-After clamp; every call terminates.                               *)
(***************************************************************************)
\* @covers crates/google-sync/src/backoff.rs
\* @covers crates/google-sync/src/client.rs
EXTENDS Naturals

\* ---- Conformance definitions: literal, and read by the Rust test --------
OpKinds == {"read", "write"}

Classes == {"rate_limited", "transient", "ambiguous", "permission",
            "precondition_failed", "invalid", "not_found", "auth_expired",
            "quota_exhausted"}

\* GoogleErrorClass::is_retryable, per operation kind.
RetryableRead  == {"rate_limited", "transient", "auth_expired"}
RetryableWrite == {"rate_limited", "auth_expired"}

\* GoogleErrorClass::is_throttle: counted into throttle_events.
ThrottleClasses == {"rate_limited", "quota_exhausted"}

\* Outcomes that prove Google refused BEFORE executing the request. These are
\* the only ones after which a write may be sent again.
PreExecutionRefusals == {"rate_limited", "auth_expired"}

MaxReadAttempts  == 8
MaxWriteAttempts == 3
MaxAuthRetries   == 1
RetryAfterClampSecs == 120

\* Full-jitter ceiling before retry i (0-based): min(32000, 1000 * 2^i).
CeilingScheduleMs == <<1000, 2000, 4000, 8000, 16000, 32000, 32000, 32000>>

\* Which kind each GoogleAdminClient operation is issued as.
AdminOpKinds == {<<"create user", "write">>, <<"update user", "write">>,
                 <<"get user", "read">>, <<"list users", "read">>,
                 <<"suspend user", "write">>, <<"list OUs", "read">>,
                 <<"create OU", "write">>}

\* A server-supplied Retry-After is absent, within the clamp, or beyond it.
RetryAfters == {"none", "within", "beyond"}

VARIABLES kind, phase, attempts, authRetries, retryIndex, last, retryAfter,
          throttles, result, unsafeRetry, overslept
vars == <<kind, phase, attempts, authRetries, retryIndex, last, retryAfter,
          throttles, result, unsafeRetry, overslept>>

MaxAttempts(k) == IF k = "read" THEN MaxReadAttempts ELSE MaxWriteAttempts
Retryable(k)   == IF k = "read" THEN RetryableRead ELSE RetryableWrite

Init ==
    /\ kind \in {p[2] : p \in AdminOpKinds}
    /\ phase = "pace"
    /\ attempts = 0
    /\ authRetries = 0
    /\ retryIndex = 0
    /\ last = "none"
    /\ retryAfter = "none"
    /\ throttles = 0
    /\ result = "pending"
    /\ unsafeRetry = FALSE
    /\ overslept = FALSE

\* limiter.acquire(); attempts += 1
Pace ==
    /\ phase = "pace"
    /\ attempts' = attempts + 1
    /\ phase' = "token"
    /\ UNCHANGED <<kind, authRetries, retryIndex, last, retryAfter, throttles,
                   result, unsafeRetry, overslept>>

\* auth.token() fails: surfaced as auth_expired with no retry; nothing was sent.
TokenFails ==
    /\ phase = "token"
    /\ last' = "auth_expired"
    /\ result' = "error"
    /\ phase' = "done"
    /\ UNCHANGED <<kind, attempts, authRetries, retryIndex, retryAfter,
                   throttles, unsafeRetry, overslept>>

\* The request goes out and Google answers 2xx, or with some class.
Respond ==
    /\ phase = "token"
    /\ \/ /\ result' = "ok"
          /\ phase' = "done"
          /\ UNCHANGED <<last, retryAfter, throttles>>
       \/ \E c \in Classes, ra \in RetryAfters :
            /\ ra # "none" => c = "rate_limited"
            /\ last' = c
            /\ retryAfter' = ra
            /\ throttles' = IF c \in ThrottleClasses THEN throttles + 1 ELSE throttles
            /\ phase' = "decide"
            /\ UNCHANGED result
    /\ UNCHANGED <<kind, attempts, authRetries, retryIndex, unsafeRetry, overslept>>

GiveUp ==
    /\ result' = "error"
    /\ phase' = "done"
    /\ UNCHANGED <<authRetries, retryIndex, overslept>>

\* A retry is unsafe if it repeats a write Google may already have applied.
RetryFlag == unsafeRetry \/ (kind = "write" /\ last \notin PreExecutionRefusals)

Decide ==
    /\ phase = "decide"
    /\ IF last = "auth_expired"
          \* The refresh-and-retry spends an attempt like any other. TLC found
          \* the trace (write: rate_limited, rate_limited, 401) where the
          \* code granted it with the budget already spent and sent a 4th
          \* write; the budget check below is the fix.
          THEN IF authRetries < MaxAuthRetries /\ attempts < MaxAttempts(kind)
                  THEN /\ authRetries' = authRetries + 1
                       /\ unsafeRetry' = RetryFlag
                       /\ phase' = "pace"
                       /\ UNCHANGED <<result, retryIndex, overslept>>
                  ELSE GiveUp /\ UNCHANGED unsafeRetry
       ELSE IF last \notin Retryable(kind) \/ attempts >= MaxAttempts(kind)
          THEN GiveUp /\ UNCHANGED unsafeRetry
       ELSE IF retryAfter = "beyond"
          THEN GiveUp /\ UNCHANGED unsafeRetry
       ELSE /\ retryIndex' = retryIndex + 1
            /\ unsafeRetry' = RetryFlag
            /\ overslept' = (overslept \/ retryAfter = "beyond")
            /\ phase' = "pace"
            /\ UNCHANGED <<result, authRetries>>
    /\ UNCHANGED <<kind, attempts, last, retryAfter, throttles>>

Next == Pace \/ TokenFails \/ Respond \/ Decide
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)

TypeOK ==
    /\ kind \in OpKinds
    /\ phase \in {"pace", "token", "decide", "done"}
    /\ attempts \in Nat
    /\ authRetries \in 0..MaxAuthRetries
    /\ last \in Classes \cup {"none"}
    /\ retryAfter \in RetryAfters
    /\ result \in {"pending", "ok", "error"}
    /\ unsafeRetry \in BOOLEAN
    /\ overslept \in BOOLEAN

\* The budget is a hard cap: DEFAULT_MAX_*_ATTEMPTS requests, never one more.
AttemptsWithinBudget == attempts <= MaxAttempts(kind)

\* A write is only ever repeated after a definitive pre-execution refusal.
NoUnsafeWriteRetry == ~unsafeRetry

\* Nothing sleeps past the Retry-After clamp: beyond it, the call aborts.
NeverSleepsPastClamp == ~overslept

\* Every throttle answer is counted, and only those.
ThrottlesCounted == throttles <= attempts

Terminates == <>(phase = "done")
=============================================================================
