------------------------------ MODULE ChromeOsDeviceSync ------------------------------
(***************************************************************************)
(* The ChromeOS fleet sync: the run row and its single-run claim, the     *)
(* resumable page cursor, and what two engines racing each other (CLI +    *)
(* console button + job runner) do to both.                                *)
(*                                                                         *)
(* Models: DeviceSyncEngine::run_sync / execute / fail_at / persist_cursor *)
(* (crates/devices/src/sync.rs); the cursor and run enums and their rules  *)
(* (crates/model/src/models/device_sync.rs: after_page, is_terminal,        *)
(* can_transition_to); `chalk devices sync`, which is one more engine      *)
(* (crates/cli/src/commands/devices.rs); the cursor upsert in both         *)
(* backends, which keeps the GREATEST last_full_sync_at; and claim_run /   *)
(* finish_run in both backends.                                            *)
(*                                                                         *)
(* A run starts by claiming its row, ONE atomic step: "insert a running    *)
(* row unless one is already running" (INSERT ... WHERE NOT EXISTS on      *)
(* SQLite; the same under LOCK TABLE on Postgres), dry runs included.      *)
(* Before inserting, the claimer marks rows running for StaleAfterHours or *)
(* more as failed: runs whose process died. finish_run only ends a row     *)
(* that is still running. There used to be no claim: overlapping runs both *)
(* walked the fleet and raced to insert the same devices (failing on the   *)
(* unique google_device_id), and a crashed run stayed `running` forever.   *)
(*                                                                         *)
(* One run, per page: fetch the page (with the token the cursor or the     *)
(* previous page gave), ingest every device, then persist the cursor       *)
(* (status after_page(has next), the next token, last_full_sync_at        *)
(* stamped when the walk ends, otherwise the value read at run start).     *)
(* A failed fetch or a failed ingest persists `error` with the token to    *)
(* retry from. A dry run writes no cursor at all.                          *)
(*                                                                         *)
(* The resume point: a run starts from the token the cursor holds. Google  *)
(* page tokens expire, and an expired token fails identically on every     *)
(* run; so a run whose *resumed* fetch is refused restarts at page one     *)
(* (walk "resuming" -> "restarted"), and if that fresh walk fails before   *)
(* ingesting anything the resume point is kept (Google was the problem,   *)
(* not the token). TLC found both halves of this: without the fallback a   *)
(* single expired token wedged every later run (SyncNeverWedged), and      *)
(* without keeping the token an outage threw away the resume point.        *)
(*                                                                         *)
(* Abstractions: devices are pages 1..NumPages; a token is the number of   *)
(* the page it fetches (page 1 needs none, so NoToken = 0); time is a      *)
(* saturating count of completed walks; failures (Google or database)     *)
(* draw on a finite budget so that liveness is about the protocol, not    *)
(* about an adversary that fails every request forever. Crashes leave     *)
(* their run row `running` until a claim finds it stale, and their cursor  *)
(* wherever the last page left it. Run age is whole hours; assumption: a   *)
(* live run finishes inside the stale window (a walk takes minutes), so    *)
(* Tick never ages a row whose engine is still walking up to the window.  *)
(*                                                                         *)
(* Properties: an idle cursor holds no resume point; last_full_sync_at     *)
(* never moves backwards even when a slow run persists after a fast one    *)
(* finished (TLC's counterexample against the old last-writer-wins       *)
(* upsert); a cursor reads `running` only while a run is walking or one   *)
(* crashed (TLC's counterexample against the old ingest-failure path,     *)
(* which left it `running`); a succeeded run ingested the last page; a    *)
(* run row ends once; at most one run row is running and at most one      *)
(* engine walks (AtMostOneRunning, AtMostOneWalking); a crashed run's row  *)
(* is eventually ended (StaleRunRecovered); and the sync is never wedged.  *)
(***************************************************************************)
\* @covers crates/devices/src/sync.rs
\* @covers crates/model/src/models/device_sync.rs
\* @covers crates/cli/src/commands/devices.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
CursorStatuses      == {"idle", "running", "error"}
RunStatuses         == {"running", "succeeded", "failed", "cancelled"}
TerminalRunStatuses == {"succeeded", "failed", "cancelled"}
RunTransitions      == {<<"running", "succeeded">>, <<"running", "failed">>,
                        <<"running", "cancelled">>}
\* DeviceSyncCursorStatus::after_page(has_next_page)
StatusAfterPage     == [more |-> "running", last |-> "idle"]
\* WalkState: where a run is, and which states a refused fetch falls back from.
WalkStates          == {"resuming", "restarted", "walking"}
FallsBackFrom       == {"resuming"}
\* WalkState::token_to_keep keeps the resume point (not the failed token)
\* only from these states, and only before the fresh walk ingested a page.
KeepsResumePointIn  == {"restarted"}
\* DEVICE_SYNC_STALE_AFTER_HOURS: a claim abandons rows running this long.
StaleAfterHours     == 2

CONSTANTS Runs,          \* engine slots: the CLI, the console button, the job runner
          NumPages,      \* pages in the fleet listing
          MaxFailures,   \* transient Google / database failures in a behaviour
          MaxExpiries,   \* times the stored token may expire
          MaxCrashes,    \* process deaths
          MaxStamp       \* saturating clock for last_full_sync_at

NoToken == 0
Pages   == 1..NumPages
Tokens  == {NoToken} \cup (2..NumPages)
Max(a, b) == IF a >= b THEN a ELSE b
Min(a, b) == IF a <= b THEN a ELSE b
PageFor(t) == IF t = NoToken THEN 1 ELSE t
NextToken(p) == IF p < NumPages THEN p + 1 ELSE NoToken

VARIABLES cursor,       \* the google_device_sync_cursors row
          cursorStale,  \* has Google forgotten the token the cursor holds?
          failures,     \* failure budget left
          expiries,     \* expiry budget left
          crashes,      \* crash budget left
          clock,        \* completed full walks (saturating) = "now" for stamps
          rs            \* engine slot -> its current run

vars == <<cursor, cursorStale, failures, expiries, crashes, clock, rs>>

RunRecord == [phase: {"off", "fetching", "ingesting"},
              walk: WalkStates,
              token: Tokens,        \* page_token: the token for the next/current fetch
              tokStale: BOOLEAN,    \* is that token one Google has forgotten?
              resume: Tokens,       \* the resume point read at start
              resumeStale: BOOLEAN,
              prior: 0..MaxStamp,   \* prior.last_full_sync_at, read at start
              dry: BOOLEAN,
              status: {"none"} \cup RunStatuses,
              age: 0..StaleAfterHours,   \* hours since this row's started_at
              lastPage: 0..NumPages]

TypeOK ==
    /\ cursor \in [status: CursorStatuses, token: Tokens, lastFull: 0..MaxStamp]
    /\ cursorStale \in BOOLEAN
    /\ failures \in 0..MaxFailures
    /\ expiries \in 0..MaxExpiries
    /\ crashes \in 0..MaxCrashes
    /\ clock \in 0..MaxStamp
    /\ rs \in [Runs -> RunRecord]

Init ==
    /\ cursor = [status |-> "idle", token |-> NoToken, lastFull |-> 0]
    /\ cursorStale = FALSE
    /\ failures = MaxFailures
    /\ expiries = MaxExpiries
    /\ crashes = MaxCrashes
    /\ clock = 0
    /\ rs = [r \in Runs |-> [phase |-> "off", walk |-> "walking", token |-> NoToken,
                             tokStale |-> FALSE, resume |-> NoToken,
                             resumeStale |-> FALSE, prior |-> 0, dry |-> FALSE,
                             status |-> "none", age |-> 0, lastPage |-> 0]]

\* The cursor upsert. last_full_sync_at keeps the GREATEST of stored and
\* written (COALESCE(MAX(..)) on SQLite, GREATEST on Postgres): a run that
\* read the cursor before another run finished carries a stale value.
Upsert(st, tok, full, stale) ==
    /\ cursor' = [status |-> st, token |-> tok, lastFull |-> Max(cursor.lastFull, full)]
    /\ cursorStale' = stale

\* ---- Actions ------------------------------------------------------------

\* run_sync: claim_run (refused while any row is running), then get_cursor.
\* Dry runs claim, and read the resume point, too. A slot whose own row is
\* still running (its engine crashed) waits for that row to be abandoned.
Start(r, dry) ==
    /\ rs[r].phase = "off"
    /\ \A r2 \in Runs : rs[r2].status # "running"
    /\ rs' = [rs EXCEPT ![r] =
                [phase |-> "fetching",
                 walk |-> IF cursor.token # NoToken THEN "resuming" ELSE "walking",
                 token |-> cursor.token, tokStale |-> cursorStale,
                 resume |-> cursor.token, resumeStale |-> cursorStale,
                 prior |-> cursor.lastFull, dry |-> dry, status |-> "running",
                 age |-> 0, lastPage |-> 0]]
    /\ UNCHANGED <<cursor, cursorStale, failures, expiries, crashes, clock>>

\* list_devices succeeds: Google honours the token (and no failure is drawn).
FetchOk(r) ==
    /\ rs[r].phase = "fetching"
    /\ ~(rs[r].token # NoToken /\ rs[r].tokStale)
    /\ rs' = [rs EXCEPT ![r].phase = "ingesting", ![r].walk = "walking"]
    /\ UNCHANGED <<cursor, cursorStale, failures, expiries, crashes, clock>>

\* list_devices fails: an expired token (every time), or a transient failure.
FetchFail(r) ==
    LET run == rs[r] IN
    /\ run.phase = "fetching"
    /\ \/ /\ run.token # NoToken /\ run.tokStale
          /\ UNCHANGED failures
       \/ /\ failures > 0
          /\ failures' = failures - 1
    /\ IF run.walk \in FallsBackFrom
       THEN \* Refused resume point: walk from page one in this same run.
            /\ rs' = [rs EXCEPT ![r].walk = "restarted", ![r].token = NoToken,
                                ![r].tokStale = FALSE]
            /\ UNCHANGED <<cursor, cursorStale>>
       ELSE LET keepResume == run.walk \in KeepsResumePointIn /\ run.token = NoToken
                keep       == IF keepResume THEN run.resume ELSE run.token
                keepStale  == IF keepResume THEN run.resumeStale ELSE run.tokStale
            IN /\ IF run.dry
                  THEN UNCHANGED <<cursor, cursorStale>>
                  ELSE Upsert("error", keep, run.prior, keepStale)
               /\ rs' = [rs EXCEPT ![r].phase = "off", ![r].status = "failed"]
    /\ UNCHANGED <<expiries, crashes, clock>>

\* Every device on the page ingested; persist the cursor; finish if last.
IngestOk(r) ==
    LET run  == rs[r]
        page == PageFor(run.token)   \* the token is not advanced until ingested
        nxt  == NextToken(page)
        last == nxt = NoToken
        stamp == Min(clock + 1, MaxStamp)
    IN
    /\ run.phase = "ingesting"
    /\ IF run.dry
       THEN UNCHANGED <<cursor, cursorStale, clock>>
       ELSE /\ Upsert(StatusAfterPage[IF last THEN "last" ELSE "more"], nxt,
                      IF last THEN stamp ELSE run.prior, FALSE)
            /\ clock' = IF last THEN stamp ELSE clock
    /\ rs' = [rs EXCEPT ![r].token = nxt, ![r].tokStale = FALSE,
                        ![r].lastPage = page,
                        ![r].phase = IF last THEN "off" ELSE "fetching",
                        ![r].status = IF last THEN "succeeded" ELSE "running"]
    /\ UNCHANGED <<failures, expiries, crashes>>

\* A device on the page could not be written: the page is retried next run,
\* so the token that fetched it is what the cursor keeps.
IngestFail(r) ==
    LET run == rs[r] IN
    /\ run.phase = "ingesting"
    /\ failures > 0
    /\ failures' = failures - 1
    /\ IF run.dry
       THEN UNCHANGED <<cursor, cursorStale>>
       ELSE Upsert("error", run.token, run.prior, FALSE)
    /\ rs' = [rs EXCEPT ![r].phase = "off", ![r].status = "failed"]
    /\ UNCHANGED <<expiries, crashes, clock>>

\* The process dies mid-run: the run row stays `running`, the cursor stays
\* wherever the last persisted page left it.
Crash(r) ==
    /\ rs[r].phase # "off"
    /\ crashes > 0
    /\ crashes' = crashes - 1
    /\ rs' = [rs EXCEPT ![r].phase = "off"]
    /\ UNCHANGED <<cursor, cursorStale, failures, expiries, clock>>

\* The claim's first statement: a row running for StaleAfterHours is marked
\* failed (abandoned). Idempotent, so it needs no atomicity of its own.
AbandonStale(r) ==
    /\ rs[r].status = "running"
    /\ rs[r].age >= StaleAfterHours
    /\ <<rs[r].status, "failed">> \in RunTransitions
    /\ rs' = [rs EXCEPT ![r].status = "failed"]
    /\ UNCHANGED <<cursor, cursorStale, failures, expiries, crashes, clock>>

\* An hour passes for a running row. One whose engine is still walking never
\* reaches the stale window (the assumption in the header).
Tick(r) ==
    /\ rs[r].status = "running"
    /\ rs[r].age < StaleAfterHours
    /\ rs[r].phase # "off" => rs[r].age + 1 < StaleAfterHours
    /\ rs' = [rs EXCEPT ![r].age = @ + 1]
    /\ UNCHANGED <<cursor, cursorStale, failures, expiries, crashes, clock>>

\* Time passes and Google forgets the token the cursor holds.
Expire ==
    /\ expiries > 0
    /\ cursor.token # NoToken
    /\ ~cursorStale
    /\ expiries' = expiries - 1
    /\ cursorStale' = TRUE
    /\ UNCHANGED <<cursor, failures, crashes, clock, rs>>

Step(r) == FetchOk(r) \/ FetchFail(r) \/ IngestOk(r) \/ IngestFail(r)

Next ==
    \/ \E r \in Runs: Start(r, FALSE) \/ Start(r, TRUE) \/ Step(r) \/ Crash(r)
                     \/ AbandonStale(r) \/ Tick(r)
    \/ Expire

\* Each engine keeps working on a run it started; the scheduler keeps
\* starting real runs (strongly fair: dry previews may come in between);
\* time passes, and the next claim attempt abandons a stale row.
Spec == Init /\ [][Next]_vars
        /\ \A r \in Runs: WF_vars(Step(r)) /\ SF_vars(Start(r, FALSE))
                         /\ WF_vars(Tick(r)) /\ WF_vars(AbandonStale(r))

\* ---- Properties ---------------------------------------------------------

IdleCursorHasNoResumePoint ==
    cursor.status = "idle" => cursor.token = NoToken

\* Every completed walk stamps the clock; the cursor always shows the latest.
LastFullNeverRegresses == cursor.lastFull = clock

\* `running` on the cursor means a real run is walking, or one died.
CursorRunningOnlyWhileWalking ==
    cursor.status = "running" =>
        \/ \E r \in Runs: rs[r].phase # "off" /\ ~rs[r].dry
        \/ crashes < MaxCrashes

SucceededRunIngestedTheLastPage ==
    \A r \in Runs: rs[r].status = "succeeded" => rs[r].lastPage = NumPages

\* A run row ends at most once: the only change to a terminal row is a new
\* run starting in that slot.
RunRowEndsOnce ==
    [][\A r \in Runs:
         rs'[r].status # rs[r].status =>
            \/ <<rs[r].status, rs'[r].status>> \in RunTransitions
            \/ (rs[r].phase = "off" /\ rs'[r].status = "running")]_vars

\* A run that fails fetching before it ingested anything leaves the resume
\* point exactly as it found it: a failure never costs the next run progress
\* this run did not make (TLC's counterexample against dropping the resume
\* point when the fallback walk also failed).
FailureKeepsTheResumePoint ==
    [][\A r \in Runs:
         (/\ rs[r].phase = "fetching" /\ rs'[r].status = "failed"
          /\ rs[r].lastPage = 0 /\ ~rs[r].dry)
            => cursor'.token = rs[r].resume]_vars

\* The claim: one running row, one walking engine, whoever crashed.
AtMostOneRunning == Cardinality({r \in Runs : rs[r].status = "running"}) <= 1
AtMostOneWalking == Cardinality({r \in Runs : rs[r].phase # "off"}) <= 1

\* A crashed run's row does not stay `running` forever.
StaleRunRecovered ==
    \A r \in Runs : (rs[r].status = "running" /\ rs[r].phase = "off")
                        ~> rs[r].status # "running"

\* No stored token can wedge the sync: a full walk always completes again.
SyncNeverWedged == []<>(cursor.status = "idle")
=============================================================================
