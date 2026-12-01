--------------------------- MODULE ChangeSetLifecycle ---------------------------
(***************************************************************************)
(* Diff-preview-then-commit: plan -> preview (strike rows out, discard) ->  *)
(* commit (claim, apply local items one atom at a time, then Google items  *)
(* grouped, record every outcome) -> re-arm what failed.                   *)
(*                                                                         *)
(* Models: crates/model/src/models/change_set.rs (set and item statuses,   *)
(* RETRYABLE, the derived display status), crates/services/src/change_plan.rs *)
(* (a plan is items, all `pending`, under one set), crates/services/src/   *)
(* change_commit.rs (claim, the local pass over a page snapshot, the       *)
(* remote pass, finish, and the re-arm guard), crates/services/src/        *)
(* remote_write.rs (three outcomes per device, never two),                 *)
(* crates/console/src/preview.rs (exclude, discard, commit = enqueue),     *)
(* crates/cli/src/commands/changeset.rs (`retry-failed`).                  *)
(*                                                                         *)
(* Concurrency: two console tabs act on any set and any item id (a form    *)
(* names an item id the server must scope), two commit workers race for   *)
(* queued jobs, a worker can crash mid-commit leaving the set             *)
(* `committing`, a device can be deleted under a plan, and the CLI re-arms *)
(* while a commit may still be live.                                       *)
(*                                                                         *)
(* Abstractions: S1 holds a local and a Google item and runs the whole    *)
(* lifecycle. S2 is an already-committed set whose one item was applied: *)
(* the target a form naming the wrong item id could overwrite. Time is    *)
(* one flag per set: is the claim still inside the liveness window.       *)
(* `writes` counts effects that reached the asset or Google (an           *)
(* indeterminate outcome counts: it may have landed).                     *)
(*                                                                         *)
(* Site scope: a plan selects through its planner's boundary; every       *)
(* handler that takes a set id re-judges the whole set against the caller *)
(* on each request, so a set reaching outside the boundary -- someone      *)
(* else's, or one whose device moved school after planning -- is not      *)
(* found. (The commit worker trusts the enqueue: a move between enqueue   *)
(* and apply is not re-judged.)                                            *)
(*                                                                         *)
(* Properties: at most one live committer per set; a confirmed-applied     *)
(* item never changes again; a local item is written at most once; a      *)
(* discarded set is never written; a committed set has no item left       *)
(* `pending`; a struck-out item is never written while struck out; an     *)
(* edit made to the device after the preview is never silently written    *)
(* over (the item is failed "changed since preview"); the                 *)
(* display status says `interrupted` only for a stale claim; no by-id     *)
(* handler serves a set outside the caller's boundary; and a live commit  *)
(* always finishes.                                                        *)
(*                                                                         *)
(* History: plan selected without the boundary and commit never re-checked *)
(* it, so a site technician could plan and apply a district-wide change   *)
(* (NoCrossScopeChangeSet).                                               *)
(***************************************************************************)
\* @covers crates/model/src/models/change_set.rs
\* @covers crates/services/src/change_plan.rs
\* @covers crates/services/src/change_commit.rs
\* @covers crates/services/src/remote_write.rs
\* @covers crates/console/src/preview.rs
\* @covers crates/cli/src/commands/changeset.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
SetStatuses == {"planned", "committing", "committed", "discarded"}
\* claim, discard, finish, and the human re-arm (from a finished commit, or
\* from one whose worker is gone).
SetTransitions == { <<"planned", "committing">>,
                    <<"planned", "discarded">>,
                    <<"committing", "committed">>,
                    <<"committed", "planned">>,
                    <<"committing", "planned">> }
ItemStatuses == {"pending", "applied", "failed", "indeterminate", "skipped"}
\* ChangeSetItemStatus::RETRYABLE: what a re-arm moves back to pending.
RetryableItemStatuses == {"pending", "failed", "indeterminate"}
\* ChangeSetItemStatus::is_terminal: never revisited by a commit.
SettledItemStatuses == {"applied", "skipped"}
\* change_commit::outcome_status: what each per-device answer records.
\* `silent` is Google saying nothing about a device: never consent.
OutcomeStatus == [applied |-> "applied", failed |-> "failed",
                  indeterminate |-> "indeterminate", silent |-> "indeterminate"]
DisplayStatuses == {"planned", "committing", "committed", "partial",
                    "interrupted", "discarded"}
\* change_set::DRIFT_CHECKED_COLUMNS: a local item writing one of these is
\* compared against the device before the write (compare-and-set).
DriftCheckedColumns == {"assigned_user_sourced_id", "status", "match_state",
                        "asset_tag", "serial_number", "asset_type", "make",
                        "model", "location", "funding_source", "vendor",
                        "po_number", "notes", "purchase_date",
                        "warranty_expires"}
\* preview.rs: the handlers that take a change-set id from the URL. Each
\* re-judges the whole set against the caller's site boundary on every
\* request (visible_set) and answers not-found -- changing nothing -- when
\* any item's device lies outside it.
ByIdHandlers == {"preview", "exclude", "commit", "discard"}
\* The schools each console principal's grant covers: the district, and a
\* building technician granted school A.
Scope == [district |-> {"A", "B"}, site |-> {"A"}]

CONSTANTS S1, S2,                          \* change sets
          LocalA, RemoteA, LocalB,         \* items: S1 local, S1 Google, S2 local
          Workers,                         \* commit workers
          MaxQueued, MaxCrashes

Sets        == {S1, S2}
Items       == {LocalA, RemoteA, LocalB}
RemoteItems == {RemoteA}
LocalItems  == Items \ RemoteItems
Owner(i)    == IF i = LocalB THEN S2 ELSE S1
ItemsOf(s)  == {i \in Items : Owner(i) = s}
\* The column each local item writes (a bulk assignment, a status change).
FieldOf(i)  == IF i = LocalA THEN "assigned_user_sourced_id" ELSE "status"
NoSet       == "none"

VARIABLES
    set,         \* change_sets.status
    item,        \* change_set_items.status
    writes,      \* ghost: effects that reached the asset or Google (saturates at 2)
    confirmed,   \* ghost: the item has been confirmed applied
    wroteStruck, \* ghost: something was written to a struck-out item
    assetGone,   \* the asset row was deleted under the plan (asset_id NULL)
    device,      \* a local item's column on the asset: previewed | edited | planned
    overwrote,   \* ghost: a commit wrote over an edit made after the preview
    claimFresh,  \* the claim is inside the liveness window
    claimedOnce, \* claimed_at is set: some commit has claimed this set
    school,      \* each item's device's school, as it is now
    crossScope,  \* ghost: a by-id handler acted for a principal outside whose boundary the set reached
    queued,      \* commit jobs waiting per set
    wpc,         \* worker: idle | local | remote | dead
    wset,        \* the set a worker claimed
    snap,        \* the local pass's page snapshot of pending items
    remote,      \* Google items held back for the grouped remote pass
    jobRunning,  \* the worker's commit job row is still `running`
    crashes

vars == <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote,
          claimFresh, claimedOnce, queued, wpc, wset, snap, remote, jobRunning, crashes,
          school, crossScope>>
scopeVars == <<school, crossScope>>
Principals == DOMAIN Scope

TypeOK ==
    /\ set \in [Sets -> SetStatuses]
    /\ item \in [Items -> ItemStatuses]
    /\ writes \in [Items -> 0..2]
    /\ confirmed \in [Items -> BOOLEAN]
    /\ wroteStruck \in BOOLEAN
    /\ assetGone \in [Items -> BOOLEAN]
    /\ device \in [Items -> {"previewed", "edited", "planned"}]
    /\ overwrote \in BOOLEAN
    /\ claimFresh \in [Sets -> BOOLEAN]
    /\ claimedOnce \in [Sets -> BOOLEAN]
    /\ queued \in [Sets -> 0..MaxQueued]
    /\ wpc \in [Workers -> {"idle", "local", "remote", "dead"}]
    /\ wset \in [Workers -> Sets \cup {NoSet}]
    /\ snap \in [Workers -> SUBSET Items]
    /\ remote \in [Workers -> SUBSET Items]
    /\ jobRunning \in [Workers -> BOOLEAN]
    /\ crashes \in 0..MaxCrashes
    /\ school \in [Items -> {"A", "B"}]
    /\ crossScope \in BOOLEAN

\* plan_change: S1 is a fresh plan, every item pending, planned by the site
\* technician -- its selection ran through their boundary
\* (scope_asset_filter), so every device it names is at A. S2 was planned,
\* committed and applied earlier by the district, over a device at B.
Init ==
    /\ set = [s \in Sets |-> IF s = S2 THEN "committed" ELSE "planned"]
    /\ item = [i \in Items |-> IF i = LocalB THEN "applied" ELSE "pending"]
    /\ writes = [i \in Items |-> IF i = LocalB THEN 1 ELSE 0]
    /\ confirmed = [i \in Items |-> i = LocalB]
    /\ wroteStruck = FALSE
    /\ assetGone = [i \in Items |-> FALSE]
    /\ device = [i \in Items |-> IF i = LocalB THEN "planned" ELSE "previewed"]
    /\ overwrote = FALSE
    /\ claimFresh = [s \in Sets |-> FALSE]
    /\ claimedOnce = [s \in Sets |-> s = S2]
    /\ queued = [s \in Sets |-> 0]
    /\ wpc = [w \in Workers |-> "idle"]
    /\ wset = [w \in Workers |-> NoSet]
    /\ snap = [w \in Workers |-> {}]
    /\ remote = [w \in Workers |-> {}]
    /\ jobRunning = [w \in Workers |-> FALSE]
    /\ crashes = 0
    /\ school = [i \in Items |-> IF Owner(i) = S2 THEN "B" ELSE "A"]
    /\ crossScope = FALSE

MoveSet(s, to) ==
    /\ <<set[s], to>> \in SetTransitions
    /\ set' = [set EXCEPT ![s] = to]

Inc(n) == IF n >= 2 THEN 2 ELSE n + 1

\* Record one effect on an item that is being written now.
Write(i) ==
    /\ writes' = [writes EXCEPT ![i] = Inc(@)]
    /\ wroteStruck' = (wroteStruck \/ item[i] = "skipped")

Live(w)  == wpc[w] \in {"local", "remote"}
\* A commit job for s is still `running` in the jobs table: its worker is
\* alive, or died and has not been swept yet.
RunningCommitJob(s) == \E w \in Workers : jobRunning[w] /\ wset[w] = s

\* ---- Console tabs (preview.rs) -------------------------------------------

\* The site boundary: every device the set names is at a school p may touch,
\* judged against the devices as they are now.
InBoundary(p, s) == \A i \in ItemsOf(s) : school[i] \in Scope[p]
\* visible_set: a by-id handler serves p only when the whole set is inside
\* p's boundary; otherwise it answers not-found and nothing happens.
Served(h, p, s) == h \in ByIdHandlers => InBoundary(p, s)
\* Record whether a served request reached outside the boundary.
Note(p, s) == /\ crossScope' = (crossScope \/ ~InBoundary(p, s))
              /\ UNCHANGED school

\* GET /devices/changes/{id}: reads every item; changes nothing else.
View(p, s) ==
    /\ Served("preview", p, s)
    /\ Note(p, s)
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   queued, wpc, wset, snap, remote, jobRunning, crashes>>

\* exclude_item: one conditional UPDATE -- the item belongs to THIS set, is
\* still pending, and the set is still planned. The form names any item id.
Exclude(p, s, i) ==
    /\ Served("exclude", p, s)
    /\ set[s] = "planned"
    /\ Owner(i) = s
    /\ item[i] = "pending"
    /\ item' = [item EXCEPT ![i] = "skipped"]
    /\ Note(p, s)
    /\ UNCHANGED <<set, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   queued, wpc, wset, snap, remote, jobRunning, crashes>>

\* discard_change_set: planned AND never claimed. A re-armed set is planned
\* again but some of it may have landed -- "Discarded. Nothing was changed."
\* would be false, so it is refused.
Discard(p, s) ==
    /\ Served("discard", p, s)
    /\ ~claimedOnce[s]
    /\ MoveSet(s, "discarded")
    /\ Note(p, s)
    /\ UNCHANGED <<item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   queued, wpc, wset, snap, remote, jobRunning, crashes>>

\* commit: enqueue a change_set_commit job. Two tabs may both do this.
Enqueue(p, s) ==
    /\ Served("commit", p, s)
    /\ set[s] = "planned"
    /\ queued[s] < MaxQueued
    /\ queued' = [queued EXCEPT ![s] = @ + 1]
    /\ Note(p, s)
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   wpc, wset, snap, remote, jobRunning, crashes>>

\* ---- The commit worker (change_commit.rs) --------------------------------

\* The job is dequeued and claim_for_commit runs: one conditional UPDATE
\* planned -> committing, stamping claimed_at. A loser's job is refused.
\* The local pass then reads a page: its snapshot of what is still pending.
Claim(w, s) ==
    /\ wpc[w] = "idle"
    /\ queued[s] > 0
    /\ queued' = [queued EXCEPT ![s] = @ - 1]
    /\ IF set[s] = "planned"
          THEN /\ MoveSet(s, "committing")
               /\ claimFresh' = [claimFresh EXCEPT ![s] = TRUE]
               /\ claimedOnce' = [claimedOnce EXCEPT ![s] = TRUE]
               /\ wpc' = [wpc EXCEPT ![w] = "local"]
               /\ wset' = [wset EXCEPT ![w] = s]
               /\ snap' = [snap EXCEPT ![w] = {i \in ItemsOf(s) : item[i] = "pending"}]
               /\ jobRunning' = [jobRunning EXCEPT ![w] = TRUE]
          ELSE UNCHANGED <<set, claimFresh, claimedOnce, wpc, wset, snap, jobRunning>>
    /\ UNCHANGED <<item, writes, confirmed, wroteStruck, assetGone, device, overwrote, remote, crashes>>
    /\ UNCHANGED scopeVars

\* apply_one over the snapshot: a Google item is held back; a device whose
\* asset row is gone is failed with a reason; a device whose column no longer
\* holds what the preview showed is failed ("changed since preview") inside
\* mark_item_applied's transaction, writing nothing; anything else is the
\* atom (asset write + audit event + item applied, one transaction).
Drifted(i) == FieldOf(i) \in DriftCheckedColumns /\ device[i] # "previewed"

ApplyLocal(w, i) ==
    /\ wpc[w] = "local"
    /\ i \in snap[w]
    /\ snap' = [snap EXCEPT ![w] = @ \ {i}]
    /\ IF i \in RemoteItems
          THEN /\ remote' = [remote EXCEPT ![w] = @ \cup {i}]
               /\ UNCHANGED <<item, writes, confirmed, wroteStruck, device, overwrote>>
          ELSE IF assetGone[i] \/ Drifted(i)
                  THEN /\ item' = [item EXCEPT ![i] = "failed"]
                       /\ UNCHANGED <<writes, confirmed, wroteStruck, remote, device, overwrote>>
                  ELSE /\ item' = [item EXCEPT ![i] = "applied"]
                       /\ Write(i)
                       /\ confirmed' = [confirmed EXCEPT ![i] = TRUE]
                       /\ overwrote' = (overwrote \/ device[i] = "edited")
                       /\ device' = [device EXCEPT ![i] = "planned"]
                       /\ UNCHANGED remote
    /\ UNCHANGED <<set, assetGone, claimFresh, claimedOnce, queued, wpc, wset, jobRunning, crashes>>
    /\ UNCHANGED scopeVars

LocalPassDone(w) ==
    /\ wpc[w] = "local"
    /\ snap[w] = {}
    /\ wpc' = [wpc EXCEPT ![w] = "remote"]
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   queued, wset, snap, remote, jobRunning, crashes>>
    /\ UNCHANGED scopeVars

\* apply_remote: the writer answers per device. `failed` provably did not
\* change; every other answer may have reached Google.
RemoteOutcome(w, i, o) ==
    /\ wpc[w] = "remote"
    /\ i \in remote[w]
    /\ remote' = [remote EXCEPT ![w] = @ \ {i}]
    /\ item' = [item EXCEPT ![i] = OutcomeStatus[o]]
    /\ IF o = "failed" THEN UNCHANGED <<writes, wroteStruck>> ELSE Write(i)
    /\ confirmed' = [confirmed EXCEPT ![i] = @ \/ OutcomeStatus[o] = "applied"]
    /\ UNCHANGED <<set, assetGone, device, overwrote, claimFresh, claimedOnce, queued, wpc, wset, snap, jobRunning, crashes>>
    /\ UNCHANGED scopeVars

\* finish_commit: committing -> committed, conditional on still committing.
Finish(w) ==
    LET s == wset[w] IN
    /\ wpc[w] = "remote"
    /\ remote[w] = {}
    /\ IF set[s] = "committing" THEN MoveSet(s, "committed") ELSE UNCHANGED set
    /\ wpc' = [wpc EXCEPT ![w] = "idle"]
    /\ wset' = [wset EXCEPT ![w] = NoSet]
    /\ jobRunning' = [jobRunning EXCEPT ![w] = FALSE]
    /\ UNCHANGED <<item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   queued, snap, remote, crashes>>
    /\ UNCHANGED scopeVars

\* The process dies mid-commit, or the commit returns a database error: the
\* set is left `committing`, per-item truth records what landed.
Crash(w) ==
    /\ Live(w)
    /\ crashes < MaxCrashes
    /\ wpc' = [wpc EXCEPT ![w] = "dead"]
    /\ snap' = [snap EXCEPT ![w] = {}]
    /\ remote' = [remote EXCEPT ![w] = {}]
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   queued, wset, jobRunning>>
    /\ UNCHANGED scopeVars

\* The job queue's sweep fails the dead worker's job (JobQueue.tla), and a
\* fresh process takes its place. The set is NOT resumed: never automatic.
Recover(w) ==
    /\ wpc[w] = "dead"
    /\ wpc' = [wpc EXCEPT ![w] = "idle"]
    /\ wset' = [wset EXCEPT ![w] = NoSet]
    /\ jobRunning' = [jobRunning EXCEPT ![w] = FALSE]
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   queued, snap, remote, crashes>>
    /\ UNCHANGED scopeVars

\* ---- The world ------------------------------------------------------------

\* The liveness window since the claim runs out.
Age(s) ==
    /\ set[s] = "committing"
    /\ claimFresh[s]
    /\ claimFresh' = [claimFresh EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimedOnce, queued,
                   wpc, wset, snap, remote, jobRunning, crashes>>
    /\ UNCHANGED scopeVars

\* Someone deletes the device; change_set_items.asset_id goes NULL.
DeleteAsset(i) ==
    /\ i \in LocalItems
    /\ ~assetGone[i]
    /\ assetGone' = [assetGone EXCEPT ![i] = TRUE]
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, device, overwrote, claimFresh,
                   claimedOnce, queued, wpc, wset, snap, remote, jobRunning, crashes>>
    /\ UNCHANGED scopeVars

\* A roster sync moves S1's local device to school B after the plan: inside
\* the site technician's boundary when planned, outside it now.
MoveDevice(i) ==
    /\ i = LocalA
    /\ school[i] = "A"
    /\ school' = [school EXCEPT ![i] = "B"]
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh,
                   claimedOnce, queued, wpc, wset, snap, remote, jobRunning, crashes, crossScope>>

\* A technician in another tab (or the unmatched queue, or a sync) changes
\* the device's column after the preview was built.
EditDevice(i) ==
    /\ i \in LocalItems
    /\ device[i] = "previewed"
    /\ device' = [device EXCEPT ![i] = "edited"]
    /\ UNCHANGED <<set, item, writes, confirmed, wroteStruck, assetGone, overwrote,
                   claimFresh, claimedOnce, queued, wpc, wset, snap, remote, jobRunning, crashes>>
    /\ UNCHANGED scopeVars

\* ---- `chalk devices changeset retry-failed` ------------------------------

\* change_commit::rearm_for_retry: only a set whose status may become
\* `planned` again -- a finished commit, or a `committing` one that is
\* interrupted (stale claim; the repository's guard checks this atomically)
\* -- and only when no commit job for it is still running. Then the failed,
\* unknown and never-attempted items go back to pending and a job is queued.
Rearm(s) ==
    /\ <<set[s], "planned">> \in SetTransitions
    /\ set[s] = "committing" => ~claimFresh[s]
    /\ ~RunningCommitJob(s)
    /\ \E i \in ItemsOf(s) : item[i] \in RetryableItemStatuses
    /\ MoveSet(s, "planned")
    /\ item' = [i \in Items |->
                  IF Owner(i) = s /\ item[i] \in RetryableItemStatuses
                     THEN "pending" ELSE item[i]]
    /\ queued' = [queued EXCEPT ![s] = IF @ < MaxQueued THEN @ + 1 ELSE @]
    /\ UNCHANGED <<writes, confirmed, wroteStruck, assetGone, device, overwrote, claimFresh, claimedOnce,
                   wpc, wset, snap, remote, jobRunning, crashes>>
    /\ UNCHANGED scopeVars

WorkerStep(w) ==
    \/ \E s \in Sets : Claim(w, s)
    \/ \E i \in Items : ApplyLocal(w, i)
    \/ LocalPassDone(w)
    \/ \E i \in Items, o \in DOMAIN OutcomeStatus : RemoteOutcome(w, i, o)
    \/ Finish(w)
    \/ Recover(w)

Next ==
    \/ \E s \in Sets : Age(s) \/ Rearm(s)
    \/ \E p \in Principals, s \in Sets : View(p, s) \/ Discard(p, s) \/ Enqueue(p, s)
    \/ \E p \in Principals, s \in Sets, i \in Items : Exclude(p, s, i)
    \/ \E i \in Items : DeleteAsset(i) \/ EditDevice(i) \/ MoveDevice(i)
    \/ \E w \in Workers : WorkerStep(w) \/ Crash(w)

Spec == Init /\ [][Next]_vars /\ \A w \in Workers : WF_vars(WorkerStep(w))

\* ---- The derived display status (ChangeSetProgress::display_status) -------

Unresolved(s) == \E i \in ItemsOf(s) : item[i] \in {"pending", "failed", "indeterminate"}

Display(s) ==
    CASE set[s] = "planned"    -> "planned"
      [] set[s] = "discarded"  -> "discarded"
      [] set[s] = "committing" -> IF claimFresh[s] THEN "committing" ELSE "interrupted"
      [] set[s] = "committed"  -> IF Unresolved(s) THEN "partial" ELSE "committed"

\* ---- Safety ----------------------------------------------------------------

\* The claim plus the re-arm guard: never two live committers of one set.
OneCommitterPerSet ==
    \A s \in Sets : Cardinality({w \in Workers : Live(w) /\ wset[w] = s}) <= 1

\* Audit truth: once confirmed applied, an item stays applied -- no exclude,
\* outcome or re-arm may overwrite it.
ConfirmedStaysApplied == \A i \in Items : confirmed[i] => item[i] = "applied"

\* A local item's atom runs once. (A Google item re-armed from
\* `indeterminate` may be sent again by design: both operations are
\* idempotent, and the CLI says so before acting.)
LocalWrittenAtMostOnce == \A i \in LocalItems : writes[i] <= 1

\* A change made to the device after the preview is never silently written
\* over: the item is failed with the reason instead.
NoSilentOverwrite == ~overwrote

\* The operator's "no" is honoured.
StruckOutNeverWritten == ~wroteStruck

\* No by-id handler ever served a principal a change set reaching outside
\* their site boundary: not the preview's rows, not a strike-out, not a
\* discard, and not a commit -- including after a device moved school.
NoCrossScopeChangeSet == ~crossScope

DiscardedUntouched ==
    \A s \in Sets : set[s] = "discarded" => \A i \in ItemsOf(s) : writes[i] = 0

\* A commit that ran to completion decided every item it snapshotted.
CommittedLeavesNothingPending ==
    \A s \in Sets : set[s] = "committed" => \A i \in ItemsOf(s) : item[i] # "pending"

\* A settled item is never moved by anything.
SettledItemsStay ==
    [][\A i \in Items : item[i] \in SettledItemStatuses => item'[i] = item[i]]_vars

DisplayIsKnown == \A s \in Sets : Display(s) \in DisplayStatuses

\* `interrupted` is shown only once the claim (not the plan) is stale.
InterruptedOnlyWhenStale ==
    \A s \in Sets : Display(s) = "interrupted" => (set[s] = "committing" /\ ~claimFresh[s])

\* The cfg turns TLC's deadlock check off: once every set is decided and no
\* job is waiting, nothing is left to do, which is the intended end. This
\* puts the check back for every other state.
Quiet == /\ \A w \in Workers : wpc[w] = "idle"
         /\ \A s \in Sets : queued[s] = 0
OnlyQuietStops == ~Quiet => ENABLED Next

\* ---- Liveness --------------------------------------------------------------

\* A live commit always runs to the end (or its worker dies).
LiveCommitsFinish == \A w \in Workers : Live(w) ~> (wpc[w] \in {"idle", "dead"})
=============================================================================
