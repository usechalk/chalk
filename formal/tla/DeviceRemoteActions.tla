------------------------------ MODULE DeviceRemoteActions ------------------------------
(***************************************************************************)
(* Device actions written to Google: what an action is, how a change-set  *)
(* item stores it, and how the writer turns Google's answers into a       *)
(* per-device truth.                                                       *)
(*                                                                         *)
(* Models: ChangeStatusAction / DeprovisionReason and the item encoding    *)
(* (crates/model/src/models/device_action.rs: as_item_value,                *)
(* parse_item_value, is_destructive); ChromeOsWriter                       *)
(* (crates/devices/src/writer.rs: per_device for the chunked moves and     *)
(* status changes, write_field for annotated fields); and `chalk devices   *)
(* push`, which plans a change set and never commits it                    *)
(* (crates/cli/src/commands/devices.rs).                                   *)
(*                                                                         *)
(* Three outcomes, never two: `applied` (Google confirmed), `failed`      *)
(* (Google refused before touching anything, so re-arming is safe), and    *)
(* `indeterminate` (the request may have landed: a timeout, an error after *)
(* sending). A chunk of devices shares one answer and every device in it   *)
(* gets exactly that answer.                                               *)
(*                                                                         *)
(* TLC found, against the code as it was: write_field reported every      *)
(* client error as `failed`, but the client's PATCH error covers timeouts  *)
(* and server errors after the request went out, so a device whose field  *)
(* may have changed was reported "provably unchanged, safe to re-arm"     *)
(* (FailedMeansUnchanged). The client collapsed its error class before the *)
(* writer saw it, so the first fix reported every Google error as          *)
(* `indeterminate`, which broke the other promise: a plain 403 or 404,     *)
(* which provably changed nothing, read as "may have applied"              *)
(* (RefusedReportedFailed). The client now classifies the PATCH exactly as *)
(* a chunk of one (ChromeOsDeviceWrites' ChunkClassification), and the     *)
(* writer maps that answer with ChunkVerdict like every other write.       *)
(***************************************************************************)
\* @covers crates/model/src/models/device_action.rs
\* @covers crates/devices/src/writer.rs
\* @covers crates/cli/src/commands/devices.rs
EXTENDS Naturals, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
ActionKinds        == {"deprovision", "disable", "reenable"}
Destructive        == {"deprovision"}
DeprovisionReasons == {"same_model_replacement", "different_model_replacement",
                       "retiring_device", "upgrade_transfer"}
\* as_item_value: <<kind, reason, stored value>>; "" when no reason applies.
ItemValues ==
    { <<"deprovision", "same_model_replacement", "deprovision:same_model_replacement">>,
      <<"deprovision", "different_model_replacement", "deprovision:different_model_replacement">>,
      <<"deprovision", "retiring_device", "deprovision:retiring_device">>,
      <<"deprovision", "upgrade_transfer", "deprovision:upgrade_transfer">>,
      <<"disable", "", "disable">>,
      <<"reenable", "", "reenable">> }
\* Columns write_field will send to Google; anything else fails locally.
WritableFields     == {"annotated_user", "annotated_asset_id", "annotated_location", "notes"}
Outcomes           == {"applied", "failed", "indeterminate"}
\* What a chunk's (or a PATCH's) answer from Google becomes for its devices.
ChunkVerdict       == [confirmed |-> "applied", refused |-> "failed", lost |-> "indeterminate"]
\* The states `chalk devices push` may leave a change set in.
CliPushEndStates   == {"planned", "discarded"}

CONSTANTS Devices, ChunkMax

Answers == {"confirmed", "refused", "lost"}
Fields  == WritableFields \cup {"serial_number"}   \* one column Chalk never writes

\* The request order, and its chunks of at most ChunkMax.
Order == CHOOSE s \in [1..Cardinality(Devices) -> Devices]: \A i, j \in DOMAIN s: i # j => s[i] # s[j]
NumChunks == (Cardinality(Devices) + ChunkMax - 1) \div ChunkMax
ChunkOf(k) == {Order[i] : i \in {j \in DOMAIN Order: (j - 1) \div ChunkMax = k - 1}}

VARIABLES op,        \* "idle" | "chunked" | "field" | "done"
          outcome,   \* device -> outcome reported for it, or "none"
          answers,   \* device -> how many outcomes were reported for it
          changed,   \* device -> did Google actually change it?
          chunk,     \* next chunk to send
          changeSet, \* the CLI's plan: "none" | "planned" | "discarded" | "committed"
          refusedG   \* ghost: device -> Google definitely refused its request

vars == <<op, outcome, answers, changed, chunk, changeSet, refusedG>>

TypeOK ==
    /\ op \in {"idle", "chunked", "field", "done"}
    /\ outcome \in [Devices -> Outcomes \cup {"none"}]
    /\ answers \in [Devices -> 0..2]
    /\ changed \in [Devices -> BOOLEAN]
    /\ chunk \in 1..NumChunks + 1
    /\ changeSet \in {"none", "planned", "discarded", "committed"}
    /\ refusedG \in [Devices -> BOOLEAN]

Init ==
    /\ op = "idle"
    /\ outcome = [d \in Devices |-> "none"]
    /\ answers = [d \in Devices |-> 0]
    /\ changed = [d \in Devices |-> FALSE]
    /\ chunk = 1
    /\ changeSet = "none"
    /\ refusedG = [d \in Devices |-> FALSE]

\* ---- The item encoding --------------------------------------------------
Encode(kind, reason) == CHOOSE v \in {t[3] : t \in {x \in ItemValues: x[1] = kind /\ x[2] = reason}}: TRUE
Decodes(v) == {<<t[1], t[2]>> : t \in {x \in ItemValues: x[3] = v}}

\* ---- move_to_ou / change_status: chunked, one answer per chunk ----------
StartChunked ==
    /\ op = "idle"
    /\ \E t \in ItemValues: TRUE      \* any action (a move needs no item value)
    /\ op' = "chunked"
    /\ UNCHANGED <<outcome, answers, changed, chunk, changeSet, refusedG>>

SendChunk ==
    /\ op = "chunked"
    /\ chunk <= NumChunks
    /\ \E a \in Answers:
         LET devs == ChunkOf(chunk) IN
         /\ \E landed \in BOOLEAN:
              \* refused: nothing changed; confirmed: all changed; lost: unknown
              /\ (a = "refused" => ~landed)
              /\ (a = "confirmed" => landed)
              /\ changed' = [d \in Devices |-> IF d \in devs THEN landed ELSE changed[d]]
         /\ outcome' = [d \in Devices |-> IF d \in devs THEN ChunkVerdict[a] ELSE outcome[d]]
         /\ answers' = [d \in Devices |-> IF d \in devs THEN answers[d] + 1 ELSE answers[d]]
         /\ refusedG' = [d \in Devices |-> IF d \in devs THEN a = "refused" ELSE refusedG[d]]
    /\ chunk' = chunk + 1
    /\ op' = IF chunk = NumChunks THEN "done" ELSE "chunked"
    /\ UNCHANGED changeSet

\* ---- write_field: validated once, then one PATCH per device -------------
WriteField ==
    /\ op = "idle"
    /\ \E f \in Fields, oversize \in BOOLEAN:
         IF f \notin WritableFields \/ oversize
         THEN \* Refused locally, before anything is sent.
              /\ outcome' = [d \in Devices |-> "failed"]
              /\ answers' = [d \in Devices |-> answers[d] + 1]
              /\ UNCHANGED <<changed, refusedG>>
         ELSE \E ans \in [Devices -> Answers], landed \in [Devices -> BOOLEAN]:
              /\ \A d \in Devices: (ans[d] = "refused" => ~landed[d])
                                  /\ (ans[d] = "confirmed" => landed[d])
              /\ changed' = landed
              \* update_annotated_fields classifies each PATCH like a chunk.
              /\ outcome' = [d \in Devices |-> ChunkVerdict[ans[d]]]
              /\ answers' = [d \in Devices |-> answers[d] + 1]
              /\ refusedG' = [d \in Devices |-> ans[d] = "refused"]
    /\ op' = "done"
    /\ UNCHANGED <<chunk, changeSet>>

\* ---- chalk devices push -------------------------------------------------
CliPlan ==
    /\ changeSet = "none"
    /\ \E dry \in BOOLEAN: changeSet' = IF dry THEN "discarded" ELSE "planned"
    /\ UNCHANGED <<op, outcome, answers, changed, chunk, refusedG>>

Finished == op = "done" /\ changeSet # "none" /\ UNCHANGED vars

Next == StartChunked \/ SendChunk \/ WriteField \/ CliPlan \/ Finished

Spec == Init /\ [][Next]_vars /\ WF_vars(StartChunked \/ WriteField) /\ WF_vars(SendChunk) /\ WF_vars(CliPlan)

\* ---- Properties ---------------------------------------------------------

\* The encoding is total, unambiguous, and a deprovision cannot lose its reason.
EncodingRoundTrips ==
    /\ \A k \in ActionKinds: \E t \in ItemValues: t[1] = k
    /\ \A t \in ItemValues: Decodes(t[3]) = {<<t[1], t[2]>>}
    /\ \A t \in ItemValues: (t[1] \in Destructive) <=> (t[2] \in DeprovisionReasons)
    /\ \A t \in ItemValues: t[1] \notin Destructive => t[2] = ""

\* Every requested device is answered exactly once.
AnsweredExactlyOnce ==
    /\ \A d \in Devices: answers[d] <= 1
    /\ op = "done" => \A d \in Devices: answers[d] = 1 /\ outcome[d] \in Outcomes

\* `failed` is a promise that the device did not change; `applied` that it did.
FailedMeansUnchanged == \A d \in Devices: outcome[d] = "failed" => ~changed[d]
AppliedMeansChanged  == \A d \in Devices: outcome[d] = "applied" => changed[d]
\* A definite refusal from Google is reported as one (`failed`, safe to
\* re-arm), never as "may have applied", on every write path.
RefusedReportedFailed == \A d \in Devices: refusedG[d] => outcome[d] = "failed"

\* The CLI plans; only the console commits.
CliNeverCommits == changeSet \in {"none"} \cup CliPushEndStates

WriteCompletes == <>(op = "done")
=============================================================================
