------------------------------ MODULE ChromeOsDeviceWrites ------------------------------
(***************************************************************************)
(* Chunked ChromeOS writes and what they report per device:                *)
(* ChromeOsClient::move_devices_to_ou / batch_change_status / run_chunks / *)
(* classify_chunk, and the validated annotation write, in                  *)
(* crates/google-sync/src/chromeos.rs. update_annotated_fields (one PATCH  *)
(* per device) classifies its answer with the same ChunkClassification,   *)
(* as a chunk of one: it used to fold every error into a plain message,   *)
(* so a refusal could not be told from a timeout downstream.               *)
(*                                                                         *)
(* A batch of approved devices is cut into chunks of at most 50 and sent   *)
(* serially, never short-circuiting: every chunk is attempted and gets an  *)
(* outcome. An error answer is classified (ChunkClassification). A 200     *)
(* from moveDevicesToOu applies the whole chunk; a 200 from                *)
(* batchChangeStatus carries one result per device, and a device Google    *)
(* reports an error for did NOT change, while one it does not mention at   *)
(* all is unknown.                                                         *)
(*                                                                         *)
(* History: TLC found (RejectedNeverApplied) that a 200 from              *)
(* batchChangeStatus was recorded as "applied" for every device in the    *)
(* chunk, including the ones Google's per-device results said failed, so  *)
(* a refused deprovision showed as done.                                   *)
(*                                                                         *)
(* Abstractions: devices are counted, not named; a chunk's per-device     *)
(* results either all succeed or include one refused and/or one missing   *)
(* device (representative of any mix). Properties: every device gets      *)
(* exactly one outcome; no request exceeds the chunk limit or is empty;   *)
(* nothing Google refused is reported applied and nothing that may have   *)
(* applied is reported failed; every chunk is attempted.                   *)
(***************************************************************************)
\* @covers crates/google-sync/src/chromeos.rs
EXTENDS Naturals

\* ---- Conformance definitions: literal, and read by the Rust test --------
MoveChunkMax == 50
ChangeStatusChunkMax == 50

\* classify_chunk: what an answer to a chunk means for its devices. "ok" is
\* a 2xx; everything else is a GoogleErrorClass name.
ChunkClassification ==
    [ ok |-> "applied", precondition_failed |-> "applied",
      rate_limited |-> "failed", permission |-> "failed", invalid |-> "failed",
      not_found |-> "failed", auth_expired |-> "failed", quota_exhausted |-> "failed",
      transient |-> "indeterminate", ambiguous |-> "indeterminate" ]

\* Google's limits on the writable annotations, in characters.
AnnotationLimits ==
    [ annotatedUser |-> 100, annotatedAssetId |-> 200,
      annotatedLocation |-> 200, notes |-> 500 ]

Endpoints == {"move", "status"}
Answers == DOMAIN ChunkClassification
ChunkMax(e) == IF e = "move" THEN MoveChunkMax ELSE ChangeStatusChunkMax
Min(a, b) == IF a < b THEN a ELSE b

CONSTANTS BatchSizes

VARIABLES endpoint, n, cursor, applied, failed, indeterminate, refused, calls,
          badRequest, misreported, annotation
vars == <<endpoint, n, cursor, applied, failed, indeterminate, refused, calls,
          badRequest, misreported, annotation>>

Init ==
    /\ endpoint \in Endpoints
    /\ n \in BatchSizes
    /\ cursor = 0
    /\ applied = 0
    /\ failed = 0
    /\ indeterminate = 0
    /\ refused = 0          \* devices Google itself said did not change
    /\ calls = 0
    /\ badRequest = FALSE   \* a request was empty or over the limit
    /\ misreported = FALSE  \* a refused device was reported applied, or a
                            \* maybe-applied one reported failed
    /\ annotation = "none"

\* One chunk: size, then Google's answer.
SendChunk ==
    /\ cursor < n
    /\ LET size == Min(ChunkMax(endpoint), n - cursor) IN
       /\ badRequest' = (badRequest \/ size < 1 \/ size > ChunkMax(endpoint))
       /\ calls' = calls + 1
       /\ cursor' = cursor + size
       /\ \E ans \in Answers :
            LET class == ChunkClassification[ans] IN
            IF ans = "ok" /\ endpoint = "status"
               \* Per-device results: f refused, m not mentioned.
               THEN \E f \in 0..Min(1, size), m \in 0..Min(1, size) :
                      /\ f + m <= size
                      /\ applied' = applied + (size - f - m)
                      /\ failed' = failed + f
                      /\ indeterminate' = indeterminate + m
                      /\ refused' = refused + f
                      /\ misreported' = misreported
               ELSE /\ applied' = applied + (IF class = "applied" THEN size ELSE 0)
                    /\ failed' = failed + (IF class = "failed" THEN size ELSE 0)
                    /\ indeterminate' = indeterminate + (IF class = "indeterminate" THEN size ELSE 0)
                    /\ refused' = refused
                    \* A 5xx or a timeout may have applied: never "failed".
                    /\ misreported' = (misreported \/
                           (ans \in {"transient", "ambiguous"} /\ class = "failed"))
    /\ UNCHANGED <<endpoint, n, annotation>>

\* AnnotatedFields::with_*: a value is accepted only within the limit.
Annotate ==
    /\ annotation = "none"
    /\ \E field \in DOMAIN AnnotationLimits :
         \E len \in {AnnotationLimits[field], AnnotationLimits[field] + 1} :
           annotation' = IF len <= AnnotationLimits[field] THEN "accepted" ELSE "rejected"
    /\ UNCHANGED <<endpoint, n, cursor, applied, failed, indeterminate, refused, calls,
                   badRequest, misreported>>

Next == SendChunk \/ Annotate
Spec == Init /\ [][Next]_vars /\ WF_vars(SendChunk)

TypeOK ==
    /\ endpoint \in Endpoints
    /\ cursor \in 0..n
    /\ calls \in Nat
    /\ annotation \in {"none", "accepted", "rejected"}

\* Every device processed so far has exactly one outcome.
EveryDeviceOnce == applied + failed + indeterminate = cursor

\* No request is empty or over Google's limit.
ChunksWithinLimit == ~badRequest

\* Devices Google refused are counted failed, never applied; nothing that
\* may have applied is counted failed.
RejectedNeverApplied == ~misreported /\ refused <= failed

\* One call per chunk: ceil(processed / limit).
CallsArePerChunk ==
    calls = (cursor + ChunkMax(endpoint) - 1) \div ChunkMax(endpoint)

\* A failed chunk never cancels the ones behind it.
EveryChunkAttempted == <>(cursor = n)
=============================================================================
