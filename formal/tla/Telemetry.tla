------------------------------ MODULE Telemetry ------------------------------
(***************************************************************************)
(* Anonymous usage telemetry: what a report may contain, and how one is    *)
(* sent.                                                                   *)
(*                                                                         *)
(* Models: crates/telemetry/src/models.rs (TelemetryReport, the payload's  *)
(* fields; bucket_student_count), crates/telemetry/src/collector.rs        *)
(* (collect_report: enabled features in FeatureOrder, the student count   *)
(* bucketed), crates/telemetry/src/reporter.rs (report: one POST with a    *)
(* timeout; every failure is logged and swallowed), and                    *)
(* crates/telemetry/src/lib.rs (off by default).                           *)
(*                                                                         *)
(* Opt-in is structural, like the analytics seam: nothing outside the     *)
(* crate calls the reporter (ShippedCallers is empty, and a Rust test      *)
(* derives that from the source tree), so no shipped binary sends a report *)
(* whatever `[chalk.telemetry] enabled` says. The model checks the         *)
(* contract any future caller must keep: report only with opt-in, and      *)
(* never let telemetry fail or stall the caller.                           *)
(*                                                                         *)
(* Concurrency: two callers report at once; the endpoint accepts, rejects, *)
(* errors, or hangs past the timeout, independently for each.              *)
(*                                                                         *)
(* Properties: no report without opt-in; a payload carries exactly         *)
(* ReportFields, none identifying, a bucket and never the exact count, and *)
(* features in a fixed order; each report is POSTed at most MaxAttempts    *)
(* times; a telemetry failure never fails the caller; every report call    *)
(* returns.                                                                *)
(***************************************************************************)
\* @covers crates/telemetry/src/lib.rs
\* @covers crates/telemetry/src/models.rs
\* @covers crates/telemetry/src/collector.rs
\* @covers crates/telemetry/src/reporter.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
\* Every key of the serialized TelemetryReport.
ReportFields == {"chalk_version", "report_id", "sis_provider", "student_count_bucket",
                 "db_driver", "features_enabled", "sync_count_24h", "uptime_hours",
                 "reported_at"}
\* Keys that would identify a district, a person or a machine.
IdentifyingFields == {"instance_name", "school_name", "public_url", "hostname", "email",
                      "ip_address", "password", "secret", "credential", "student_count"}
\* collect_report lists enabled features in this order.
FeatureOrder == <<"idp", "google_sync", "agent", "marketplace">>
\* Student-count buckets: bucket i covers BucketFloors[i] up to the next
\* floor minus one; the last is open-ended.
BucketFloors == <<0, 1, 101, 501, 1001, 5001, 10001>>
BucketLabels == <<"0", "1-100", "101-500", "501-1000", "1001-5000", "5001-10000", "10000+">>
\* POSTs per report (no retry) and the request timeout, in seconds.
MaxAttempts == 1
TimeoutSecs == 5
\* FALSE: report() returns (); a failed POST is logged, never returned.
ErrorsPropagate == FALSE
\* lib::is_enabled: telemetry is off unless something turns it on.
OnByDefault == FALSE
\* Non-test source files outside crates/telemetry that call the reporter.
ShippedCallers == {}

CONSTANTS Callers,       \* model values: concurrent report() callers
          SampleCounts   \* student counts to try, including bucket edges

\* A hung endpoint is cut off: the timeout is what makes every call return.
ASSUME TimeoutSecs > 0

Features == {FeatureOrder[i] : i \in 1..Len(FeatureOrder)}
NB == Len(BucketFloors)
Bucket(n) == BucketLabels[CHOOSE i \in 1..NB :
                            /\ BucketFloors[i] <= n
                            /\ (i = NB \/ n < BucketFloors[i + 1])]
Outcomes == {"accepted", "rejected", "error", "timeout"}

VARIABLES
    optIn,       \* the operator opted in
    pc,          \* Callers -> "idle" | "posting" | "returned"
    payload,     \* Callers -> the report it built (or the empty record)
    attempts,    \* Callers -> POSTs made
    callerOk     \* Callers -> the caller's own work is unaffected

vars == <<optIn, pc, payload, attempts, callerOk>>

NoPayload == [fields |-> {}, bucket |-> "", count |-> 0, features |-> <<>>]

TypeOK ==
    /\ optIn \in BOOLEAN
    /\ pc \in [Callers -> {"idle", "posting", "returned"}]
    /\ attempts \in [Callers -> 0..MaxAttempts]
    /\ callerOk \in [Callers -> BOOLEAN]

Init ==
    /\ optIn \in {OnByDefault, TRUE}
    /\ pc = [c \in Callers |-> "idle"]
    /\ payload = [c \in Callers |-> NoPayload]
    /\ attempts = [c \in Callers |-> 0]
    /\ callerOk = [c \in Callers |-> TRUE]

\* collect_report, then the first (and only) POST. Without opt-in a caller
\* does not call report() at all.
Report(c) ==
    /\ pc[c] = "idle"
    /\ optIn
    /\ \E n \in SampleCounts, on \in SUBSET Features :
         payload' = [payload EXCEPT ![c] =
                       [fields |-> ReportFields, bucket |-> Bucket(n), count |-> n,
                        features |-> SelectSeq(FeatureOrder, LAMBDA f : f \in on)]]
    /\ attempts' = [attempts EXCEPT ![c] = @ + 1]
    /\ pc' = [pc EXCEPT ![c] = "posting"]
    /\ UNCHANGED <<optIn, callerOk>>

\* The endpoint answers, or the timeout fires. Any outcome is logged and
\* report() returns () -- nothing reaches the caller.
Respond(c) ==
    /\ pc[c] = "posting"
    /\ \E o \in Outcomes :
         callerOk' = [callerOk EXCEPT ![c] = @ /\ ~(ErrorsPropagate /\ o # "accepted")]
    /\ pc' = [pc EXCEPT ![c] = "returned"]
    /\ UNCHANGED <<optIn, payload, attempts>>

Next == \E c \in Callers : Report(c) \/ Respond(c)

Spec == Init /\ [][Next]_vars /\ \A c \in Callers : WF_vars(Respond(c))

\* ---- Properties ------------------------------------------------------------

NothingSentWithoutOptIn == \A c \in Callers : attempts[c] > 0 => optIn

\* No shipped code path can send a report at all.
NoShippedSender == ShippedCallers = {}

PayloadIsAnonymous ==
    \A c \in Callers : pc[c] # "idle" =>
        /\ payload[c].fields = ReportFields
        /\ payload[c].fields \cap IdentifyingFields = {}
        /\ payload[c].bucket \in {BucketLabels[i] : i \in 1..NB}

\* The buckets cover every count, in order, with distinct labels.
BucketsPartitionCounts ==
    /\ BucketFloors[1] = 0
    /\ \A i \in 1..(NB - 1) : BucketFloors[i] < BucketFloors[i + 1]
    /\ Len(BucketLabels) = NB
    /\ \A i, j \in 1..NB : i # j => BucketLabels[i] # BucketLabels[j]

AttemptsBounded == \A c \in Callers : attempts[c] <= MaxAttempts

TelemetryNeverFailsCaller == \A c \in Callers : callerOk[c]

EveryReportReturns == \A c \in Callers : (pc[c] = "posting") ~> (pc[c] = "returned")
=============================================================================
