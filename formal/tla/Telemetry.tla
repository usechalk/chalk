------------------------------ MODULE Telemetry ------------------------------
(***************************************************************************)
(* Anonymous usage telemetry: whether a report is sent, what it holds,     *)
(* where it goes, and when.                                                *)
(*                                                                         *)
(* Models: crates/telemetry/src/models.rs (TelemetryReport, the payload's  *)
(* fields; bucket_student_count), crates/telemetry/src/collector.rs        *)
(* (collect_report: enabled features in FeatureOrder, the student count    *)
(* bucketed), crates/telemetry/src/reporter.rs (TelemetryReporter::        *)
(* opted_in, the reporter's only public constructor and so the opt-in      *)
(* gate; report: one POST of the logged body with a timeout, every failure *)
(* logged and swallowed; ScheduledReports: the first report                *)
(* FirstReportDelaySecs after startup, then one every ReportIntervalSecs,  *)
(* the last attempt kept outside the task that runs it),                   *)
(* crates/telemetry/src/lib.rs (off by default),                           *)
(* crates/model/src/config.rs (TelemetryConfig::validate, run by            *)
(* ChalkConfig::validate before any process starts: a set `endpoint` must  *)
(* be an absolute URL with a host, https unless the host is in             *)
(* PlainHttpHosts), and                                                    *)
(* crates/cli/src/commands/serve.rs, the one shipped caller: with          *)
(* `[chalk.telemetry] enabled = true`, `chalk serve` runs the schedule as  *)
(* a supervised background task that reads the counts from the database.   *)
(* Without it the reporter is never built and no task exists.              *)
(*                                                                         *)
(* Concurrency: the reporter task runs beside the server. It can panic at  *)
(* any point (the supervisor restarts it); the database can fail when the  *)
(* counts are read; the endpoint accepts, rejects, errors or hangs past    *)
(* the timeout; the server can be stopped at any moment, a POST in flight  *)
(* included.                                                               *)
(*                                                                         *)
(* Abstractions: one server process. Nothing is persisted, so a restarted  *)
(* process starts a new schedule and sends its first report                *)
(* FirstReportDelaySecs after it starts. Time advances in steps of         *)
(* TickSecs, and a POST ends (answered or cut off by the timeout) well     *)
(* inside one step.                                                        *)
(*                                                                         *)
(* Properties: nothing is sent unless the operator opted in; a payload     *)
(* carries exactly ReportFields, none identifying, a bucket and never the  *)
(* exact count, features in a fixed order, and goes only to the            *)
(* configured endpoint, which is a well-formed URL and https unless it is  *)
(* this machine (a bad one stops startup instead); no report before        *)
(* FirstReportDelaySecs and at most one per ReportIntervalSecs, across     *)
(* task restarts too (a restart that                                       *)
(* rebuilt the schedule would report again after the first delay); each    *)
(* report is POSTed at most MaxAttempts times; telemetry never fails the   *)
(* server or holds up its shutdown; every POST returns; an opted-in server *)
(* that keeps running does report.                                         *)
(***************************************************************************)
\* @covers crates/telemetry/src/lib.rs
\* @covers crates/telemetry/src/models.rs
\* @covers crates/telemetry/src/collector.rs
\* @covers crates/telemetry/src/reporter.rs
\* @covers crates/model/src/config.rs
\* @covers crates/cli/src/commands/serve.rs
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
\* `[chalk.telemetry] enabled` when the operator has not written it, and
\* lib::is_enabled.
OnByDefault == FALSE
\* Where reports go unless `[chalk.telemetry] endpoint` says otherwise (the
\* Rust test checks it passes the endpoint rule below).
DefaultEndpoint == "https://telemetry.chalk.dev/v1/report"
\* The only hosts a set `endpoint` may reach over plain http (local testing).
PlainHttpHosts == {"localhost", "127.0.0.1"}
\* TRUE: ChalkConfig::validate rejects a set `endpoint` that breaks the rule,
\* so serve (and every other command) refuses to start on it.
ValidatesEndpoint == TRUE
\* Cadence::DAILY: the first report this long after startup, then one per
\* interval.
FirstReportDelaySecs == 600
ReportIntervalSecs == 86400
\* TRUE: the last attempt lives in ScheduledReports, built once before the
\* supervisor starts the task, so a restarted task keeps the schedule.
ScheduleSurvivesRestart == TRUE
\* FALSE: shutdown does not wait for the telemetry task; a POST in flight is
\* dropped with the runtime.
ShutdownAwaitsTelemetry == FALSE
\* Non-test source files outside crates/telemetry that use the crate. Each
\* builds its reporter with TelemetryReporter::opted_in, passing the config's
\* `enabled` switch (the Rust test checks the call).
ShippedCallers == {"crates/cli/src/commands/serve.rs"}

CONSTANTS SampleCounts,  \* student counts to try, including bucket edges
          SampleHosts,   \* endpoint hosts to try ("" is a URL with none)
          TickSecs,      \* how far the clock moves in one step
          MaxCrashes     \* panics of the reporter task to explore

\* One shipped caller: the model has one reporter task.
ASSUME Cardinality(ShippedCallers) = 1
\* A hung endpoint is cut off well inside a tick: the timeout is what makes
\* every POST return, and what lets Tick wait for it.
ASSUME TimeoutSecs > 0 /\ TimeoutSecs < TickSecs

Features == {FeatureOrder[i] : i \in 1..Len(FeatureOrder)}
NB == Len(BucketFloors)
Labels == {BucketLabels[i] : i \in 1..NB}
Bucket(n) == BucketLabels[CHOOSE i \in 1..NB :
                            /\ BucketFloors[i] <= n
                            /\ (i = NB \/ n < BucketFloors[i + 1])]
Outcomes == {"accepted", "rejected", "error", "timeout"}
Min(a, b) == IF a < b THEN a ELSE b

\* `endpoint` as written: unset (DefaultEndpoint), or a scheme and a host.
Unset == [scheme |-> "", host |-> ""]
Endpoints == {Unset} \cup [scheme : {"https", "http", "ftp"}, host : SampleHosts]
\* TelemetryConfig::validate.
EndpointOk(e) ==
    \/ e = Unset
    \/ /\ e.host # ""
       /\ \/ e.scheme = "https"
          \/ e.scheme = "http" /\ e.host \in PlainHttpHosts

VARIABLES
    optedIn,   \* the operator wrote `enabled = true`
    endpoint,  \* the `endpoint` the operator wrote (Unset if none)
    phase,     \* "serving" | "stopped" | "refused" (the config was rejected)
    task,      \* the reporter task: "off" | "waiting" | "posting" | "crashed"
    sched,     \* the schedule the task reads (ScheduledReports)
    real,      \* the same clock as it really ran, never reset
    firstOk,   \* history: no attempt before FirstReportDelaySecs
    dayOk,     \* history: every later attempt a full interval after the last
    sent,      \* a POST has been made
    payload,   \* the report being POSTed (NoPayload otherwise)
    posts,     \* POSTs made for the current report
    serverOk,  \* the server's own work is unaffected
    crashes

vars == <<optedIn, endpoint, phase, task, sched, real, firstOk, dayOk, sent, payload, posts,
          serverOk, crashes>>

\* The switch serve passes to TelemetryReporter::opted_in.
Enabled == optedIn \/ OnByDefault

\* up: seconds since the schedule was built (saturating at the first delay);
\* since: seconds since the last attempt (saturating at the interval).
Clock == [up : 0..FirstReportDelaySecs, attempted : BOOLEAN, since : 0..ReportIntervalSecs]
Fresh == [up |-> 0, attempted |-> FALSE, since |-> 0]
NoPayload == [fields |-> {}, bucket |-> "", features |-> <<>>, to |-> Unset]

TypeOK ==
    /\ optedIn \in BOOLEAN /\ endpoint \in Endpoints
    /\ phase \in {"serving", "stopped", "refused"}
    /\ task \in {"off", "waiting", "posting", "crashed"}
    /\ sched \in Clock /\ real \in Clock
    /\ firstOk \in BOOLEAN /\ dayOk \in BOOLEAN /\ sent \in BOOLEAN
    /\ posts \in 0..MaxAttempts
    /\ serverOk \in BOOLEAN
    /\ crashes \in 0..MaxCrashes

\* serve validates the config and starts, or refuses a bad endpoint; the
\* reporter task exists only when it started and telemetry is enabled.
Init ==
    /\ optedIn \in BOOLEAN
    /\ endpoint \in Endpoints
    /\ phase = IF ValidatesEndpoint /\ ~EndpointOk(endpoint) THEN "refused" ELSE "serving"
    /\ task = IF Enabled /\ phase = "serving" THEN "waiting" ELSE "off"
    /\ sched = Fresh /\ real = Fresh
    /\ firstOk = TRUE /\ dayOk = TRUE /\ sent = FALSE
    /\ payload = NoPayload
    /\ posts = 0
    /\ serverOk = TRUE
    /\ crashes = 0

Advance(c) == [c EXCEPT !.up = Min(@ + TickSecs, FirstReportDelaySecs),
                        !.since = Min(@ + TickSecs, ReportIntervalSecs)]
Mark(c) == [c EXCEPT !.attempted = TRUE, !.since = 0]
Due(c) == IF c.attempted THEN c.since >= ReportIntervalSecs ELSE c.up >= FirstReportDelaySecs

\* Time passes. A POST in flight ends within TimeoutSecs, inside the tick.
Tick ==
    /\ phase = "serving"
    /\ task # "posting"
    /\ sched' = Advance(sched)
    /\ real' = Advance(real)
    /\ UNCHANGED <<optedIn, endpoint, phase, task, firstOk, dayOk, sent, payload, posts, serverOk,
                   crashes>>

\* A report falls due. The attempt is recorded first, so whatever happens
\* next (the counts unreadable, a panic, the POST failing) the next report is
\* a full interval away. Then the counts are read: if they cannot be,
\* nothing is sent today; otherwise the report is built and POSTed.
Attempt ==
    /\ phase = "serving"
    /\ task = "waiting"
    /\ Due(sched)
    /\ sched' = Mark(sched)
    /\ real' = Mark(real)
    /\ firstOk' = (firstOk /\ (real.attempted \/ real.up >= FirstReportDelaySecs))
    /\ dayOk' = (dayOk /\ (~real.attempted \/ real.since >= ReportIntervalSecs))
    /\ \/ /\ UNCHANGED <<task, sent, payload, posts>>
       \/ /\ \E n \in SampleCounts, on \in SUBSET Features :
               payload' = [fields |-> ReportFields, bucket |-> Bucket(n),
                           features |-> SelectSeq(FeatureOrder, LAMBDA f : f \in on),
                           to |-> endpoint]
          /\ posts' = 1
          /\ sent' = TRUE
          /\ task' = "posting"
    /\ UNCHANGED <<optedIn, endpoint, phase, serverOk, crashes>>

\* The endpoint answers, or the timeout fires. Any outcome is logged and
\* report() returns () -- nothing reaches the server. A failure is POSTed
\* again only while posts < MaxAttempts (never, today).
Respond ==
    /\ task = "posting"
    /\ \E o \in Outcomes :
         /\ serverOk' = (serverOk /\ ~(ErrorsPropagate /\ o # "accepted"))
         /\ IF o # "accepted" /\ posts < MaxAttempts
            THEN /\ posts' = posts + 1
                 /\ UNCHANGED <<task, payload>>
            ELSE /\ task' = "waiting"
                 /\ payload' = NoPayload
                 /\ UNCHANGED posts
    /\ UNCHANGED <<optedIn, endpoint, phase, sched, real, firstOk, dayOk, sent, crashes>>

\* The task panics (a bad row, a bug), a POST in flight with it. The
\* supervisor catches it; the server goes on.
Crash ==
    /\ phase = "serving"
    /\ task \in {"waiting", "posting"}
    /\ crashes < MaxCrashes
    /\ task' = "crashed"
    /\ payload' = NoPayload
    /\ crashes' = crashes + 1
    /\ UNCHANGED <<optedIn, endpoint, phase, sched, real, firstOk, dayOk, sent, posts, serverOk>>

\* The supervisor starts the task again. It reads the same schedule unless
\* the schedule were rebuilt with the task.
Restart ==
    /\ phase = "serving"
    /\ task = "crashed"
    /\ task' = "waiting"
    /\ sched' = IF ScheduleSurvivesRestart THEN sched ELSE Fresh
    /\ UNCHANGED <<optedIn, endpoint, phase, real, firstOk, dayOk, sent, payload, posts, serverOk,
                   crashes>>

\* SIGTERM: the server drains its requests and exits. Unless shutdown
\* awaited the telemetry task, a POST in flight is simply dropped.
Stop ==
    /\ phase = "serving"
    /\ ShutdownAwaitsTelemetry => task # "posting"
    /\ phase' = "stopped"
    /\ task' = "off"
    /\ payload' = NoPayload
    /\ UNCHANGED <<optedIn, endpoint, sched, real, firstOk, dayOk, sent, posts, serverOk, crashes>>

Next == Tick \/ Attempt \/ Respond \/ Crash \/ Restart \/ Stop

\* Time passes, a due report is attempted, a POST returns, a crashed task
\* is restarted. Stopping and crashing are never forced.
Spec == Init /\ [][Next]_vars
             /\ WF_vars(Tick) /\ WF_vars(Attempt) /\ WF_vars(Respond) /\ WF_vars(Restart)

\* ---- Properties ------------------------------------------------------------

\* Opt-in only: an operator who never wrote `enabled = true` sends nothing,
\* and has no reporter task at all.
NothingSentWithoutOptIn ==
    /\ sent => optedIn
    /\ task # "off" => optedIn

\* What leaves the process is the anonymous report and nothing else.
SentOnlyAnonymousPayload ==
    task = "posting" =>
        /\ payload.fields = ReportFields
        /\ payload.fields \cap IdentifyingFields = {}
        /\ payload.bucket \in Labels
        /\ \A i, j \in 1..Len(payload.features) :
             i < j => \E a, b \in 1..Len(FeatureOrder) :
                        a < b /\ FeatureOrder[a] = payload.features[i]
                              /\ FeatureOrder[b] = payload.features[j]

\* A self-hosted operator who redirects reports gets every one of them, and
\* a report never travels in clear text off this machine or to a URL that
\* is not one.
SentOnlyToConfiguredEndpoint ==
    task = "posting" => payload.to = endpoint /\ EndpointOk(payload.to)

\* The buckets cover every count, in order, with distinct labels.
BucketsPartitionCounts ==
    /\ BucketFloors[1] = 0
    /\ \A i \in 1..(NB - 1) : BucketFloors[i] < BucketFloors[i + 1]
    /\ Len(BucketLabels) = NB
    /\ \A i, j \in 1..NB : i # j => BucketLabels[i] # BucketLabels[j]

NotBeforeFirstDelay == firstOk

\* Two attempts are at least a day apart, a crash and restart between them
\* included.
AtMostOnePerDay == dayOk

AttemptsBounded == posts <= MaxAttempts

\* Telemetry can neither fail the server nor hold up its shutdown.
NeverFailsServe ==
    /\ serverOk
    /\ phase = "serving" => ENABLED Stop

EveryPostReturns == (task = "posting") ~> (task # "posting")

\* An opted-in server that keeps running does send its report.
OptInReports == (Enabled /\ phase = "serving") ~> (real.attempted \/ phase = "stopped")
=============================================================================
