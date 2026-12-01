------------------------------ MODULE GoogleOuPlacement ------------------------------
(***************************************************************************)
(* Where a provisioned user lands in the Google OU tree, and how the sync  *)
(* makes sure that OU exists: resolve_ou_path / ensure_ou_path in          *)
(* crates/google-sync/src/ou.rs, called per user from sync.rs.             *)
(*                                                                         *)
(* resolve_ou_path fills the role's template and canonicalises it          *)
(* (ResolveExamples, the literal table the Rust test checks). For each     *)
(* user, ensure_ou_path walks the path root-first and creates every        *)
(* missing ancestor before the OU itself. The run's knowledge of the tree  *)
(* is one listing taken at the start; meanwhile an administrator may       *)
(* create OUs in the Admin console. A create that Google refuses is        *)
(* answered by re-listing: if the OU is there now, that is success.        *)
(*                                                                         *)
(* History, both found by TLC against the previous code (create only the  *)
(* leaf, fail on any error):                                               *)
(*  - NeverFailsOnMissingParent: the first student of a new school failed  *)
(*    the whole run, because /Students/<school> did not exist yet.         *)
(*  - An OU created by an admin after the run's listing failed the run     *)
(*    with a duplicate error (now the re-list branch of Step).             *)
(*                                                                         *)
(* Abstractions: a path is its tuple of segments; the root is <<>> and    *)
(* always exists. Properties: the tree stays parent-closed; every planned  *)
(* path exists in full once ensured; only real creations are counted;     *)
(* the walk always finishes.                                               *)
(***************************************************************************)
\* @covers crates/google-sync/src/ou.rs
\* @covers crates/google-sync/src/sync.rs
EXTENDS Naturals, Sequences, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* <<template, school, grade, resulting path segments>>. Empty segments
\* (a missing grade, doubled or trailing slashes) vanish, segments are
\* trimmed, and a "/" inside a substituted value cannot add a level.
ResolveExamples ==
    { <<"/Students/{school}/{grade}", "Lincoln HS", "09", <<"Students", "Lincoln HS", "09">>>>,
      <<"/Students/{school}/{grade}", "Lincoln HS", "", <<"Students", "Lincoln HS">>>>,
      <<"/Teachers/{school}", "Lincoln HS", "", <<"Teachers", "Lincoln HS">>>>,
      <<"Staff/{school}/", "K-8 / Middle", "", <<"Staff", "K-8 - Middle">>>>,
      <<"/Staff", "Lincoln HS", "09", <<"Staff">>>> }

\* The character a "/" inside a school or grade value becomes.
SlashReplacement == "-"

CONSTANTS RunLength

Targets == {e[4] : e \in ResolveExamples}
Prefix(t, i) == SubSeq(t, 1, i)
Parent(p) == SubSeq(p, 1, Len(p) - 1)
AllPaths == UNION {{Prefix(t, i) : i \in 1..Len(t)} : t \in Targets}
\* A path's parent exists (the root, <<>>, always does).
ParentExists(p, tree) == Len(p) = 1 \/ Parent(p) \in tree
ParentClosed(tree) == \A p \in tree : ParentExists(p, tree)

VARIABLES google, known, plan, idx, depth, created, createdByUs, failure, phase
vars == <<google, known, plan, idx, depth, created, createdByUs, failure, phase>>

Init ==
    /\ google \in {S \in SUBSET AllPaths : ParentClosed(S)}
    /\ known = google                    \* the run's initial listing
    /\ plan \in [1..RunLength -> Targets] \* one OU per user, in roster order
    /\ idx = 1
    /\ depth = 1                         \* root-first
    /\ created = 0
    /\ createdByUs = {}
    /\ failure = "none"
    /\ phase = "running"

Target == plan[idx]
Current == Prefix(Target, depth)

\* Next ancestor, else the next user's path from its top, else finished.
Advance ==
    IF depth < Len(Target)
        THEN /\ depth' = depth + 1
             /\ UNCHANGED <<idx, phase>>
    ELSE IF idx < RunLength
        THEN /\ idx' = idx + 1
             /\ depth' = 1
             /\ UNCHANGED phase
    ELSE /\ phase' = "done"
         /\ UNCHANGED <<idx, depth>>

Step ==
    /\ phase = "running"
    /\ IF Current \in known
          THEN /\ Advance
               /\ UNCHANGED <<google, known, created, createdByUs, failure>>
       \* Google refuses the create because the OU exists after all; the run
       \* re-lists and moves on without counting it.
       ELSE IF Current \in google
          THEN /\ known' = google
               /\ Advance
               /\ UNCHANGED <<google, created, createdByUs, failure>>
       ELSE IF ~ParentExists(Current, google)
          THEN /\ failure' = "missing_parent"
               /\ phase' = "failed"
               /\ UNCHANGED <<google, known, idx, depth, created, createdByUs>>
       ELSE /\ google' = google \cup {Current}
            /\ known' = known \cup {Current}
            /\ created' = created + 1
            /\ createdByUs' = createdByUs \cup {Current}
            /\ Advance
            /\ UNCHANGED failure
    /\ UNCHANGED plan

\* Any other create error (permission, quota, ...) stops the run.
ApiFails ==
    /\ phase = "running"
    /\ Current \notin known
    /\ Current \notin google
    /\ failure' = "api"
    /\ phase' = "failed"
    /\ UNCHANGED <<google, known, plan, idx, depth, created, createdByUs>>

\* An administrator creates an OU in the Admin console at any moment.
AdminCreates ==
    /\ \E p \in AllPaths :
         /\ p \notin google
         /\ ParentExists(p, google)
         /\ google' = google \cup {p}
    /\ UNCHANGED <<known, plan, idx, depth, created, createdByUs, failure, phase>>

Next == Step \/ ApiFails \/ AdminCreates
Spec == Init /\ [][Next]_vars /\ WF_vars(Step)

TypeOK ==
    /\ google \subseteq AllPaths
    /\ known \subseteq google
    /\ plan \in [1..RunLength -> Targets]
    /\ idx \in 1..RunLength
    /\ depth \in 1..3
    /\ created \in Nat
    /\ createdByUs \subseteq google
    /\ phase \in {"running", "done", "failed"}
    /\ failure \in {"none", "missing_parent", "api"}

NeverFailsOnMissingParent == failure # "missing_parent"
TreeStaysParentClosed == ParentClosed(google)
EnsuredPathsExist ==
    phase = "done" =>
        \A i \in 1..RunLength : \A d \in 1..Len(plan[i]) : Prefix(plan[i], d) \in google
\* ous_created counts exactly the OUs this run created, each once.
CreatedCountHonest == created = Cardinality(createdByUs)

Finishes == <>(phase \in {"done", "failed"})
=============================================================================
