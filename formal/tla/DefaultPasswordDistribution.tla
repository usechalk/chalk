------------------------------ MODULE DefaultPasswordDistribution ------------------------------
(***************************************************************************)
(* Default IdP passwords: which users get a generated password, and that  *)
(* a password a person chose is never overwritten behind their back.      *)
(*                                                                         *)
(* Models: `chalk passwords generate [--user-id] [--force]`               *)
(* (crates/cli/src/commands/passwords.rs) and the roster sync's default   *)
(* generation, both deciding through PasswordGenerator::matches_role and  *)
(* needs_default_password (crates/services/src/passwords.rs) and writing  *)
(* through the repository's set_password_hash_if_absent (a conditional    *)
(* UPDATE ... WHERE password_hash IS NULL OR password_hash = '') unless   *)
(* --force asked for an overwrite. Racing them: a person setting their    *)
(* own password through the portal or a reset link.                       *)
(*                                                                         *)
(* Abstractions: a password hash is "none" (NULL), "empty" (""),          *)
(* "generated" or "own"; generation that fails for missing data skips the *)
(* user. Properties: without --force a chosen password is never replaced  *)
(* (no lost update even when the person saves mid-run); a user outside   *)
(* the configured roles is never given one; an empty role list matches    *)
(* nobody; every matching user with the data the pattern needs ends up   *)
(* with a password.                                                        *)
(***************************************************************************)
\* @covers crates/cli/src/commands/passwords.rs
\* @covers crates/services/src/passwords.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust tests --------
RoleNames == {"administrator", "aide", "guardian", "parent", "proctor", "relative",
              "student", "teacher"}
\* <<existing hash, force>> pairs for which a generator writes.
NeedsPassword == {<<"none", FALSE>>, <<"empty", FALSE>>,
                  <<"none", TRUE>>, <<"empty", TRUE>>, <<"set", TRUE>>}
EmptyRoleListMatches == FALSE

\* The scenario: two students (one missing the data the pattern needs) and a
\* teacher; the CLI (which may be run with --force) and the roster sync
\* (which never forces).
Users      == {"u1", "u2", "u3"}
RoleOf     == [u \in Users |-> IF u = "u2" THEN "teacher" ELSE "student"]
DataOk     == [u \in Users |-> u # "u3"]
Generators == {"cli", "roster"}
MayForce   == [g \in Generators |-> g = "cli"]

VARIABLES hash,       \* user -> "none" | "empty" | "generated" | "own"
          configured, \* idp.default_password_roles
          force,      \* generator -> was --force given
          todo,       \* generator -> users it has still to consider
          clobbered,  \* a non-forced generator replaced a chosen password
          strays      \* users outside the configured roles that got one

vars == <<hash, configured, force, todo, clobbered, strays>>

HashValues == {"none", "empty", "generated", "own"}
Existing(h) == IF h \in {"none", "empty"} THEN h ELSE "set"

\* PasswordGenerator::matches_role
Matches(u) ==
    IF configured = {} THEN EmptyRoleListMatches ELSE RoleOf[u] \in configured

TypeOK ==
    /\ hash \in [Users -> HashValues]
    /\ configured \subseteq RoleNames
    /\ force \in [Generators -> BOOLEAN]
    /\ todo \in [Generators -> SUBSET Users]
    /\ clobbered \in BOOLEAN
    /\ strays \subseteq Users
    /\ \A u \in Users : RoleOf[u] \in RoleNames

Init ==
    /\ hash \in [Users -> {"none", "empty", "own"}]
    /\ configured \in {{}, {"student"}}
    /\ force \in {f \in [Generators -> BOOLEAN] : \A g \in Generators : f[g] => MayForce[g]}
    /\ todo = [g \in Generators |-> Users]
    /\ clobbered = FALSE
    /\ strays = {}

\* One user, one generator: the role filter, then ONE conditional write.
Generate(g, u) ==
    /\ u \in todo[g]
    /\ todo' = [todo EXCEPT ![g] = todo[g] \ {u}]
    /\ IF Matches(u) /\ DataOk[u] /\ <<Existing(hash[u]), force[g]>> \in NeedsPassword
       THEN /\ hash' = [hash EXCEPT ![u] = "generated"]
            /\ clobbered' = (clobbered \/ (hash[u] = "own" /\ ~force[g]))
            /\ strays' = IF Matches(u) THEN strays ELSE strays \cup {u}
       ELSE UNCHANGED <<hash, clobbered, strays>>
    /\ UNCHANGED <<configured, force>>

\* The person sets their own password (portal, reset link) at any moment.
ChooseOwn(u) ==
    /\ hash[u] # "own"
    /\ hash' = [hash EXCEPT ![u] = "own"]
    /\ UNCHANGED <<configured, force, todo, clobbered, strays>>

Finished == /\ \A g \in Generators : todo[g] = {}
            /\ UNCHANGED vars

Next == (\E g \in Generators, u \in Users : Generate(g, u))
        \/ (\E u \in Users : ChooseOwn(u))
        \/ Finished

Spec == Init /\ [][Next]_vars /\ \A g \in Generators : WF_vars(\E u \in Users : Generate(g, u))

\* ---- Safety ---------------------------------------------------------------
ChosenPasswordsSurvive == ~clobbered
OnlyConfiguredRoles == strays = {}

\* ---- Liveness -------------------------------------------------------------
EveryEligibleUserGetsOne ==
    <>[](\A u \in Users : (Matches(u) /\ DataOk[u]) => hash[u] \in {"generated", "own"})
=============================================================================
