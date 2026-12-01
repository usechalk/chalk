------------------------------ MODULE ConsoleUserLifecycle ------------------------------
(***************************************************************************)
(* Console accounts: creation from the console form and the CLI           *)
(* bootstrap, the Active/Disabled toggle, and what each role may do.       *)
(*                                                                         *)
(* Models: crates/model/src/models/console_user.rs (ConsoleRole, its rank   *)
(* and capabilities, ConsoleUserStatus and its one transition, the fail-  *)
(* closed decoders, normalize_console_email, validate_console_password),   *)
(* crates/cli/src/commands/console_users.rs (`chalk console-users add`),   *)
(* and console_users_create / console_users_toggle in                      *)
(* crates/console/src/lib.rs.                                              *)
(*                                                                         *)
(* Concurrency: two console tabs and the CLI create accounts for the same *)
(* email at once (each checks, then inserts); two tabs toggle the account  *)
(* (each reads the row, then writes it back) while its owner enrolls or    *)
(* removes 2FA.                                                            *)
(*                                                                         *)
(* Abstractions: one email; a password is its length in characters.        *)
(*                                                                         *)
(* Properties: one account per email (the unique index, not the pre-check, *)
(* is what holds it); every account was created with a policy-length      *)
(* password; a toggle's whole-row write never touches 2FA (the UPDATE      *)
(* names only display_name, password_hash, role and status) nor the role;  *)
(* status only moves along StatusTransitions.                              *)
(***************************************************************************)
\* @covers crates/model/src/models/console_user.rs
\* @covers crates/cli/src/commands/console_users.rs
\* @covers crates/console/src/lib.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
Roles == {"admin", "technician", "read_only"}
RoleRank == [admin |-> 2, technician |-> 1, read_only |-> 0]
WriteRoles == {"admin", "technician"}
ManageRoles == {"admin"}
Statuses == {"active", "disabled"}
StatusTransitions == {<<"active", "disabled">>, <<"disabled", "active">>}
SignInStatuses == {"active"}
\* What an unreadable stored value decodes to.
FallbackRole == "read_only"
FallbackStatus == "disabled"
MinPasswordChars == 8

CONSTANTS Creators, Togglers, PasswordLengths

VARIABLES
    exists,     \* the account row exists
    rows,       \* rows for the email (the unique index keeps it at most 1)
    role,       \* console_users.role
    status,     \* console_users.status
    totp,       \* "off" | "pending" | "on", owned by the security page
    passLen,    \* length of the password the row was created with
    creator,    \* [Creators -> "idle" | "checked"]
    toggler,    \* [Togglers -> [pc, status, role]]: the row as read
    totpLost    \* a toggle write changed 2FA

vars == <<exists, rows, role, status, totp, passLen, creator, toggler, totpLost>>

TypeOK ==
    /\ exists \in BOOLEAN
    /\ rows \in 0..2
    /\ role \in Roles
    /\ status \in Statuses
    /\ totp \in {"off", "pending", "on"}
    /\ passLen \in PasswordLengths \cup {0}
    /\ creator \in [Creators -> {"idle", "checked"}]
    /\ toggler \in [Togglers -> [pc: {"idle", "read"}, status: Statuses, role: Roles]]
    /\ totpLost \in BOOLEAN

Init ==
    /\ exists = FALSE /\ rows = 0
    /\ role = "read_only" /\ status = "active" /\ totp = "off" /\ passLen = 0
    /\ creator = [c \in Creators |-> "idle"]
    /\ toggler = [t \in Togglers |-> [pc |-> "idle", status |-> "active", role |-> "read_only"]]
    /\ totpLost = FALSE

\* console_users_create / run_add, step one: the friendly pre-check, which a
\* concurrent creator can pass at the same time.
CheckEmail(c) ==
    /\ creator[c] = "idle"
    /\ ~exists
    /\ creator' = [creator EXCEPT ![c] = "checked"]
    /\ UNCHANGED <<exists, rows, role, status, totp, passLen, toggler, totpLost>>

\* Step two: validate_console_password, then INSERT. The unique index on
\* email refuses the second insert ("Could not create the account.").
Insert(c, r, len) ==
    /\ creator[c] = "checked"
    /\ creator' = [creator EXCEPT ![c] = "idle"]
    /\ IF len >= MinPasswordChars /\ ~exists
       THEN /\ exists' = TRUE /\ rows' = rows + 1
            /\ role' = r /\ status' = "active" /\ totp' = "off" /\ passLen' = len
       ELSE UNCHANGED <<exists, rows, role, status, totp, passLen>>
    /\ UNCHANGED <<toggler, totpLost>>

\* console_users_toggle reads the whole row ...
ReadRow(t) ==
    /\ exists /\ toggler[t].pc = "idle"
    /\ toggler' = [toggler EXCEPT ![t] = [pc |-> "read", status |-> status, role |-> role]]
    /\ UNCHANGED <<exists, rows, role, status, totp, passLen, creator, totpLost>>

\* ... and writes it back with the status toggled (update_console_user).
\* The UPDATE does not name the 2FA columns, so they keep their live value.
WriteRow(t) ==
    /\ toggler[t].pc = "read"
    /\ <<toggler[t].status, IF toggler[t].status = "active" THEN "disabled" ELSE "active">>
          \in StatusTransitions
    /\ status' = IF toggler[t].status = "active" THEN "disabled" ELSE "active"
    /\ role' = toggler[t].role
    /\ toggler' = [toggler EXCEPT ![t].pc = "idle"]
    /\ UNCHANGED <<exists, rows, totp, passLen, creator>>
    /\ totpLost' = (totpLost \/ totp' # totp)

\* The owner's security page (set_totp / confirm_totp / clear_totp).
Enroll ==
    /\ exists
    /\ \E to \in {"off", "pending", "on"} : totp' = to
    /\ UNCHANGED <<exists, rows, role, status, passLen, creator, toggler, totpLost>>

Next ==
    \/ \E c \in Creators : CheckEmail(c)
    \/ \E c \in Creators, r \in Roles, len \in PasswordLengths : Insert(c, r, len)
    \/ \E t \in Togglers : ReadRow(t) \/ WriteRow(t)
    \/ Enroll

Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------

OneAccountPerEmail == rows <= 1

PasswordsMeetPolicy == exists => passLen >= MinPasswordChars

TogglePreservesSecondFactor == ~totpLost

\* No console surface edits a role: once created it stays.
RoleNeverChanges == [][exists => role' = role]_vars

\* Status only moves along the one transition there is.
StatusMovesAlongTransitions ==
    [][(exists /\ status' # status) => <<status, status'>> \in StatusTransitions]_vars

\* The derived capabilities agree with the rank order.
CapabilitiesFollowRank ==
    /\ WriteRoles = {r \in Roles : RoleRank[r] >= RoleRank["technician"]}
    /\ ManageRoles = {r \in Roles : RoleRank[r] = 2}
=============================================================================
