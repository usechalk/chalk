------------------------------ MODULE ConsoleSession ------------------------------
(***************************************************************************)
(* Console sign-in: password, TOTP second factor with recovery codes,     *)
(* magic links, live sessions, and the self-service enrollment page. The   *)
(* password-reset link is PasswordResetLink.                               *)
(*                                                                         *)
(* Models: crates/console/src/auth.rs (login_submit, login_totp_submit,    *)
(* spend_recovery_code, login_verify, finish_login, logout, the session    *)
(* check in auth_middleware), crates/console/src/account.rs (totp_start,   *)
(* totp_confirm, totp_disable, accept_totp_code), crates/model/src/totp.rs  *)
(* (the +-1 step window), crates/model/src/auth.rs (password verification), *)
(* crates/model/src/cookies.rs (the session cookie), the AdminSession row   *)
(* in crates/model/src/models/audit.rs, and the account fields in           *)
(* crates/model/src/models/console_user.rs (TotpState).                     *)
(*                                                                         *)
(* Concurrency: two browsers. Either may hold the password, adopt a       *)
(* challenge token or a magic link the other received (an intercepted      *)
(* form, an e-mail scanner prefetching the link), and submit any code.     *)
(* An administrator disables and re-enables the account at any moment; an *)
(* SIS sync demotes or removes the roster Administrator a magic link signs *)
(* in as, at any moment.                                                   *)
(*                                                                         *)
(* Abstractions: one console account with one recovery code "c1" per       *)
(* enrollment; time is a step counter 0..MaxStep; a TOTP code is the step  *)
(* it was minted for; storage operations are atomic exactly where the code *)
(* uses one statement (take challenge, claim step, CAS the recovery list,  *)
(* consume magic link) and split where it reads then writes.               *)
(*                                                                         *)
(* Properties: a challenge, a recovery code, a TOTP code and a magic link  *)
(* each let at most one sign-in through; an account with confirmed 2FA     *)
(* never gets a password-only session; a disabled account is served        *)
(* nothing; a magic-link session whose roster Administrator was demoted or *)
(* removed is served nothing (it used to carry no roster id and lasted its *)
(* full 24 hours); confirmed 2FA is only ever removed by a request proving *)
(* a current code; and a started sign-in always ends.                      *)
(***************************************************************************)
\* @covers crates/console/src/auth.rs
\* @covers crates/console/src/account.rs
\* @covers crates/model/src/auth.rs
\* @covers crates/model/src/totp.rs
\* @covers crates/model/src/cookies.rs
\* @covers crates/model/src/models/audit.rs
EXTENDS Integers, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
TotpStates == {"off", "pending", "on"}
\* Enrollment moves the security page allows (start, confirm, disable).
Transitions == {
    <<"off", "pending">>, <<"pending", "pending">>,
    <<"pending", "on">>,
    <<"on", "off">>, <<"pending", "off">>
}
\* States in which sign-in demands a second factor.
GatingStates == {"on"}
SessionHours == 24
ChallengeTtlMinutes == 5
MagicLinkTtlMinutes == 15
RecoveryCodeCount == 8
TotpStepSeconds == 30
TotpDigits == 6
TotpSkewSteps == 1
\* A magic-link session carries its roster id, and every request re-checks
\* that the roster still lists an active Administrator under it.
MagicSessionsRecheckRoster == TRUE

CONSTANTS Browsers, Tokens, MaxStep

Steps == 0..MaxStep
NoStep == -1

VARIABLES
    now,           \* current TOTP time step
    status,        \* "active" | "disabled"
    totp,          \* TotpState of the account
    lastStep,      \* console_users.totp_last_step (NoStep = NULL)
    recovery,      \* unused recovery codes of this enrollment
    challenge,     \* [Tokens -> "unissued" | "live" | "expired" | "gone"]
    magic,         \* "none" | "issued" | "consumed"
    br,            \* per-browser state
    \* history, for the properties only
    redeemed,      \* [Tokens -> Nat]: successful challenge takes
    accepted,      \* [Steps -> Nat]: codes accepted per step
    spends,        \* sign-ins by recovery code this enrollment
    magicUses,     \* sessions minted from the magic link
    servedDisabled, \* a request was served while the account was disabled
    rosterAdmin,    \* the magic link's user is an active roster Administrator
    servedDemoted   \* a magic-link request was served after the demotion

vars == <<now, status, totp, lastStep, recovery, challenge, magic, br,
          redeemed, accepted, spends, magicUses, servedDisabled, rosterAdmin,
          servedDemoted>>

Pcs == {"idle", "has_challenge", "verifying", "spending", "signed_in"}
Vias == {"none", "password", "totp", "recovery", "magic"}
BrRec == [pc: Pcs, tok: Tokens \cup {"none"}, snap: SUBSET {"c1"},
          via: Vias, totpAtLogin: TotpStates]

TypeOK ==
    /\ now \in Steps
    /\ status \in {"active", "disabled"}
    /\ totp \in TotpStates
    /\ lastStep \in Steps \cup {NoStep}
    /\ recovery \subseteq {"c1"}
    /\ challenge \in [Tokens -> {"unissued", "live", "expired", "gone"}]
    /\ magic \in {"none", "issued", "consumed"}
    /\ br \in [Browsers -> BrRec]
    /\ redeemed \in [Tokens -> 0..3]
    /\ accepted \in [Steps -> 0..3]
    /\ spends \in 0..3
    /\ magicUses \in 0..3
    /\ servedDisabled \in BOOLEAN
    /\ rosterAdmin \in BOOLEAN
    /\ servedDemoted \in BOOLEAN

Fresh == [pc |-> "idle", tok |-> "none", snap |-> {}, via |-> "none", totpAtLogin |-> "off"]

Init ==
    /\ now = 0
    /\ status = "active"
    /\ totp = "off"
    /\ lastStep = NoStep
    /\ recovery = {}
    /\ challenge = [t \in Tokens |-> "unissued"]
    /\ magic = "none"
    /\ br = [b \in Browsers |-> Fresh]
    /\ redeemed = [t \in Tokens |-> 0]
    /\ accepted = [s \in Steps |-> 0]
    /\ spends = 0
    /\ magicUses = 0
    /\ servedDisabled = FALSE
    /\ rosterAdmin = TRUE
    /\ servedDemoted = FALSE

History == <<redeemed, accepted, spends, magicUses, servedDisabled>>

SignIn(b, via) ==
    br' = [br EXCEPT ![b] = [Fresh EXCEPT !.pc = "signed_in", !.via = via,
                                          !.totpAtLogin = totp]]

\* A code is valid now when its step is within the skew window.
InWindow(s) == s + TotpSkewSteps >= now /\ s <= now + TotpSkewSteps

\* accept_totp_code: valid AND strictly later than the last accepted step,
\* claimed in one conditional UPDATE.
Claimable(s) == InWindow(s) /\ s > lastStep

\* ---- Sign-in ------------------------------------------------------------

\* login_submit after a verified password, for an active account.
PasswordLogin(b) ==
    /\ br[b].pc = "idle"
    /\ status = "active"
    /\ IF totp \in GatingStates
       THEN \E t \in Tokens :
              /\ challenge[t] = "unissued"
              /\ challenge' = [challenge EXCEPT ![t] = "live"]
              /\ br' = [br EXCEPT ![b] = [Fresh EXCEPT !.pc = "has_challenge", !.tok = t]]
       ELSE /\ SignIn(b, "password")
            /\ UNCHANGED challenge
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, magic, History>>

\* The challenge token travels in a form; another browser may present it.
AdoptChallenge(b, t) ==
    /\ br[b].pc = "idle"
    /\ challenge[t] # "unissued"
    /\ br' = [br EXCEPT ![b] = [Fresh EXCEPT !.pc = "has_challenge", !.tok = t]]
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge, magic, History>>

ExpireChallenge(t) ==
    /\ challenge[t] = "live"
    /\ challenge' = [challenge EXCEPT ![t] = "expired"]
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, magic, br, History>>

\* take_totp_challenge: DELETE ... RETURNING, one statement. Burned whether
\* or not the code that follows verifies.
TakeChallenge(b) ==
    /\ br[b].pc = "has_challenge"
    /\ LET t == br[b].tok IN
       /\ challenge' = [challenge EXCEPT ![t] = "gone"]
       /\ IF challenge[t] = "live"
          THEN /\ redeemed' = [redeemed EXCEPT ![t] = @ + 1]
               /\ br' = [br EXCEPT ![b].pc = "verifying"]
          ELSE /\ br' = [br EXCEPT ![b] = Fresh]
               /\ UNCHANGED redeemed
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, magic,
                   accepted, spends, magicUses, servedDisabled>>

\* login_totp_submit with a TOTP code from step s. The account is re-read:
\* it must still be active with 2FA confirmed.
SubmitTotp(b, s) ==
    /\ br[b].pc = "verifying"
    /\ IF status = "active" /\ totp \in GatingStates /\ Claimable(s)
       THEN /\ lastStep' = s
            /\ accepted' = [accepted EXCEPT ![s] = @ + 1]
            /\ SignIn(b, "totp")
       ELSE /\ br' = [br EXCEPT ![b] = Fresh]
            /\ UNCHANGED <<lastStep, accepted>>
    /\ UNCHANGED <<now, status, totp, recovery, challenge, magic,
                   redeemed, spends, magicUses, servedDisabled>>

\* login_totp_submit with a recovery code: spend_recovery_code reads the
\* stored list ...
SubmitRecovery(b) ==
    /\ br[b].pc = "verifying"
    /\ IF status = "active" /\ totp \in GatingStates /\ "c1" \in recovery
       THEN br' = [br EXCEPT ![b].pc = "spending", ![b].snap = recovery]
       ELSE br' = [br EXCEPT ![b] = Fresh]
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge, magic, History>>

\* ... and swaps it for the list without the code only if it is unchanged.
CommitRecovery(b) ==
    /\ br[b].pc = "spending"
    /\ IF recovery = br[b].snap
       THEN /\ recovery' = br[b].snap \ {"c1"}
            /\ spends' = spends + 1
            /\ SignIn(b, "recovery")
       ELSE /\ br' = [br EXCEPT ![b] = Fresh]
            /\ UNCHANGED <<recovery, spends>>
    /\ UNCHANGED <<now, status, totp, lastStep, challenge, magic,
                   redeemed, accepted, magicUses, servedDisabled>>

\* A wrong code: refused, the challenge already burned.
SubmitWrong(b) ==
    /\ br[b].pc = "verifying"
    /\ br' = [br EXCEPT ![b] = Fresh]
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge, magic, History>>

\* magic_login_submit e-mails one link (hosted admins).
IssueMagic ==
    /\ magic = "none"
    /\ magic' = "issued"
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge, br, History>>

\* login_verify: UPDATE ... WHERE consumed_at IS NULL ... RETURNING, then
\* the roster must list an active Administrator (roster_admin_may_sign_in).
RedeemMagic(b) ==
    /\ br[b].pc = "idle"
    /\ magic # "none"
    /\ IF magic = "issued"
       THEN /\ magic' = "consumed"
            /\ IF rosterAdmin
               THEN /\ magicUses' = magicUses + 1
                    /\ SignIn(b, "magic")
               ELSE UNCHANGED <<magicUses, br>>
       ELSE UNCHANGED <<magic, magicUses, br>>
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge,
                   redeemed, accepted, spends, servedDisabled>>

\* ---- A signed-in browser ------------------------------------------------

\* auth_middleware: the account is re-read on every request. A disabled
\* account's session is deleted instead of served. A magic-link session has
\* no console account; resolve_principal re-reads its roster user instead.
Request(b) ==
    /\ br[b].pc = "signed_in"
    /\ IF br[b].via = "magic"
       THEN /\ IF rosterAdmin \/ ~MagicSessionsRecheckRoster
               THEN /\ servedDemoted' = (servedDemoted \/ ~rosterAdmin)
                    /\ UNCHANGED br
               ELSE /\ br' = [br EXCEPT ![b] = Fresh]
                    /\ UNCHANGED servedDemoted
            /\ UNCHANGED servedDisabled
       ELSE /\ IF status = "active"
               THEN /\ servedDisabled' = (servedDisabled \/ status = "disabled")
                    /\ UNCHANGED br
               ELSE /\ br' = [br EXCEPT ![b] = Fresh]
                    /\ UNCHANGED servedDisabled
            /\ UNCHANGED servedDemoted
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge, magic,
                   redeemed, accepted, spends, magicUses, rosterAdmin>>

\* Logout, or the session's Max-Age running out.
SignOut(b) ==
    /\ br[b].pc = "signed_in"
    /\ br' = [br EXCEPT ![b] = Fresh]
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge, magic, History>>

\* totp_start: refused once 2FA is confirmed. Fresh codes, unconfirmed.
StartEnroll(b) ==
    /\ br[b].pc = "signed_in" /\ br[b].via # "magic" /\ status = "active"
    /\ <<totp, "pending">> \in Transitions
    /\ totp' = "pending"
    /\ recovery' = {"c1"}
    /\ spends' = 0
    /\ UNCHANGED <<now, status, lastStep, challenge, magic, br,
                   redeemed, accepted, magicUses, servedDisabled>>

\* totp_confirm with a code from step s.
ConfirmEnroll(b, s) ==
    /\ br[b].pc = "signed_in" /\ br[b].via # "magic" /\ status = "active"
    /\ <<totp, "on">> \in Transitions
    /\ Claimable(s)
    /\ totp' = "on"
    /\ lastStep' = s
    /\ accepted' = [accepted EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<now, status, recovery, challenge, magic, br,
                   redeemed, spends, magicUses, servedDisabled>>

\* totp_disable with a code from step s: the only way 2FA comes off.
DisableEnroll(b, s) ==
    /\ br[b].pc = "signed_in" /\ br[b].via # "magic" /\ status = "active"
    /\ <<totp, "off">> \in Transitions
    /\ Claimable(s)
    /\ totp' = "off"
    /\ recovery' = {}
    /\ lastStep' = s
    /\ accepted' = [accepted EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<now, status, challenge, magic, br,
                   redeemed, spends, magicUses, servedDisabled>>

\* ---- Environment --------------------------------------------------------

Toggle ==
    /\ status' = IF status = "active" THEN "disabled" ELSE "active"
    /\ UNCHANGED <<now, totp, lastStep, recovery, challenge, magic, br, History>>

Tick ==
    /\ now < MaxStep
    /\ now' = now + 1
    /\ UNCHANGED <<status, totp, lastStep, recovery, challenge, magic, br, History>>

\* An SIS sync demotes or removes the magic link's Administrator (once:
\* a restored Administrator is the initial case again).
RosterChange ==
    /\ rosterAdmin
    /\ rosterAdmin' = FALSE
    /\ UNCHANGED <<now, status, totp, lastStep, recovery, challenge, magic, br, History,
                   servedDemoted>>

SessionNext ==
    \/ Toggle \/ Tick \/ IssueMagic
    \/ \E t \in Tokens : ExpireChallenge(t)
    \/ \E b \in Browsers :
          \/ PasswordLogin(b) \/ TakeChallenge(b) \/ SubmitRecovery(b)
          \/ CommitRecovery(b) \/ SubmitWrong(b) \/ RedeemMagic(b)
          \/ SignOut(b) \/ StartEnroll(b)
          \/ \E t \in Tokens : AdoptChallenge(b, t)
          \/ \E s \in Steps : SubmitTotp(b, s) \/ ConfirmEnroll(b, s) \/ DisableEnroll(b, s)

\* The variables the sign-in actions above leave alone.
Ext == <<rosterAdmin, servedDemoted>>

Next ==
    \/ SessionNext /\ UNCHANGED Ext
    \/ \E b \in Browsers : Request(b)
    \/ RosterChange

\* Once a browser holds a challenge, the request carrying it completes.
Fairness == \A b \in Browsers :
    /\ WF_vars(TakeChallenge(b) /\ UNCHANGED Ext)
    /\ WF_vars(SubmitWrong(b) /\ UNCHANGED Ext)
    /\ WF_vars(CommitRecovery(b) /\ UNCHANGED Ext)

Spec == Init /\ [][Next]_vars /\ Fairness

\* ---- Properties ----------------------------------------------------------

ChallengeRedeemedOnce == \A t \in Tokens : redeemed[t] <= 1

RecoveryCodeSpentOnce == spends <= 1

TotpCodeAcceptedOnce == \A s \in Steps : accepted[s] <= 1

MagicLinkRedeemedOnce == magicUses <= 1

\* An account with confirmed 2FA never gets a password-only session.
NoPasswordOnlySessionWith2FA ==
    \A b \in Browsers :
        (br[b].pc = "signed_in" /\ br[b].via = "password") => br[b].totpAtLogin \notin GatingStates

DisabledServedNothing == ~servedDisabled

\* A magic-link session whose Administrator the roster no longer lists is
\* ended by its next request, never served.
DemotedAdminServedNothing == ~servedDemoted

\* Confirmed 2FA comes off only through a request proving a current code.
SecondFactorOnlyRemovedWithCode ==
    [][(totp \in GatingStates /\ totp' \notin GatingStates)
         => \E b \in Browsers, s \in Steps : DisableEnroll(b, s)]_vars

\* A browser holding a challenge always gets an answer.
ChallengeAnswered ==
    \A b \in Browsers : br[b].pc = "has_challenge" ~> br[b].pc # "has_challenge"
=============================================================================
