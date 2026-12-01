---------------------------- MODULE IdpPortalSession ----------------------------
(***************************************************************************)
(* The IdP's own login and the portal session it hands out.                *)
(*                                                                         *)
(* Models: crates/idp/src/routes.rs (the /idp/login/{password,qr,picture}  *)
(* handlers, the post-login redirect, the auth log), auth.rs (credential   *)
(* checks and account eligibility), picture.rs (sequence verification),    *)
(* qr.rs (badge token and scanned QR payload), portal.rs (session          *)
(* validation, SSO launch, logout), and the models they share.             *)
(*                                                                         *)
(* Concurrency: two browsers (a student and someone guessing at the same   *)
(* username) attempt logins at once; the account, the badge, and sessions  *)
(* change underneath them.                                                 *)
(*                                                                         *)
(* Abstractions: one roster user; a credential is "right" or "wrong"; time *)
(* is session expiry flags plus throttle-window roll-overs (epochs).       *)
(***************************************************************************)
\* @covers crates/idp/src/routes.rs
\* @covers crates/idp/src/auth.rs
\* @covers crates/idp/src/picture.rs
\* @covers crates/idp/src/qr.rs
\* @covers crates/idp/src/portal.rs
\* @covers crates/core/src/models/idp.rs
\* @covers crates/core/src/models/sso.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* AuthMethod values as stored in idp_auth_log.
AuthMethods == {"password", "qr_badge", "picture_password", "saml"}
\* The methods a person types (or scans) at /idp/login, and the IdpConfig
\* switch that gates each ("always" = cannot be switched off).
LoginGate == [password |-> "always", qr_badge |-> "qr_badge_login",
              picture_password |-> "picture_passwords"]
\* Failed attempts allowed per username per throttle window.
MaxFailedLogins == 5
LockoutWindowMinutes == 15
\* Default portal session lifetime when the config does not override it.
DefaultSessionTimeoutMinutes == 480
\* What a badge's QR code encodes before the token.
BadgeQrPrefix == "chalk-badge:"
\* Post-login redirect targets, by shape, and which the IdP will follow.
RedirectShapes == {"local_path", "same_origin_url", "foreign_url",
                   "scheme_relative", "backslash_path"}
RedirectFollowed == {"local_path", "same_origin_url"}

LoginMethods == {"password", "qr_badge", "picture_password"}

CONSTANTS
    Browsers,       \* concurrent browsers, each with its own cookie jar
    SessionIds,     \* portal session ids (never reused)
    MaxEpoch,       \* throttle windows explored
    NONE

\* Two partners: one that admits the user (role + audience), one that does not.
Partners == {"admits", "refuses"}

VARIABLES
    qrOn, picOn,    \* IdpConfig.qr_badge_login / picture_passwords (per boot)
    active,         \* the user's status is active and enabled_user
    badge,          \* "active" | "revoked"
    count,          \* throttle: reservations (in flight + failed) this window
    epoch,          \* throttle window number
    failedNow,      \* failed verifications reserved in the current window
    pc,             \* [Browsers -> "idle" | "verifying"]
    att,            \* [Browsers -> the attempt in flight]
    sessions,       \* [SessionIds -> "unused" | "live" | "expired" | "deleted"]
    sessMeta,       \* [SessionIds -> created by an enabled method for an active
                    \*  account? | NONE]
    jar,            \* [Browsers -> SessionIds \cup {NONE}]: the chalk_portal cookie
    followed,       \* last post-login redirect shape followed, or NONE
    launch          \* last SSO launch granted: [partner, active], or NONE

vars == <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
          sessions, sessMeta, jar, followed, launch>>

Attempt == [method: LoginMethods, right: BOOLEAN, epoch: Nat]

MethodEnabled(m) ==
    \/ LoginGate[m] = "always"
    \/ LoginGate[m] = "qr_badge_login" /\ qrOn
    \/ LoginGate[m] = "picture_passwords" /\ picOn

TypeOK ==
    /\ qrOn \in BOOLEAN /\ picOn \in BOOLEAN /\ active \in BOOLEAN
    /\ badge \in {"active", "revoked"}
    /\ count \in 0..MaxFailedLogins
    /\ epoch \in 0..MaxEpoch
    /\ failedNow \in 0..MaxFailedLogins
    /\ pc \in [Browsers -> {"idle", "verifying"}]
    /\ \A b \in Browsers : att[b] \in Attempt \cup {NONE}
    /\ sessions \in [SessionIds -> {"unused", "live", "expired", "deleted"}]
    /\ jar \in [Browsers -> SessionIds \cup {NONE}]
    /\ followed \in RedirectShapes \cup {NONE}
    /\ launch \in [partner: Partners, active: BOOLEAN] \cup {NONE}

Init ==
    /\ qrOn \in BOOLEAN /\ picOn \in BOOLEAN
    /\ active = TRUE
    /\ badge = "active"
    /\ count = 0 /\ epoch = 0 /\ failedNow = 0
    /\ pc = [b \in Browsers |-> "idle"]
    /\ att = [b \in Browsers |-> NONE]
    /\ sessions = [s \in SessionIds |-> "unused"]
    /\ sessMeta = [s \in SessionIds |-> NONE]
    /\ jar = [b \in Browsers |-> NONE]
    /\ followed = NONE
    /\ launch = NONE

(* POST /idp/login/<method>. A switched-off method is refused before any   *)
(* credential is looked at. Otherwise the throttle reserves an attempt     *)
(* atomically (LoginThrottle::try_begin) or answers "locked" — the check   *)
(* and the count are one step, so concurrent guessers cannot both slip in  *)
(* under the limit.                                                        *)
Begin(b, m, right) ==
    /\ pc[b] = "idle"
    /\ MethodEnabled(m)
    /\ count < MaxFailedLogins
    /\ count' = count + 1
    /\ pc' = [pc EXCEPT ![b] = "verifying"]
    /\ att' = [att EXCEPT ![b] = [method |-> m, right |-> right, epoch |-> epoch]]
    /\ UNCHANGED <<qrOn, picOn, active, badge, epoch, failedNow, sessions, sessMeta,
                   jar, followed, launch>>

(* The credential check completes. Valid means the secret matched (and for *)
(* a badge, that it is still active). A valid login for an inactive or     *)
(* disabled account creates no session. Any valid login gives its          *)
(* reservation back (only within the window it was taken in); an invalid  *)
(* one keeps it, which is what the lockout counts. A session is created    *)
(* with the configured lifetime and the browser follows the redirect it    *)
(* asked for only if that is a local or same-origin target.                *)
Finish(b, shape) ==
    /\ pc[b] = "verifying"
    /\ LET a == att[b]
           valid == a.right /\ (a.method = "qr_badge" => badge = "active")
           sameWindow == a.epoch = epoch
       IN /\ count' = IF valid /\ sameWindow THEN count - 1 ELSE count
          /\ failedNow' = IF ~valid /\ sameWindow THEN failedNow + 1 ELSE failedNow
          \* (Model bound: once every session id is used, a valid login is
          \* simply not given another; safety is unaffected.)
          /\ IF valid /\ active /\ \E s \in SessionIds : sessions[s] = "unused"
             THEN \E s \in SessionIds :
                    /\ sessions[s] = "unused"
                    /\ sessions' = [sessions EXCEPT ![s] = "live"]
                    /\ sessMeta' = [sessMeta EXCEPT ![s] = MethodEnabled(a.method) /\ active]
                    /\ jar' = [jar EXCEPT ![b] = s]
                    /\ followed' = IF shape \in RedirectFollowed THEN shape ELSE NONE
             ELSE UNCHANGED <<sessions, sessMeta, jar, followed>>
    /\ pc' = [pc EXCEPT ![b] = "idle"]
    /\ att' = [att EXCEPT ![b] = NONE]
    /\ UNCHANGED <<qrOn, picOn, active, badge, epoch, launch>>

(* The throttle window rolls over: the count starts again from zero.       *)
WindowRolls ==
    /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ count' = 0
    /\ failedNow' = 0
    /\ UNCHANGED <<qrOn, picOn, active, badge, pc, att, sessions, sessMeta, jar,
                   followed, launch>>

(* GET /portal/launch/{partner}: a live, unexpired session; the account    *)
(* still active now (not just at login); the partner admits the user.      *)
Launch(b, p) ==
    /\ jar[b] # NONE
    /\ sessions[jar[b]] = "live"
    /\ active
    /\ p = "admits"
    /\ launch' = [partner |-> p, active |-> active]
    /\ UNCHANGED <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
                   sessions, sessMeta, jar, followed>>

(* POST /portal/logout: the row is deleted and the cookie cleared. A second *)
(* browser holding the same id is logged out with it.                      *)
Logout(b) ==
    /\ jar[b] # NONE
    /\ sessions' = [sessions EXCEPT ![jar[b]] =
                      IF @ = "live" THEN "deleted" ELSE @]
    /\ jar' = [jar EXCEPT ![b] = NONE]
    /\ UNCHANGED <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
                   sessMeta, followed, launch>>

ExpireSession(s) ==
    /\ sessions[s] = "live"
    /\ sessions' = [sessions EXCEPT ![s] = "expired"]
    /\ UNCHANGED <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
                   sessMeta, jar, followed, launch>>

DisableAccount ==
    /\ active
    /\ active' = FALSE
    /\ UNCHANGED <<qrOn, picOn, badge, count, epoch, failedNow, pc, att, sessions,
                   sessMeta, jar, followed, launch>>

RevokeBadge ==
    /\ badge = "active"
    /\ badge' = "revoked"
    /\ UNCHANGED <<qrOn, picOn, active, count, epoch, failedNow, pc, att, sessions,
                   sessMeta, jar, followed, launch>>

Next ==
    \/ \E b \in Browsers, m \in LoginMethods, right \in BOOLEAN : Begin(b, m, right)
    \/ \E b \in Browsers, shape \in RedirectShapes : Finish(b, shape)
    \/ WindowRolls
    \/ \E b \in Browsers, p \in Partners : Launch(b, p)
    \/ \E b \in Browsers : Logout(b)
    \/ \E s \in SessionIds : ExpireSession(s)
    \/ DisableAccount
    \/ RevokeBadge

Spec == Init /\ [][Next]_vars /\ \A b \in Browsers : WF_vars(\E shape \in RedirectShapes : Finish(b, shape))

\* ---- Properties -----------------------------------------------------------
\* However many browsers guess at once, no window sees more than
\* MaxFailedLogins failed credential checks for the username.
GuessesBounded == failedNow <= MaxFailedLogins /\ count <= MaxFailedLogins
\* Every session was created by a login method that was switched on, for an
\* account that was active at the time.
SessionsFromEnabledMethods ==
    \A s \in SessionIds : sessMeta[s] # NONE => sessMeta[s]
\* A browser is only ever sent on to a local or same-origin page.
NoOpenRedirect == followed # NONE => followed \in RedirectFollowed
\* SSO launches go only to admitting partners, for a currently active account.
LaunchOnlyWhenAdmitted == launch # NONE => launch.partner = "admits" /\ launch.active
\* Every credential check in flight completes (the throttle never strands one).
AttemptsComplete == \A b \in Browsers : (pc[b] = "verifying") ~> (pc[b] = "idle")
=============================================================================
