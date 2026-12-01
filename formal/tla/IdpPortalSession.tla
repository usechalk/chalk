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
\* Methods throttled per username. A badge has no username, and its token is
\* a 122-bit random UUID: there is nothing to guess, so nothing to throttle.
Throttled == {"password", "picture_password"}

CONSTANTS
    Browsers,       \* concurrent browsers, each with its own cookie jar
    MaxEpoch,       \* throttle windows explored
    NONE

\* Two partners: one that admits the user (role + audience), one that does not.
Partners == {"admits", "refuses"}
\* What a browser's chalk_portal cookie points at.
Cookie == {"none", "live", "gone"}   \* gone: expired, or deleted at logout

VARIABLES
    qrOn, picOn,    \* IdpConfig.qr_badge_login / picture_passwords (per boot)
    active,         \* the user's status is active and enabled_user
    badge,          \* "active" | "revoked"
    count,          \* throttle: reservations (in flight + failed) this window
    epoch,          \* throttle window number
    failedNow,      \* failed verifications reserved in the current window
    pc,             \* [Browsers -> "idle" | "verifying"]
    att,            \* [Browsers -> the attempt in flight | NONE]
    jar,            \* [Browsers -> Cookie]: that browser's portal session row
    madeOk,         \* [Browsers -> BOOLEAN]: its session came from an enabled
                    \*  method for an account active at the time
    followed,       \* last post-login redirect shape followed, or NONE
    launch          \* last SSO launch granted: [partner, active], or NONE

vars == <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
          jar, madeOk, followed, launch>>

Attempt == [method: LoginMethods, right: BOOLEAN]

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
    /\ jar \in [Browsers -> Cookie]
    /\ madeOk \in [Browsers -> BOOLEAN]
    /\ followed \in RedirectShapes \cup {NONE}
    /\ launch \in [partner: Partners, active: BOOLEAN] \cup {NONE}

Init ==
    \* One gated method on, the other off: both gates are exercised both ways.
    /\ qrOn \in BOOLEAN
    /\ picOn = ~qrOn
    /\ active = TRUE
    /\ badge = "active"
    /\ count = 0 /\ epoch = 0 /\ failedNow = 0
    /\ pc = [b \in Browsers |-> "idle"]
    /\ att = [b \in Browsers |-> NONE]
    /\ jar = [b \in Browsers |-> "none"]
    /\ madeOk = [b \in Browsers |-> TRUE]
    /\ followed = NONE
    /\ launch = NONE

(* POST /idp/login/<method>. A switched-off method is refused before any   *)
(* credential is looked at. Otherwise, for a throttled method, the         *)
(* throttle reserves an attempt atomically (LoginThrottle::try_begin) or   *)
(* answers "locked": the check and the count are one step, so concurrent   *)
(* guessers cannot both slip in under the limit.                           *)
Begin(b, m, right) ==
    /\ pc[b] = "idle"
    /\ MethodEnabled(m)
    /\ m \in Throttled => count < MaxFailedLogins
    /\ count' = IF m \in Throttled THEN count + 1 ELSE count
    /\ pc' = [pc EXCEPT ![b] = "verifying"]
    /\ att' = [att EXCEPT ![b] = [method |-> m, right |-> right]]
    /\ UNCHANGED <<qrOn, picOn, active, badge, epoch, failedNow, jar, madeOk,
                   followed, launch>>

(* The credential check completes. Valid means the secret matched (and for *)
(* a badge, that it is still active). A valid login for an inactive or     *)
(* disabled account is refused and creates no session. A login that        *)
(* succeeds gives its reservation back; any other keeps it, which is what  *)
(* the lockout counts. A new session replaces the browser's cookie.        *)
Finish(b) ==
    /\ pc[b] = "verifying"
    /\ LET a == att[b]
           valid == a.right /\ (a.method = "qr_badge" => badge = "active")
           counted == a.method \in Throttled
       IN /\ count' = IF counted /\ valid /\ active THEN count - 1 ELSE count
          /\ failedNow' = IF counted /\ ~(valid /\ active) THEN failedNow + 1 ELSE failedNow
          /\ IF valid /\ active
             THEN /\ jar' = [jar EXCEPT ![b] = "live"]
                  /\ madeOk' = [madeOk EXCEPT ![b] = MethodEnabled(a.method) /\ active]
             ELSE UNCHANGED <<jar, madeOk>>
    /\ pc' = [pc EXCEPT ![b] = "idle"]
    /\ att' = [att EXCEPT ![b] = NONE]
    /\ UNCHANGED <<qrOn, picOn, active, badge, epoch, followed, launch>>

(* After a login that made a session, the browser is sent to the redirect  *)
(* it asked for, but only a local path or a URL on this server's origin    *)
(* (routes::safe_local_redirect); anything else falls back.                *)
FollowRedirect(b, shape) ==
    /\ jar[b] = "live"
    /\ followed' = IF shape \in RedirectFollowed THEN shape ELSE NONE
    /\ UNCHANGED <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
                   jar, madeOk, launch>>

(* The throttle window rolls over: the count starts again from zero.       *)
(* Model simplification: it rolls between attempts. The code ties each     *)
(* reservation to the window it was taken in (Attempt::window_start), so a *)
(* straggler from an old window never gives back a new window's slot.      *)
WindowRolls ==
    /\ epoch < MaxEpoch
    /\ \A b \in Browsers : pc[b] = "idle"
    /\ epoch' = epoch + 1
    /\ count' = 0
    /\ failedNow' = 0
    /\ UNCHANGED <<qrOn, picOn, active, badge, pc, att, jar, madeOk, followed, launch>>

(* GET /portal/launch/{partner} (and the OIDC/Clever/ClassLink authorize   *)
(* endpoints): a live, unexpired session; the account still active now,    *)
(* not just at login; the partner admits the user.                         *)
Launch(b, p) ==
    /\ jar[b] = "live"
    /\ active
    /\ p = "admits"
    /\ launch' = [partner |-> p, active |-> active]
    /\ UNCHANGED <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
                   jar, madeOk, followed>>

(* POST /portal/logout: the row is deleted and the cookie cleared.         *)
Logout(b) ==
    /\ jar[b] # "none"
    /\ jar' = [jar EXCEPT ![b] = "gone"]
    /\ UNCHANGED <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
                   madeOk, followed, launch>>

ExpireSession(b) ==
    /\ jar[b] = "live"
    /\ jar' = [jar EXCEPT ![b] = "gone"]
    /\ UNCHANGED <<qrOn, picOn, active, badge, count, epoch, failedNow, pc, att,
                   madeOk, followed, launch>>

DisableAccount ==
    /\ active
    /\ active' = FALSE
    /\ UNCHANGED <<qrOn, picOn, badge, count, epoch, failedNow, pc, att, jar,
                   madeOk, followed, launch>>

RevokeBadge ==
    /\ badge = "active"
    /\ badge' = "revoked"
    /\ UNCHANGED <<qrOn, picOn, active, count, epoch, failedNow, pc, att, jar,
                   madeOk, followed, launch>>

Next ==
    \/ \E b \in Browsers, m \in LoginMethods, right \in BOOLEAN : Begin(b, m, right)
    \/ \E b \in Browsers : Finish(b) \/ Logout(b) \/ ExpireSession(b)
    \/ \E b \in Browsers, shape \in RedirectShapes : FollowRedirect(b, shape)
    \/ WindowRolls
    \/ \E b \in Browsers, p \in Partners : Launch(b, p)
    \/ DisableAccount
    \/ RevokeBadge

Spec == Init /\ [][Next]_vars /\ \A b \in Browsers : WF_vars(Finish(b))

\* ---- Properties -----------------------------------------------------------
\* However many browsers guess at once, no window sees more than
\* MaxFailedLogins failed credential checks for the username.
GuessesBounded == failedNow <= MaxFailedLogins /\ failedNow <= count
\* Every live session was created by a login method that was switched on, for
\* an account that was active at the time.
SessionsFromEnabledMethods == \A b \in Browsers : jar[b] = "live" => madeOk[b]
\* A browser is only ever sent on to a local or same-origin page.
NoOpenRedirect == followed # NONE => followed \in RedirectFollowed
\* SSO launches go only to admitting partners, for a currently active account.
LaunchOnlyWhenAdmitted == launch # NONE => launch.partner = "admits" /\ launch.active
\* Every credential check in flight completes (the throttle never strands one).
AttemptsComplete == \A b \in Browsers : (pc[b] = "verifying") ~> (pc[b] = "idle")
=============================================================================
