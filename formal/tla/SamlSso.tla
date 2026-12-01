------------------------------- MODULE SamlSso -------------------------------
(***************************************************************************)
(* SAML 2.0 Web SSO as Chalk's IdP issues it.                              *)
(*                                                                         *)
(* Models: crates/idp/src/saml.rs (assertion construction, escaping, the   *)
(* exclusive-c14n form that is digested and signed, the signed-or-error    *)
(* rule, AuthnRequest parsing) and the three issuing paths in routes.rs    *)
(* and portal.rs: SP-initiated (/idp/saml/sso, the SSO URL the metadata    *)
(* advertises for both bindings, then a login form that carries partner_id *)
(* and saml_request_id), IdP-initiated                                     *)
(* (/idp/saml/initiate/{partner}) and the portal tile launch.              *)
(*                                                                         *)
(* The login form is in the user's hands, so every field it carries back   *)
(* (partner_id, saml_request_id) is attacker-controlled: the model lets    *)
(* the browser rewrite it freely.                                          *)
(*                                                                         *)
(* Abstractions: one user; two SPs, one of which admits the user (role +   *)
(* audience); a request id is "plain" or "markup" (contains quotes and     *)
(* angle brackets); time is not modelled beyond the literal lifetimes.     *)
(***************************************************************************)
\* @covers crates/idp/src/saml.rs
\* @covers crates/idp/src/routes.rs
\* @covers crates/idp/src/portal.rs
EXTENDS Naturals

\* ---- Conformance definitions: literal, and read by the Rust test --------
AssertionValidityMinutes == 5
NameIdFormat == "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
SignatureMethod == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
\* The canonicalization both the digest Reference and SignedInfo declare; the
\* bytes Chalk digests and signs are already in this form.
Canonicalization == "http://www.w3.org/2001/10/xml-exc-c14n#"
SignedFormIsCanonical == TRUE
\* Characters a value may contain that would otherwise be read as markup.
EscapedInText == {"&", "<", ">"}
EscapedInAttributes == {"&", "<", "\""}
\* The SSO URL the metadata advertises (under public_url) is the endpoint that
\* reads a SAMLRequest, and it answers every binding the metadata lists. It
\* used to advertise /idp/login, which ignores SAMLRequest, so SPs configured
\* from the metadata had every AuthnRequest dropped.
MetadataSsoPath == "/idp/saml/sso"
SsoBindings == {"HTTP-Redirect", "HTTP-POST"}

CONSTANTS NONE

Partners == {"admits", "refuses"}
RequestIds == {"plain", "markup"}
AcsUrls == {"configured", "from_request"}
Paths == {"sp_initiated", "idp_initiated", "portal"}

VARIABLES
    keyState,   \* "none" (no key configured) | "usable" | "broken" (per boot)
    form,       \* the login form the browser holds: [partner, reqId] | NONE
    issued      \* the last assertion produced, or NONE

vars == <<keyState, form, issued>>

Assertion == [path: Paths, partner: Partners, recipient: AcsUrls,
              audienceOk: BOOLEAN, inResponseTo: RequestIds \cup {NONE},
              parsedIntact: BOOLEAN, signed: BOOLEAN, canonical: BOOLEAN]

TypeOK ==
    /\ keyState \in {"none", "usable", "broken"}
    /\ form \in [partner: Partners, reqId: RequestIds] \cup {NONE}
    /\ issued \in Assertion \cup {NONE}

Init ==
    /\ keyState \in {"none", "usable", "broken"}
    /\ form = NONE
    /\ issued = NONE

\* SsoPartner::is_accessible_by_role + is_within_audience + an active account.
Admitted(p) == p = "admits"

\* A value written into the XML with the escaping above parses back to itself;
\* "markup" written raw would close the attribute and inject elements.
Intact(id) == id = "plain" \/ ("\"" \in EscapedInAttributes /\ "<" \in EscapedInAttributes)

(* build_response_for_login: a configured key signs or the login fails;    *)
(* only a deployment with no key at all sends an unsigned assertion. The   *)
(* Recipient/Destination is the partner's configured ACS, never one an     *)
(* AuthnRequest asked for.                                                 *)
Build(path, p, reqId) ==
    IF keyState = "broken" THEN NONE
    ELSE [path |-> path, partner |-> p, recipient |-> "configured",
          audienceOk |-> TRUE, inResponseTo |-> reqId,
          parsedIntact |-> reqId = NONE \/ Intact(reqId),
          signed |-> keyState = "usable",
          canonical |-> SignedFormIsCanonical]

(* MetadataSsoPath, on any of SsoBindings (GET ?SAMLRequest= or a form     *)
(* POST): the issuer must be an enabled partner; the login page carries    *)
(* its id and the request ID onward.                                       *)
SpRequest(p, reqId, acs, binding) ==
    /\ binding \in SsoBindings
    /\ form' = [partner |-> p, reqId |-> reqId]
    /\ UNCHANGED <<keyState, issued>>

(* The browser edits the hidden fields before submitting.                  *)
Tamper(p, reqId) ==
    /\ form # NONE
    /\ form' = [partner |-> p, reqId |-> reqId]
    /\ UNCHANGED <<keyState, issued>>

(* POST /idp/login/*: the credentials were right. The partner named by the *)
(* form must admit the user, exactly as a portal launch requires.          *)
LoginWithForm ==
    /\ form # NONE
    /\ IF Admitted(form.partner)
       THEN issued' = Build("sp_initiated", form.partner, form.reqId)
       ELSE issued' = NONE
    /\ form' = NONE
    /\ UNCHANGED keyState

(* /idp/saml/initiate/{p} and /portal/launch/{p}, with a live session.     *)
Launch(path, p) ==
    /\ path \in {"idp_initiated", "portal"}
    /\ Admitted(p)
    /\ issued' = Build(path, p, NONE)
    /\ UNCHANGED <<keyState, form>>

Next ==
    \/ \E p \in Partners, r \in RequestIds, a \in AcsUrls, b \in SsoBindings :
           SpRequest(p, r, a, b)
    \/ \E p \in Partners, r \in RequestIds : Tamper(p, r)
    \/ LoginWithForm
    \/ \E path \in Paths, p \in Partners : Launch(path, p)

Spec == Init /\ [][Next]_vars

\* ---- Properties -----------------------------------------------------------
\* No path issues an assertion for an SP that does not admit the user,
\* whatever the browser put in the form.
OnlyAdmittedPartners == issued # NONE => Admitted(issued.partner)
\* Assertions go to the ACS URL configured for the partner, audience-locked.
RecipientIsConfigured ==
    issued # NONE => issued.recipient = "configured" /\ issued.audienceOk
\* A configured key means every assertion is signed; never a silent downgrade.
SignedWhenKeyConfigured == issued # NONE /\ keyState # "none" => issued.signed
\* Attacker-chosen values (the request ID) cannot change the assertion's
\* structure: what the SP parses is what Chalk meant.
NoMarkupInjection == issued # NONE => issued.parsedIntact
\* What was digested and signed is what a conforming SP recomputes.
SignedBytesCanonical == issued # NONE /\ issued.signed => issued.canonical
=============================================================================
