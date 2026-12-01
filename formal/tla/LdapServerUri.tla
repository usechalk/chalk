------------------------------ MODULE LdapServerUri ------------------------------
(***************************************************************************)
(* LDAP server URIs: parse_ldap_uri / build_ldap_uri                       *)
(* (crates/model/src/ldap.rs), shared by the hosted runtime (which stores  *)
(* host, port and use_tls in separate columns) and the console form       *)
(* (which forgives a full URI pasted into the Host field).                 *)
(*                                                                         *)
(* parse: an optional ldaps:// or ldap:// scheme (none means LDAPS, the   *)
(* safe default), then the host, then an optional :port split off at the  *)
(* LAST colon when what follows is a valid u16. A host that still holds a *)
(* colon after that split and is not a [bracketed] IPv6 literal is a bare *)
(* IPv6 address, kept whole and port-less. An empty host is no URI.       *)
(*                                                                         *)
(* Properties: parse is total and deterministic over the input space; no  *)
(* scheme means TLS; an empty host never parses; build then parse returns *)
(* the components (the only unrepresentable case is a bare IPv6 host with *)
(* a port, which build brackets); the literal ParseCases agree with the   *)
(* model and with the Rust test.                                           *)
(***************************************************************************)
\* @covers crates/model/src/ldap.rs
EXTENDS Naturals, Sequences, FiniteSets, TLC

\* ---- Conformance definitions: literal, and read by the Rust test ---------
TlsWithoutScheme == TRUE
\* <<input, parses?, use_tls, host, <<port>> or <<>> >>
ParseCases ==
    { <<"ldaps://dc.example.com:636", TRUE, TRUE, "dc.example.com", <<636>>>>,
      <<"ldap://dc.example.com:389", TRUE, FALSE, "dc.example.com", <<389>>>>,
      <<"ldaps://dc.example.com", TRUE, TRUE, "dc.example.com", <<>>>>,
      <<"dc.example.com", TRUE, TRUE, "dc.example.com", <<>>>>,
      <<"ldaps://[::1]:636", TRUE, TRUE, "[::1]", <<636>>>>,
      <<"ldaps://[2001:db8::1]", TRUE, TRUE, "[2001:db8::1]", <<>>>>,
      <<"ldaps://fe80::1", TRUE, TRUE, "fe80::1", <<>>>>,
      <<"ldap://fe80::1", TRUE, FALSE, "fe80::1", <<>>>>,
      <<"", FALSE, FALSE, "", <<>>>>,
      <<"ldaps://", FALSE, FALSE, "", <<>>>>,
      <<"ldaps://host:", TRUE, TRUE, "host:", <<>>>>,
      <<"ldaps://host:99999", TRUE, TRUE, "host:99999", <<>>>>,
      <<"ldaps://host:x", TRUE, TRUE, "host:x", <<>>>> }

\* ---- String helpers -------------------------------------------------------
Char(s, i) == SubSeq(s, i, i)
StartsWith(s, p) == Len(s) >= Len(p) /\ SubSeq(s, 1, Len(p)) = p
Drop(s, n) == IF n >= Len(s) THEN "" ELSE SubSeq(s, n + 1, Len(s))
RECURSIVE LastColon(_, _)
LastColon(s, i) == IF i = 0 THEN 0 ELSE IF Char(s, i) = ":" THEN i ELSE LastColon(s, i - 1)
HasColon(s) == LastColon(s, Len(s)) > 0
Bracketed(s) == Len(s) > 0 /\ Char(s, 1) = "[" /\ Char(s, Len(s)) = "]"
\* The u16 port strings the model's inputs contain; anything else is not one.
PortValue == ("636" :> 636) @@ ("389" :> 389) @@ ("1" :> 1)

\* ---- parse_ldap_uri -------------------------------------------------------
SplitPort(rest) ==
    LET i == LastColon(rest, Len(rest))
        h == IF i = 0 THEN rest ELSE SubSeq(rest, 1, i - 1)
        p == IF i = 0 THEN "" ELSE Drop(rest, i)
    IN IF i > 0 /\ p \in DOMAIN PortValue /\ (~HasColon(h) \/ Bracketed(h))
       THEN <<h, <<PortValue[p]>>>>
       ELSE <<rest, <<>>>>

Parse(s) ==
    LET tls  == IF StartsWith(s, "ldaps://") THEN TRUE
                ELSE IF StartsWith(s, "ldap://") THEN FALSE
                ELSE TlsWithoutScheme
        rest == IF StartsWith(s, "ldaps://") THEN Drop(s, 8)
                ELSE IF StartsWith(s, "ldap://") THEN Drop(s, 7)
                ELSE s
        hp   == SplitPort(rest)
    IN IF s = "" \/ hp[1] = "" THEN <<FALSE, FALSE, "", <<>>>>
       ELSE <<TRUE, tls, hp[1], hp[2]>>

\* ---- build_ldap_uri -------------------------------------------------------
Build(tls, host, port) ==
    LET h == IF port # <<>> /\ HasColon(host) /\ ~Bracketed(host) THEN "[" \o host \o "]" ELSE host
    IN (IF tls THEN "ldaps://" ELSE "ldap://") \o h
       \o (IF port = <<>> THEN "" ELSE ":" \o ToString(port[1]))

ASSUME \A c \in ParseCases : Parse(c[1]) = <<c[2], c[3], c[4], c[5]>>

\* ---- The input space ------------------------------------------------------
Schemes   == {"ldaps://", "ldap://", ""}
Hosts     == {"dc.example.com", "[::1]", "fe80::1", ""}
PortParts == {"", ":636", ":", ":99999", ":x"}
Inputs    == {sc \o h \o p : sc \in Schemes, h \in Hosts, p \in PortParts}
Ports     == {<<>>, <<636>>, <<389>>, <<1>>}

VARIABLES input, result, done
vars == <<input, result, done>>

TypeOK ==
    /\ input \in Inputs
    /\ result[1] \in BOOLEAN /\ result[2] \in BOOLEAN
    /\ result[3] \in STRING /\ result[4] \in Ports
    /\ done \in BOOLEAN

Init == input \in Inputs /\ result = <<FALSE, FALSE, "", <<>>>> /\ done = FALSE
ParseIt == ~done /\ result' = Parse(input) /\ done' = TRUE /\ UNCHANGED input
Parsed == done /\ UNCHANGED vars
Next == ParseIt \/ Parsed
Spec == Init /\ [][Next]_vars /\ WF_vars(ParseIt)

\* ---- Properties -----------------------------------------------------------
NoSchemeMeansTls ==
    done /\ result[1] /\ ~StartsWith(input, "ldap://") => result[2]

EmptyHostNeverParses ==
    done /\ input \in {"", "ldaps://", "ldap://"} => ~result[1]

ParsedHostIsNotEmpty == done /\ result[1] => result[3] # ""

RoundTrip ==
    \A tls \in BOOLEAN, h \in Hosts \ {""}, p \in Ports :
        LET back == Parse(Build(tls, h, p))
            wantHost == IF p # <<>> /\ HasColon(h) /\ ~Bracketed(h) THEN "[" \o h \o "]" ELSE h
        IN back = <<TRUE, tls, wantHost, p>>

Terminates == <>done
=============================================================================
