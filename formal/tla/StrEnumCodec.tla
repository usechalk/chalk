------------------------------ MODULE StrEnumCodec ------------------------------
(***************************************************************************)
(* The `str_enum!` codec: every closed enum's one canonical string form,   *)
(* used by both database drivers, serde, Display and FromStr.              *)
(*                                                                         *)
(* Models: crates/model/src/models/str_enum.rs. The macro is the unit of     *)
(* behaviour: every enum it declares gets identical generated impls, so the *)
(* spec models one representative enum, the macro's own test fixture.     *)
(*                                                                         *)
(* Abstractions: rows are opaque ids; each row has one enum-typed column.  *)
(* Either driver writes a variant through `as_str` and reads it back       *)
(* through `parse`. Anyone (a manual SQL edit, a rolled-back release with  *)
(* a newer variant, a legacy value) can leave an arbitrary string behind.  *)
(*                                                                         *)
(* Properties: the encoding is injective, and decode inverts it; serde,    *)
(* Display and FromStr use the same literals; a value written by one       *)
(* driver reads back identically through the other; and an unknown        *)
(* stored string is an error, never coerced to a variant. The module doc's *)
(* example: "a device whose status we cannot read must not render as       *)
(* active".                                                                 *)
(***************************************************************************)
\* @covers crates/model/src/models/str_enum.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, and read by the Rust test --------
\* The fixture enum in str_enum.rs's tests: variant identifier -> literal.
Encode == [Alpha |-> "alpha", BetaTwo |-> "beta_two"]
\* Strings that are not any variant's literal; parse must reject each.
Unknowns == {"gamma", "", "Alpha", "ALPHA", "beta-two"}
\* serde's rename, Display and FromStr all use the `as_str` literal.
SurfacesShareLiterals == TRUE
\* An unknown stored value is an error, never a fallback variant.
FailsClosed == TRUE

Variants == DOMAIN Encode
Literals == {Encode[v] : v \in Variants}
Error == "error"
Unread == "unread"
Drivers == {"sqlite", "postgres"}

Decode(s) == IF \E v \in Variants : Encode[v] = s
             THEN CHOOSE v \in Variants : Encode[v] = s
             ELSE Error

CONSTANTS Rows

VARIABLES stored,   \* the column's text per row ("" until first write)
          origin,   \* the variant whose as_str produced stored[r], or Unread for manual/none
          readText, \* the exact text the last read of r saw
          readFrom, \* origin of that text at read time
          seen      \* what that read produced: a variant, Error, or Unread

vars == <<stored, origin, readText, readFrom, seen>>

TypeOK ==
    /\ stored \in [Rows -> Literals \cup Unknowns]
    /\ origin \in [Rows -> Variants \cup {Unread}]
    /\ readText \in [Rows -> Literals \cup Unknowns]
    /\ readFrom \in [Rows -> Variants \cup {Unread}]
    /\ seen \in [Rows -> Variants \cup {Error, Unread}]

Init ==
    /\ stored = [r \in Rows |-> ""]
    /\ origin = [r \in Rows |-> Unread]
    /\ readText = [r \in Rows |-> ""]
    /\ readFrom = [r \in Rows |-> Unread]
    /\ seen = [r \in Rows |-> Unread]

\* A driver (either one; both call as_str) writes a variant.
Write(d, r, v) ==
    /\ stored' = [stored EXCEPT ![r] = Encode[v]]
    /\ origin' = [origin EXCEPT ![r] = v]
    /\ UNCHANGED <<readText, readFrom, seen>>

\* Something outside the codec leaves an arbitrary string behind.
ManualEdit(r, s) ==
    /\ stored' = [stored EXCEPT ![r] = s]
    /\ origin' = [origin EXCEPT ![r] = Unread]
    /\ UNCHANGED <<readText, readFrom, seen>>

\* Either driver reads the row back through parse.
Read(d, r) ==
    /\ readText' = [readText EXCEPT ![r] = stored[r]]
    /\ readFrom' = [readFrom EXCEPT ![r] = origin[r]]
    /\ seen' = [seen EXCEPT ![r] = Decode(stored[r])]
    /\ UNCHANGED <<stored, origin>>

Next ==
    \/ \E d \in Drivers, r \in Rows, v \in Variants : Write(d, r, v)
    \/ \E r \in Rows, s \in Literals \cup Unknowns : ManualEdit(r, s)
    \/ \E d \in Drivers, r \in Rows : Read(d, r)

Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------
EncodingInjective ==
    \A v, w \in Variants : Encode[v] = Encode[w] => v = w

DecodeInvertsEncode ==
    \A v \in Variants : Decode(Encode[v]) = v

UnknownsAreDisjoint == Unknowns \cap Literals = {}

CodecLaws == EncodingInjective /\ DecodeInvertsEncode /\ UnknownsAreDisjoint

\* Whatever either driver wrote, either driver reads back exactly that variant.
CrossDriverRoundTrip ==
    \A r \in Rows : readFrom[r] \in Variants => seen[r] = readFrom[r]

\* A read yields a variant only from that variant's own literal: no coercion.
NeverCoerced ==
    \A r \in Rows : seen[r] \in Variants => Encode[seen[r]] = readText[r]

\* Text that is no variant's literal can only ever read as an error.
FailClosed ==
    \A r \in Rows : (seen[r] # Unread /\ readText[r] \notin Literals) => seen[r] = Error
=============================================================================
