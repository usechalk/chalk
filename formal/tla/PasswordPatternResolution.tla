------------------------------ MODULE PasswordPatternResolution ------------------------------
(***************************************************************************)
(* Password patterns: how a pattern such as "{lastName}{birthYear}!"      *)
(* becomes a password, for the two resolvers Chalk has.                    *)
(*                                                                         *)
(* Models: PasswordGenerator::generate_for_user (crates/services/src/     *)
(* passwords.rs), the IdP/roster default-password resolver, which errors  *)
(* on an unknown placeholder, on missing data and on an empty result; and *)
(* the AD initial-password resolver (crates/ad-sync/src/password.rs:      *)
(* validate_pattern, generate_password, policy_password,                   *)
(* generate_random_password), which rejects an unknown placeholder before *)
(* the run touches the directory, resolves missing data to "", pads to    *)
(* the configured minimum length counted in characters, and falls back to *)
(* a random password with every character class when no pattern is set.  *)
(*                                                                         *)
(* Abstractions: a value is its length in characters and whether those    *)
(* characters are multi-byte in UTF-8; random characters are ASCII.       *)
(* Properties: the core resolver succeeds exactly when every placeholder  *)
(* is known, every referenced field is present and the result is not      *)
(* empty; the AD resolver never yields a password containing a literal    *)
(* placeholder and always meets its minimum length; a random password of  *)
(* at least four characters contains every character class.               *)
(***************************************************************************)
\* @covers crates/services/src/passwords.rs
\* @covers crates/ad-sync/src/password.rs
EXTENDS Naturals, FiniteSets, Sequences

\* ---- Conformance definitions: literal, and read by the Rust tests --------
CorePlaceholders == {"firstName", "lastName", "username", "identifier", "email",
                     "sourcedId", "birthYear", "birthDate", "grade"}
AdPlaceholders   == {"firstName", "lastName", "birthYear", "grade", "random4", "random6"}
RandomDigits     == [random4 |-> 4, random6 |-> 6]
DefaultRandomLength == 16
DefaultMinLength    == 12
RandomClasses       == {"upper", "lower", "digit", "symbol"}

\* ---- Inputs ---------------------------------------------------------------
Unknown   == "nickname"                \* a typo / unsupported placeholder
Names     == CorePlaceholders \cup AdPlaceholders \cup {Unknown}
Tokens    == {"lit"} \cup Names        \* "lit" is one literal ASCII character
Patterns  == {<<>>} \cup {<<t>> : t \in Tokens} \cup {<<t1, t2>> : t1, t2 \in Tokens}
Absent    == [present |-> FALSE, chars |-> 0, wide |-> FALSE]
Values    == {Absent} \cup [present : {TRUE}, chars : {0, 1}, wide : BOOLEAN]
Fields(p) == {p[i] : i \in DOMAIN p} \ ({"lit", Unknown} \cup DOMAIN RandomDigits)

Sum(f, S) ==
    LET RECURSIVE S1(_)
        S1(T) == IF T = {} THEN 0 ELSE LET x == CHOOSE x \in T : TRUE IN f[x] + S1(T \ {x})
    IN S1(S)

VARIABLES pattern, data, hasPattern, coreOut, adOut, randomLen, randomClasses, resolved
vars == <<pattern, data, hasPattern, coreOut, adOut, randomLen, randomClasses, resolved>>

Outcome == [ok : BOOLEAN, chars : Nat]

TypeOK ==
    /\ pattern \in Patterns
    /\ data \in [Names -> Values]
    /\ hasPattern \in BOOLEAN
    /\ coreOut \in Outcome
    /\ adOut \in Outcome
    /\ randomLen \in 0..6
    /\ randomClasses \subseteq RandomClasses
    /\ resolved \in BOOLEAN

Init ==
    /\ pattern \in Patterns
    /\ \E d \in [Fields(pattern) -> Values] :
         data = [n \in Names |-> IF n \in Fields(pattern) THEN d[n] ELSE Absent]
    /\ hasPattern \in BOOLEAN
    /\ coreOut = [ok |-> FALSE, chars |-> 0]
    /\ adOut = [ok |-> FALSE, chars |-> 0]
    /\ randomLen \in {0, 3, 4, 6}
    /\ randomClasses = {}
    /\ resolved = FALSE

Positions(p) == DOMAIN p

\* ---- PasswordGenerator::generate_for_user ---------------------------------
CoreTokenChars(t) == IF t = "lit" THEN 1 ELSE data[t].chars
CoreResolve(p) ==
    LET known   == \A i \in Positions(p) : p[i] = "lit" \/ p[i] \in CorePlaceholders
        present == \A i \in Positions(p) : p[i] = "lit" \/ data[p[i]].present
        chars   == Sum([i \in Positions(p) |-> CoreTokenChars(p[i])], Positions(p))
    IN IF known /\ present /\ chars > 0 THEN [ok |-> TRUE, chars |-> chars]
       ELSE [ok |-> FALSE, chars |-> 0]

\* ---- policy_password (AD) -------------------------------------------------
AdTokenChars(t) ==
    IF t = "lit" THEN 1
    ELSE IF t \in DOMAIN RandomDigits THEN RandomDigits[t]
    ELSE data[t].chars     \* an absent field resolves to "" (0 characters)
AdResolve(p) ==
    IF ~hasPattern THEN [ok |-> TRUE, chars |-> DefaultRandomLength]
    ELSE IF \E i \in Positions(p) : p[i] # "lit" /\ p[i] \notin AdPlaceholders
    THEN [ok |-> FALSE, chars |-> 0]    \* validate_pattern refuses the run
    ELSE LET chars == Sum([i \in Positions(p) |-> AdTokenChars(p[i])], Positions(p))
             \* padding counts characters, never UTF-8 bytes
             pad   == IF chars < DefaultMinLength THEN DefaultMinLength - chars ELSE 0
         IN [ok |-> TRUE, chars |-> chars + pad]

\* ---- generate_random_password ---------------------------------------------
\* One character of each class first (when there is room), the rest drawn
\* from the whole charset, then shuffled. The model keeps only the
\* guaranteed classes: the random draws can add classes, never remove one.
ClassOrder == <<"upper", "lower", "digit", "symbol">>
Guaranteed(n) == {ClassOrder[i] : i \in 1..(IF n < 4 THEN n ELSE 4)}

Resolve ==
    /\ ~resolved
    /\ coreOut' = CoreResolve(pattern)
    /\ adOut' = AdResolve(pattern)
    /\ randomClasses' = Guaranteed(randomLen)
    /\ resolved' = TRUE
    /\ UNCHANGED <<pattern, data, hasPattern, randomLen>>

\* Resolution is a one-shot transformation; afterwards the outputs stand.
Settled == resolved /\ UNCHANGED vars

Next == Resolve \/ Settled
Spec == Init /\ [][Next]_vars /\ WF_vars(Resolve)

\* ---- Properties -----------------------------------------------------------
HasUnknownFor(names) == \E i \in Positions(pattern) : pattern[i] # "lit" /\ pattern[i] \notin names

CoreSucceedsExactlyWhenResolvable ==
    resolved =>
      (coreOut.ok <=> /\ ~HasUnknownFor(CorePlaceholders)
                      /\ \A i \in Positions(pattern) : pattern[i] = "lit" \/ data[pattern[i]].present
                      /\ coreOut.chars > 0)

AdNeverEmitsALiteralPlaceholder ==
    resolved /\ hasPattern /\ HasUnknownFor(AdPlaceholders) => ~adOut.ok

AdMeetsMinimumLength ==
    resolved /\ adOut.ok => adOut.chars >= (IF hasPattern THEN DefaultMinLength ELSE DefaultRandomLength)

RandomHasEveryClass ==
    resolved /\ randomLen >= Cardinality(RandomClasses) => randomClasses = RandomClasses

Terminates == <>resolved
=============================================================================
