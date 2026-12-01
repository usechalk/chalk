------------------------------ MODULE StaticAssetCache ------------------------------
(***************************************************************************)
(* The console's embedded static assets and their cache contract.          *)
(*                                                                         *)
(* Models: crates/console/src/assets.rs: stylesheets and scripts served    *)
(* "immutable" for a year at a content-hashed href (path?v=hash(body)),    *)
(* and the web-app manifest served at a stable path with no-cache.         *)
(*                                                                         *)
(* Deploys change an asset's bytes; a browser caches by full URL and never *)
(* revalidates an immutable entry. The property is the reason for the      *)
(* design: whatever the browser renders after loading a page is the bytes  *)
(* that page's release serves — immutable caching never shows stale CSS,   *)
(* because changed bytes are a different URL. A stable path is only safe   *)
(* with no-cache (the manifest), which revalidates on every load.          *)
(*                                                                         *)
(* Abstractions: the hash is injective over the model's versions (an       *)
(* 8-hex-digit prefix collision only means one client keeps a copy it      *)
(* would have refetched); one browser, two assets.                         *)
(***************************************************************************)
\* @covers crates/console/src/assets.rs
EXTENDS Naturals, FiniteSets

\* ---- Conformance definitions: literal, read by the Rust test ------------
HashLen              == 8
ImmutableCacheControl == "public, max-age=31536000, immutable"
ManifestCacheControl  == "no-cache"
\* Routes served with a content-hashed href and the immutable header.
HashedRoutes ==
    { "/static/css/tokens.css", "/static/css/base.css", "/static/css/components.css",
      "/static/css/console.css", "/static/css/help.css", "/static/js/table.js",
      "/static/js/signature.js", "/static/js/camera-scan.js" }
\* Routes at a stable URL (the manifest is the app's identity to the browser).
StableRoutes == {"/static/manifest.webmanifest"}

CONSTANTS MaxVersion

\* The model's two assets: one hashed stylesheet, the manifest.
Css      == "/static/css/console.css"
Manifest == "/static/manifest.webmanifest"
Assets   == {Css, Manifest}
CacheControlOf(a) == IF a \in StableRoutes THEN ManifestCacheControl ELSE ImmutableCacheControl

VARIABLES
    version,    \* asset -> the bytes the running release serves
    cache,      \* URL <<asset, version-in-url>> -> version of the cached bytes
    page,       \* asset -> the href the last loaded page referenced, or <<>>
    rendered,   \* asset -> the version the browser last rendered, or 0
    stale       \* ghost: the browser rendered old bytes for a page of the current release

vars == <<version, cache, page, rendered, stale>>

\* versioned_href: the stable path for a stable route, else path?v=hash.
Href(a, v) == IF a \in StableRoutes THEN <<a, 0>> ELSE <<a, v>>
Urls == {Href(a, v) : a \in Assets, v \in 1..MaxVersion}

TypeOK ==
    /\ version \in [Assets -> 1..MaxVersion]
    /\ DOMAIN cache \subseteq Urls /\ \A u \in DOMAIN cache : cache[u] \in 1..MaxVersion
    /\ page \in [Assets -> Urls \cup {<<>>}]
    /\ rendered \in [Assets -> 0..MaxVersion]
    /\ stale \in BOOLEAN

Init ==
    /\ version = [a \in Assets |-> 1]
    /\ cache = [u \in {} |-> 1]
    /\ page = [a \in Assets |-> <<>>]
    /\ rendered = [a \in Assets |-> 0]
    /\ stale = FALSE

\* A release changes one asset's bytes.
Deploy(a) ==
    /\ version[a] < MaxVersion
    /\ version' = [version EXCEPT ![a] = @ + 1]
    /\ UNCHANGED <<cache, page, rendered, stale>>

\* The browser loads a console page: it references the current hrefs.
LoadPage ==
    /\ page' = [a \in Assets |-> Href(a, version[a])]
    /\ UNCHANGED <<version, cache, rendered, stale>>

\* The browser fetches what the page referenced. An immutable entry is used
\* without asking; a no-cache entry is revalidated (fetched fresh).
Fetch(a) ==
    LET u == page[a] IN
    /\ u # <<>>
    /\ IF u \in DOMAIN cache /\ CacheControlOf(a) = ImmutableCacheControl
         THEN /\ rendered' = [rendered EXCEPT ![a] = cache[u]]
              /\ UNCHANGED cache
         ELSE /\ rendered' = [rendered EXCEPT ![a] = version[a]]
              /\ cache' = [x \in DOMAIN cache \cup {u} |-> IF x = u THEN version[a] ELSE cache[x]]
    /\ page' = [page EXCEPT ![a] = <<>>]
    \* No deploy since the page loaded: the page is the current release, and
    \* what renders must be the current bytes.
    /\ stale' = (stale \/ (u = Href(a, version[a]) /\ rendered'[a] # version[a]))
    /\ UNCHANGED version

Next ==
    \/ \E a \in Assets : Deploy(a) \/ Fetch(a)
    \/ LoadPage

Spec == Init /\ [][Next]_vars

\* ---- Properties ----------------------------------------------------------
\* Not a property: "the bytes cached under a URL are the bytes it names".
\* The route ignores ?v=, so a fetch that races a deploy caches the NEW bytes
\* under the OLD href (TLC's counterexample: load, deploy, fetch). That is
\* harmless because only a page rendered before the deploy references the
\* old href, and console pages are never cached; NeverStaleAfterLoad below is
\* the property users see.

\* What the browser renders for a page of the current release is the current
\* bytes, for the hashed sheet and the no-cache manifest alike.
NeverStaleAfterLoad == ~stale
=============================================================================
