# SlopTrap Rust SDK (`sloptrap`)

Zero-dependency Rust crate (`sloptrap::Policy`) for verifying Ed25519-signed SlopTrap matched-account lists (`load_verified_list`), O(1) `HashMap` evaluation across canonical 3-tier classifications (`clean`, `creative_ai`, `slop`) and 14 channel-type tags, and atomic persistent user `allow` / `block` exceptions.

> **Capability boundary:** Evaluates signed matched-account lists in O(1); does not embed a `.strule` WebAssembly runtime.

## Usage

```rust
use sloptrap::Policy;

let mut policy = Policy::new("/var/lib/myapp/sloptrap-exceptions.tsv")?;
policy.load_verified_list(
    "youtube",
    "slop-docu-essay-mill",
    generated_at,
    signature_b64,
    list_body,
    None, // uses OFFICIAL_LIST_PUBLIC_KEY
)?;
let decision = policy.decide("@example");
```

## Attribution & License

See [LICENSE](LICENSE). When your application includes a settings screen or self-hosted site, display a visible `"Powered by SlopTrap"` link (`sloptrap::ATTRIBUTION_TEXT` / `sloptrap::ATTRIBUTION_URL`) at the bottom of that settings page or site.
