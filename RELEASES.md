# 2.0.0

This release was developed as 1.1.0 and renumbered: it contains breaking
changes, so a minor bump was wrong. The compile-breaking one is `v9::Data`,
which gained a private field and can no longer be built with struct-literal
syntax. Several behaviours changed as well, listed below.

## Breaking Changes

* **`v9::Data` can no longer be constructed with struct-literal syntax.** It
  gained a private `template_field_lengths` field so that reduced-size values
  re-serialize at the width their template declared. Use `Data::new(fields)`
  instead of `Data { fields, padding }`. `ipfix::Data` already worked this way.

* **`#[non_exhaustive]` added to the public wire enums and the data structs** —
  `ipfix::FlowSetBody`, `v9::FlowSetBody`, `v9::ScopeDataField`, and `Data` and
  `OptionsData` in both protocols. Matching on those enums now needs a wildcard
  arm. Constructing their *variants* is unaffected, so packet building still
  works; the header and template structs are deliberately left constructible for
  that reason.

* **A malformed Set now fails that Set, not the message.** An empty Data Set or
  v9 data FlowSet, or one whose body is too short for a single record, appears
  in `flowsets` as `FlowSetBody::NoTemplate` carrying
  `NoTemplateReason::UndecodableBody`, where it previously decoded to a
  record-free `Data`. It is excluded from pending-flow replay. The Sets beside it
  still decode.

* **`ipfix::FlowSetBody` Template variants are restructured.**
  `Template`, `Templates`, `OptionsTemplate` and `OptionsTemplates` are replaced
  by two variants, each carrying the Set's records in the order they arrived:

  ```rust
  FlowSetBody::TemplateSet { records: Vec<TemplateRecord> }
  FlowSetBody::OptionsTemplateSet { records: Vec<OptionsTemplateRecord> }

  #[non_exhaustive]
  pub enum TemplateRecord {
      Definition(Template),
      Withdrawal(u16),
  }
  ```

  `OptionsTemplateRecord` is the same shape over `OptionsTemplate`. Both offer
  `definition() -> Option<&..>` and `withdrawal() -> Option<u16>` so a caller can
  pick out one kind without matching, and both are `#[non_exhaustive]`.

  Template Withdrawals now appear in the parsed body so a re-exporting collector
  can propagate them, and they are modelled as their own record rather than as a
  `Template` with `field_count == 0`, so a withdrawal cannot be read as a
  definition and `field_count == 0` never appears on the public surface. One
  ordered vector rather than separate `definitions` and `withdrawals` fields,
  because [RFC 7011 section 8.1](https://www.rfc-editor.org/rfc/rfc7011.html#section-8.1)
  makes the order normative — "the Templates and Template Withdrawals shall be
  interpreted as taking effect in the order in which they appear in the IPFIX
  Message" — and splitting them by kind inverts a Set that withdraws an ID and
  then redefines it.

  Migration: where you matched `Template(t)` or `Templates(ts)`, match
  `TemplateSet { records }` and take the definitions with
  `records.iter().filter_map(TemplateRecord::definition)`; where you constructed
  `Template(t)`, construct
  `TemplateSet { records: vec![TemplateRecord::Definition(t)] }`.

  The V9-style variants inside IPFIX — `V9Template`, `V9Templates`,
  `V9OptionsTemplate`, `V9OptionsTemplates` — are unchanged. RFC 3954 has no
  withdrawal mechanism, so they can never carry one.

* **`ParseResult::error` is the first error, not the last**, and `iter_packets`
  continues past a recoverable error instead of ending the stream. A malformed
  IPFIX message is discarded on its own and parsing resumes at the next message
  in the datagram.

* **`Data::has_varlen_metadata()` changed meaning**, from "the metadata vector is
  non-empty" to "some field is variable-length". The vector is now populated for
  plain width mismatches too, so the old test no longer answered the question the
  name asks. `Data::with_template_field_lengths(fields, vec![4, 4])` previously
  returned `true` and now returns `false`.

* **Reduced-size values decode where they previously did not.** An unsigned IE in
  5-7 octets, and a float64 in 4, now yield numbers rather than falling through
  to `FieldValue::Vec`.

* **Three further decoded-value shapes changed**, in the same category:
  * `opaqueOctets` (IE 266) and its reverse counterpart yield `FieldValue::Vec`
    rather than `FieldValue::String` — they carry binary data, not text.
  * `forwardingStatus` (IE 89) in 2-4 octets yields `FieldValue::DataNumber`
    rather than `FieldValue::Vec`.
  * A zero-length variable-length value yields an empty `FieldValue::String` or
    `Vec` where the record was previously rejected outright.

  Code matching on `FieldValue` variants for these fields needs updating.

* **Zero-length variable-length values are accepted** where they were previously
  rejected, and **Set padding is suppressed when it would not be shorter than the
  smallest record** in that Set, per
  [RFC 7011 section 3.3.1](https://www.rfc-editor.org/rfc/rfc7011.html#section-3.3.1).

  One consequence on the parse side: because a zero-length value is now valid,
  the smallest possible record for a template of a single variable-length field
  is one octet — the length prefix alone. A Set of such records padded to a
  4-octet boundary therefore decodes the padding as additional empty records.
  That padding violates section 3.3.1 (it is not shorter than the smallest
  allowable record), so this is a non-conformant exporter rather than a parser
  defect, but the records are visible in the output. This crate's serializer
  does not emit such padding.

* **Reserved Template IDs (0-255) are dropped rather than cached**, for both
  protocols, including V9-style templates inside an IPFIX message. The export
  still decodes and a valid definition beside the rejected one is unaffected —
  in both protocols. An earlier form of this change failed the whole v9 export
  instead, which is fixed.

## Fixes

* **Template Withdrawals survive re-export.** A Template Set carrying a
  withdrawal — a Template Record with a Field Count of 0, per
  [RFC 7011 section 8.1](https://www.rfc-editor.org/rfc/rfc7011.html#section-8.1)
  — decoded to `FlowSetBody::Empty`, so a re-exporting collector silently
  failed to propagate it downstream. Withdrawals now appear in the parsed body
  in wire order alongside any definitions, and re-export reproduces them
  byte-for-byte. They are still never cached as templates, and still take
  effect on the cache — in the order they appear, per the next entry. Reported
  by Costa Tsaousis (#320).

  Withdrawals are carried as `TemplateRecord::Withdrawal(u16)` entries in the
  Set's `records`, in wire order — see the restructuring note under Breaking
  Changes. `field_count == 0` does not appear on the public surface.

  Set padding is explicitly *not* treated as a withdrawal. RFC 7011 section
  3.3.1 requires padding octets to be zero, so padding decodes to the same shape
  as a withdrawal — Template ID 0, Field Count 0 — and the two are distinguished
  by the Template ID, since 0-255 are reserved. A Field Count of 0 is a
  withdrawal only for an ID of 256 or above, or for the withdraw-all sentinels 2
  and 3.

* **A Template Set no longer contradicts itself when it both defines and
  withdraws the same Template ID.** Given a Set of
  `[define 256, withdraw 256]`, the parsed body carried
  `TemplateRecord::Withdrawal(256)` and `to_be_bytes()` re-exported that
  withdrawal, while the template cache kept 256 live — so a re-exporting
  collector propagated "256 is withdrawn" downstream while continuing to decode
  256 itself. The cache now follows the record order, leaving 256 withdrawn.
  `[define 256, define 257, withdraw-all]` likewise left both cached and now
  clears them.

  Two paths caused it: the guard that suppresses a withdrawal the same Set
  redefines scanned every record rather than only those after it, so a definition
  *preceding* a withdrawal cancelled it; and definitions were installed in one
  batch once the Set had been walked, so any definition outlived a withdraw-all
  later in that Set.

  Scope, stated plainly: this is pathological input rather than an RFC
  conformance gap.
  [RFC 7011 section 8.1](https://www.rfc-editor.org/rfc/rfc7011.html#section-8.1)
  requires that "the Templates and Template Withdrawals shall be interpreted as
  taking effect in the order in which they appear in the IPFIX Message", but says
  so of withdrawals *interleaved with Sets* — and that case was already handled
  correctly. Ordering *within* one Template Set is not something the RFC
  addresses, and since section 3.4.1 sanctions reuse only by "sending a new
  Template Record … after withdrawing the Template", no conforming Exporting
  Process defines and then withdraws one ID in a single Set. The fix is for
  self-consistency between the body, the re-exported bytes and the cache.

  The guard itself remains, narrowed to what it was for: a withdrawal that a
  *later* record in the same Set redefines still does not drain the pending
  flows held against that ID, because the new definition can decode them.

* **Accept a zero-length variable-length Information Element.** A variable-length
  IE encoding a length of 0 was rejected on parse and refused by the serializer,
  on the stated grounds that
  [RFC 7011 section 7](https://www.rfc-editor.org/rfc/rfc7011.html#section-7)
  forbids it. It does not: section 7 defines the 1-octet and 3-octet length
  encodings and sets no minimum, section 3.2 places no non-zero constraint on
  Field Length, and the only `MUST NOT be zero` in the document applies to the
  Scope Field Count. A zero-length `octetArray` or `string` is a legitimate
  empty value, and rejecting it cost the whole Set. Reported by Costa Tsaousis
  (#313).

  **Set padding is now bounded by the smallest record in the Set**, as
  [RFC 7011 section 3.3.1](https://www.rfc-editor.org/rfc/rfc7011.html#section-3.3.1)
  requires: "The padding length MUST be shorter than any allowable record in
  this Set." That rule is the only thing letting a Collecting Process tell
  padding from records, since the format carries no marker for it. Padding to a
  4-octet boundary unconditionally broke it as soon as zero-length values were
  accepted: a Set holding one record of a single variable-length field has a
  minimum record of 1 octet, so 3 octets of padding re-parsed as three further
  records — a round trip inflated one record into four. Such a Set is now left
  unpadded.

* **Conformance fixes consolidated from Costa Tsaousis's audit** (#312, #314-#319,
  #321-#324). Reported and authored by Costa; see the individual PRs for his
  original write-ups.

  * Reduced-size encoding per [RFC 7011 section 6.2](https://www.rfc-editor.org/rfc/rfc7011.html#section-6.2):
    unsigned Information Elements sent in 5-7 octets, and a float64 sent as a
    4-octet float32, now decode — and re-serialize at the width the template
    declared, so a reduced value round-trips instead of widening. This holds
    for NetFlow v9 as well as IPFIX: `v9::Data` now records the declared field
    widths exactly as `ipfix::Data` already did, and both serializers share one
    narrowing path.

    One case is still lossy. A *variable-length* field (declared length 65535)
    carrying reduced-size numeric data re-serializes at the decoded type's
    width, because the declared length records the variable-length sentinel
    rather than the width that record actually used. The value survives; the
    byte sequence does not. Fixing it needs per-record widths rather than
    per-template ones.
  * `forwardingStatus` (IE 89) emitted in 2-4 octets decodes as an unsigned
    value rather than falling through to the catch-all.
  * `opaqueOctets` (IE 266) and its reverse counterpart are typed as octets
    rather than text.
  * An Options Template whose fields are *all* scope fields is accepted, per
    RFC 7011 section 3.4.2.2. Previously at least one non-scope field was
    required.
  * Template definitions declaring a reserved Template ID (0-255) are dropped
    rather than cached, for both NetFlow v9 and IPFIX, including V9-style
    templates carried inside an IPFIX message. The export still decodes, and a
    valid definition sharing the same Template Set is unaffected. The gate now
    matches the one the secondary template store's read-through applies, so a
    template cannot be accepted and persisted only to be rejected on restore
    and become permanently unavailable.
  * Data Sets and v9 data FlowSets that declare records but yield none —
    whether the body is empty or merely too short to hold a single record — are
    reported as `NoTemplateReason::UndecodableBody` rather than decoded as a
    successful parse of nothing, and refused by the serializer so a round trip
    cannot emit one. Only that Set is affected: the Sets beside it in the same
    message still decode. Previously a too-short body parsed without error and
    was then refused by the serializer, so the parser and serializer disagreed
    about the same Set.
  * v9 data FlowSet padding is captured in `Data::padding` instead of being
    left unconsumed and dropped on re-export.
  * `Data::new()` no longer asserts against a large fixed-length opaque value.
    The assertion could not distinguish that legitimate case from the
    variable-length footgun it was guarding, and panicked debug builds on
    correct input.

  **Behavior change:** an empty Data Set or empty v9 data FlowSet now appears
  in `flowsets` as `FlowSetBody::NoTemplate` carrying
  `NoTemplateReason::UndecodableBody`, where it previously decoded to a
  record-free `Data`. It is not eligible for pending-flow replay, since no
  template arriving later puts records into an empty body. A reserved Template
  ID is simply absent from the cache rather than surfacing as an error.

  None of the three fails the message. Each is malformed on its own, and
  failing the message would discard the valid Sets beside it — the loss that
  the Set-skipping behaviour below exists to prevent.

* **Reject IPFIX Sets that declare an impossible length.** Set iteration
  stopped at the first Set it could not parse and then discarded the rest of
  the message without reporting anything, so a Set declaring a length below the
  4-octet Set Header, or one overrunning the Set region, silently destroyed
  every valid Data Set behind it while the message still reported success. A
  truncated datagram therefore decoded as a short but apparently complete
  message, and a collector had no way to detect the loss. Such framing is now
  rejected per [RFC 7011 section 9.1](https://www.rfc-editor.org/rfc/rfc7011.html#section-9.1).
  Reported by Costa Tsaousis (#310).

  The whole Set Header chain is validated before any Set is parsed, so a bad
  length is caught wherever it sits rather than only where the walk stopped,
  and a message rejected for framing commits no template or pending-flow
  state. Failures surface as the new `NetflowError::MalformedSetFraming`,
  carrying the offending Set's offset, its declared length and the octets
  actually available — distinct from `NetflowError::Partial`, which continues
  to mean a datagram truncated in flight.

  The error also carries the discarded message's `export_time`,
  `sequence_number` and `observation_domain_id`. The Message Header parses
  cleanly even when its Sets do not, so a rejection still names the exporter
  that emitted the illegal length and the sequence number the lost records sat
  behind, which is what a collector needs to account for the gap.

  Only Set Header framing is judged. A well-formed Set whose contents this
  parser does not decode keeps its previous handling. Trailing octets too few
  to begin a Set are tolerated as before, as is a trailing run of up to 7 zero
  octets: Sets align to 4- or 8-octet boundaries, so that is the largest
  legitimate alignment tail. A longer zero run means a truncated or zero-filled
  message and is rejected.

  **Behavior change:** messages that previously parsed as successful-but-empty
  now return an error. Two bundled test captures were affected, both internally
  inconsistent — one declares a 48-octet message whose first Set claims 36 of
  its 32 available octets, the other leaves 20 octets that cannot form a Set.
  Neither decoded any flowset before this change, and neither covered what its
  name claimed: the first declares Set ID 1, which an IPFIX message routes to
  the V9-style options template path. A well-formed message exercising that
  path replaces it. IPFIX Template Sets and Options Template Sets are covered
  elsewhere, `pcaps/IPFIX.pcap` included, so retiring both captures loses no
  coverage.

* **A Set this parser cannot decode no longer discards the Sets behind it.**
  Set iteration stopped at the first Set whose body failed to decode and
  dropped the rest of the message without reporting anything — the remaining
  half of #310, which the Set-framing check could not reach, because such a Set
  is perfectly well framed and only its *body* is undecodable. A Template Set
  declaring more fields than its octets carry, for instance, silently destroyed
  every valid Data Set behind it while the message reported success.

  Because Set framing is now validated across the whole chain before any Set is
  parsed, the next Set's offset is known even when the current one fails, so the
  walk steps over it and keeps decoding. The skipped Set is reported as
  `FlowSetBody::NoTemplate` carrying the new
  `NoTemplateInfo::reason` of `NoTemplateReason::UndecodableBody`, so the loss
  stays visible without consuming the single `ParseResult::error` slot.

  `reason` also distinguishes the pre-existing case: a flowset whose template is
  merely absent reports `NoTemplateReason::MissingTemplate` and remains eligible
  for pending-flow replay. An undecodable Set never is — no template arriving
  later changes its octets, so caching it would retry it forever.
  `NoTemplateInfo::is_replayable()` exposes the distinction.

  Three bundled test snapshots recorded `flowsets: []` before this change and
  now show the Sets that were being dropped, so they were not testing what their
  names claimed. `NoTemplateInfo` is `#[non_exhaustive]`, so adding `reason` is
  not a breaking change.

* **A malformed IPFIX message no longer discards the rest of the datagram.**
  RFC 7011 section 9.1 discards the *Message*, but parsing stopped at the first
  message-level error and abandoned every message chained behind it — so one
  bad message cost a whole datagram's worth of flows. The IPFIX Message Header
  carries its own length, so when it locates a successor inside the buffer,
  that message is now reported as discarded and parsing resumes at the next
  one. `parse_bytes` and `iter_packets` both resume, as does
  `AutoScopedParser::parse_from_source`, which re-derives the scope from each
  surviving message's header.

  Because several messages in one datagram can now fail, `ParseResult.error`
  and the error yielded by `iter_packets` report the **first** error rather than
  the last. `iter_packets` previously stopped iterating after any error; it now
  yields the error and continues when the next message is locatable, and still
  stops on errors that leave no trustworthy boundary to resume from. v5, v7 and
  v9 are unaffected: none of them can locate the next message after a failure,
  so they remain a hard stop.

* **Route each chained message to its own scope in `AutoScopedParser`.**
  `parse_from_source` derived the scope once from the first message's header
  and then parsed the entire buffer with that one child parser. A single call
  carrying several chained IPFIX messages with different Observation Domain IDs
  therefore cached every domain's templates against the first domain. When two
  domains reused a Template ID with different field layouts, data records
  decoded to the wrong fields and no error was reported — a `sourceIPv4Address`
  would silently decode as a `packetDeltaCount`. The scope is now re-derived
  from each message in the buffer, so every message reaches its own
  `(source_addr, observation_domain_id)` parser, as
  [RFC 7011 section 8](https://www.rfc-editor.org/rfc/rfc7011.html#section-8)
  requires. Reported by Costa Tsaousis (#325).

  `iter_packets_from_source` still borrows a single child parser for the
  iterator's lifetime and retains this limitation; it is now documented. Fixing
  it requires an iterator able to own several child parsers.

## Dependencies

* Bumped `etherparse` from 0.20 to 0.21 (dev-dependency, used by the pcap
  examples and tests).

* Raised the `tokio` dev-dependency floor from 1.38 to 1.51.6, which is where
  [RUSTSEC-2026-0386](https://rustsec.org/advisories/RUSTSEC-2026-0386)
  (`AsyncFd::new` violates I/O safety) is fixed. `Cargo.lock` is not tracked,
  so the floor — not a pinned lockfile — is what keeps a fresh resolve off an
  affected version. Three further advisories in the dev-dependency graph (a
  yanked `pin-project-lite`, an integer overflow in `BytesMut::reserve`, and an
  invalid pointer dereference in `crossbeam-epoch`) needed no manifest change;
  a fresh resolve already selects clean versions. No change to the published
  library's dependencies, and the MSRV is unchanged — verified with
  `cargo +1.88.0 check --all-features`.

## Continuous Integration

* Bumped `actions-rust-lang/setup-rust-toolchain` from v1 to v2. v2 enforces
  warning-free builds via cargo's `build.warnings` config instead of
  `RUSTFLAGS="-D warnings"`, which additionally denies cargo *manifest* lints.

* Fixed the nightly fuzzer job, which the above change broke: nightly cargo
  emits `cargo::non_kebab_case_bins` for the `fuzz_target_1` and
  `fuzz_round_trip` binaries required by the cargo-fuzz naming convention. The
  job now sets `build-warnings: warn`; lint hygiene remains enforced by the
  pinned-stable clippy job.

* Dropped the explicit `package.readme` key, which cargo infers from
  `README.md` and newer cargo flags via `cargo::manual_readme`. The packaged
  manifest is unchanged.

* Unpinned the `security` job's toolchain. It was pinned to 1.94.0 like the
  build jobs, but cargo-deny 0.22.3 requires 1.95.0, so `cargo install`
  failed and `cargo deny check` was *skipped* — the dependency audit had
  silently stopped running while the job reported a failure, which is the
  worse of the two failure modes. That job never compiles the crate, so it
  has no reason to track the build toolchain; it now uses `stable` and
  installs whatever rustc cargo-deny currently needs. The MSRV remains
  enforced by the `msrv` job, still pinned to 1.88.0.

# 1.0.6

## Features

* **Report scoped source removals.** `AutoScopedParser` and
  `RouterScopedParser` now provide opt-in reporter variants for parsing, idle
  pruning, and capacity changes. Reports identify the exact removed source and
  whether capacity pressure, idle pruning, or a capacity reduction removed it.
  Existing APIs remain source-compatible wrappers, and reporter errors or
  panics cannot interrupt the completed parser-state transition.

## Fixes

* **Accept repeated NetFlow v9 fields.** NetFlow v9 templates are ordered field
  lists and may contain the same field more than once. The parser previously
  rejected those templates. Repeated data, scope, and option fields are now
  accepted and every value is preserved in wire order. This applies to native
  NetFlow v9 templates and to v9-style templates parsed through the IPFIX path.

* **Correct NetFlow v9 `Count` and packet framing.** `Count` is now treated as
  the number of Template, Options Template, and Data records rather than the
  number of FlowSets. Parsing consumes one complete caller-delimited v9 packet,
  preserves the received `Count`, and rejects incomplete trailing FlowSets.
  Serialization recomputes the emitted record count and rejects empty or
  overflowing output. A configurable positive frame-size limit defaults to
  65,535 bytes.

* **Enforce one active NetFlow v9 template per Template ID.** Data and Options
  templates share one logical ID namespace, so the last valid definition in
  wire order now replaces the previous kind. Cross-kind replacement updates
  collision/expiration metrics and removes the superseded `TemplateStore` key.

* **Enforce one active IPFIX template per Template ID.** Native Data, native
  Options, v9-style Data, and v9-style Options definitions now share one
  logical owner. The last valid definition in wire order wins, superseded
  in-memory and persisted owners are removed, and individual or class-wide
  withdrawals also remove equivalent v9-style owners.

* **Bound cumulative decoded output per message.** NetFlow v9 and IPFIX now
  default to limits of 65,536 decoded field values and 4 MiB of decoded field
  content per message. Checked preflight accounting rejects over-limit messages
  with `DecodedOutputLimitExceeded` before proportional materialization and
  applies the remaining budget to pending-flow replay. Builder and low-level
  parser APIs allow callers to configure explicit positive limits.

## Performance

* **Allocate template caches lazily.** The two NetFlow v9 and four IPFIX
  template LRUs no longer reserve their configured capacity when an empty
  parser is created. Backing storage is allocated incrementally on insertion
  and released when the final entry is removed, while preserving configured
  capacities, LRU behavior, metrics, persistence, and public APIs.

# 1.0.5

## Fixes

* **Accept repeated IPFIX fields and safe zero-length V9 fields.** V9 and
  IPFIX-carried-V9 template validation previously rejected any field with a
  zero `field_length`. This was too strict: an individual zero-length field is
  valid as long as the complete record still consumes input. Validation now
  rejects only the IPFIX variable-length sentinel (`65535`), which V9 does not
  support, and rejects a template only when its total size is zero (an all-zero
  template that would otherwise cause an infinite loop). This applies to V9
  data templates, V9 options templates, and their IPFIX-carried equivalents.

# 1.0.4

## Fixes

* **`TemplateStore`: source-eviction in `AutoScopedParser` no longer leaks
  store entries.** When `max_sources` capacity was reached and a per-source
  parser was popped from the LRU, every template that source had written
  under its scope (e.g. `v9:10.0.0.1:2055/0`) was orphaned in the store
  forever. `evict_global_lru` now calls `clear_v9_templates` /
  `clear_ipfix_templates` on the evicted parser before dropping it, so the
  external store keyspace tracks the live source set.

* **`TemplateStore`: `clear_v9_templates` / `clear_ipfix_templates` now record
  backend errors.** Previously these methods called `let _ = store.remove(...)`,
  silently swallowing failures. They now bump
  `template_store_backend_errors` on each failed `remove`, matching every
  other store call site.

* **`TemplateStore`: misleading inline doc comment on `clear_*_templates`
  removed.** The comment claimed that after a clear, "subsequent reads do
  not transparently repopulate the in-process cache via read-through" — true
  only for templates that were in the in-process LRU at clear time. Templates
  evicted from the LRU before the call, or written by another parser instance
  under the same scope, remain reachable via read-through. The trait
  intentionally exposes only `get`/`put`/`remove`, not a per-scope wipe; the
  comment now documents this honestly.

* **`set_template_store_scope` rustdoc**: clarified that the scope must be
  set before the first `parse_bytes` call to avoid orphaning entries written
  under the previous scope, and that `with_template_store_scope` on a builder
  fed into `AutoScopedParser` is overridden by the auto-derived per-source
  scope.

* **Read-through hit semantics documented.** Clarified that a successful
  `TemplateStore` read-through increments `hits` (counted as a hit, not a
  miss) and that restored templates have their TTL re-stamped to
  `Instant::now()`.

## Tests

* **Rewrote `read_through_drives_pending_flow_replay`.** The previous test
  never queued a pending flow before the template arrived — it would have
  passed even if the read-through-driven pending-flow replay code were
  deleted. Now exercises the full path: data record arrives before any
  template is known → queued → template is written to the store by another
  replica → next data record's read-through restores the template AND
  triggers replay of the queued flow.

* **Strengthened `auto_scoped_parser_uses_per_source_scope`.** Now also
  validates cross-replica round-trip: a fresh `AutoScopedParser` reading the
  store must decode each source's data record against the correctly-scoped
  template.

* **Added eviction-cleanup test for `AutoScopedParser`** verifying that
  evicted source parsers' store entries are removed.

* **Coverage filled in** for backend `remove` failures (`inject_remove_failures`
  is now exercised), IPFIX-side codec corruption rejection, IPFIX-side LRU
  eviction propagation to the store, and IPFIX-side `TemplateEvent::Restored`
  firing.

## Examples

* **New example: `horizontal_scale_out_template_store`.** Demonstrates the
  feature's headline use case — two `NetflowParser` instances sharing an
  `InMemoryTemplateStore`. Replica A learns a template and goes away;
  replica B starts cold and decodes a data record against the template via
  read-through. Run with:

  ```sh
  cargo run --example horizontal_scale_out_template_store
  ```

# 1.0.3

## Features

* **Pluggable secondary template storage (`TemplateStore`).** Templates can now
  be persisted to and re-read from an external backend such as Redis or NATS
  KV via a new `TemplateStore` trait. With a store configured the parser
  writes through every learned template, consults the store on every cache
  miss, and propagates LRU evictions, withdrawals, and explicit clears so the
  store stays in sync. This unblocks running multiple stateless parser
  instances behind a UDP load balancer without source-IP-affinity routing.

  Wire up via the new builder hooks:

  ```rust
  let store = Arc::new(my_redis_backed_store);
  let parser = NetflowParser::builder()
      .with_template_store(store)
      .with_template_store_scope("collector-eu-west-1")
      .build()?;
  ```

  `AutoScopedParser` automatically derives a per-source scope so two exporters
  using the same template ID with different layouts do not collide in the
  store. The trait sees opaque `Vec<u8>` payloads encoded with a small custom
  binary wire format — no `serde_json` or other runtime serializer is added
  to the dependency tree. An `InMemoryTemplateStore` reference impl is
  provided for tests. See the new `template_store` module for the protocol.

* New public API: `TemplateStore`, `TemplateStoreKey`, `TemplateKind`,
  `TemplateStoreError`, `InMemoryTemplateStore`,
  `NetflowParserBuilder::with_template_store`,
  `NetflowParserBuilder::with_template_store_scope`,
  `NetflowParser::set_template_store_scope`.

## Tests

* **Restored 34 snapshot-based parser tests** in a new `restored_legacy_tests` module in `src/tests.rs`. These tests had been deleted in PR #210 ("further template validation"), leaving 33 orphaned `.snap` files that were swept up later in PR #262. Coverage included real-world v9/IPFIX captures (`it_parses_v9_ipv6flowlabel`, `it_parses_v9_template_and_data_packet`, `it_parses_ipfix_scappy_example`, mixed-enterprise field templates, multi-template IPFIX, etc.), version-filter checks (`it_doesnt_allow_v5/v7/v9/ipfix`), and re-export round-trip tests (`it_parses_*_and_re_exports`).
* Tests adapted to current APIs: `TemplateWithTtl::new(...)` → `TemplateWithTtl::new_without_ttl(Arc::new(...))` (cache now stores Arc-wrapped templates); `with_allowed_versions(&[])` is rejected by the builder, so version-filter tests now allow only the *other* versions to verify filtering.
* Snapshot count restored from 14 → 48.

## Dependencies

* Bumped `lru` from 0.16 to 0.18.
* Bumped `etherparse` from 0.19 to 0.20.

# 1.0.2

## Performance

* **Inlined `parse_data_fields` into V9 record loop** — eliminates per-record function call overhead and Vec allocation, giving the optimizer a single loop nest. ~8% improvement in V9 data parsing benchmarks (130 µs → 120 µs for 1000 flows).

* **Added fast big-endian parsers (`fast_parse` module)** — hand-rolled `from_be_bytes` replacements for nom's generic `be_uint`, which LLVM cannot optimize into `bswap`/`rev` at wider widths. 9–26x speedup on micro-benchmarks for u64/u128 parsing. Applied to `DataNumber::parse`, IP/MAC field parsing, and IPFIX variable-length fields.

* **Added `hot_path_bench`** for targeted V9/IPFIX data parsing benchmarks.

# 1.0.1

## Documentation

* Removed outdated 0.7.x → 0.8.0 migration guide from README
* Consolidated redundant README sections: removed duplicate hex dump comments, complete configuration example, and inline struct definitions
* Merged "V9/IPFIX Notes" into the Template Management Guide overview
* Merged "Template Collision Detection" into Template Cache Metrics
* Removed manual "Handling Missing Templates" section (superseded by Pending Flow Caching)
* Consolidated Iterator API benefits and examples into a single section

# 1.0.0

## Breaking Changes

* **`ipfix_lookup` and `v9_lookup` modules moved into their protocol directories**
  - `variable_versions::ipfix_lookup::*` → `variable_versions::ipfix::lookup::*`
  - `variable_versions::v9_lookup::*` → `variable_versions::v9::lookup::*`
  - All types (`IPFixField`, `IANAIPFixField`, `CiscoIPFixField`, `V9Field`, `ScopeFieldType`, etc.) remain unchanged — only the module path has changed
  - Migration: update `use` statements to the new paths

* **`FieldValue::Duration` now wraps `DurationValue` instead of `std::time::Duration`**
  - New `DurationValue` enum preserves the original time unit (`Seconds`, `Millis`, `MicrosNtp`, `NanosNtp`), field width (4 or 8 bytes), and raw NTP fractional seconds
  - Enables lossless round-trip serialization — previously, unit and width information was lost during parsing
  - Use `DurationValue::as_duration()` to get a `std::time::Duration` for ergonomic access
  - JSON serialization output is unchanged (delegates to `Duration`)

* **`FieldValue::String` now wraps `StringValue` instead of `String`**
  - New `StringValue` struct contains `value: String` (cleaned display string) and `raw: Vec<u8>` (original wire bytes)
  - Enables lossless round-trip serialization — previously, lossy UTF-8 conversion, control character filtering, and P4 prefix stripping made the string non-invertible
  - `TryFrom<&FieldValue> for String` still returns the cleaned `value`
  - JSON serialization output is unchanged (serializes only the `value` field)

* **`FieldValue::MacAddr` now wraps `[u8; 6]` instead of `String`**
  - Eliminates a heap allocation per MAC address field
  - Serialization output is unchanged (`"aa:bb:cc:dd:ee:ff"` format)

* **`DataNumber::to_be_bytes()` and `FieldValue::to_be_bytes()` removed**
  - Use `write_be_bytes()` instead, which writes directly into a caller-provided buffer

* **`NoTemplateInfo` changes**
  - Removed `available_templates` field. Use `parser.v9_available_template_ids()` or `parser.ipfix_available_template_ids()` instead
  - Added `truncated: bool` field. Code that destructures `NoTemplateInfo` must include the new field (or use `..`)

* **Cache observability types renamed for clarity**
  - `CacheStats` → `CacheInfo` (structural cache state: size, capacity, TTL, pending count)
  - `CacheMetricsSnapshot` → `CacheMetrics` (operational counters: hits, misses, evictions, etc.)
  - `ParserCacheStats` → `ParserCacheInfo` (groups V9 + IPFIX `CacheInfo`)
  - The internal mutable metrics type is now `pub(crate) CacheMetricsInner` (not part of public API)
  - Methods renamed: `v9_cache_stats()` → `v9_cache_info()`, `ipfix_cache_stats()` → `ipfix_cache_info()`
  - Scoped parser methods renamed: `all_stats()` → `all_info()`, `get_source_stats()` → `get_source_info()`, `v9_stats()` → `v9_info()`, `ipfix_stats()` → `ipfix_info()`, `legacy_stats()` → `legacy_info()`
  - Migration: rename types and method calls. The `CacheInfo.metrics` field is now `CacheMetrics` (was `CacheMetricsSnapshot`)

* **`CacheMetrics` (formerly `CacheMetricsInner`) methods now require `&mut self` instead of `&self`**
  - Uses plain `u64` counters instead of `AtomicU64`, removing atomic overhead in the single-threaded parser

* **`NetflowParser` fields are now `pub(crate)`**
  - `v9_parser`, `ipfix_parser`, `allowed_versions`, `max_error_sample_size` are no longer public
  - Use accessor methods: `v9_parser()`, `v9_parser_mut()`, `ipfix_parser()`, `ipfix_parser_mut()`, `allowed_versions()`, `is_version_allowed()`, `max_error_sample_size()`

* **`NetflowParserBuilder::build()` returns `ConfigError` instead of `String` on failure**
  - Now calls `validate()` and rejects out-of-range version numbers in `allowed_versions`
  - Added `NetflowParserBuilder::validate()` for lightweight config validation without allocating parser internals

* **`with_allowed_versions()` now takes `&[u16]` instead of `HashSet<u16>`**
  - The `allowed_versions` field is now `pub(crate) [bool; 11]`; use `allowed_versions()` or `is_version_allowed()` accessors
  - Rejects out-of-range version numbers via `ConfigError::InvalidAllowedVersion`

* **`ProtocolTypes::Unknown` is now `Unknown(u8)`**
  - Carries the original protocol number instead of being a unit variant
  - Pattern matching must use `Unknown(_)` or `Unknown(v)`
  - `#[repr(u8)]` removed; use `u8::from(protocol)` instead of `protocol as u8`
  - `PartialOrd`/`Ord` now compare by protocol number value, not enum declaration order

* **V5 and V7 structs no longer derive `Nom`**
  - Code calling `V5::parse()` or `V7::parse()` via the nom-derive `Parse` trait must use `V5::parse_direct()` / `V7::parse_direct()` instead
  - The `V5Parser::parse()` and `V7Parser::parse()` entry points are unchanged

* **V5/V7 `count` field now rejects values exceeding specification limits**
  - V5 rejects `count > 30` with a parse error instead of silently capping
  - V7 rejects `count > 28` with a parse error instead of silently capping

* **V9 `OptionsDataFields.options_fields` changed from `Vec<Vec<V9FieldPair>>` to `Vec<V9FieldPair>`**
  - Code that iterates nested Vecs must flatten

* **`TemplateHook` signature now returns `Result<(), TemplateHookError>`**
  - Hooks registered via `on_template_event()` must return `Ok(())` on success
  - New `TemplateHookError` type for hook error reporting
  - The parser logs hook errors but continues processing (hooks cannot abort parsing)

* **`RouterScopedParser::parse_from_source` and `AutoScopedParser::parse_from_source` now return `ParseResult` instead of `Result<Vec<NetflowPacket>, NetflowError>`**
  - Consistent with `NetflowParser::parse_bytes()` return type
  - Builder errors now return `ParseResult { packets: vec![], error: Some(...) }` instead of `Err(...)`

* **Renamed types and variants**
  - `V9Field::BpgIpv6NextHop` → `V9Field::BgpIpv6NextHop` (typo fix)
  - `V9Field::ImpIpv6CodeValue` → `V9Field::IcmpIpv6CodeValue` (field ID 179, typo fix)
  - `IpFixFlowRecord` → `IPFixFlowRecord` for consistent casing
  - Module `variable_versions::data_number` → `variable_versions::field_value`

* **Removed deprecated items**
  - `NetflowPacketError` and `NetflowParseError` type aliases — use `NetflowError` directly
  - `with_builder()` on `RouterScopedParser` and `AutoScopedParser` — use `try_with_builder()`
  - `multi_source()` on `NetflowParserBuilder` — use `try_multi_source()`
  - `IpFixFlowRecord` type alias — use `IPFixFlowRecord`
  - `variable_versions::data_number` module — use `variable_versions::field_value`
  - `crate::field_types` module — use `variable_versions::field_types`
  - `crate::template_events` module — use `variable_versions::template_events`
  - `FieldValue::Unknown` variant — use `FieldValue::Vec`

* **New enum variants (exhaustive match impact)**
  - `ConfigError` gains `InvalidAllowedVersion(u16)`, `InvalidFieldCount(usize)`, `InvalidTemplateTotalSize(usize)`, `InvalidEntriesPerTemplate(usize)`, `InvalidEntrySize(usize)`, `InvalidTtlDuration`, `EmptyAllowedVersions`, `InvalidPendingTotalBytes { max_total_bytes, max_entry_size_bytes }`

* **`RouterScopedParser::iter_packets_from_source` and `AutoScopedParser::iter_packets_from_source` now return `Result`**
  - Return type changed from `impl Iterator` to `Result<impl Iterator, NetflowError>`
  - Returns an error when the max source limit is reached
  - Callers must unwrap or match on the result before iterating

* **`ScopeDataField` gains an `Unknown(u16, Vec<u8>)` variant**
  - Code with exhaustive `match` on `ScopeDataField` must add an `Unknown(_, _)` arm

* **`ApplicationId.selector_id` changed from `DataNumber` to `Option<DataNumber>`**
  - `None` when the field is 1 byte (classification engine ID only, no selector)
  - Fixes round-trip serialization: previously a 1-byte field serialized to 2 bytes

* **`CacheInfo` struct field changes**
  - `max_size` renamed to `max_size_per_cache` (clarifies that it applies per internal LRU cache)
  - Added `num_caches: usize` field (V9 has 2 caches, IPFIX has 4)
  - Code that destructures `CacheInfo` must update the field name and include `num_caches` (or use `..`)

* **`TemplateEvent` field `template_id` changed from `u16` to `Option<u16>`**
  - All variants (`Learned`, `Collision`, `Evicted`, `Expired`, `MissingTemplate`) now use `Option<u16>`
  - `None` when the event is derived from metric deltas (specific ID not available from metrics layer)
  - Pattern matching must use `template_id: Some(id)` or `template_id: _`

* **`CacheMetricsInner` record methods scoped to `pub(crate)`**
  - `record_hit()`, `record_miss()`, `record_eviction()`, `record_insertion()`, `record_expiration()`, `record_collision()`, and pending flow record methods changed from `pub` to `pub(crate)`
  - `reset()` method removed entirely
  - `snapshot()`, `new()`, `hit_rate()` remain public

* **`trigger_template_event()` changed from `&self` to `&mut self`**
  - Required because hook error counters are now plain `u64` (not atomic)
  - Code calling this method from an immutable reference must switch to `&mut`

* **`parse_bytes_as_netflow_common_flowsets()` return type changed** (feature `netflow_common`)
  - Was: `Vec<NetflowCommonFlowSet>`
  - Now: `(Vec<NetflowCommonFlowSet>, Option<NetflowError>)`
  - Callers must destructure the tuple or use `.0` to get the flowsets

* **`NetflowCommonFlowSet.first_seen` and `last_seen` widened from `Option<u32>` to `Option<u64>`** (feature `netflow_common`)
  - Supports IPFIX absolute epoch millisecond timestamps that exceed `u32::MAX`
  - Code that destructures or stores these as `u32` must update

* **`NetflowCommonError::UnknownVersion` now wraps `u16` instead of `NetflowPacket`**  (feature `netflow_common`)
  - Carries only the version number, not the entire packet
  - Pattern matching must use `UnknownVersion(version)` instead of `UnknownVersion(packet)`

* **`get_source_info()` on scoped parsers changed from `&self` to `&mut self`**
  - LRU cache iteration requires mutable access
  - Code calling this from an immutable reference must switch to `&mut`

* **`#[non_exhaustive]` added to public types**
  - Affected types: `NetflowPacket`, `ParseResult`, `NetflowError`, `ConfigError`, `FieldValue`, `Config`, `PendingFlowsConfig`, `CacheInfo`, `ParserCacheInfo`, `CacheMetrics`, `NoTemplateInfo`, `TemplateEvent`, `TemplateProtocol`, `ScopingInfo`
  - External code with exhaustive `match` statements must add a wildcard `_ =>` arm
  - External code constructing these structs directly must use `..` for forward compatibility

* **New `NetflowError` variant: `FilteredVersion { version: u16 }`**
  - Returned when a packet's version is not in `allowed_versions`
  - Code with exhaustive `match` on `NetflowError` must add this arm

* **Enterprise field registration is now IPFIX-only**
  - `register_enterprise_field()` and `register_enterprise_fields()` on the builder no longer register into V9 config
  - V9 does not support the enterprise bit; previously the registry was silently stored but unused

## New Features

* **New IPFIX field types for flags, bitmasks, and enumerations**
  - Added 12 new dedicated field types in `field_types` module, following the `ForwardingStatus` pattern:
    - **Bitmask/flag types:** `FragmentFlags` (field 197), `TcpControlBits` (field 6), `Ipv6ExtensionHeaders` (field 64), `Ipv4Options` (field 208), `TcpOptions` (field 209), `IsMulticast` (field 206), `MplsLabelExp` (fields 203, 237)
    - **Enumeration types:** `FlowEndReason` (field 136), `NatEvent` (field 230), `FirewallEvent` (field 233), `MplsTopLabelType` (field 46), `NatOriginatingAddressRealm` (field 229)
  - These fields were previously decoded as `UnsignedDataNumber` and now produce structured, self-describing values
  - All types support round-trip conversion (parse → typed value → raw bytes)
  - Each type has corresponding `FieldDataType` and `FieldValue` variants

* **New `field_types` module with `ForwardingStatus` enum**
  - Added `field_types::ForwardingStatus` — decodes field ID 89 (RFC 7270) into status category and reason code variants
  - Status categories: Unknown, Forwarded, Dropped, Consumed — with specific reason codes (e.g., `DroppedAclDeny`, `ForwardedFragmented`, `ConsumedTerminatedForUs`)
  - Added `FieldDataType::ForwardingStatus` and `FieldValue::ForwardingStatus` for automatic decoding in both V9 and IPFIX
  - `field_types` module is designed for future custom field type additions

* **New V9 field types (IDs 128-175)**
  - Added 48 new `V9Field` variants from the IANA IPFIX Information Elements registry
  - Includes: `BgpNextAdjacentAsNumber`, `ExporterIpv4Address`, `ExporterIpv6Address`, `DroppedOctetDeltaCount`, `FlowEndReason`, `WlanSsid`, `FlowStartSeconds`, `FlowEndSeconds`, `FlowStartMicroseconds`, `FlowEndMicroseconds`, `FlowStartNanoseconds`, `FlowEndNanoseconds`, `DestinationIpv6Prefix`, `SourceIpv6Prefix`, and more
  - Each field has the correct `FieldDataType` mapping per the IANA registry

* **Naming aliases**
  - Added Rust-idiomatic type aliases: `Ipfix`, `IpfixParser`, `IpfixField`, `IpfixFieldPair`, `IpfixFlowRecord`
  - Re-exported from crate root for convenience

* **Error type improvements**
  - `ConfigError`, `DataNumberError`, `FieldValueError`, and `NetflowCommonError` now implement `Display` and `std::error::Error`
  - `UnallowedVersion` now carries the version number

* **Source eviction API for `AutoScopedParser`**
  - Added `remove_ipfix_source()`, `remove_v9_source()`, `remove_legacy_source()` for pruning stale sources
  - Prevents monotonic growth of internal `HashMap`s in long-running deployments

* **`#[must_use]` on `ParseResult`**
  - Compiler warns when `parse_bytes()` return values are silently discarded

* **Builder methods for record and template size limits**
  - `with_max_records_per_flowset()`, `with_v9_max_records_per_flowset()`, `with_ipfix_max_records_per_flowset()` — control `Vec::with_capacity` cap for parsed records (default 1024)
  - `with_max_template_total_size()`, `with_v9_max_template_total_size()`, `with_ipfix_max_template_total_size()` — control maximum total byte size across all fields in a template

* **Idle source pruning for scoped parsers**
  - `prune_idle_sources(older_than: Duration)` on both `RouterScopedParser` and `AutoScopedParser`
  - Removes sources that haven't been accessed within the given duration
  - Returns the number of pruned sources

* **`hook_error_count()` on `NetflowParser`**
  - Returns total number of hook errors and panics encountered across all registered hooks
  - Useful for production monitoring of hook health

* **`#![forbid(unsafe_code)]` enforced**
  - The crate contains zero `unsafe` blocks; this is now enforced at the crate level

* **Cross-variant numeric extraction on `DataNumber` and `FieldValue`**
  - `DataNumber::as_u8()`, `as_u16()`, `as_u64()` — try to extract a value from any numeric variant, narrowing or widening as needed (returns `None` if the value doesn't fit)
  - `FieldValue::as_u8()` — delegates to `DataNumber` and also converts `ProtocolType` to its numeric value
  - `FieldValue::as_u16()` — delegates to `DataNumber`
  - `FieldValue::as_u64()` — delegates to `DataNumber` and converts `Duration` variants to milliseconds
  - Unlike the existing `TryFrom` impls (which only match the exact variant), these methods work across all numeric widths

* **Expanded root re-exports**
  - `Config`, `ConfigError`, `TtlConfig`, `EnterpriseFieldRegistry`, `CacheMetrics`, `NoTemplateInfo`, `DEFAULT_MAX_RECORDS_PER_FLOWSET`, `DEFAULT_MAX_SOURCES` — now available at crate root
  - `DataNumber`, `FieldDataType`, `FieldValue` — commonly used field/data types at crate root
  - `V9Field`, `V9FieldPair`, `V9FlowRecord` — symmetric with IPFIX equivalents already at root

## Bug Fixes

* **Fixed `ApplicationId` parsing and round-trip for 1-byte fields**
  - A 1-byte `ApplicationId` (classification engine ID only, no selector) previously caused a parse error
  - `selector_id` is now `Option<DataNumber>` (`None` for zero-length selectors), fixing round-trip serialization

* **Fixed template event hooks never firing during parsing**
  - `on_template_event()` callbacks were registered but never triggered by V9/IPFIX parsing
  - Now fires `TemplateEvent::Learned` for each template in parsed packets
  - Now fires `TemplateEvent::MissingTemplate` for NoTemplate flowsets

* **Fixed IPFIX reserved set IDs 4-255 stopping flowset parsing**
  - Per RFC 7011, set IDs 4-255 are reserved for future use
  - Previously caused a parse error that stopped processing remaining flowsets in the message
  - Now skipped gracefully

* **Corrected V9 field data type mappings**
  - `IfName` (82), `IfDesc` (83), `SamplerName` (84) now correctly map to `FieldDataType::String` instead of `UnsignedDataNumber`
  - `Layer2packetSectionData` (104) now correctly maps to `FieldDataType::Vec` instead of `UnsignedDataNumber`

* **Fixed `DurationNanosNTP` unit conversion bug**
  - Fractional NTP seconds were passed to `Duration::from_micros()` instead of `Duration::from_nanos()`, producing durations 1000x too large

* **Fixed IPFIX template serialization losing the enterprise bit**
  - Round-trip (parse → serialize) now correctly restores bit 15 of `field_type_number` for enterprise fields

* **Fixed `ScopeDataField` silently truncating scope field values**
  - Previously truncated to 4 bytes regardless of the template-declared `field_length`

* **Fixed `NoTemplateInfo.truncated` field**
  - Now correctly set to `true` when raw data is truncated to `max_error_sample_size`

* **Fixed `Dot1qCustomerSourceMacaddress` (IPFIX field 414) mapped to `String` instead of `MacAddr`**
  - Now consistent with `Dot1qCustomerDestinationMacaddress` (field 415) and the reverse information element entries

* **Fixed `NatEvent` field type mapping in V9 lookup**
  - V9 field 230 (`NatEvent`) was mapped to `UnsignedDataNumber` instead of `NatEvent`
  - Now correctly decoded as the structured `NatEvent` enum

* **Fixed `ReverseApplicationId` (IPFIX enterprise field 95) using wrong `FieldDataType`**
  - Was `FieldDataType::String`, now correctly `FieldDataType::ApplicationId` per RFC 5103

* **Fixed `ReverseForwardingStatus` (IPFIX enterprise field 89) using wrong `FieldDataType`**
  - Was `FieldDataType::UnsignedDataNumber`, now correctly `FieldDataType::ForwardingStatus` per RFC 5103

* **Fixed `TcpOptions` field length guard checking for 4 bytes instead of 8**
  - `TcpOptions` is a 64-bit bitmask; the guard now correctly requires `field_length == 8`

* **Fixed `TcpControlBits` field length guard being too permissive**
  - Changed from `field_length <= 2` to `field_length == 2` to prevent misinterpretation of wider fields

* **Fixed `PendingFlowsConfig::max_entry_size_bytes` default exceeding valid FlowSet length**
  - Default changed from `u16::MAX` (65535) to `u16::MAX - 4` (65531), the maximum data size that fits within the 16-bit FlowSet length field after the 4-byte header

* **Fixed V9 `serialize_options_data_body` missing 4-byte padding**
  - RFC 3954 requires all flowsets to be padded to 4-byte boundaries
  - The V9 OptionsData serializer was the only flowset body that omitted padding

* **Fixed `set_ttl_config()` not validating `Duration::ZERO`**
  - `set_ttl_config(Some(TtlConfig::new(Duration::ZERO)))` could bypass validation that `add_config()` enforced, causing all templates to instantly expire

* **Fixed IPFIX duplicate field validation for V9-style templates in IPFIX packets**
  - Added `has_duplicate_fields()` check to V9Template validation in the IPFIX parser
  - Added `has_duplicate_scope_fields()` and `has_duplicate_option_fields()` checks to V9OptionsTemplate validation

## Safety and Correctness

* `parse_bytes()` reports a `FilteredVersion` error instead of silently stopping on unallowed versions
* Versions >= 11 now correctly return `UnsupportedVersion` instead of being misclassified as `FilteredVersion`
* `ApplicationId` field parsing uses `checked_sub` instead of `saturating_sub` to properly error on zero-length fields
* `Vec::with_capacity` for parsed records is capped at 1024 in V9 and IPFIX to prevent untrusted input from causing large allocations
* V9 `Template::is_valid()` now rejects templates with empty fields or all-zero-length fields
* V9 and IPFIX `OptionsTemplate` validation now rejects templates with zero scope fields (RFC 3954/7011 require at least one)
* V9 `OptionsTemplate::is_valid()` now rejects `options_scope_length` and `options_length` that aren't multiples of 4
* V9 templates embedded in IPFIX packets are now validated against parser limits (field count, total size, zero-length fields)

* **Scoped parser source count limits**
  - `RouterScopedParser` and `AutoScopedParser` now enforce a maximum source count (default: 10,000)
  - Prevents unbounded memory growth from spoofed or misconfigured source addresses
  - New sources are rejected with an error when at capacity
  - Configurable via `with_max_sources()`

* **V5/V7 flow count validation**
  - V5 `count` field capped at 30 per Cisco specification
  - V7 `count` field capped at 28 per Cisco specification
  - Prevents oversized `Vec::with_capacity` allocations from untrusted input

* **`CacheMetrics` counter overflow protection**
  - All metric counters now use `saturating_add` instead of `+= 1`
  - `hit_rate()` and `total_lookups()` use `saturating_add` to prevent overflow in rate calculations

* **`ScopeDataField` handles unknown scope field types gracefully**
  - Previously, unknown scope field types caused a hard parse error
  - Now parses them as `ScopeDataField::Unknown(field_type_number, raw_bytes)`
  - Improves robustness with vendor-specific scope types

* **`NetflowPacketIterator` now implements `Debug`**
  - Shows `remaining_bytes` count and `errored` state for easier debugging

* **Added `rust-version = "1.88"` to `Cargo.toml`**
  - Documents the minimum supported Rust version required by the crate

* **IPFIX header length validation**
  - IPFIX messages with `header.length < 16` are now rejected as malformed
  - Previously, `saturating_sub(16)` silently accepted them as valid empty messages

* **IPFIX `FieldParser` infinite loop prevention**
  - Added progress check (`std::ptr::eq`) in both `parse` and `parse_with_registry` loops
  - If no bytes are consumed after parsing a full record, the loop breaks instead of spinning forever
  - Defends against crafted templates with all-zero-length variable-width fields

* **V9 `OptionsTemplate::is_valid()` now rejects all-zero-length fields**
  - Previously only `Template::is_valid()` checked for at least one non-zero field length
  - A crafted OptionsTemplate with all `field_length = 0` fields could cause `many0` to loop infinitely
  - Now requires at least one scope or option field with `field_length > 0`

* **`PendingFlowsConfig` validation hardened**
  - `max_total_bytes == 0` now returns an error
  - `max_entry_size_bytes > 65531` now returns an error (exceeds FlowSet length field capacity)
  - `max_entries_per_template == 0` now returns an error

* **Empty `allowed_versions` rejected at validation time**
  - `with_allowed_versions(&[])` now returns `ConfigError::EmptyAllowedVersions` instead of silently disabling all parsing

* **Scoped parser builder errors no longer panic**
  - `RouterScopedParser` and `AutoScopedParser` no longer use `expect()` when building parsers for new sources
  - Builder failures now return errors through `ParseResult` or `Result` instead of panicking

## Performance

* **V5/V7 direct byte parsing**
  - Replaced nom-derive generated parsers with hand-written direct byte reads for V5 and V7
  - Fixed-layout protocols now use a single bounds check instead of per-field nom combinator calls
  - V5 parsing is ~2x faster at scale (e.g., 100 flows: 1,147ns → 626ns, -44%)
  - V7 parsing receives the same treatment (52-byte fixed flow records)
  - `Ipv4Addr` fields constructed directly from bytes instead of `be_u32` → `Ipv4Addr::from()`
  - `to_be_bytes()` now pre-allocates with `Vec::with_capacity()` based on known sizes

* **Hot-path allocation reduction**
  - Added `DataNumber::write_be_bytes()` and `FieldValue::write_be_bytes()` methods that write directly into a caller-provided buffer, avoiding per-field `Vec<u8>` allocations
  - `TemplateMetadata::inserted_at` is now `Option<Instant>`, skipping `Instant::now()` when TTL is disabled
  - `calculate_padding()` returns `&'static [u8]` instead of allocating a `Vec<u8>`
  - `OptionsFieldParser` returns a flat `Vec<V9FieldPair>` instead of `Vec<Vec<V9FieldPair>>`
  - String parsing avoids a double allocation when stripping the `"P4"` prefix

* **NoTemplateInfo hot-path optimization**
  - Removed `available_templates` field from `NoTemplateInfo` to avoid collecting template IDs on every cache miss
  - Added `V9Parser::available_template_ids()` and `IPFixParser::available_template_ids()` for on-demand querying

* **Scoped parser optimization**
  - `AutoScopedParser::parse_from_source` and `iter_packets_from_source` no longer clone the parser builder on every call; builder is only cloned on cache miss

* **Bulk pending flow drop tracking**
  - Added `CacheMetrics::record_pending_dropped_n(n)` for batch metric updates
  - Replaced per-entry loops with single bulk calls in pending flow cache eviction paths

## Refactoring

* **Reduced code duplication between V9 and IPFIX parsers**
  - Extracted shared `calculate_padding()`, `NoTemplateInfo`, `get_valid_template()`, constants (`DEFAULT_MAX_TEMPLATE_CACHE_SIZE`, `MAX_FIELD_COUNT`, `TemplateId`) into `variable_versions` module
  - Consolidated `ParserConfig` trait with default method implementations for `add_config`, `set_max_template_cache_size`, `set_ttl_config`, `pending_flows_enabled`, `pending_flow_count`, and `clear_pending_flows`
  - Introduced `ParserFields` accessor trait to enable shared default implementations

* **Module restructuring**
  - Split `v9.rs` into `v9/{mod.rs, parser.rs, serializer.rs}`
  - Split `ipfix.rs` into `ipfix/{mod.rs, parser.rs, serializer.rs}`
  - Renamed `data_number.rs` → `field_value.rs`
  - Moved `field_types` from crate root to `variable_versions::field_types`
  - Moved `template_events` from crate root to `variable_versions::template_events`

* **Code cleanup**
  - Removed unused `enterprise_registry` field from `V9Parser` (was `#[allow(dead_code)]`)
  - Replaced `contains_key` + `unwrap` pattern in `AutoScopedParser` with `entry()` API
  - Added compile-time assertion for `DEFAULT_MAX_TEMPLATE_CACHE_SIZE > 0`
  - Deleted orphaned snapshot file
  - `CommonTemplate::get_fields` returns `&[TemplateField]` instead of `&Vec<TemplateField>` — idiomatic Rust: return slices rather than references to `Vec`

## Dependencies

* Removed `byteorder` crate — manual 3-byte big-endian serialization for u24/i24 types
* Removed `mac_address` crate — MAC addresses parsed directly from raw bytes

## Documentation

* Added module-level `//!` docs to `v9/mod.rs`, `ipfix/mod.rs`, `ttl.rs`, and all integration test files
* Added `///` docstrings to all undocumented public structs, enums, traits, and methods (`Config`, `V9`, `V9Parser`, `IPFix`, `IPFixParser`, `FlowSetBody`, `Header`, `FlowSet`, `Template`, `OptionsTemplate`, `TemplateField`, `CommonTemplate`, etc.)
* Added `//` comments to all unit and integration test functions describing what they verify
* Fixed malformed doc block where `build()` and `on_template_event()` docs were merged in `NetflowParserBuilder`
* Fixed unclosed code fence in `ScopeDataField::parse` doc comment
* Fixed doc link warning for `EnterpriseFieldRegistry` in `variable_versions` module docs

## Testing and Benchmarks

* Added concurrent parsing tests (`Arc<Mutex<RouterScopedParser>>` shared across threads, independent parsers per thread)
* Added memory bounds tests (cache stats within configured limits, error sample size bounded)
* Added `steady_state_bench` — V9 and IPFIX benchmarks with pre-warmed template cache (5, 10, 30, 100 flows)
* Added comprehensive round-trip serialization tests (`tests/round_trip.rs`) — 31 tests covering V7, V9 (template + data), IPFIX (template + data), all 13 IANA typed field types, `ApplicationId` variants (1-byte and 4-byte), and `Vec` fallback for wrong-length fields

## Behavioral Changes

* **`clear_v9_templates()` and `clear_ipfix_templates()` now also clear pending flows**
  - Prevents stale pending flows from being replayed against a replacement template with the same ID
  - Previously, clearing templates left orphaned pending flows in the cache

* **`has_v9_template()` and `has_ipfix_template()` now respect TTL**
  - Returns `false` for expired templates when TTL is configured
  - Previously returned `true` for templates that would be rejected at parse time

* **`v9_available_template_ids()` and `ipfix_available_template_ids()` now return sorted, deduplicated results**
  - Same template ID could previously appear twice (once from templates cache, once from options_templates cache)

* **`clear_v9_pending_flows()` and `clear_ipfix_pending_flows()` now record dropped metrics**
  - Previously, clearing pending flows did not update `pending_dropped` counters
  - Now records the count of cleared entries via `record_pending_dropped_n()`

* **`Data::with_template_field_lengths()` now validates field count**
  - Panics if `template_field_lengths` length doesn't match the field count of the first record
  - Prevents silent corrupt serialization from mismatched metadata

* **IPFIX variable-length field serialization rejects zero-length fields**
  - `to_be_bytes()` now returns an error for zero-length variable-length fields per RFC 7011 Section 7
  - Previously wrote a `0x00` prefix which the parser would reject, breaking round-trip

## Known Limitations

* **IPFIX variable-length field serialization requires `template_field_lengths`**
  - `to_be_bytes()` on IPFIX messages correctly emits RFC 7011 Section 7 variable-length prefixes when `template_field_lengths` is populated (which the parser does automatically)
  - However, manually constructed `Data` structs via `Data::new()` have empty `template_field_lengths`, causing variable-length fields to serialize without the length prefix
  - Workaround: populate `template_field_lengths` from the corresponding template before serializing

# 0.9.0

## New Features

* **Pending Flow Caching**
  - Flows arriving before their template are now cached and automatically replayed when the template arrives
  - Configurable LRU cache with optional TTL expiration per pending entry
  - Disabled by default; enable via builder: `with_pending_flows()`, `with_v9_pending_flows()`, or `with_ipfix_pending_flows()`
  - New `PendingFlowsConfig` struct for controlling `max_pending_flows` (default 256), `max_entries_per_template` (default 1024), `max_entry_size_bytes` (default 65535), and `ttl`
  - Pending flow metrics tracked: `pending_cached`, `pending_replayed`, `pending_dropped`, `pending_replay_failed`
  - New methods: `clear_v9_pending_flows()`, `clear_ipfix_pending_flows()`
  - When caching is enabled, successfully-cached `NoTemplate` flowsets are removed from the parsed output; entries dropped by the cache (size/cap/LRU limits) keep their `NoTemplate` flowset in the output for diagnostics
  - Oversized flowset bodies (exceeding `max_entry_size_bytes`) are truncated to `max_error_sample_size` at parse time, avoiding a full allocation before the cache can reject them

## Safety and Correctness

* **`NoTemplate` raw_data truncation**
  - `NoTemplate` raw_data is truncated to `max_error_sample_size` when pending flow caching is disabled
  - Prevents large allocations from missing-template traffic when caching is not in use
  - Full raw data is only retained when pending flow caching is enabled and the entry is within `max_entry_size_bytes`

## Bug Fixes

* **`to_be_bytes()` now recomputes header length/count from actually-serialized flowsets**
  - V9 `header.count` and IPFIX `header.length` are written based on emitted flowsets, not the struct field
  - Previously, skipped `NoTemplate`/`Empty` flowsets caused a mismatch between the header and serialized body
  - Returns an error if V9 flowset count or IPFIX message length exceeds `u16::MAX`, instead of silently truncating
  - IPFIX `serialize_flowset_body()` now handles all `FlowSetBody` variants (`V9Templates`, `OptionsTemplates`, `V9OptionsTemplates`); previously these fell through to a catch-all that produced empty bodies

## Breaking Changes

* **V9 `FlowSetBody`** gains a `NoTemplate(NoTemplateInfo)` variant
  - V9 now continues parsing remaining flowsets when a template is missing, matching IPFIX behavior
  - Previously, a missing template would stop parsing the entire packet
  - Code with exhaustive `match` on `v9::FlowSetBody` must add a `NoTemplate(_)` arm
* **`ConfigError`** gains an `InvalidPendingCacheSize(usize)` variant
  - Returned when `PendingFlowsConfig::max_pending_flows` is 0
  - Exhaustive matches on `ConfigError` must add this arm
* **`CacheInfo`** (formerly `CacheStats`) gains a `pending_flow_count: usize` field
  - Code that destructures `CacheInfo` must include the new field (or use `..`)
* **`CacheMetrics`** gains four fields
  - `pending_cached`, `pending_replayed`, `pending_dropped`, `pending_replay_failed`
  - Code that destructures the struct must include the new fields (or use `..`)

# 0.8.4

## Breaking Changes

* **Replaced tuple returns with named `ParserCacheInfo` struct** (formerly `ParserCacheStats`)
  - Functions `get_source_info()`, `all_info()`, `ipfix_info()`, `v9_info()`, and `legacy_info()` now return `ParserCacheInfo` with `.v9` and `.ipfix` fields instead of `(CacheInfo, CacheInfo)` tuples
  - This eliminates ambiguity about which positional element is V9 vs IPFIX
  - Migration: Replace `(key, v9_stats, ipfix_stats)` destructuring with `(key, stats)` and access `stats.v9` / `stats.ipfix`

## Performance

* Optimized template caching using Arc for reduced cloning and added inlining hints for hot-path functions

## Bug Fixes

* Fixed CI workflow: cargo-deny/cargo-audit install now skips if binary already exists (prevents cache conflict errors)

## Code Cleanup

* General code cleanup

# 0.8.3

* Simplified docs.rs README updates

# 0.8.2

* Updated missing docs.rs information

# 0.8.1

## Bug Fixes

* **Fixed collision detection to only count true collisions (same template ID, different definition)**
  - Previously, any template retransmission was incorrectly counted as a collision
  - RFC 7011 (IPFIX) and RFC 3954 (NetFlow v9) recommend sending templates multiple times at startup for reliability
  - Retransmitting the same template (same ID, identical definition) is now correctly handled as a template refresh
  - Only templates with the same ID but different definitions are now counted as collisions
  - Uses `LruCache::peek()` to check existing templates without affecting LRU ordering
  - No code changes required — metrics will automatically be more accurate

# 0.8.0

## Breaking Changes

* **`parse_bytes()` now returns `ParseResult` instead of `Vec<NetflowPacket>`**
  - Preserves successfully parsed packets even when errors occur mid-stream
  - Access packets via `.packets` field and errors via `.error` field
  - Use `.is_ok()` and `.is_err()` to check parsing status
* **`NetflowPacket::Error` variant removed from the enum**
  - Errors are no longer inline with successful packets
  - Use `iter_packets()` which now yields `Result<NetflowPacket, NetflowError>`
  - Or use `parse_bytes()` and check the `.error` field of `ParseResult`
* **`iter_packets()` now yields `Result<NetflowPacket, NetflowError>` instead of `NetflowPacket`**
  - Change from: `for packet in iter { match packet { NetflowPacket::Error(e) => ... } }`
  - Change to: `for result in iter { match result { Ok(packet) => ..., Err(e) => ... } }`
* **`FlowSetBody::NoTemplate` variant changed from `Vec<u8>` to `NoTemplateInfo` struct**
  - Provides template ID, available templates list, and raw data for debugging
* See README for detailed migration examples

## New Features

* **AutoScopedParser** — RFC-compliant automatic template scoping
  - V9: `(source_addr, source_id)` per RFC 3954
  - IPFIX: `(source_addr, observation_domain_id)` per RFC 7011
  - Prevents template collisions in multi-router deployments
* **RouterScopedParser** — Generic multi-source parser with per-source template caches
* **Template Cache Metrics** — Performance tracking with atomic counters
  - Accessible via `v9_cache_stats()` and `ipfix_cache_stats()`
  - Tracks hits, misses, evictions, collisions, expirations
* **Template Event Hooks** — Callback system for monitoring template lifecycle
  - Events: Learned, Collision, Evicted, Expired, MissingTemplate

## Safety and Correctness

* **Enhanced template validation with three layers of protection**
  - Field count limits (configurable, default 10,000)
  - Total size limits (default u16::MAX, prevents memory exhaustion)
  - Duplicate field detection (rejects malformed templates)
* Templates validated before caching; invalid templates rejected immediately
* Added public `is_valid()` methods for IPFIX templates
* Removed unsafe unwrap operations in field parsing
* Improved buffer boundary validation

## Bug Fixes

* Fixed compilation error in `parse_bytes_as_netflow_common_flowsets()`
* Fixed unreachable pattern warning in `NetflowCommon::try_from()`
* **Fixed `max_error_sample_size` configuration inconsistency**
  - Added `max_error_sample_size` field to `Config` struct
  - Now properly propagates from builder to V9Parser and IPFixParser
  - Previously, builder setting only affected main parser, not internal parsers
  - `with_max_error_sample_size()` now correctly updates all parser instances

## Documentation

* New "Template Management Guide" in README covering multi-source deployments
* RFC compliance documentation (RFC 3954 for V9, RFC 7011 for IPFIX)
* New examples: `template_management_demo.rs`, `multi_source_comparison.rs`, `template_hooks.rs`
* Updated UDP listener examples to use AutoScopedParser/RouterScopedParser
* Added CI status, crates.io version, and docs.rs badges to README

# 0.7.4

## Bug Fixes

* **Fixed critical bug in protocol.rs**
  - Fixed `impl From<u8> for ProtocolTypes` mapping that was off-by-one
  - Added missing case for `0` → `ProtocolTypes::Hopopt`
  - Fixed case `1` from `Hopopt` to `Icmp` (correct mapping)
  - Fixed case `144` from `Reserved` to `Aggfrag` (correct mapping)
  - Added missing case for `255` → `ProtocolTypes::Reserved`
  - No code changes required, just update dependency version

# 0.7.3

* Fixed several re-export issues in documentation
* Corrected static_versions module imports
* All types now properly accessible through documented paths
* Documentation builds successfully with correct type links

# 0.7.2

* Re-exports `lru` crate at crate root for easier access
* Fixes broken doc links for LRU types in template cache documentation

# 0.7.1

* Added complete serde support for all public types
* Fixed missing Serialize/Deserialize derives on several structs
* All NetFlow packet types can now be serialized to JSON/other formats
* No breaking changes — purely additive

# 0.7.0

## Breaking Changes

* **Removed packet-based and combined TTL modes**
  - Only time-based TTL is now supported via `TtlConfig`
  - Simplified TTL API reduces complexity and maintenance burden
  - Migration: Replace `TtlMode::Packets` with time-based `TtlConfig` (see README)

# 0.6.0

## New Features

* **Template TTL (Time-to-Live) support**
  - Templates can now expire based on time or packet count
  - Configurable per-parser via builder pattern
  - New `TtlConfig` and `TtlMode` types
  - See README for usage examples
