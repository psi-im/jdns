# JDNS resolver quality plan

This plan covers the C resolver, including the datagram, native asynchronous
and multicast entry points. Keep the public structures, callback signatures,
exported API and installed target names compatible with JDNS 3.1.4.
Use a private implementation for additional clock, cache and endpoint state.

## Work and acceptance criteria

1. **Parsing and transport boundaries.** Reject unsupported wire labels
   and incomplete sections before delivery. Use the platform numeric address
   parser. Unify validation of ordinary unicast questions, IDs, classes and
   response flags. Match UDP replies against destinations actually used by
   that query. Keep legacy unicast mDNS separate. Verify that rejected input
   never adds a cache entry and that a later valid reply can still complete.
2. **Unicast caching.** Use the remaining TTL on a cache hit. Derive negative
   lifetimes from the authority SOA and distinguish NXDOMAIN from NODATA.
   Never report truncated data as complete or cache it. Respect transport
   ownership of TCP retries. Exercise cancellation, aliases and zero TTL.
3. **Time and multicast caching.** Extend the existing millisecond callback
   internally across signed and unsigned wrap. Keep expiry, refresh and
   deletion deadlines distinct. Use deterministic clocks for refresh, grace
   periods, rescue, burst updates, timer wrap and long idle periods.
4. **Discovery and publication.** Route matching records to exact and ANY
   subscribers. Re-probe without stale replay, duplicate events or dangling
   registrations. Check publication, cancellation, QU/QM, known-answer
   suppression and address-family behavior. Compare DNS names using ASCII
   case folding independently of locale.
5. **Verification.** Run the C tests with static and shared libraries in
   Debug and Release configurations. Run ASan, UBSan and leak checks in
   CI on pull requests and periodically. Exercise real Qt 5 and Qt 6 wrappers
   and cross-platform builds. Compare exported public symbols and installed
   headers with the baseline. Record any unavailable checks explicitly.
6. **Distribution.** Defer version selection and publishing until a separate
   release decision. Consider a minor version for the behavior changes.
   With explicit approval, verify master and CI, check the release artifacts
   and only then update the JDNS dependency in Iris. Keep the previous immutable
   release available for rollback.

## Implementation and validation record

The changes are split for review. Apply #45 before #48, then #49.
The address parser in #47 and the CI change in #46 are independent.

| Work | Implementation | Regression checks |
| --- | --- | --- |
| 1 | #45, #47, #48 | Wire labels, declared sections, IPv4/IPv6, canonical names, wrong questions, unsent and removed endpoints, legacy mDNS |
| 2 | #48 | Whole RRsets, remaining TTL, alias chains, SOA scope, negative expiry, supplementary data isolation and TC retry |
| 3 | #48, #49 | Both 32-bit tick crossings, long idle, long TTL, bounded cache, refresh, rescue and expiry |
| 4 | #48, #49 | Exact and ANY subscriptions, re-probe, cancellations, blocked writes, QU/QM, legacy SRV, IPv4/IPv6 and known answers |
| 5 | #46 and per-PR CI | Static/shared CTest, Qt transport tests, sanitizers and installed C API comparison |
| 6 | Deferred | Version, release and Iris update require separate approval |

On Linux, the combined sources were tested in Debug and Release with static
and shared libraries. Against baseline 58a1c6a, the installed C headers
match after ignoring comments and whitespace. All 92 declared public C
functions remain exported with SONAME `libjdns.so.3`. Some internal symbols
visible in ELF changed. Only declarations in installed headers are public.
The local sandbox restricts loopback sockets and LeakSanitizer. Use the
GitHub Actions Qt 5/6 and Clang sanitizer jobs for those checks.

### Observable changes and scope

- An mDNS goodbye schedules removal one second later. A matching positive
  announcement during that interval rescues the record. Consumers that
  assumed immediate removal should allow for this delay.
- A 60-second unicast record read after 30 seconds reports 30 seconds.
  NXDOMAIN without a usable SOA does not seed the cache.
- A native transport must finish any stream retry before returning a
  complete packet. A datagram session can try another configured server
  on TC. It has no stream callback.
- The public clock still returns an int. Active timers require a sample
  at least once per full 32-bit millisecond period.
- Full simultaneous-probe tie-breaking and reassembly of incoming
  multi-packet Known-Answer lists remain separate protocol work.

## Local verification

Use an out-of-tree build. Repeat with the opposite shared-library setting
and with both debug and optimized code. Tests must not rely on live DNS.

```sh
cmake -S . -B build-core -DBUILD_QJDNS=OFF -DBUILD_JDNS_TOOL=OFF \
    -DJDNS_BUILD_TESTS=ON -DBUILD_SHARED_LIBS=OFF -DCMAKE_BUILD_TYPE=Debug
cmake --build build-core --parallel
ctest --test-dir build-core --output-on-failure
```

Protocol references include [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035),
[RFC 2181](https://www.rfc-editor.org/rfc/rfc2181),
[RFC 2308](https://www.rfc-editor.org/rfc/rfc2308),
[RFC 4343](https://www.rfc-editor.org/rfc/rfc4343),
[RFC 5452](https://www.rfc-editor.org/rfc/rfc5452),
[RFC 6762](https://www.rfc-editor.org/rfc/rfc6762) and
[RFC 6891](https://www.rfc-editor.org/rfc/rfc6891).
