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
6. **Distribution.** After review and explicit release approval, verify the
   master revision and CI, prepare 3.1.5, check the release artifacts and
   only then update the JDNS dependency in Iris. Keep the previous immutable
   release available for rollback.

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
