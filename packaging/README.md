# Distribution packaging

The RPM spec and distribution CI are preparation for Debian and Fedora
packaging, not a claim that JDNS 3 has been accepted into their archives.

- Debian: keep the existing source-package name `libjdns` and introduce
  ABI-major-3 runtime packages. The existing Qt 6 packaging is used for
  the release-tag quilt source package check in Sid. Before archive upload, agree on Qt 5 reverse
  dependencies and whether Qt 5 packages must be kept.
- Fedora: keep the existing source-package name `jdns`, Qt 5 runtime,
  development, tools and documentation subpackages. Add Qt 6 runtime and
  development subpackages. Common Qt headers and the Qt-major dispatcher
  belong to a single shared development subpackage. Both Qt versions
  must use the same installed C core. Coordinate the new SONAME with the
  existing maintainer and rebuild reverse dependencies.
- Validate an immutable release source package with sbuild and a release
  SRPM with mock; the container builds do not replace these checks.
- Audit copyright notices and the complete license inventory. Review
  multiarch, the Debian package transition, symbols/shlibs, lintian and
  rpmlint reports before submitting.
- Verify source archive provenance; the PR RPM build uses a checkout
  snapshot for testing and is not suitable for an archive submission.

Use `debian/prepare-source` with an immutable release tag for Debian source
packages. Run `sh debian/tests/installed-consumer 6` for an installed Qt 6
package and pass 5 for Qt 5.
