Install the dependencies in debian/control, then run debian/build-deb from
the repository root. Binary packages are written to debs/, debug packages
to debs/symbols/. The helper builds committed sources in a temporary directory.
Tagged builds use the release version. Development builds use the CMake
version with a ~git suffix before release or +git after the matching tag.
Use debian/prepare-source with an exact release tag, distribution codename,
Debian revision and output directory to create an unsigned source package.

JDNS 3 runtime libraries have distinct SONAMEs from JDNS 2. The development
package and command line utility replace the previous versions; Qt5 development
packages built against JDNS 2 are not supported alongside this development SDK.
