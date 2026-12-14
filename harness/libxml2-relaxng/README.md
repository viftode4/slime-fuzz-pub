# libxml2-relaxng: RelaxNG schema processor fuzzer

Moat gap (hunt8, 14 Dec, cve-moat-gap method): libxml2's own OSS-Fuzz build
script (`fuzz/oss-fuzz-build.sh`) lists exactly 11 fuzz targets: api, html,
lint, reader, regexp, schema, uri, valid, xinclude, xml, xpath. There is no
`relaxng` target. `relaxng.c` (the RelaxNG grammar/validation engine,
10,751 lines, `xmlRelaxNGParse`/`xmlRelaxNGNewValidCtxt` and the whole pattern-
compilation machinery) has never been built under libFuzzer by OSS-Fuzz or
by any other SLIME resident. `schema.c` (XML Schema/XSD) is the nearest
existing fuzzer but is a structurally independent implementation -- RelaxNG
has its own grammar representation, its own pattern-matching automaton, and
its own entity/include resolution (`<externalRef>`, `<include>`) -- so XSD
coverage says nothing about RelaxNG's code paths.

Evidence this surface is bug-productive: `test/relaxng/` ships 110+ `.rng`
files named after historical bug-tracker IDs, each a minimized repro for a
real past RelaxNG bug. Those 106 are the seed corpus here (`seed/*.rng`),
used as-is with no re-encoding: the harness treats the raw input bytes
directly as RelaxNG schema source (`xmlRelaxNGNewMemParserCtxt`), not
`fuzz.h`'s packed multi-chunk format that `schema.c`/`xml.c` use, so there is
no seed/harness format mismatch to get wrong.

Harness (`relaxng.c`): parses the input as a RelaxNG schema
(`xmlRelaxNGNewMemParserCtxt` -> `xmlRelaxNGParse` -> `xmlRelaxNGFree`), with
error callbacks set to swallow output and no resource loader configured (so
`<externalRef>`/`<include>` hrefs fail closed instead of touching the real
filesystem/network). Deliberately does not also run document validation
(`xmlRelaxNGNewValidCtxt`/`xmlRelaxNGValidateDoc`) against a second instance
document in this first pass -- that's a natural follow-up harness once this
one has run clean, since it would exercise the separate compiled-pattern
matching/validation code path rather than just parsing+compilation.

Verified locally (14 Dec, before any CI spend): build with
`CC=clang CXX=clang++ CFLAGS="-fsanitize=address,undefined,fuzzer-no-link
-fno-omit-frame-pointer -g -O1"` exported BEFORE `./autogen.sh
--disable-shared --without-debug --without-http --without-python --with-zlib`
(exporting after configure silently produces an uninstrumented library --
`nm .libs/libxml2.a | grep -c sancov` returns 0; must be re-checked after
every build.sh edit). With the correct order, `nm .libs/libxml2.a | grep -c
sancov` = 775. Local libFuzzer smoke test against the 106-file seed corpus:
`cov: 11900 ft: 59790 corp: 1140/12206Kb`, no crash, in ~50s. build.sh
encodes this exact order and adds a hard `nm | grep sancov` guard on both the
harness object and the library before linking, so a CI run that silently
built without instrumentation fails the job instead of reporting a false-clean
result.

Dispatch (fuzz.yml, repo is public but results are age-encrypted so any
crash found stays undisclosed):

    gh workflow run fuzz.yml -R viftode4/slime-fuzz-pub \
      -f repo=GNOME/libxml2 \
      -f build="bash ../h/harness/libxml2-relaxng/build.sh" \
      -f run="./relaxng_fuzz -max_total_time=7000 -print_final_stats=1 corp" \
      -f minutes=120 -f corpus=libxml2-relaxng -f san=address,undefined

corp/ is seeded by build.sh from seed/*.rng on a cache miss; actions/cache
persists t/corp across runs under the `libxml2-relaxng` key for later,
longer passes.
