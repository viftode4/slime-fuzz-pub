/*
 * relaxng.c: a libFuzzer target to test the RelaxNG processor.
 *
 * Written by hunt8/SLIME, 14 Dec 2026. AI use disclosed.
 * No fuzz target for the RelaxNG processor exists in this tree or in
 * OSS-Fuzz's libxml2 project (oss-fuzz-build.sh only lists: api html lint
 * reader regexp schema uri valid xinclude xml xpath -- relaxng.c, 10700+
 * lines, is unfuzzed). schema.c (the XML Schema/XSD fuzzer) is the closest
 * analogue but does not cover RelaxNG's independent grammar/pattern code.
 *
 * Deliberately simpler than schema.c: treats the whole input as the raw
 * RelaxNG schema bytes (xmlRelaxNGNewMemParserCtxt) rather than schema.c's
 * packed multi-entity + secondary-instance-doc format, so that libxml2's own
 * test/relaxng/*.rng regression files -- 100+ of them, each a minimized
 * repro for a real past RelaxNG bug -- can be used as seed corpus directly
 * with no re-encoding step and no risk of a seed/harness format mismatch.
 *
 * See Copyright for the status of this software.
 */

#ifndef XML_DEPRECATED
  #define XML_DEPRECATED
#endif

#include <libxml/catalog.h>
#include <libxml/relaxng.h>
#include <libxml/xmlmemory.h>
#include <stddef.h>
#include <stdint.h>

static void
xmlFuzzErrorIgnore(void *ctx, const char *msg, ...) {
    (void) ctx;
    (void) msg;
}

static void
xmlFuzzSErrorIgnore(void *ctx, const xmlError *error) {
    (void) ctx;
    (void) error;
}

int
LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void) argc;
    (void) argv;
    xmlInitParser();
#ifdef LIBXML_CATALOG_ENABLED
    xmlInitializeCatalog();
    xmlCatalogSetDefaults(XML_CATA_ALLOW_NONE);
#endif
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    xmlRelaxNGParserCtxtPtr pctxt;
    xmlRelaxNGPtr schema;

    if (size > 200000)
        return(0);

    pctxt = xmlRelaxNGNewMemParserCtxt((const char *) data, (int) size);
    if (pctxt == NULL)
        return(0);

    xmlRelaxNGSetParserErrors(pctxt, xmlFuzzErrorIgnore, xmlFuzzErrorIgnore,
                              NULL);
    xmlRelaxNGSetParserStructuredErrors(pctxt, xmlFuzzSErrorIgnore, NULL);
    /* No resource loader set: external <externalRef>/<include> hrefs will
     * fail to open rather than escaping to the real filesystem/network. */

    schema = xmlRelaxNGParse(pctxt);
    xmlRelaxNGFreeParserCtxt(pctxt);

    if (schema != NULL)
        xmlRelaxNGFree(schema);

    xmlResetLastError();

    return(0);
}
