// PoDoFo harness v2 (fuzzpc, 14 Dec): reaches code the load/text/save harness never calls:
// raw+decoded stream filters for EVERY indirect object, the page content-stream reader
// (operators, inline images, followed Form XObjects), and font objects via page resources.
#include <podofo/podofo.h>
#include <cstdint>
#include <cstddef>
#include <vector>
#include <string>
using namespace PoDoFo;
namespace { struct Q { Q() { PdfCommon::SetMaxLoggingSeverity(PdfLogSeverity::None); } } g_q; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0 || size > 2 * 1024 * 1024) return 0;
    try {
        PdfMemDocument doc;
        doc.LoadFromBuffer(bufferview((const char*)data, size));
        // 1) every stream through its filter chain (decode + raw)
        try {
            unsigned n = 0;
            for (PdfObject* obj : doc.GetObjects()) {
                if (++n > 400) break;
                try {
                    if (obj->HasStream()) {
                        auto& s = obj->MustGetStream();
                        try { (void)s.GetCopy(); } catch (...) { }
                        try { (void)s.GetCopy(true); } catch (...) { }
                    }
                } catch (...) { }
            }
        } catch (...) { }
        // 2) per page: content stream reader + fonts from resources
        try {
            auto& pages = doc.GetPages();
            unsigned c = pages.GetCount(); if (c > 8) c = 8;
            for (unsigned i = 0; i < c; i++) {
                try {
                    auto& page = pages.GetPageAt(i);
                    try {
                        PdfContentStreamReader reader(page);
                        PdfContent content;
                        unsigned steps = 0;
                        while (reader.TryReadNext(content) && ++steps < 20000) { }
                    } catch (...) { }
                    try {
                        auto& res = page.GetResources();
                        auto* fo = res.GetDictionary().FindKey("Font");
                        if (fo != nullptr && fo->IsDictionary()) {
                            unsigned k = 0;
                            for (auto it = fo->GetDictionary().begin(); it != fo->GetDictionary().end() && k < 16; ++it, ++k) {
                                try { (void)res.GetFont(it->first.GetString()); } catch (...) { }
                            }
                        }
                    } catch (...) { }
                } catch (...) { }
            }
        } catch (...) { }
    } catch (...) { }
    return 0;
}
