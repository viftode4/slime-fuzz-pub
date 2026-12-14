// libFuzzer harness for PoDoFo: load an arbitrary buffer as a PDF, then walk
// pages/text/annotations/AcroForm and re-save to a null device. Exercises
// parsing, filter decoding, text extraction and the write-back path in one
// call - broader than a load-only harness, without any stateful mutation
// sequence (single call per input keeps this simple to triage).
#include <podofo/podofo.h>
#include <cstdint>
#include <cstddef>
#include <vector>

using namespace PoDoFo;

namespace
{
struct QuietInit
{
    QuietInit()
    {
        PdfCommon::SetMaxLoggingSeverity(PdfLogSeverity::None);
    }
} g_quietInit;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Cap input size: we want crashes from parsing logic, not from spending
    // the whole time budget decompressing a multi-GB bomb the library's own
    // SetMaxDecodedStreamSize guard was not asked to limit.
    if (size == 0 || size > 4 * 1024 * 1024)
        return 0;

    try
    {
        PdfMemDocument doc;
        doc.LoadFromBuffer(bufferview((const char*)data, size));

        try
        {
            auto& pages = doc.GetPages();
            unsigned count = pages.GetCount();
            unsigned limit = count < 16 ? count : 16;
            for (unsigned i = 0; i < limit; i++)
            {
                try
                {
                    auto& page = pages.GetPageAt(i);
                    try
                    {
                        std::vector<PdfTextEntry> entries;
                        page.ExtractTextTo(entries);
                    }
                    catch (...) { }

                    try
                    {
                        for (auto* annot : page.GetAnnotations())
                            (void)annot;
                    }
                    catch (...) { }
                }
                catch (...) { }
            }
        }
        catch (...) { }

        try
        {
            (void)doc.GetAcroForm();
        }
        catch (...) { }

        try
        {
            NullStreamDevice device;
            doc.Save(device);
        }
        catch (...) { }
    }
    catch (PdfError&) { }
    catch (std::exception&) { }
    catch (...) { }

    return 0;
}
