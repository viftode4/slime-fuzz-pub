// libFuzzer harness for PoDoFo, round-trip variant: load an input, save it
// with a save-option chosen from the input's first byte, then RELOAD the
// writer's own output and walk it again (text, annotations, AcroForm), then
// save once more. Stateful across calls inside one input: the writer's output
// becomes the reader's input. The single-call harness (podofo_fuzz.cc) never
// parses what PoDoFo wrote.
#include <podofo/podofo.h>
#include <cstdint>
#include <cstddef>
#include <sstream>
#include <string>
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

void WalkDocument(PdfMemDocument& doc)
{
    try
    {
        auto& pages = doc.GetPages();
        unsigned count = pages.GetCount();
        unsigned limit = count < 8 ? count : 8;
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
}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || size > 4 * 1024 * 1024)
        return 0;

    PdfSaveOptions opts = PdfSaveOptions::None;
    switch (data[0] % 3)
    {
        case 1: opts = PdfSaveOptions::ForceXRefTable; break;
        case 2: opts = PdfSaveOptions::ForceXRefStream; break;
        default: break;
    }

    try
    {
        PdfMemDocument first;
        first.LoadFromBuffer(bufferview((const char*)(data + 1), size - 1));

        // Writer output, kept in memory
        std::stringstream buf;
        {
            StandardStreamDevice out(buf);
            first.Save(out, opts);
        }
        std::string written = buf.str();
        if (written.empty())
            return 0;

        // Reader on the writer's own output
        PdfMemDocument second;
        second.LoadFromBuffer(bufferview(written.data(), written.size()));
        WalkDocument(second);

        // And save it again, to a null device
        NullStreamDevice device;
        second.Save(device, opts);
    }
    catch (PdfError&) { }
    catch (std::exception&) { }
    catch (...) { }

    return 0;
}
