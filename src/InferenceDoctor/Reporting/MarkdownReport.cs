using System.Globalization;

namespace InferenceDoctor;

internal static class MarkdownReport
{
    internal static void Write(TextWriter writer, InventorySnapshot inventory, DiagnosticReport report)
    {
        writer.Write("# InferenceDoctor report\n\n## Verdict\n");
        writer.Write(report.Verdict switch
        {
            Verdict.IntentionalCpu => "Intentional CPU mode\n",
            Verdict.UnexpectedCpu => "Unexpected CPU execution with GPU intent\n",
            Verdict.GpuOffload => "Observed GPU offload\n",
            _ => "Inconclusive\n"
        });
        writer.Write("\n## Requested behavior\n");
        writer.Write(report.Requested switch { RequestedBehavior.Cpu => "CPU\n", RequestedBehavior.Gpu => "GPU\n", _ => "Unknown\n" });
        if (report.HasCallerMetadata)
        {
            writer.Write("Source: caller-supplied metadata (not authenticated)\n");
            writer.Write(report.Exit switch
            {
                CallerExit.Success => "Caller-reported exit: Success\n",
                CallerExit.NonSuccess => "Caller-reported exit: Non-success\n",
                _ => "Caller-reported exit: Unknown\n"
            });
        }
        writer.Write("\n## Observed behavior\n");
        writer.Write(report.Observed switch { ObservedBehavior.Cpu => "CPU\n", ObservedBehavior.GpuWeights => "GPU model weights\n", _ => "Unknown\n" });
        if (report.Observed != ObservedBehavior.Unknown)
            writer.Write("Source: same-run llama.cpp diagnostics\n");
        if (report.Preferred is { } preferred)
            writer.Write(FormattableString.Invariant(
                $"Preferred CUDA layer assignments (llama.cpp load_tensors summary, checked against debug assignment rows): {preferred.Count}/{preferred.Total}\n"));
        writer.Write("\n## Inventory\nSource: Windows DXGI\n");
        writer.Write(inventory.Availability switch
        {
            InventoryAvailability.Unavailable => "Inventory unavailable\n",
            InventoryAvailability.Incomplete => "Inventory incomplete\n",
            _ when inventory.Adapters.Count == 0 => "No adapters enumerated\n",
            _ when inventory.Adapters.All(adapter => adapter.IsSoftware) => "Software adapters only\n",
            _ => "Inventory complete\n"
        });
        foreach (var adapter in inventory.Adapters)
        {
            var kind = adapter.IsSoftware ? "software" : "hardware-class (DXGI-reported)";
            writer.Write(FormattableString.Invariant(
                $"- Adapter {adapter.Ordinal}: {kind}; dedicated video capacity: {Capacity(adapter.DedicatedVideoBytes)}; shared system capacity: {Capacity(adapter.SharedSystemBytes)}\n"));
        }
        writer.Write("\n## Limitations\n");
        writer.Write(report.Reason switch
        {
            DiagnosticReason.InvalidArguments => "Unsupported arguments. Use no arguments or --log PATH.\n",
            DiagnosticReason.NoLog => "No llama.cpp log was supplied.\n",
            DiagnosticReason.UnsupportedLog => "An explicit llama.cpp log was read; its format does not establish a supported run.\n",
            DiagnosticReason.EvidenceConflict => "The log contains conflicting, failed, interrupted or out-of-profile diagnostic evidence.\n",
            DiagnosticReason.IncompleteRun => "The log does not establish a supported route, completed work and matching teardown.\n",
            DiagnosticReason.IntentMissing => "Same-run CPU execution was observed, but effective intent was not supplied.\n",
            DiagnosticReason.IntentConflict => "The caller-supplied intent conflicts with the native CUDA preferred assignments.\n",
            DiagnosticReason.ExitUnconfirmed => "Caller metadata does not report successful process exit.\n",
            DiagnosticReason.RunObserved => "This verdict describes evidence in the supplied capture, not an independent hardware test.\n",
            _ => report.Input switch
            {
                InputStatus.Ready => "An explicit llama.cpp log was read; no supported run evidence was established.\n",
                InputStatus.Empty => "The supplied log is empty.\n",
                InputStatus.Malformed => "The supplied log is not a complete UTF-8 capture.\n",
                InputStatus.TooLarge => "The supplied log exceeds an input limit.\n",
                InputStatus.Missing => "The supplied log was not found.\n",
                InputStatus.Denied => "Read access to the supplied log was denied.\n",
                InputStatus.Busy => "The supplied log is in use.\n",
                InputStatus.UnsafePath => "The supplied path is not a supported local regular file.\n",
                InputStatus.Changed => "The supplied log changed while being read.\n",
                InputStatus.Cancelled => "Reading the supplied log was cancelled.\n",
                _ => "The supplied log could not be read.\n"
            }
        });
        if (report.Observed == ObservedBehavior.GpuWeights)
            writer.Write("Exact GPU layer residency and GPU kernel execution are not established.\n");
        writer.Write("Adapter inventory does not establish how inference ran.\n\n## Next step\n");
        writer.Write(report.Reason switch
        {
            DiagnosticReason.UnsupportedLog or DiagnosticReason.IncompleteRun or DiagnosticReason.EvidenceConflict =>
                "Supply one complete logger-only JSONL capture (see Supported capture profile in README.md).\n",
            DiagnosticReason.IntentMissing => "Supply effective GPU intent and process exit status with the same run's native diagnostics.\n",
            DiagnosticReason.IntentConflict => "Verify the effective GPU request against one complete capture from the same run.\n",
            DiagnosticReason.ExitUnconfirmed => "Supply a complete capture with the same run's successful exit status.\n",
            DiagnosticReason.RunObserved => "Compare the requested behavior and observed route before changing the run configuration.\n",
            _ => report.Input switch
        {
            InputStatus.UnsafePath => "Supply a copy in an ordinary local folder.\n",
            InputStatus.Denied or InputStatus.Busy or InputStatus.Missing or InputStatus.Changed or InputStatus.Unavailable =>
                "Supply one readable local copy of the complete capture.\n",
            InputStatus.TooLarge => "Supply one complete capture within the input limits.\n",
            _ => "Supply one explicitly named capture (see Supported capture profile in README.md).\n"
        }});
    }

    private static string Capacity(ulong? bytes) =>
        bytes is ulong known ? known.ToString(CultureInfo.InvariantCulture) + " bytes" : "unknown";
}
