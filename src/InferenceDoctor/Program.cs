using System.Text;
using InferenceDoctor;

using var cancellation = new CancellationTokenSource();
ConsoleCancelEventHandler onCancel = (_, e) => { e.Cancel = true; cancellation.Cancel(); };
Console.CancelKeyPress += onCancel;
try
{
    return Cli.RunConsole(args, DxgiInventory.Collect,
        () => new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)), () => Console.Error, cancellation.Token);
}
finally { Console.CancelKeyPress -= onCancel; }

namespace InferenceDoctor
{
    internal enum Verdict { Inconclusive, IntentionalCpu, UnexpectedCpu, GpuOffload }
    internal enum RequestedBehavior { Unknown, Cpu, Gpu }
    internal enum ObservedBehavior { Unknown, Cpu, GpuWeights }
    internal enum DiagnosticReason
    {
        NoLog, InvalidArguments, Input, UnsupportedLog, EvidenceConflict, IncompleteRun, RunObserved,
        ExitUnconfirmed, IntentConflict, IntentMissing
    }

    internal readonly record struct DiagnosticReport(
        Verdict Verdict, RequestedBehavior Requested, ObservedBehavior Observed, DiagnosticReason Reason,
        InputStatus? Input = null, bool HasCallerMetadata = false, CallerExit Exit = CallerExit.Unknown,
        PreferredCudaLayerAssignments? Preferred = null);

    internal static class Cli
    {
        internal static int Run(string[] args, Func<InventorySnapshot> collect, TextWriter output, TextWriter error,
            ILocalFile? file = null, CancellationToken token = default)
        {
            try { return RunCore(args, collect, output, file, token); }
            catch (Exception) { return ReportFailure(() => error); }
        }

        internal static int RunConsole(string[] args, Func<InventorySnapshot> collect, Func<TextWriter> openOutput,
            Func<TextWriter> getError, CancellationToken token = default)
        {
            try
            {
                using var output = openOutput();
                return RunCore(args, collect, output, null, token);
            }
            catch (Exception) { return ReportFailure(getError); }
        }

        private static int ReportFailure(Func<TextWriter> getError)
        {
            try
            {
                var error = getError();
                error.Write("InferenceDoctor could not finish the report.\n");
                error.Flush();
            }
            catch (Exception) { /* Stderr is best-effort; keep the fixed exit code. */ }
            return 3;
        }

        private static int RunCore(string[] args, Func<InventorySnapshot> collect, TextWriter output,
            ILocalFile? file, CancellationToken token)
        {
            var invalid = args.Length != 0 && args is not ["--log", _];
            var inventory = invalid ? InventorySnapshot.Unavailable : collect();
            var reason = invalid ? DiagnosticReason.InvalidArguments : DiagnosticReason.NoLog;
            DiagnosticInput input = default;
            InputStatus? status = null;
            if (!invalid && args.Length == 2)
            {
                reason = DiagnosticReason.Input;
                input = LocalLogInput.Read(args[1], file ?? new WindowsLocalFile(), token);
                status = input.Status;
            }
            using var buffer = new StringWriter();
            try
            {
                var report = status == InputStatus.Ready
                    ? VerdictPolicy.Evaluate(LlamaCompletionParser.Parse(input, token))
                    : new(Verdict.Inconclusive, RequestedBehavior.Unknown, ObservedBehavior.Unknown, reason, status);
                MarkdownReport.Write(buffer, inventory, report);
                token.ThrowIfCancellationRequested();
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                status = InputStatus.Cancelled;
                buffer.GetStringBuilder().Clear();
                MarkdownReport.Write(buffer, inventory, new(Verdict.Inconclusive, RequestedBehavior.Unknown,
                    ObservedBehavior.Unknown, DiagnosticReason.Input, status));
            }
            output.Write(buffer.ToString());
            output.Flush();
            return status switch
            {
                InputStatus.Cancelled => 130,
                null or InputStatus.Ready or InputStatus.Empty or InputStatus.Malformed => invalid ? 2 : 0,
                _ => 2
            };
        }
    }
}
