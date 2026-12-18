namespace InferenceDoctor;

internal enum CallerIntent { Unknown, Auto, Cpu, GpuAll, GpuLayers }
internal enum CallerExit { Unknown, Success, NonSuccess }
internal enum ExecutionRoute { Unknown, Cpu, Cuda }
internal enum EvidenceSource { NativeDiagnostics, CallerMetadata }
internal readonly record struct PreferredCudaLayerAssignments(int Count, int Total, EvidenceSource Source);
internal readonly record struct PlacementEvidence(bool HasNonHostCudaModelWeights, PreferredCudaLayerAssignments? Preferred);
internal readonly record struct RunEvidence(bool Enveloped, CallerIntent Intent, int RequestedLayers, CallerExit Exit,
    ExecutionRoute Route, PlacementEvidence Placement, DiagnosticReason Reason);

internal static class VerdictPolicy
{
    internal static DiagnosticReport Evaluate(RunEvidence run)
    {
        var requested = run.Intent switch
        {
            CallerIntent.Cpu => RequestedBehavior.Cpu,
            CallerIntent.GpuAll or CallerIntent.GpuLayers => RequestedBehavior.Gpu,
            _ => RequestedBehavior.Unknown
        };
        var observed = run.Route switch
        {
            ExecutionRoute.Cpu => ObservedBehavior.Cpu,
            ExecutionRoute.Cuda => ObservedBehavior.GpuWeights,
            _ => ObservedBehavior.Unknown
        };
        var reason = run.Reason;
        var verdict = Verdict.Inconclusive;
        if (reason == DiagnosticReason.RunObserved)
        {
            if (run.Enveloped && run.Exit != CallerExit.Success)
                reason = DiagnosticReason.ExitUnconfirmed;
            else if (run.Route == ExecutionRoute.Cuda && run.Placement.Preferred is { } placements)
            {
                var consistent = run.Intent switch
                {
                    CallerIntent.Cpu => false,
                    CallerIntent.GpuAll => placements.Count == placements.Total,
                    CallerIntent.GpuLayers => placements.Count == Math.Min(run.RequestedLayers, placements.Total),
                    _ => true
                };
                if (consistent)
                    verdict = Verdict.GpuOffload;
                else
                    reason = DiagnosticReason.IntentConflict;
            }
            else if (run.Route == ExecutionRoute.Cpu)
            {
                if (requested == RequestedBehavior.Cpu)
                    verdict = Verdict.IntentionalCpu;
                else if (requested == RequestedBehavior.Gpu)
                    verdict = Verdict.UnexpectedCpu;
                else
                    reason = DiagnosticReason.IntentMissing;
            }
        }
        return new(verdict, requested, observed, reason, InputStatus.Ready, run.Enveloped, run.Exit, run.Placement.Preferred);
    }
}
