using System.Text.Json;
using InferenceDoctor;
using static InventoryCases;

static class DiagnosisTests
{
    [FixtureGroup("diagnosis-gpu")]
    private static void ObservesCudaWeightsNotExactLayerResidency()
    {
        foreach (var preferred in new[] { 1, 9, 33 })
        {
            var transcript = Transcript(preferred, tensorFallback: preferred == 33);
            var report = Diagnose(transcript);
            Require(report.Verdict == Verdict.GpuOffload && report.Requested == RequestedBehavior.Unknown &&
                report.Observed == ObservedBehavior.GpuWeights && report.Preferred?.Count == preferred &&
                report.Preferred?.Total == 33, $"Complete CUDA diagnostics were not observed ({report.Reason}).");
            using var markdown = new StringWriter();
            MarkdownReport.Write(markdown, InventorySnapshot.Unavailable, report);
            Require(markdown.ToString().Contains("Exact GPU layer residency and GPU kernel execution are not established."),
                "Preferred assignments must not imply GPU residency or kernel use.");
        }
        Require(Diagnose(Transcript(33, false, tensorFallback: true)).Verdict == Verdict.Inconclusive,
            "CUDA preferences and compute buffers cannot substitute for model weights.");
    }

    [FixtureGroup("diagnosis-gpu")]
    private static void ConflictingOrIncompleteNativeEventsAreInconclusive()
    {
        var good = Transcript(9);
        foreach (var broken in new[]
        {
            good.Select(line => line.Replace("CPU, is_swa", "CUDA0, is_swa", StringComparison.Ordinal)).ToArray(),
            good.Where(line => !line.Contains("layer  24 assigned", StringComparison.Ordinal)).ToArray(),
            good.Select(line => line.Replace("9/33", "9/32", StringComparison.Ordinal)).ToArray(),
            Transcript(9, evalRuns: 1),
            good[..^1],
            [.. good, Event("none", "Interrupted by user\n")],
            [.. good, Event("warn", "warning: no usable GPU found, --gpu-layers option will be ignored\n")],
            [.. good, Event("error", "failed to load model 'secret'\n")],
            [.. good, Event("info", "load_tensors: Vulkan0 model buffer size = 5.00 MiB\r\n")],
            [.. good, Event("info", "llama_context: CPU  output buffer size = 0.01 MiB\nextra\n")],
            [.. good, Event("info", "llama_context: using RPC backend\n")],
            [.. good, Event("info", "llama_model_loader: start another model load\n")],
            [good[0], Event("info", "llama_model_loader: loaded meta data with 20 key-value pairs and 200 tensors from synthetic\r.gguf (version GGUF V3)\n"), .. good[2..]],
            [.. good, .. good],
            [.. good, "{\"type\":\"log\",\"type\":\"log\",\"time\":0,\"level\":\"none\",\"msg\":\"\"}"],
            ["warning: no usable GPU found, --gpu-layers option will be ignored"]
        })
            Require(Diagnose(broken).Verdict == Verdict.Inconclusive, "Incomplete or conflicting diagnostics admitted.");

        var footerIndex = Array.FindIndex(good, line => line.Contains("eval time") && line.Contains("runs"));
        var hidden = (string[])good.Clone();
        hidden[footerIndex] = Event("info", "llama_completion: prompt: 'first\n" + good[footerIndex] + "\nlast'\n");
        Require(Diagnose(hidden).Verdict == Verdict.Inconclusive, "A nested lookalike supplied native evidence.");
        Require(Diagnose([.. good, Event("none", "load_tensors: offloaded 33/33 layers to GPU\n")]).Verdict == Verdict.GpuOffload,
            "Inert text must not override well-framed native evidence.");
        Require(Diagnose([.. good, Event("none", "Quoted output: warning: no usable GPU found, --gpu-layers option will be ignored\n")])
            .Verdict == Verdict.GpuOffload, "Generated prose quoting the startup warning must remain inert.");
    }

    [FixtureGroup("diagnosis")]
    private static void SeparatesIntentFromCpuRouteAndCallerExit()
    {
        var cpu = Transcript(0);
        Require(Diagnose(cpu) is { Verdict: Verdict.Inconclusive, Observed: ObservedBehavior.Cpu },
            "CPU evidence without intent must not become a positive CPU verdict.");
        Require(Diagnose(Wrap(cpu, "cpu-none", "0")) is { Verdict: Verdict.IntentionalCpu, Observed: ObservedBehavior.Cpu } &&
            Diagnose(Wrap(cpu, "gpu-all", "0")) is { Verdict: Verdict.UnexpectedCpu, Observed: ObservedBehavior.Cpu },
            "The same observed CPU run must distinguish explicit intents.");
        foreach (var code in new[] { "2147483647", "-2147483648", "unknown", "+0", "-0", "00" })
        {
            var report = Diagnose(Wrap(cpu, "gpu-layers:8", code));
            using var output = new StringWriter();
            MarkdownReport.Write(output, InventorySnapshot.Unavailable, report);
            Require(report.Verdict == Verdict.Inconclusive &&
                (code.Length < 4 || code == "unknown" || !output.ToString().Contains(code, StringComparison.Ordinal)),
                "Exit claim granted a verdict or raw exit metadata was disclosed.");
        }
    }

    [FixtureGroup("diagnosis-gpu")]
    private static void WorkRequiresFiniteEvalScalars()
    {
        var good = Transcript(9);
        var footerIndex = Array.FindIndex(good, line => line.Contains("eval time") && line.Contains("runs"));
        foreach (var original in new[] { "1.00 ms /", "0.50 ms per token", "2000.00 tokens per second" })
        {
            var split = original.IndexOf(' ');
            var mutated = (string[])good.Clone();
            foreach (var (digits, expected) in new[] { (308, Verdict.GpuOffload), (309, Verdict.Inconclusive) })
            {
                mutated[footerIndex] = good[footerIndex].Replace(original, new string('9', digits) + ".00" + original[split..]);
                Require(Diagnose(mutated).Verdict == expected, "Eval numeric magnitude was not checked independently of run count.");
            }
        }
    }

    [FixtureGroup("diagnosis")]
    private static void ComparesIntentWithPreferencesInBothDirections()
    {
        var partial = Transcript(9);
        foreach (var intent in new[] { "gpu-layers:8", "gpu-layers:10", "gpu-all", "cpu-none", "cpu-layers-0" })
            Require(Diagnose(Wrap(partial, intent, "0")) is
                { Verdict: Verdict.Inconclusive, Observed: ObservedBehavior.GpuWeights, Reason: DiagnosticReason.IntentConflict, Preferred.Count: 9 },
                "Conflicting intent must not conceal actually observed GPU weights.");
        Require(Diagnose(Wrap(partial, "gpu-layers:9", "0")).Verdict == Verdict.GpuOffload &&
            Diagnose(Wrap(Transcript(33), "gpu-all", "0")).Verdict == Verdict.GpuOffload &&
            Diagnose(Wrap(Transcript(33), "gpu-layers:64", "0")).Verdict == Verdict.GpuOffload &&
            Diagnose(Wrap(Transcript(33), "gpu-layers:32", "0")).Reason == DiagnosticReason.IntentConflict,
            "The finite clamp must include the output index.");
    }

    [FixtureGroup("diagnosis-gpu")]
    private static void DiagnosesIndependentCapturesConcurrently()
    {
        var markers = new[] { "PRIVATE_CPU_TRANSCRIPT", "PRIVATE_CUDA_TRANSCRIPT", "PRIVATE_INTERRUPTED_TRANSCRIPT" };
        var captures = new[]
        {
            Wrap([Event("none", markers[0] + "\n"), .. Transcript(0)], "cpu-none", "0"),
            Wrap([Event("none", markers[1] + "\n"), .. Transcript(9)], "gpu-layers:9", "0"),
            Wrap([Event("none", markers[2] + "\n"), .. Transcript(9)[..^1]], "gpu-all", "0")
        };
        var arrived = new CountdownEvent(captures.Length);
        var start = new ManualResetEventSlim();
        var workers = captures.Select(lines => Task.Factory.StartNew(() =>
        {
            arrived.Signal();
            Require(start.Wait(TimeSpan.FromSeconds(15)), "Timed out waiting for the diagnosis rendezvous.");
            var report = Diagnose(lines);
            using var markdown = new StringWriter();
            MarkdownReport.Write(markdown, InventorySnapshot.Unavailable, report);
            return (report, markdown.ToString());
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
        var joined = Task.WhenAll(workers);
        try
        {
            Require(arrived.Wait(TimeSpan.FromSeconds(10)) && workers.All(task => !task.IsCompleted),
                "Every independent diagnosis must be ready in the same fixture process before release.");
            start.Set();
            var results = joined.WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
            Require(results[0].report is { Requested: RequestedBehavior.Cpu, Observed: ObservedBehavior.Cpu,
                Verdict: Verdict.IntentionalCpu, Exit: CallerExit.Success, Preferred: null },
                "The complete CPU capture must not inherit GPU evidence.");
            Require(results[1].report is { Requested: RequestedBehavior.Gpu, Observed: ObservedBehavior.GpuWeights,
                Verdict: Verdict.GpuOffload, Exit: CallerExit.Success, Preferred: { Count: 9, Total: 33 } },
                "The complete partial CUDA capture must keep only its own requested, observed and preferred values.");
            Require(results[2].report is { Requested: RequestedBehavior.Gpu, Observed: ObservedBehavior.Unknown,
                Verdict: Verdict.Inconclusive, Exit: CallerExit.Success, Preferred: null },
                "A caller exit zero cannot complete interrupted diagnostics or borrow CUDA placements.");
            foreach (var (_, markdown) in results)
                Require(markers.All(marker => !markdown.Contains(marker, StringComparison.Ordinal)),
                    "A concurrent report projection exposed a private transcript marker.");
        }
        finally
        {
            start.Set();
            try { joined.WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult(); }
            finally
            {
                if (joined.IsCompleted) { arrived.Dispose(); start.Dispose(); }
            }
        }
    }

    private static DiagnosticReport Diagnose(string[] lines) =>
        VerdictPolicy.Evaluate(LlamaCompletionParser.Parse(new(InputStatus.Ready, lines)));

    private static string[] Wrap(string[] lines, string intent, string code) =>
        ["InferenceDoctor-Capture/1", "gpu_intent=" + intent, "exit_code=" + code,
         "BEGIN LLAMA DIAGNOSTICS", .. lines, "END LLAMA DIAGNOSTICS"];

    private static string Event(string level, string msg) => JsonSerializer.Serialize(new { type = "log", time = 0, level, msg });

    internal static string[] Transcript(int preferred, bool gpuWeights = true, int evalRuns = 2, bool tensorFallback = false)
    {
        var gpu = preferred > 0;
        List<string> lines =
        [
            Event("info", "llama_completion: load the model and apply lora adapter, if any\n"),
            Event("info", "llama_model_loader: loaded meta data with 20 key-value pairs and 200 tensors from synthetic.gguf (version GGUF V3)\n")
        ];
        if (gpu)
            lines.Add(Event("info", "llama_prepare_model_devices: using device CUDA0 (Synthetic GPU) (unknown id) - 1024 MiB free\n"));
        lines.Add(Event("info", "print_info: n_layer               = 32\n"));
        lines.Add(Event("info", "print_info: n_layer_all           = 32\n"));
        for (var index = 0; index < 33; index++)
            lines.Add(Event("debug", FormattableString.Invariant(
                $"load_tensors: layer {index,3} assigned to device {(gpu && index >= 33 - preferred ? "CUDA0" : "CPU")}, is_swa = 0\n")));
        if (tensorFallback)
            lines.Add(Event("debug", "done_getting_tensors: tensor 'SYNTHETIC_TENSOR' (q4_K) (and 2 others) cannot be used with preferred buffer type CUDA0, using CPU instead\n"));
        if (gpu)
            lines.Add(Event("info", $"load_tensors: offloaded {preferred}/33 layers to GPU\n"));
        if (gpu && gpuWeights)
            lines.Add(Event("info", "load_tensors:        CUDA0 model buffer size =    60.00 MiB\n"));
        lines.AddRange([
            Event("info", "load_tensors:          CPU model buffer size =    15.00 MiB\n"),
            Event("info", "llama_context:        CPU  output buffer size =     0.01 MiB\n"),
            Event("debug", "llama_context: enumerating backends\n"),
            Event("debug", $"llama_context: backend_ptrs.size() = {(gpu ? 2 : 1)}\n"),
            Event("none", "Synthetic output; not diagnostic evidence\n"),
            Event("info", "common_perf_print:    sampling time =       1.00 ms\n"),
            Event("info", "common_perf_print:    samplers time =       1.00 ms /     2 tokens\n"),
            Event("info", "common_perf_print:        load time =       1.00 ms\n"),
            Event("info", "common_perf_print: prompt eval time =       1.00 ms /     1 tokens (    1.00 ms per token,  1000.00 tokens per second)\n"),
            Event("info", evalRuns == 1
                ? "common_perf_print:        eval time =       0.00 ms /     1 runs   (    0.00 ms per token,      inf tokens per second)\n"
                : "common_perf_print:        eval time =       1.00 ms /     2 runs   (    0.50 ms per token,  2000.00 tokens per second)\n"),
            Event("info", $"common_perf_print:       total time =       3.00 ms /     {(evalRuns == 1 ? 2 : 3)} tokens\n"),
            Event("info", "common_perf_print: unaccounted time =       0.00 ms /   0.0 %      (total - sampling - prompt eval - eval) / (total)\n"),
            Event("info", "common_perf_print:    graphs reused =          1\n"),
            Event("info", "common_perf_print:   graph reallocs =          1    /     0        (same size) / (changed size)\n")
        ]);
        if (gpu)
            lines.Add(Event("debug", "~llama_context:      CUDA0 compute buffer size is   1.0000 MiB, matches expectation of   1.0000 MiB\n"));
        lines.Add(Event("debug", "~llama_context:        CPU compute buffer size is   0.0000 MiB, matches expectation of   0.0000 MiB\n"));
        return [.. lines];
    }
}
