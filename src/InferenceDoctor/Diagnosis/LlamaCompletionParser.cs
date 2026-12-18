using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace InferenceDoctor;

internal static class LlamaCompletionParser
{
    private const string Header = "InferenceDoctor-Capture/1";
    private const string Begin = "BEGIN LLAMA DIAGNOSTICS";
    private const string End = "END LLAMA DIAGNOSTICS";
    private static readonly JsonDocumentOptions Options = new() { MaxDepth = 4 };
    private static readonly Regex Meta = Shape(@"llama_model_loader: loaded meta data with [0-9]+ key-value pairs and [0-9]+ tensors from [^\r\n]+ \(version [^\r\n]+\)");
    private static readonly Regex Selection = Shape(@"llama_prepare_model_devices: using device CUDA0 \([^\r\n]+\) \([^\r\n]+\) - [0-9]+ MiB free");
    private static readonly Regex Assignment = Shape(@"load_tensors: layer {1,3}([0-9]{1,4}) assigned to device (CPU|CUDA0), is_swa = [01]");
    private static readonly Regex Summary = Shape(@"load_tensors: offloaded ([0-9]{1,4})/([0-9]{1,4}) layers to GPU");
    private static readonly Regex Weights = Shape(@"load_tensors: +((?:CPU|CUDA0|CUDA_Host)) model buffer size = +([0-9]+\.[0-9]{2}) MiB");
    private static readonly Regex Output = Shape(@"llama_context: +(CPU|CUDA0|CUDA_Host)  output buffer size = +([0-9]+\.[0-9]{2}) MiB");
    private static readonly Regex Teardown = Shape(@"~llama_context: +(CPU|CUDA0|CUDA_Host) compute buffer size is +([0-9]+\.[0-9]{4}) MiB, matches expectation of +([0-9]+\.[0-9]{4}) MiB");
    private static readonly Regex Fallback = Shape(@"done_getting_tensors: tensor '[^\r\n]+' \([^\r\n]+\) \(and [0-9]+ others\) cannot be used with preferred buffer type [^\r\n]+, using [^\r\n]+ instead");
    // These are descriptive metadata rows, not scheduling or lifecycle events.
    private static readonly Regex ModelDescription = Shape(@"llama_model_loader: - (?:kv +[0-9]+: [^\r\n]+|type +[a-z0-9_]+: +[0-9]+ tensors?)");
    private static readonly string[] Footer = ["    sampling time =", "    samplers time =", "        load time =", " prompt eval time =",
        "        eval time =", "       total time =", " unaccounted time =", "    graphs reused =", "   graph reallocs ="];
    private static readonly Regex[] FooterPatterns =
    [
        Shape(@"common_perf_print:    sampling time = +[0-9]+\.[0-9]{2} ms"),
        Shape(@"common_perf_print:    samplers time = +[0-9]+\.[0-9]{2} ms / +[0-9]+ tokens"),
        Shape(@"common_perf_print:        load time = +[0-9]+\.[0-9]{2} ms"),
        Shape(@"common_perf_print: prompt eval time = +[0-9]+\.[0-9]{2} ms / +[0-9]+ tokens \( *(?:[0-9]+\.[0-9]{2}|inf) ms per token, *(?:[0-9]+\.[0-9]{2}|inf) tokens per second\)"),
        Shape(@"common_perf_print:        eval time = +([0-9]+\.[0-9]{2}) ms / +([0-9]+) runs   \( *([0-9]+\.[0-9]{2}|inf) ms per token, *([0-9]+\.[0-9]{2}|inf) tokens per second\)"),
        Shape(@"common_perf_print:       total time = +[0-9]+\.[0-9]{2} ms / +[0-9]+ tokens"),
        Shape(@"common_perf_print: unaccounted time = +\-?[0-9]+\.[0-9]{2} ms / +(?:\-?[0-9]+\.[0-9]|-?inf|nan) %      \(total - sampling - prompt eval - eval\) / \(total\)"),
        Shape(@"common_perf_print:    graphs reused = +[0-9]+"),
        Shape(@"common_perf_print:   graph reallocs = +[0-9]+    / +[0-9]+        \(same size\) / \(changed size\)")
    ];

    internal static RunEvidence Parse(DiagnosticInput input, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var records = input.Records.AsSpan();
        bool enveloped = !records.IsEmpty && records[0] == Header;
        CallerIntent intent = CallerIntent.Unknown;
        CallerExit exit = CallerExit.Unknown;
        int layers = 0;
        if (enveloped)
        {
            if (records.Length < 6 || records[3] != Begin || records[^1] != End ||
                !ReadMetadata(records[1], records[2], out intent, out layers, out exit))
                return new(false, CallerIntent.Unknown, 0, CallerExit.Unknown, ExecutionRoute.Unknown, default, DiagnosticReason.UnsupportedLog);
            records = records[4..^1];
        }
        var timeline = new Timeline();
        foreach (var record in records)
        {
            token.ThrowIfCancellationRequested();
            if (!ReadEvent(record, out var level, out var message))
                return new(enveloped, intent, layers, exit, ExecutionRoute.Unknown, default, DiagnosticReason.UnsupportedLog);
            try
            {
                if (!timeline.Import(level, message))
                    return new(enveloped, intent, layers, exit, ExecutionRoute.Unknown, default, DiagnosticReason.EvidenceConflict);
            }
            catch (RegexMatchTimeoutException)
            {
                return new(enveloped, intent, layers, exit, ExecutionRoute.Unknown, default, DiagnosticReason.UnsupportedLog);
            }
        }
        token.ThrowIfCancellationRequested();
        return timeline.Result(enveloped, intent, layers, exit);
    }

    private static bool ReadMetadata(string request, string exitRecord, out CallerIntent intent, out int layers, out CallerExit exit)
    {
        const string intentKey = "gpu_intent=", exitKey = "exit_code=", countKey = "gpu-layers:";
        intent = CallerIntent.Unknown;
        layers = 0;
        exit = CallerExit.Unknown;
        if (request.Length > 128 || exitRecord.Length > 128 || !request.StartsWith(intentKey, StringComparison.Ordinal) ||
            !exitRecord.StartsWith(exitKey, StringComparison.Ordinal))
            return false;
        var option = request[intentKey.Length..];
        switch (option)
        {
            case "auto": intent = CallerIntent.Auto; break;
            case "unknown": break;
            case "cpu-none": case "cpu-layers-0": intent = CallerIntent.Cpu; break;
            case "gpu-all": intent = CallerIntent.GpuAll; break;
            default:
                if (!option.StartsWith(countKey, StringComparison.Ordinal) ||
                    !CanonicalInt(option[countKey.Length..], out layers) || layers is < 1 or > 4096)
                    return false;
                intent = CallerIntent.GpuLayers;
                break;
        }
        var claimed = exitRecord[exitKey.Length..];
        if (claimed == "unknown")
            return true;
        if (!CanonicalInt(claimed, out var code))
            return false;
        exit = code == 0 ? CallerExit.Success : CallerExit.NonSuccess;
        return true;
    }

    private static bool CanonicalInt(string text, out int value) =>
        int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value) &&
        text == value.ToString(CultureInfo.InvariantCulture);

    private static bool ReadEvent(string record, out string level, out string message)
    {
        level = message = "";
        try
        {
            using var json = JsonDocument.Parse(record, Options);
            if (json.RootElement.ValueKind != JsonValueKind.Object)
                return false;
            int seen = 0;
            foreach (var property in json.RootElement.EnumerateObject())
            {
                var bit = property.Name switch { "type" => 1, "time" => 2, "level" => 4, "msg" => 8, _ => 0 };
                if (bit == 0 || (seen & bit) != 0)
                    return false;
                seen |= bit;
                var value = property.Value;
                if (bit == 2)
                {
                    if (value.ValueKind != JsonValueKind.Number || value.GetRawText() != "0")
                        return false;
                }
                else if (value.ValueKind != JsonValueKind.String)
                    return false;
                else if (bit == 1 && value.GetString() != "log")
                    return false;
                else if (bit == 4)
                    level = value.GetString()!;
                else if (bit == 8)
                    message = value.GetString()!;
            }
            return seen == 15 && level is "debug" or "info" or "warn" or "error" or "cont" or "none";
        }
        catch (JsonException) { return false; }
        catch (InvalidOperationException) { return false; }
    }

    private static Regex Shape(string shape) => new(@"\A" + shape + @"\n\z",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
    private static bool Begins(string message, string prefix) => message.StartsWith(prefix, StringComparison.Ordinal);
    private static bool Whole(string message) => message.EndsWith('\n') && !message.AsSpan(0, message.Length - 1).ContainsAny('\r', '\n');
    private static bool Finite(string value, out double number) =>
        double.TryParse(value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out number) &&
        double.IsFinite(number);
    private static bool Positive(string value) => Finite(value, out var number) && number > 0;

    private sealed class Timeline
    {
        private readonly List<bool> preference = [];
        private readonly List<string> teardown = [];
        private readonly HashSet<string> buffers = new(StringComparer.Ordinal);
        private int stage, totalLayers, regularLayers, preferred = -1, backendCount, footer, recognized;
        private bool selected, work, cudaWeights, cpuWeights;
        private string? output;

        internal bool Import(string level, string line)
        {
            if (level is "none" or "cont")
                return level != "none" || line != "Interrupted by user\n";
            if (level == "error" || level == "warn" &&
                line == "warning: no usable GPU found, --gpu-layers option will be ignored\n")
                return false;
            if (Begins(line, "llama_prepare_model_devices: using device"))
                return Mark(level == "info" && stage == 2 && !selected && Selection.IsMatch(line) && (selected = true));
            if (Begins(line, "llama_completion: load the model"))
                return Mark(level == "info" && line == "llama_completion: load the model and apply lora adapter, if any\n" && Move(0, 1));
            if (Begins(line, "llama_model_loader: loaded meta data"))
                return Mark(level == "info" && Meta.IsMatch(line) && Move(1, 2));
            if (Begins(line, "print_info: n_layer               = "))
                return Mark(level == "info" && stage == 2 && ReadLayerCount(line, "print_info: n_layer               = ", out regularLayers) && Move(2, 3));
            if (Begins(line, "print_info: n_layer_all           = "))
                return Mark(level == "info" && stage == 3 && ReadLayerCount(line, "print_info: n_layer_all           = ", out totalLayers) &&
                    regularLayers == totalLayers && Move(3, 4));
            if (Begins(line, "load_tensors: layer "))
            {
                var a = Assignment.Match(line);
                if (level != "debug" || stage != 4 || preferred != -1 || buffers.Count != 0 || !a.Success ||
                    !CanonicalInt(a.Groups[1].Value, out var index) || index != preference.Count || index > totalLayers)
                    return false;
                preference.Add(a.Groups[2].Value == "CUDA0");
                return Mark(true);
            }
            if (Begins(line, "done_getting_tensors: tensor "))
                return Mark(stage == 4 && preference.Count == totalLayers + 1 && preferred == -1 && buffers.Count == 0 &&
                    level == "debug" && Fallback.IsMatch(line));
            if (Begins(line, "load_tensors: offloaded "))
            {
                var summary = Summary.Match(line);
                return Mark(stage == 4 && preference.Count == totalLayers + 1 && preferred == -1 && buffers.Count == 0 &&
                    level == "info" && summary.Success && CanonicalInt(summary.Groups[2].Value, out var denominator) &&
                    denominator == totalLayers + 1 && CanonicalInt(summary.Groups[1].Value, out preferred) && preferred <= denominator);
            }
            if (Begins(line, "load_tensors:") && line.Contains("model buffer", StringComparison.Ordinal))
            {
                var weights = Weights.Match(line);
                if (stage != 4 || preference.Count != totalLayers + 1 || level != "info" || !weights.Success ||
                    !buffers.Add(weights.Groups[1].Value))
                    return false;
                var device = weights.Groups[1].Value;
                if (device == "CUDA0")
                    cudaWeights = Positive(weights.Groups[2].Value);
                if (device == "CPU")
                    cpuWeights = Positive(weights.Groups[2].Value);
                return Mark(true);
            }
            if (Begins(line, "llama_context:") && line.Contains("output buffer", StringComparison.Ordinal))
            {
                var match = Output.Match(line);
                if (level != "info" || buffers.Count == 0 || !match.Success || !Move(4, 5))
                    return false;
                output = match.Groups[1].Value;
                return Mark(true);
            }
            if (Begins(line, "llama_context: enumerating backends"))
                return Mark(level == "debug" && line == "llama_context: enumerating backends\n" && Move(5, 6));
            if (Begins(line, "llama_context: backend_ptrs.size()"))
            {
                const string prefix = "llama_context: backend_ptrs.size() = ";
                return Mark(level == "debug" && stage == 6 && Begins(line, prefix) && Whole(line) &&
                    CanonicalInt(line[prefix.Length..^1], out backendCount) && backendCount is 1 or 2 && Move(6, 7));
            }
            if (Begins(line, "common_perf_print:"))
            {
                if (stage != 7 || level != "info" || footer == Footer.Length ||
                    !Begins(line, "common_perf_print:" + Footer[footer]))
                    return false;
                var match = FooterPatterns[footer].Match(line);
                if (!match.Success)
                    return false;
                if (footer == 4)
                    work = CanonicalInt(match.Groups[2].Value, out var runs) && runs is >= 2 and <= 1_000_000 &&
                        Finite(match.Groups[1].Value, out _) && Finite(match.Groups[3].Value, out _) &&
                        Finite(match.Groups[4].Value, out _);
                footer++;
                return Mark(true);
            }
            if (Begins(line, "~llama_context:"))
            {
                var row = Teardown.Match(line);
                if (stage != 7 || footer != Footer.Length || level != "debug" || !row.Success ||
                    row.Groups[2].Value != row.Groups[3].Value || teardown.Count >= backendCount)
                    return false;
                var device = row.Groups[1].Value;
                if (device == "CUDA0" && !Positive(row.Groups[2].Value))
                    return false;
                teardown.Add(device);
                return Mark(true);
            }
            // An unrecognized diagnostic is not proof of an inert event: it can
            // announce a second lifecycle or a route outside the pinned profile.
            return stage == 2 && level == "info" && ModelDescription.IsMatch(line);
        }

        internal RunEvidence Result(bool enveloped, CallerIntent intent, int layers, CallerExit exit)
        {
            var route = ExecutionRoute.Unknown;
            PreferredCudaLayerAssignments? assignment = null;
            if (work && stage == 7 && footer == Footer.Length && teardown.Count == backendCount)
            {
                if (selected && output is "CUDA0" or "CUDA_Host" or "CPU" && cudaWeights &&
                    teardown is ["CUDA0", "CPU" or "CUDA_Host"] &&
                    preferred > 0 && preference.Select((gpu, index) => gpu == (index >= preference.Count - preferred)).All(equal => equal))
                {
                    route = ExecutionRoute.Cuda;
                    assignment = new(preferred, totalLayers + 1, EvidenceSource.NativeDiagnostics);
                }
                else if (!selected && output == "CPU" && cpuWeights && buffers.SetEquals(["CPU"]) &&
                    teardown is ["CPU"] && preferred <= 0 && preference.All(gpu => !gpu))
                    route = ExecutionRoute.Cpu;
            }
            return new(enveloped, intent, layers, exit, route, new(route == ExecutionRoute.Cuda, assignment),
                route == ExecutionRoute.Unknown ? DiagnosticReason.IncompleteRun : DiagnosticReason.RunObserved);
        }

        private bool Move(int from, int to)
        {
            if (stage != from)
                return false;
            stage = to;
            return true;
        }

        private bool Mark(bool valid) => valid && ++recognized <= 8192;
        private static bool ReadLayerCount(string message, string prefix, out int count)
        {
            count = 0;
            return Whole(message) && CanonicalInt(message[prefix.Length..^1], out count) && count is >= 1 and < 4096;
        }
    }
}
