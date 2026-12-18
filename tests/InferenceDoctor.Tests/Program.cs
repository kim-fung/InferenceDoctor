using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using InferenceDoctor;

if (args is ["windows-native", var scratch])
{
    var status = RuntimeInformation.ProcessArchitecture == Architecture.X64 && OperatingSystem.IsWindows()
        ? InputTests.RunWindowsNative(scratch)
        : new InputTests.NativeAssertions("Unverified", "WrongArchitecture", []);
    var appDirectory = Path.GetDirectoryName(typeof(Cli).Assembly.Location);
    var loadedExpectedApp = appDirectory is not null &&
        string.Equals(Path.Combine(AppContext.BaseDirectory, "InferenceDoctor.dll"),
            typeof(Cli).Assembly.Location, StringComparison.OrdinalIgnoreCase);
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        Layout = DxgiInventory.GetDescriptorLayout(), LoadedExpectedApp = loadedExpectedApp,
        InputStatus = status.Status, status.Reason, status.Assertions
    }));
    return status.Status == "Adverse" ? 1 : 0;
}

var requested = args is [var groups] ? groups.Split(',') : [];
var cases = typeof(InventoryCases).Assembly.GetTypes()
    .SelectMany(type => type.GetMethods(BindingFlags.Static | BindingFlags.NonPublic))
    .Select(method => (Method: method, Group: method.GetCustomAttribute<FixtureGroupAttribute>()?.Name))
    .Where(test => test.Group is not null).ToArray();
if (requested.Length == 0 || requested.Any(group => group != "all" && !cases.Any(test => test.Group == group)))
{
    Console.Error.WriteLine("No cases match the requested fixture groups.");
    return 1;
}

var count = 0;
foreach (var test in cases.Where(test => requested.Contains("all") || requested.Contains(test.Group!)))
{
    try { test.Method.Invoke(null, null); }
    catch (TargetInvocationException failure)
    {
        Console.Error.WriteLine($"{test.Method.Name}: {failure.InnerException?.Message}");
        return 1;
    }
    count++;
}
Console.WriteLine($"{count} fixture cases passed.");
return 0;

[AttributeUsage(AttributeTargets.Method)]
sealed class FixtureGroupAttribute(string name) : Attribute
{
    internal string Name { get; } = name;
}

static class InventoryCases
{
    private const int NotFound = unchecked((int)0x887A0002);
    private const int Failure = unchecked((int)0x80004005);

    [FixtureGroup("inventory")]
    private static void KeepsNeutralHardwareAndSoftwareRows()
    {
        var fake = new FakeSession((0, new(0, 0, 1024)), (0, new(3, null, 2048)), (NotFound, default));
        var snapshot = DxgiInventory.Collect(fake);
        Require(snapshot.Availability == InventoryAvailability.Complete, "Expected complete inventory.");
        Require(snapshot.Adapters.SequenceEqual([new(1, false, 0, 1024), new(2, true, null, 2048)]),
            "Dedicated/shared capacity, known zero and software flags must survive projection.");
        Require(fake.DisposeCount == 1 && fake.ReleasedAdapters == 2, "Owned resources must be released once.");
    }

    [FixtureGroup("inventory")]
    private static void DistinguishesEmptyUnavailableAndPartial()
    {
        var empty = new FakeSession((NotFound, default));
        var firstFailure = new FakeSession((Failure, default));
        var partial = new FakeSession((0, new(0, 100, 200)), (Failure, default));
        Require(DxgiInventory.Collect(empty) is { Availability: InventoryAvailability.Complete, Adapters.Count: 0 },
            "A successful empty enumeration is not a failure.");
        Require(DxgiInventory.Collect(null).Availability == InventoryAvailability.Unavailable, "Expected unavailable.");
        Require(DxgiInventory.Collect(firstFailure) is { Availability: InventoryAvailability.Incomplete, Adapters.Count: 0 },
            "A first descriptor failure is not an empty inventory.");
        Require(DxgiInventory.Collect(partial) is { Availability: InventoryAvailability.Incomplete, Adapters.Count: 1 },
            "A later failure must keep previously confirmed entries.");
        Require(empty.DisposeCount == 1 && firstFailure.DisposeCount == 1 && partial.DisposeCount == 1, "Session leak.");
    }

    [FixtureGroup("inventory")]
    private static void ChecksX64ManagedLayout()
    {
        if (RuntimeInformation.ProcessArchitecture == Architecture.X64)
            Require(DxgiInventory.GetDescriptorLayout().SequenceEqual([312, 272, 280, 288, 296, 304]),
                "Managed x64 descriptor is not compatible with Windows headers.");
        else
            Console.WriteLine("Managed x64 layout not checked in this process.");
    }

    [FixtureGroup("report")]
    private static void EmitsSoftwareOnlyEvidenceWithoutRuntimeClaims()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = Cli.Run([], () => new(InventoryAvailability.Complete, [new(1, true, 0, null)]), output, error);
        var report = output.ToString();
        Require(code == 0 && error.ToString().Length == 0 &&
            report.Contains("Software adapters only\n- Adapter 1: software; dedicated video capacity: 0 bytes; shared system capacity: unknown\n") &&
            report.Contains("## Observed behavior\nUnknown\n"), "Incorrect software-only report.");
    }

    [FixtureGroup("report")]
    private static void DoesNotEchoInvalidInputOrInternalFailure()
    {
        const string sentinel = "PRIVATE_ARG\x001b";
        using var output = new StringWriter();
        using var error = new StringWriter();
        Require(Cli.Run([sentinel], () => throw new InvalidOperationException(sentinel), output, error) == 2,
            "Expected invalid arguments without attempting inventory.");
        Require(Cli.Run([], () => throw new InvalidOperationException(sentinel), output, error) == 3,
            "Expected explicit internal failure.");
        Require(!output.ToString().Contains(sentinel) && !error.ToString().Contains(sentinel) &&
            error.ToString() == "InferenceDoctor could not finish the report.\n", "Diagnostic exposed private text.");
    }

    internal static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private sealed class FakeSession(params (int Result, AdapterDescriptor Descriptor)[] steps) : IDxgiSession
    {
        internal int DisposeCount { get; private set; }
        internal int ReleasedAdapters { get; private set; }
        public int ReadAdapter(uint index, out AdapterDescriptor descriptor)
        {
            var (result, value) = steps[index];
            descriptor = value;
            if (result == 0)
                ReleasedAdapters++;
            return result;
        }

        public void Dispose() => DisposeCount++;
    }
}
