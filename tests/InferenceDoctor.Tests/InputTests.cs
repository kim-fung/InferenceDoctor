using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using InferenceDoctor;
using static InventoryCases;

static class InputTests
{
    internal sealed record NativeAssertions(string Status, string Reason, IReadOnlyList<string> Assertions);

    internal static NativeAssertions RunWindowsNative(string scratch)
    {
        var assertions = new List<string>();
        NativeAssertions? adverse = null;
        NativeAssertions Outcome(string status, string reason)
        {
            var result = new NativeAssertions(status, reason, assertions);
            if (status == "Adverse") adverse = result;
            return result;
        }
        static LocalFileIdentity? Identify(string file)
        {
            var status = new WindowsLocalFile().TryOpen(file, default, out var opened);
            using (opened)
                return status == InputStatus.Ready && opened is not null && opened.TryGetIdentity(out var id) ? id : null;
        }
        bool Admit(string path, InputStatus expected, string assertion)
        {
            var actual = LocalLogInput.Read(path, new WindowsLocalFile(), default);
            if (actual.Status != expected || (expected == InputStatus.Ready
                ? actual.Records is not ["Original"] : actual.Records is not null)) return false;
            assertions.Add(assertion);
            return true;
        }
        try
        {
            if (!Path.IsPathFullyQualified(scratch) || !Directory.Exists(scratch))
                return Outcome("Unverified", "ScratchUnavailable");
            string root = Path.Combine(scratch, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(root);
            try
            {
                string original = Path.Combine(root, "original"), decoy = Path.Combine(root, "decoy");
                string backup = Path.Combine(root, "backup"), replacement = Path.Combine(root, "replacement");
                Directory.CreateDirectory(original);
                Directory.CreateDirectory(decoy);
                string file = Path.Combine(original, "named.txt");
                File.WriteAllText(file, "Original\n");
                File.WriteAllText(Path.Combine(decoy, "named.txt"), "Decoy\n");
                if (!Admit(file, InputStatus.Ready, "OrdinaryRead"))
                    return Outcome("Unverified", "OrdinaryReadUnavailable");
                using (var output = new StringWriter())
                using (var error = new StringWriter())
                {
                    if (Cli.Run([], () => InventorySnapshot.Unavailable, output, error, new WindowsLocalFile()) != 0 ||
                        !output.ToString().Contains("No llama.cpp log was supplied.", StringComparison.Ordinal) ||
                        error.ToString().Length != 0) return Outcome("Adverse", "NoLogContract");
                    assertions.Add("NoLog");
                }
                if (!Admit(Path.Combine(root, "missing.txt"), InputStatus.Missing, "Missing") ||
                    !Admit(original, InputStatus.UnsafePath, "Directory") ||
                    !Admit(file + ":unused", InputStatus.UnsafePath, "Ads"))
                    return Outcome("Adverse", "AdmissionMismatch");
                using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                    if (!Admit(file, InputStatus.Busy, "Locked")) return Outcome("Adverse", "LockedInputAdmitted");

                if (!MakeJunction(replacement, decoy)) return Outcome("Unverified", "JunctionUnavailable");
                if (!Admit(Path.Combine(replacement, "named.txt"), InputStatus.UnsafePath, "Junction"))
                    return Outcome("Adverse", "ReparseInputAdmitted");
                string leaf = Path.Combine(root, "leaf.txt");
                bool leafCreated;
                try { File.CreateSymbolicLink(leaf, file); leafCreated = true; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
                { leafCreated = false; }
                if (leafCreated && !Admit(leaf, InputStatus.UnsafePath, "LeafReparse"))
                    return Outcome("Adverse", "ReparseInputAdmitted");

                if (!MoveFileExW(original, backup, 0) || !MoveFileExW(replacement, original, 0))
                    return Outcome("Unverified", "UnpinnedRenameUnavailable");
                if (File.ReadAllText(file) != "Decoy\n" || !MoveFileExW(original, replacement, 0) ||
                    !MoveFileExW(backup, original, 0)) return Outcome("Unverified", "UnpinnedReplacementUnavailable");
                assertions.Add("UnpinnedControl");
                var before = Identify(file);
                if (before is null) return Outcome("Unverified", "FileIdentityUnavailable");

                using var ready = new ManualResetEventSlim();
                using var release = new ManualResetEventSlim();
                using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var depth = original[3..].Split('\\').Length;
                var worker = Task.Run(() => LocalLogInput.Read(file, new WindowsLocalFile(index =>
                {
                    if (index != depth) return;
                    ready.Set();
                    release.Wait(cancel.Token);
                }), cancel.Token));
                bool hit = false, moved = false;
                int refusal = 0;
                try
                {
                    if (ready.Wait(TimeSpan.FromSeconds(4)))
                    {
                        hit = true;
                        moved = MoveFileExW(original, backup, 0);
                        refusal = Marshal.GetLastWin32Error();
                        // Test replacement as well if a defective opener allowed the rename.
                        if (moved) MoveFileExW(replacement, original, 0);
                    }
                }
                finally { release.Set(); }
                if (!worker.Wait(TimeSpan.FromSeconds(8)))
                {
                    cancel.Cancel();
                    return Outcome(moved ? "Adverse" : "Unverified", moved ? "PinnedRenameSucceeded" : "BarrierTimeout");
                }
                var result = worker.Result;
                if (moved || result.Records?.Contains("Decoy") == true)
                    return Outcome("Adverse", moved ? "PinnedRenameSucceeded" : "DecoyRead");
                var after = Identify(file);
                if (after is not null && (before.Value.Volume, before.Value.IdLow, before.Value.IdHigh) !=
                    (after.Value.Volume, after.Value.IdLow, after.Value.IdHigh))
                    return Outcome("Adverse", "OriginalIdentityChanged");
                if (!hit || refusal != 32 || File.Exists(Path.Combine(backup, "named.txt")) ||
                    after is null || File.ReadAllText(file) != "Original\n" || result.Status == InputStatus.Cancelled)
                    return Outcome("Unverified", "SharingDenialUnconfirmed");
                if (result.Records is not null and not ["Original"] ||
                    result.Status == InputStatus.Ready && result.Records is not ["Original"])
                    return Outcome("Adverse", "UnexpectedInputBytes");
                assertions.Add("HeldAncestor");
                return leafCreated ? Outcome("Pass", "Verified") : Outcome("Unverified", "LeafReparseUnavailable");
            }
            finally { Directory.Delete(root, true); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
            NotSupportedException or AggregateException)
        {
            return adverse ?? Outcome("Unverified", "FileControlUnavailable");
        }
    }

    private static bool MakeJunction(string path, string destination)
    {
        Directory.CreateDirectory(path);
        using var directory = CreateFileW(path, 0x40000000, 0, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (directory.IsInvalid) return false;
        byte[] substitute = Encoding.Unicode.GetBytes(@"\??\" + destination);
        byte[] display = Encoding.Unicode.GetBytes(destination);
        using var memory = new MemoryStream();
        using (var data = new BinaryWriter(memory, Encoding.Unicode, true))
        {
            data.Write(0xa0000003u);
            data.Write(checked((ushort)(12 + substitute.Length + display.Length)));
            data.Write((ushort)0);
            data.Write((ushort)0);
            data.Write(checked((ushort)substitute.Length));
            data.Write(checked((ushort)(substitute.Length + 2)));
            data.Write(checked((ushort)display.Length));
            data.Write(substitute);
            data.Write((ushort)0);
            data.Write(display);
            data.Write((ushort)0);
        }
        return DeviceIoControl(directory, 0x000900A4, memory.ToArray(), checked((int)memory.Length),
            IntPtr.Zero, 0, out _, IntPtr.Zero);
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, int inputSize,
        IntPtr output, int outputSize, out uint returned, IntPtr overlapped);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileExW(string source, string destination, uint flags);

    [FixtureGroup("admission")]
    private static void RejectsIndirectOrInvalidPathsBeforeOpening()
    {
        var source = new FakeLog("safe\n"u8.ToArray());
        foreach (var path in new[] { @"\\server\share\a.txt", @"\\?\C:\a.txt", @"C:a.txt", @"\a.txt",
                     @"C:\a\..\b.txt", @"C:\a.txt:stream", @"C:\NUL.txt", "C:\\COM\u00B2.txt",
                     @"C:\dir \a.txt", @"C:\dir\\a.txt", @"C:\a?.txt", "https://example.test/a" })
            Require(LocalLogInput.Read(path, source, default).Status == InputStatus.UnsafePath, "Unsafe path admitted.");
        Require(source.Opens == 0, "Syntax errors must not open anything.");
        Require(LocalLogInput.Read(@"C:\ordinary\a.txt", source, default).Status == InputStatus.Ready &&
            source.Opens == 1, "The explicit valid path must open once.");
    }

    [FixtureGroup("admission")]
    private static void DoesNotUseRefusedOrChangedBytes()
    {
        foreach (var status in new[] { InputStatus.Missing, InputStatus.Denied, InputStatus.Busy, InputStatus.UnsafePath, InputStatus.Unavailable })
        {
            var refused = new FakeLog("private\n"u8.ToArray(), status);
            Require(LocalLogInput.Read(@"C:\file.log", refused, default) == new DiagnosticInput(status),
                "Refused input must not return records.");
        }
        var changed = new FakeLog("private\n"u8.ToArray(), changed: true);
        Require(LocalLogInput.Read(@"C:\file.log", changed, default) == new DiagnosticInput(InputStatus.Changed),
            "Changed input must not return records.");
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        var neverOpened = new FakeLog("private\n"u8.ToArray());
        Require(LocalLogInput.Read(@"C:\file.log", neverOpened, cancelled.Token).Status == InputStatus.Cancelled &&
            neverOpened.Opens == 0, "Cancellation must stop before open.");
    }

    [FixtureGroup("input-privacy")]
    private static void CancellationDuringReadCannotPublishPositiveVerdict()
    {
        using var cancellation = new CancellationTokenSource();
        using var output = new StringWriter();
        using var error = new StringWriter();
        var bytes = Encoding.UTF8.GetBytes(string.Join('\n', DiagnosisTests.Transcript(9)) + "\n");
        var source = new FakeLog(bytes, duringRead: cancellation.Cancel);
        var exit = Cli.Run(["--log", @"C:\capture.txt"], () => InventorySnapshot.Unavailable,
            output, error, source, cancellation.Token);
        Require(source.Opens == 1 && exit == 130 && error.ToString().Length == 0 &&
            output.ToString().Contains("## Verdict\nInconclusive\n") &&
            output.ToString().Contains("Reading the supplied log was cancelled."),
            "Cancellation during the capture read must produce the fixed cancelled report.");
    }

    [FixtureGroup("input-privacy")]
    private static void EnforcesEncodingAndBounds()
    {
        static InputStatus Check(byte[] bytes) => LocalLogInput.Read(@"C:\log.txt", new FakeLog(bytes), default).Status;
        Require(Check([]) == InputStatus.Empty && Check("\uFEFF"u8.ToArray()) == InputStatus.Empty, "Empty input mismatch.");
        Require(Check("\uFEFFok\r\n"u8.ToArray()) == InputStatus.Ready, "UTF-8 BOM with CRLF is supported.");
        foreach (var malformed in new[] { new byte[] { 0xff, 0xfe, 10 }, new byte[] { 0xc3, 10 },
                     "bad\0\n"u8.ToArray(), "bad\rdata\n"u8.ToArray(), "unterminated"u8.ToArray() })
            Require(Check(malformed) == InputStatus.Malformed, "Malformed input admitted.");
        foreach (var delta in new[] { -1, 0, 1 })
        {
            var expected = delta == 1 ? InputStatus.TooLarge : InputStatus.Ready;
            Require(Check(Encoding.UTF8.GetBytes(new string('x', LocalLogInput.MaxRecordBytes + delta) + "\n")) == expected,
                "Record byte cap mismatch.");
            Require(Check(Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("x\n", LocalLogInput.MaxRecords + delta)))) == expected,
                "Record count cap mismatch.");
            var bytes = new byte[LocalLogInput.MaxBytes + delta];
            Array.Fill(bytes, (byte)'x');
            for (var index = 8191; index < bytes.Length; index += 8192)
                bytes[index] = (byte)'\n';
            bytes[^1] = (byte)'\n';
            Require(Check(bytes) == expected, "File byte cap mismatch.");
        }
    }

    [FixtureGroup("input-privacy")]
    private static void ReadsSameExplicitLogConcurrently()
    {
        const string marker = "PRIVATE_SAME_EXPLICIT_CAPTURE";
        var bytes = Encoding.UTF8.GetBytes(string.Join('\n', DiagnosisTests.Transcript(9))
            .Replace("synthetic.gguf", marker + ".gguf", StringComparison.Ordinal) + "\n");
        var scratch = OperatingSystem.IsWindows() ? Directory.CreateTempSubdirectory("InferenceDoctor overlap ") : null;
        var path = scratch is null ? @"C:\synthetic\shared.log" : Path.Combine(scratch.FullName, marker + ".log");
        var source = new OverlappingLog(path, bytes, scratch is null ? null : new WindowsLocalFile());
        var remaining = Array.Empty<Task<(int Exit, string Report, string Error)>>();
        try
        {
            if (scratch is not null) File.WriteAllBytes(path, bytes);
            remaining = Enumerable.Range(0, 2).Select(_ => Task.Factory.StartNew(() =>
            {
                using var output = new StringWriter();
                using var error = new StringWriter();
                var exit = Cli.Run(["--log", path], () => InventorySnapshot.Unavailable,
                    output, error, source, source.Cancel.Token);
                return (exit, output.ToString(), error.ToString());
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
            Require(source.Arrived.Wait(TimeSpan.FromSeconds(10)) && source.Opens == 2 && source.Live == 2 &&
                remaining.All(task => !task.IsCompleted),
                "Both same-path leases must reach their first content read before either report can finish.");
            source.Release.Set();
            var results = Task.WhenAll(remaining).WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult();
            foreach (var (exit, report, error) in results)
            {
                var sections = report.Split('\n').Where(line => line.StartsWith("## ", StringComparison.Ordinal));
                Require(exit == 0 && error.Length == 0 &&
                    sections.SequenceEqual(["## Verdict", "## Requested behavior", "## Observed behavior",
                        "## Inventory", "## Limitations", "## Next step"]) &&
                    report.Contains("## Verdict\nObserved GPU offload\n", StringComparison.Ordinal) &&
                    report.Contains(": 9/33\n", StringComparison.Ordinal) &&
                    !report.Contains(marker, StringComparison.Ordinal),
                    "Each same-log read must independently produce a complete private GPU report.");
            }
            Require(results[0] == results[1] && source.Live == 0, "Same-file reports differ or a handle leaked.");
            Console.WriteLine(scratch is null ? "Same-log overlap: synthetic handles." : "Same-log overlap: Windows file opener.");
        }
        finally
        {
            source.Cancel.Cancel();
            source.Release.Set();
            try { Task.WhenAll(remaining).WaitAsync(TimeSpan.FromSeconds(10)).GetAwaiter().GetResult(); }
            finally
            {
                if (remaining.All(task => task.IsCompleted))
                {
                    source.Arrived.Dispose();
                    source.Release.Dispose();
                    source.Cancel.Dispose();
                    scratch?.Delete(recursive: true);
                }
            }
        }
    }

    private sealed class OverlappingLog(string expectedPath, byte[] bytes, ILocalFile? opener) : ILocalFile
    {
        private int opens, live;
        internal int Opens => Volatile.Read(ref opens);
        internal int Live => Volatile.Read(ref live);
        internal CountdownEvent Arrived { get; } = new(2);
        internal ManualResetEventSlim Release { get; } = new();
        internal CancellationTokenSource Cancel { get; } = new();

        public InputStatus TryOpen(string path, CancellationToken token, out ILocalLogHandle? handle)
        {
            Require(path == expectedPath, "The same explicit path must be submitted to each opener.");
            if (opener is null) handle = new FakeHandle(bytes, false, null);
            else
            {
                var status = opener.TryOpen(path, token, out handle);
                Require(status == InputStatus.Ready && handle is not null, $"Windows rejected the stable log ({status}).");
            }
            Interlocked.Increment(ref opens);
            Interlocked.Increment(ref live);
            handle = new OverlappingHandle(this, handle!);
            return InputStatus.Ready;
        }

        private sealed class OverlappingHandle(OverlappingLog owner, ILocalLogHandle handle) : ILocalLogHandle
        {
            public Stream Content { get; } = new BarrierStream(owner, handle.Content);
            public bool TryGetIdentity(out LocalFileIdentity identity) => handle.TryGetIdentity(out identity);
            public void Dispose()
            {
                try { handle.Dispose(); }
                finally { Interlocked.Decrement(ref owner.live); }
            }
        }

        private sealed class BarrierStream(OverlappingLog owner, Stream stream) : Stream
        {
            private bool seen;
            public override int Read(Span<byte> buffer)
            {
                if (!seen)
                {
                    seen = true;
                    owner.Arrived.Signal();
                    Require(owner.Release.Wait(TimeSpan.FromSeconds(15), owner.Cancel.Token),
                        "Timed out waiting for the same-log read rendezvous.");
                }
                return stream.Read(buffer);
            }
            public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() => throw new NotSupportedException();
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }
    }

    [FixtureGroup("input-privacy")]
    private static void KeepsExplicitInputsPrivateAndIndependent()
    {
        Parallel.For(0, 8, index =>
        {
            var secret = $"PRIVATE_NAME_{index}";
            using var output = new StringWriter();
            using var error = new StringWriter();
            var log = new FakeLog(Encoding.UTF8.GetBytes(secret + "\u202e\u001b[o\n"));
            var args = new[] { "--log", $@"C:\{secret}\file.log" };
            Require(Cli.Run(args, () => InventorySnapshot.Unavailable, output, error, log) == 0 &&
                output.ToString().Contains("An explicit llama.cpp log was read", StringComparison.Ordinal) &&
                !output.ToString().Contains(secret, StringComparison.Ordinal) && error.ToString().Length == 0,
                "Expected a private, independently processed report.");
            Require(Cli.Run([.. args, .. args], () => InventorySnapshot.Unavailable, output, error, log) == 2 &&
                log.Opens == 1, "Repeated option must not reopen the file.");
        });
    }

    [FixtureGroup("input-privacy")]
    private static void OutputFailuresUseTheFixedErrorContract()
    {
        Func<InventorySnapshot> collect = () => InventorySnapshot.Unavailable;
        foreach (var mode in new[] { "open", "write", "flush", "dispose" })
        {
            using var error = new StringWriter();
            int exit = Cli.RunConsole([], collect,
                () => mode == "open" ? throw new IOException("PRIVATE_FAILURE") : new ThrowingOutput(mode), () => error);
            Require(exit == 3 && error.ToString() == "InferenceDoctor could not finish the report.\n",
                "The shell must receive a fixed error and exit 3 for each output failure.");
        }
        Require(Cli.RunConsole([], collect, () => new ThrowingOutput("flush"), () => new ThrowingOutput("write")) == 3,
            "Unavailable stderr must not replace the output failure exit code.");
    }

    private sealed class ThrowingOutput(string mode) : StringWriter
    {
        public override void Write(string? value) { if (mode == "write") throw new IOException("PRIVATE_FAILURE"); }
        public override void Flush() { if (mode == "flush") throw new IOException("PRIVATE_FAILURE"); }
        protected override void Dispose(bool disposing)
        {
            if (disposing && mode == "dispose") throw new IOException("PRIVATE_FAILURE");
            base.Dispose(disposing);
        }
    }

    private sealed class FakeLog(byte[] bytes, InputStatus status = InputStatus.Ready, bool changed = false,
        Action? duringRead = null) : ILocalFile
    {
        internal int Opens { get; private set; }
        public InputStatus TryOpen(string path, CancellationToken token, out ILocalLogHandle? handle)
        {
            Opens++;
            handle = status == InputStatus.Ready ? new FakeHandle(bytes, changed, duringRead) : null;
            return status;
        }
    }

    private sealed class FakeHandle(byte[] bytes, bool changed, Action? duringRead) : ILocalLogHandle
    {
        private int snapshots;
        public Stream Content { get; } = new CallbackStream(bytes, duringRead);
        public bool TryGetIdentity(out LocalFileIdentity identity)
        {
            identity = new(1, 1, 0, bytes.Length, 0, changed ? snapshots++ : 0);
            return true;
        }

        private sealed class CallbackStream(byte[] bytes, Action? duringRead) : MemoryStream(bytes, writable: false)
        {
            public override int Read(Span<byte> buffer)
            {
                int read = base.Read(buffer);
                duringRead?.Invoke();
                return read;
            }
        }
        public void Dispose() => Content.Dispose();
    }
}
