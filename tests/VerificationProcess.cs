using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace InferenceDoctor.Verification
{
    public static class VerificationProcess
    {
        private const ushort Amd64 = 0x8664;
        public sealed record Host(int Build, bool Client, ushort NativeMachine);
        public sealed record Identity(uint Pid, string StartedUtc, ushort? ProcessMachine, ushort? NativeMachine);
        public sealed record Capture(string Status, int? ExitCode, string Stdout, string Stderr);
        public sealed record Observation(Identity Launch, string Resume, Capture Capture, bool RootSignaled,
            bool TreeEmpty, string EndedUtc, string AliveThroughUtc, string Stop, uint? ActiveJobMembers = null,
            Identity Descendant = null);

        public static string Eligibility()
        {
            if (!OperatingSystem.IsWindows() || !IsProcessInJob(new IntPtr(-1), IntPtr.Zero, out bool member))
                return "EligibilityUnavailable";
            return member ? "AmbientJobUnsupported" : "Eligible";
        }

        public static Identity CurrentIdentity() => Identify(new IntPtr(-1));

        internal static string Admission(Host host, Identity caller, string job)
        {
            if (job != "Eligible") return job;
            if (host == null || caller == null || caller.Pid == 0 || caller.StartedUtc == null ||
                caller.ProcessMachine == null || caller.NativeMachine == null) return "EligibilityUnavailable";
            return host.Client && host.Build >= 22000 && host.NativeMachine == Amd64 &&
                caller.ProcessMachine == 0 && caller.NativeMachine == Amd64 ? "Eligible" : "WrongArchitecture";
        }

        public static string LaunchEligibility()
        {
            string job = Eligibility();
            if (job != "Eligible") return job;
            try { return Admission(GetHost(), CurrentIdentity(), job); }
            catch (IOException) { return "EligibilityUnavailable"; }
        }

        private static void RequireAdmission(long deadline, DateTime approvedUntilUtc, CancellationToken stop)
        {
            if (!Custody.BeforeCutoff(() => Environment.TickCount64, deadline, stop) || DateTime.UtcNow >= approvedUntilUtc)
                throw new IOException("SessionUnavailable");
            string eligibility = LaunchEligibility();
            if (eligibility != "Eligible") throw new IOException(eligibility);
            if (!Custody.BeforeCutoff(() => Environment.TickCount64, deadline, stop) || DateTime.UtcNow >= approvedUntilUtc)
                throw new IOException("SessionUnavailable");
        }

        private static Identity Identify(IntPtr handle)
        {
            uint id = GetProcessId(handle);
            string birth = ProcessTime(handle, false);
            bool known = IsWow64Process2(handle, out ushort machine, out ushort native);
            return new Identity(id, birth, known ? machine : null, known ? native : null);
        }

        private static string ProcessTime(IntPtr handle, bool exit)
        {
            if (!GetProcessTimes(handle, out long birth, out long end, out _, out _)) return null;
            long stamp = exit ? end : birth;
            if (stamp <= 0) return null;
            try { return DateTime.FromFileTimeUtc(stamp).ToString("O"); }
            catch (ArgumentOutOfRangeException) { return null; }
        }

        public static Host GetHost()
        {
            if (!OperatingSystem.IsWindows()) return new Host(0, false, 0);
            var version = new OsVersion { Size = Marshal.SizeOf<OsVersion>() };
            if (RtlGetVersion(ref version) != 0 ||
                !IsWow64Process2(new IntPtr(-1), out _, out ushort native))
                throw new IOException("ProcessUnavailable");
            return new Host(version.Build, version.Product == 1, native);
        }

        public static bool IsUnprivileged()
        {
            if (!OperatingSystem.IsWindows()) return false;
            using var identity = WindowsIdentity.GetCurrent();
            return !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        // Only the custodian calls this. The task watching the kernel objects, not a
        // PowerShell finally or the caller, owns the last handles after creation.
        public static Child StartContained(string exe, string[] arguments, string cwd, long deadline,
            DateTime approvedUntilUtc, CancellationToken stop, int clockError, bool fixture)
        {
            RequireAdmission(deadline, approvedUntilUtc, stop);
            var job = CreateJobObjectW(IntPtr.Zero, null);
            if (job.IsInvalid) { job.Dispose(); throw new IOException("ProcessUnavailable"); }
            var limits = new JobLimits { Basic = new BasicLimits { Flags = 0x2000 } };
            if (!SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<JobLimits>()))
            {
                job.Dispose();
                throw new IOException("ProcessUnavailable");
            }
            OpenProcess process;
            try { process = Create(exe, arguments, cwd, job, deadline, approvedUntilUtc, stop); }
            catch { job.Dispose(); throw; } // Create throws only before successful OS creation.
            return new Child(process, job, deadline, approvedUntilUtc, stop, clockError, fixture);
        }

        // The worker is deliberately not put in a caller-owned job. Its only
        // inherited objects are the three redirected standard handles.
        internal static OpenProcess StartWorker(string exe, string stageScript, string cwd, long deadline,
            DateTime approvedUntilUtc, CancellationToken stop)
        {
            return Create(exe, new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-File", stageScript,
                "-Worker" }, cwd, null, deadline, approvedUntilUtc, stop);
        }

        internal sealed class OpenProcess
        {
            internal ProcessInfo Info;
            internal SafeFileHandle Input, Output, Error;
            internal Identity Identity => Identify(Info.Process);
        }

        private static OpenProcess Create(string exe, string[] arguments, string cwd, SafeFileHandle job,
            long deadline, DateTime approvedUntilUtc, CancellationToken stop)
        {
            LocalPins.Canonical(exe);
            LocalPins.Canonical(cwd);
            using var image = new FileStream(exe, FileMode.Open, FileAccess.Read, FileShare.Read);
            LocalPins.Verify(image.SafeFileHandle, exe, false);
            Span<byte> header = stackalloc byte[96];
            image.ReadExactly(header.Slice(0, 64));
            int pe = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(60, 4));
            if (header[0] != 'M' || header[1] != 'Z' || pe < 64 || pe > 1048576)
                throw new IOException("WrongArchitecture");
            image.Position = pe;
            image.ReadExactly(header);
            if (BinaryPrimitives.ReadUInt32LittleEndian(header) != 0x4550 ||
                BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(4)) != Amd64 ||
                BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(20)) < 70 ||
                BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(24)) != 0x20b ||
                BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(92)) != 3)
                throw new IOException("WrongArchitecture");
            var start = new StartupEx { Startup = new Startup { Size = Marshal.SizeOf<StartupEx>(), Flags = 0x100 } };
            IntPtr attributes = IntPtr.Zero, handleList = IntPtr.Zero, jobList = IntPtr.Zero, environment = IntPtr.Zero;
            var initialized = false;
            PipePair stdout = null, stderr = null, stdin = null;
            var result = new OpenProcess();
            bool created = false;
            try
            {
                stdout = Pipe();
                stderr = Pipe();
                stdin = Pipe();
                if (!SetHandleInformation(stdout.Read, 1, 0) || !SetHandleInformation(stderr.Read, 1, 0) ||
                    !SetHandleInformation(stdin.Write, 1, 0)) throw new IOException("ProcessUnavailable");
                start.Startup.Input = stdin.Read.DangerousGetHandle();
                start.Startup.Output = stdout.Write.DangerousGetHandle();
                start.Startup.Error = stderr.Write.DangerousGetHandle();

                IntPtr bytes = IntPtr.Zero;
                int count = job == null ? 1 : 2;
                InitializeProcThreadAttributeList(IntPtr.Zero, count, 0, ref bytes);
                attributes = Marshal.AllocHGlobal(bytes);
                if (!InitializeProcThreadAttributeList(attributes, count, 0, ref bytes))
                    throw new IOException("ProcessUnavailable");
                initialized = true;
                handleList = Marshal.AllocHGlobal(3 * IntPtr.Size);
                Marshal.WriteIntPtr(handleList, 0, start.Startup.Input);
                Marshal.WriteIntPtr(handleList, IntPtr.Size, start.Startup.Output);
                Marshal.WriteIntPtr(handleList, 2 * IntPtr.Size, start.Startup.Error);
                if (!UpdateProcThreadAttribute(attributes, 0, new IntPtr(0x20002), handleList,
                    new IntPtr(3 * IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                    throw new IOException("ProcessUnavailable");
                if (job != null)
                {
                    jobList = Marshal.AllocHGlobal(IntPtr.Size);
                    Marshal.WriteIntPtr(jobList, job.DangerousGetHandle());
                    if (!UpdateProcThreadAttribute(attributes, 0, new IntPtr(0x2000d), jobList,
                        new IntPtr(IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                        throw new IOException("ProcessUnavailable");
                }
                start.Attributes = attributes;

                // Deliberately omit the parent's PATH, .NET overrides, profiling variables,
                // and portable harness location. TEMP is a sibling of the app, not its payload.
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (windows.Length < 3) throw new IOException("ProcessUnavailable");
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                // Compiler temporary files belong to the worker, never to the read-only source tree.
                string temp = job == null ? Path.GetTempPath() : cwd;
                environment = Marshal.StringToHGlobalUni(
                    $"PATH={Path.Combine(windows, "System32")}\0" +
                    (job == null ? $"ProgramData={programData}\0PSModulePath={Path.Combine(Path.GetDirectoryName(exe), "Modules")}\0" : "") +
                    $"SystemDrive={Path.GetPathRoot(windows).TrimEnd('\\')}\0SystemRoot={windows}\0" +
                    $"TEMP={temp}\0TMP={temp}\0WINDIR={windows}\0\0");
                var command = new StringBuilder(Quote(exe));
                foreach (string arg in arguments) command.Append(' ').Append(Quote(arg));
                RequireAdmission(deadline, approvedUntilUtc, stop);
                // Extended startup + Unicode environment + no console; measured children
                // are suspended and enrolled atomically, never assigned after creation.
                if (!CreateProcessW(exe, command, IntPtr.Zero, IntPtr.Zero, true,
                    job == null ? 0x08080400u : 0x08080404u, environment, cwd, ref start, out result.Info))
                {
                    // Executable and its runtime are already held and hashed. Report
                    // measured loader errors separately from an unavailable observer.
                    int loaderError = Marshal.GetLastWin32Error();
                    throw new IOException(loaderError is 126 or 193 or 216 or 1114 or 1157 or 14001
                        ? "RuntimeLaunchFailed" : "ProcessUnavailable");
                }
                created = true;
                result.Input = stdin.Write;
                result.Output = stdout.Read;
                result.Error = stderr.Read;
                return result;
            }
            finally
            {
                stdin?.Read.Dispose();
                stdout?.Write.Dispose();
                stderr?.Write.Dispose();
                if (!created) { stdin?.Write.Dispose(); stdout?.Read.Dispose(); stderr?.Read.Dispose(); }
                if (initialized) DeleteProcThreadAttributeList(attributes);
                Marshal.FreeHGlobal(attributes);
                Marshal.FreeHGlobal(handleList);
                Marshal.FreeHGlobal(jobList);
                Marshal.FreeHGlobal(environment);
            }
        }

        public sealed class Child
        {
            private readonly OpenProcess process;
            private readonly SafeFileHandle job;
            private readonly Custody custody;
            private readonly long cutoff;
            private readonly CancellationToken stop;
            private readonly object admission = new();
            private bool sealedDispatch;
            private readonly CancellationTokenSource drainStop = new();
            private readonly Task<Capture> draining;
            private Task<string> probe;
            private long probeDeadline;
            private string end;
            private string alive;
            private uint? active;
            private Identity descendant;
            private Capture capture;
            private Capture streamObservation;
            private string stopping = "None";
            private readonly int clockError;
            private readonly long firstStop;
            private readonly bool fixture;
            private Observation current;
            private readonly TaskCompletionSource<Observation> pendingEvidence = new(TaskCreationOptions.RunContinuationsAsynchronously);
            private bool pendingStarted;
            public Identity Launch { get; }
            public Task<Observation> Completion { get; }
            public Task<Observation> PendingEvidence => pendingEvidence.Task;
            public Observation Snapshot => Volatile.Read(ref current);

            private readonly DateTime approvedUntilUtc;

            internal Child(OpenProcess process, SafeFileHandle job, long deadline, DateTime approvedUntilUtc, CancellationToken stop,
                int clockError, bool fixture)
            {
                this.process = process;
                this.job = job;
                this.stop = stop;
                cutoff = deadline;
                this.approvedUntilUtc = approvedUntilUtc;
                this.clockError = clockError;
                this.fixture = fixture;
                firstStop = fixture ? Math.Min(deadline, Environment.TickCount64 + 10000L) : 0;
                Launch = process.Identity;
                custody = new Custody();
                process.Input.Dispose();
                Publish();
                draining = Task.Run(() => CapturePipes(process, drainStop.Token, value => Volatile.Write(ref streamObservation, value)));
                Completion = Task.Run(Observe);
            }

            public bool ResumeAfterJournal()
            {
                lock (admission)
                {
                    if (sealedDispatch || drainStop.IsCancellationRequested || stop.IsCancellationRequested || Environment.TickCount64 >= cutoff ||
                        Launch.Pid == 0 || Launch.Pid != process.Info.Id || Launch.StartedUtc == null ||
                        Launch.ProcessMachine != 0 || Launch.NativeMachine != Amd64 ||
                        !IsProcessInJob(process.Info.Process, job.DangerousGetHandle(), out bool member) || !member)
                        return false;
                    sealedDispatch = true; // one attempt; an ambiguous result stays a contained child
                    try { RequireAdmission(cutoff, approvedUntilUtc, stop); }
                    catch (IOException) { return false; }
                    if (drainStop.IsCancellationRequested) return false;
                    custody.Resume = ResumeThread(process.Info.Thread) == 1 ? "Resumed" : "Unknown";
                    return custody.Resume == "Resumed";
                }
            }

            public void RequestStop() => drainStop.Cancel();

            private void Publish()
            {
                var snapshot = new Observation(Launch, custody.Resume, capture,
                    custody.RootSignaled, custody.TreeEmpty, end, alive, stopping, active, descendant);
                Volatile.Write(ref current, snapshot);
                if (!pendingStarted && (stopping != "None" || (capture != null && capture.Status != "Complete")))
                {
                    pendingStarted = true;
                    _ = ResolvePending(snapshot, probe, probeDeadline);
                }
            }

            private async Task ResolvePending(Observation snapshot, Task<string> retainedProbe, long deadline)
            {
                var elapsed = retainedProbe == null || retainedProbe.IsCompleted ? Task.CompletedTask
                    : Task.Delay((int)Math.Max(0, deadline - Environment.TickCount64));
                pendingEvidence.TrySetResult(await Custody.PendingSnapshot(snapshot, retainedProbe, elapsed).ConfigureAwait(false));
            }

            private Observation Observe()
            {
                for (;;)
                {
                    var now = Environment.TickCount64;
                    if (draining.IsCompletedSuccessfully) capture = draining.Result;
                    else if (draining.IsFaulted) capture = Volatile.Read(ref streamObservation) is { } stored
                        ? stored with { Status = "ReadFailed" } : new Capture("ReadFailed", null, null, null);
                    else if (Volatile.Read(ref streamObservation) is { Status: not "Incomplete" } update) capture = update;
                    uint state = custody.RootSignaled ? 0 : WaitForSingleObject(process.Info.Process, 0);
                    if (state == 0 && !custody.RootSignaled) end = ProcessTime(process.Info.Process, true);
                    active = QueryInformationJobObject(job, 1, out JobAccounting info,
                        (uint)Marshal.SizeOf<JobAccounting>(), IntPtr.Zero) ? info.Active : null;
                    bool? empty = active.HasValue ? active.Value == 0 : null;
                    custody.Observe(state, empty);
                    bool incomplete = (capture != null && capture.Status != "Complete") || state is not (0 or 258) ||
                        custody.Resume == "Unknown" || now >= cutoff || DateTime.UtcNow >= approvedUntilUtc || stop.IsCancellationRequested ||
                        drainStop.IsCancellationRequested || (capture == null && !custody.RootSignaled && now >= cutoff - 250);
                    if (incomplete)
                    {
                        lock (admission) sealedDispatch = true;
                        if (probe == null && !custody.RootSignaled && custody.Resume == "Resumed")
                        {
                            // Take a reference to the original process object. The background effect
                            // cannot race final release and probe a recycled handle value.
                            probeDeadline = Math.Min(now + 250, cutoff);
                            if (probeDeadline > now)
                            {
                                var pin = new SafeFileHandle(process.Info.Process, false);
                                if (DuplicateHandle(new IntPtr(-1), pin, new IntPtr(-1), out var retained,
                                    0, false, 2))
                                    probe = Task.Run(() => ProbeAlive(retained, probeDeadline));
                            }
                        }
                        if (!custody.CanRelease)
                        {
                            if (now >= firstStop || custody.Resume != "Resumed")
                            {
                                stopping = TerminateJobObject(job, 1) ? "StopRequested" : "StopRequestFailed";
                                if (stopping == "StopRequestFailed" && !custody.RootSignaled)
                                    _ = TerminateProcess(process.Info.Process, 1);
                            }
                        }
                    }
                    if (fixture && custody.RootSignaled && active > 0 && stopping == "None")
                    {
                        descendant ??= IdentifyDescendant(job, Launch.Pid);
                        if (descendant != null) stopping = "FixtureTreePending";
                    }
                    if (probe?.IsCompletedSuccessfully == true) alive = probe.Result;
                    if (custody.CanRelease && (capture != null || incomplete))
                    {
                        lock (admission) sealedDispatch = true;
                        capture ??= new Capture("Incomplete", null, null, null);
                        var latest = Volatile.Read(ref streamObservation);
                        if (latest != null) capture = capture with { Stdout = latest.Stdout, Stderr = latest.Stderr };
                        int? exit = GetExitCodeProcess(process.Info.Process, out uint code) && code != 259
                            ? unchecked((int)code) : null;
                        capture = FinalizeCapture(capture, exit, incomplete);
                        Publish();
                        if (!pendingStarted) pendingEvidence.TrySetResult(null);
                        custody.Release(() =>
                        {
                            // Stop the capture task without joining a blocked read or publisher.
                            drainStop.Cancel();
                            CloseHandle(process.Info.Thread);
                            CloseHandle(process.Info.Process);
                            job.Dispose();
                        });
                        return Snapshot;
                    }
                    Publish();
                    Thread.Sleep(incomplete ? 50 : 10);
                }
            }

            private string ProbeAlive(SafeFileHandle retained, long deadline)
            {
                using (retained)
                {
                    long before = Environment.TickCount64;
                    if (before >= deadline || !DateTime.TryParse(Launch.StartedUtc, System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.RoundtripKind, out var birth)) return null;
                    // Coarse UTC is not substituted for exit; sample before the zero-time wait.
                    DateTime utc = DateTime.UtcNow;
                    uint state = WaitForSingleObject(retained.DangerousGetHandle(), 0);
                    DateTime after = DateTime.UtcNow;
                    long finished = Environment.TickCount64;
                    if (clockError is < 0 or > 1000 || after < utc ||
                        (after - utc).TotalMilliseconds > finished - before + 50) return null;
                    return Custody.AliveBound(birth, utc.AddMilliseconds(-clockError), after, state, before, finished, deadline);
                }
            }

                private static Identity IdentifyDescendant(SafeFileHandle job, uint root)
                {
                    int capacity = 8 + 8 * IntPtr.Size;
                    var data = Marshal.AllocHGlobal(capacity);
                    try
                    {
                        if (!QueryJobMembers(job, 3, data, (uint)capacity, IntPtr.Zero)) return null;
                        int count = Marshal.ReadInt32(data, 4);
                        if (count is <= 0 or > 8) return null;
                        for (int i = 0; i < count; i++)
                        {
                            long candidate = Marshal.ReadIntPtr(data, 8 + i * IntPtr.Size).ToInt64();
                            if (candidate <= 0 || candidate > uint.MaxValue || candidate == root) continue;
                            using var member = OpenProcessHandle(0x00101000, false, (uint)candidate);
                            if (member.IsInvalid ||
                                !IsProcessInJob(member.DangerousGetHandle(), job.DangerousGetHandle(), out bool enrolled) || !enrolled ||
                                WaitForSingleObject(member.DangerousGetHandle(), 0) != 258) continue;
                            var identity = Identify(member.DangerousGetHandle());
                            if (identity.Pid == candidate && identity.StartedUtc != null) return identity;
                        }
                        return null;
                    }
                    finally { Marshal.FreeHGlobal(data); }
                }
        }

        internal static Capture FinalizeCapture(Capture capture, int? exit, bool incomplete)
            => capture with { ExitCode = exit, Status = capture.Status != "Complete" ? capture.Status
                : incomplete ? "Incomplete" : exit.HasValue ? "Complete" : "ExitCodeUnavailable" };

        private sealed class CaptureSide
        {
            public string Done, Text;
            public void Step(SafeFileHandle pipe, MemoryStream target, byte[] buffer)
            {
                if (Done != null) return;
                try
                {
                    if (!Drain(pipe, target, buffer)) return;
                    Text = Custody.Utf8.GetString(target.ToArray());
                    Done = "Complete";
                }
                catch (DecoderFallbackException) { Done = "InvalidUtf8"; }
                catch (IOException e) { Done = e.Message == "Overflow" ? "Overflow" : "ReadFailed"; }
            }
        }

        internal static Capture StreamCapture(string outputState, string output, string errorState, string error)
        {
            string fault = new[] { outputState, errorState }.FirstOrDefault(s => s != null && s != "Complete");
            return new Capture(fault ?? (outputState == "Complete" && errorState == "Complete" ? "Complete" : "Incomplete"),
                null, outputState == "Complete" ? output : null, errorState == "Complete" ? error : null);
        }

        private static Capture CapturePipes(OpenProcess process, CancellationToken stop, Action<Capture> publish)
        {
            using (process.Output)
            using (process.Error)
            using (var output = new MemoryStream())
            using (var error = new MemoryStream())
            {
                var buffer = new byte[8192];
                var stdout = new CaptureSide();
                var stderr = new CaptureSide();
                Capture saved = new("Incomplete", null, null, null);
                while (!stop.IsCancellationRequested)
                {
                    stdout.Step(process.Output, output, buffer);
                    stderr.Step(process.Error, error, buffer);
                    var update = StreamCapture(stdout.Done, stdout.Text, stderr.Done, stderr.Text);
                    if (update != saved) { saved = update; publish(saved); }
                    if (stdout.Done != null && stderr.Done != null) return saved;
                    Thread.Sleep(1);
                }
                return saved;
            }
        }

        private static bool Drain(SafeFileHandle pipe, MemoryStream target, byte[] buffer)
        {
            if (!PeekNamedPipe(pipe, IntPtr.Zero, 0, IntPtr.Zero, out uint waiting, IntPtr.Zero))
            {
                if (Marshal.GetLastWin32Error() is 109 or 232) return true;
                throw new IOException("ProcessUnavailable");
            }
            if (waiting == 0) return false;
            if (!ReadFile(pipe, buffer, Math.Min((uint)buffer.Length, waiting), out int read, IntPtr.Zero))
                throw new IOException("ProcessUnavailable");
            if (read == 0) return true;
            Custody.AppendCapture(target, buffer.AsSpan(0, read));
            return false;
        }

        private static string Quote(string value)
        {
            var text = new StringBuilder("\"");
            int slashes = 0;
            foreach (char c in value)
            {
                if (c == '\\') { slashes++; continue; }
                text.Append('\\', c == '"' ? 2 * slashes + 1 : slashes).Append(c);
                slashes = 0;
            }
            return text.Append('\\', 2 * slashes).Append('"').ToString();
        }

        private sealed record PipePair(SafeFileHandle Read, SafeFileHandle Write) : IDisposable
        {
            public void Dispose() { Read.Dispose(); Write.Dispose(); }
        }
        private static PipePair Pipe()
        {
            var sa = new Security { Length = Marshal.SizeOf<Security>(), Inherit = 1 };
            if (!CreatePipe(out var read, out var write, ref sa, 0)) throw new IOException("ProcessUnavailable");
            return new PipePair(read, write);
        }

        public sealed class WorkerChannel : IDisposable
        {
            private readonly OpenProcess worker;
            private CancellationTokenRegistration cutoffRegistration;
            private int closed;
            public Identity Identity { get; }
            public Stream Read { get; }
            public Stream Write { get; }
            internal WorkerChannel(OpenProcess worker)
            {
                this.worker = worker;
                Identity = worker.Identity;
                Read = new FileStream(worker.Output, FileAccess.Read);
                Write = new FileStream(worker.Input, FileAccess.Write);
                // Discard diagnostics by closing this endpoint; raw stderr is never evidence.
                worker.Error.Dispose();
            }
            internal void SealOn(CancellationToken cutoff) => cutoffRegistration = cutoff.Register(Dispose);

            public void Dispose()
            {
                if (Interlocked.Exchange(ref closed, 1) != 0) return;
                cutoffRegistration.Unregister();
                // Do not wait on I/O or on the independent worker.
                _ = Task.Run(() => { try { Write.Dispose(); } catch (IOException) { } });
                _ = Task.Run(() => { try { Read.Dispose(); } catch (IOException) { } });
                CloseHandle(worker.Info.Thread);
                CloseHandle(worker.Info.Process);
            }
        }

        public static Task<WorkerChannel> SpawnWorker(string exe, string script, string cwd,
            long deadline, DateTime approvedUntilUtc, CancellationToken stop) => Task.Run(() =>
        {
            var worker = StartWorker(exe, script, cwd, deadline, approvedUntilUtc, stop);
            bool queried = IsProcessInJob(worker.Info.Process, IntPtr.Zero, out bool member);
            if (!queried || member)
            {
                // Closing the pipe seals admission even if the worker has already started.
                worker.Input.Dispose();
                worker.Output.Dispose();
                worker.Error.Dispose();
                CloseHandle(worker.Info.Thread);
                CloseHandle(worker.Info.Process);
                throw new IOException(member && queried ? "AmbientJobUnsupported" : "EligibilityUnavailable");
            }
            var channel = new WorkerChannel(worker);
            channel.SealOn(stop);
            if (!stop.IsCancellationRequested && Environment.TickCount64 < deadline) return channel;
            channel.Dispose();
            throw new IOException("SupervisorUnavailable");
        });

        public static Task<WorkerChannel> SpawnReceiptReader(string exe, string script, string cwd,
            string evidence, long deadline, DateTime approvedUntilUtc, CancellationToken stop) => Task.Run(() =>
        {
            if (Path.GetFileName(script) != "Test-Portable.ps1")
                throw new IOException("EligibilityUnavailable");
            return new WorkerChannel(Create(exe, new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-File", script,
                "-SelfTest", "-Stage", "VerifyEvidence", "-PendingReceiptFixture", "-EvidenceRoot", evidence },
                cwd, null, deadline, approvedUntilUtc, stop));
        });

        public static void WatchOwnerStop(Stream caller, CancellationTokenSource stop) => _ = Task.Run(() =>
        {
            try { _ = caller.ReadByte(); } catch (IOException) { }
            try { stop.Cancel(); } catch (ObjectDisposedException) { }
        });

        public static void WatchStopMarker(string path, string run, long deadline, CancellationTokenSource stop) => _ = Task.Run(async () =>
        {
            try
            {
                var token = stop.Token;
                while (!token.IsCancellationRequested && Environment.TickCount64 < deadline)
                {
                    try
                    {
                        var read = await LocalPins.ReadAsync(path, 32, Math.Min(deadline, Environment.TickCount64 + 250), true)
                            .ConfigureAwait(false);
                        if (read.Bytes.Length == 32 && Encoding.ASCII.GetString(read.Bytes) == run) { stop.Cancel(); return; }
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    await Task.Delay(100, token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });

        public static void CreatePrivateDirectory(string path)
        {
            path = LocalPins.Canonical(path);
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User == null) throw new IOException("ProtectionUnavailable");
            string sddl = $"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{identity.User.Value})";
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var descriptor, IntPtr.Zero))
                throw new IOException("ProtectionUnavailable");
            try
            {
                var security = new Security { Length = Marshal.SizeOf<Security>(), Descriptor = descriptor };
                if (!CreateDirectoryW(path, ref security)) throw new IOException("InvalidOutputRoot");
            }
            finally { LocalFree(descriptor); }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct OsVersion
        {
            public int Size, Major, Minor, Build, Platform;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Service;
            public ushort ServiceMajor, ServiceMinor, Suite;
            public byte Product, Reserved;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct Security { public int Length; public IntPtr Descriptor; public int Inherit; }
        [StructLayout(LayoutKind.Sequential)]
        private struct Startup
        {
            public int Size;
            public IntPtr Reserved, Desktop, Title;
            public int X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
            public ushort Show, ReservedSize;
            public IntPtr ReservedPointer, Input, Output, Error;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct StartupEx { public Startup Startup; public IntPtr Attributes; }
        [StructLayout(LayoutKind.Sequential)]
        internal struct ProcessInfo { public IntPtr Process, Thread; public uint Id, ThreadId; }
        [StructLayout(LayoutKind.Sequential)]
        private struct BasicLimits
        {
            public long PerProcess, PerJob;
            public uint Flags;
            public UIntPtr MinSet, MaxSet;
            public uint ActiveLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct JobLimits
        {
            public BasicLimits Basic;
            public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct JobAccounting
        {
            public long User, Kernel, PeriodUser, PeriodKernel;
            public uint Faults, Total, Active, Terminated;
        }

        [DllImport("ntdll.dll", ExactSpelling = true)]
        private static extern int RtlGetVersion(ref OsVersion version);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool IsWow64Process2(IntPtr process, out ushort machine, out ushort native);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, ref Security sa, uint size);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool SetHandleInformation(SafeFileHandle handle, uint mask, uint flags);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr bytes);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr key, IntPtr value,
            IntPtr size, IntPtr previous, IntPtr returned);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern void DeleteProcThreadAttributeList(IntPtr list);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessW(string exe, StringBuilder command, IntPtr processSecurity,
            IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment, string cwd, ref StartupEx startup, out ProcessInfo pi);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint exit);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool TerminateProcess(IntPtr process, uint exit);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool PeekNamedPipe(SafeFileHandle pipe, IntPtr buffer, int size, IntPtr read,
            out uint available, IntPtr left);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool ReadFile(SafeFileHandle handle, byte[] buffer, uint size, out int read, IntPtr overlapped);
        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern uint GetProcessId(IntPtr handle);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, string name);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool SetInformationJobObject(SafeFileHandle job, int kind, ref JobLimits limits, uint length);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool QueryInformationJobObject(SafeFileHandle job, int kind, out JobAccounting info,
            uint length, IntPtr returned);
        [DllImport("kernel32.dll", EntryPoint = "QueryInformationJobObject", ExactSpelling = true)]
        private static extern bool QueryJobMembers(SafeFileHandle job, int kind, IntPtr info, uint length, IntPtr returned);
        [DllImport("kernel32.dll", EntryPoint = "OpenProcess", ExactSpelling = true)]
        private static extern SafeFileHandle OpenProcessHandle(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool TerminateJobObject(SafeFileHandle job, uint exit);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool DuplicateHandle(IntPtr source, SafeFileHandle handle, IntPtr target,
            out SafeFileHandle duplicate, uint access, bool inherit, uint options);
        [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint version,
            out IntPtr descriptor, IntPtr size);
        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern bool CreateDirectoryW(string path, ref Security security);
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr pointer);
    }

    // Shared reducers/codecs: no kernel, PowerShell, or file access on the model route.
    public sealed class Custody
    {
        internal static readonly UTF8Encoding Utf8 = new(false, true);
        public string Resume { get; internal set; } = "Suspended";
        public bool RootSignaled { get; private set; }
        public bool TreeEmpty { get; private set; }
        public bool CanRelease => RootSignaled && TreeEmpty;
        private int released;
        internal bool Release(Action release)
        {
            if (!CanRelease || Interlocked.Exchange(ref released, 1) != 0) return false;
            release();
            return true;
        }
        internal static void AppendCapture(MemoryStream target, ReadOnlySpan<byte> bytes)
        {
            if (target.Length + bytes.Length > 1024 * 1024) throw new IOException("Overflow");
            target.Write(bytes);
        }
        public void Observe(uint wait, bool? jobEmpty)
        {
            RootSignaled |= wait == 0;
            TreeEmpty = jobEmpty == true;
        }

        internal static string AliveBound(DateTime birth, DateTime utc, DateTime after, uint wait,
            long before, long completed, long deadline)
        {
            if (wait != 258 || utc.Kind != DateTimeKind.Utc || birth.Kind != DateTimeKind.Utc ||
                after < utc || utc <= birth || before > completed || completed >= deadline) return null;
            return utc.ToString("O");
        }

        internal static async Task<VerificationProcess.Observation> PendingSnapshot(
            VerificationProcess.Observation first, Task<string> probe, Task elapsed)
        {
            if (probe != null && !probe.IsCompleted) await Task.WhenAny(probe, elapsed).ConfigureAwait(false);
            return first with { AliveThroughUtc = probe?.IsCompletedSuccessfully == true ? probe.Result : first.AliveThroughUtc };
        }

        public static byte[] Frame(string value)
        {
            int count = Utf8.GetByteCount(value);
            if (count is <= 0 or > 65536) throw new IOException("InvalidFrame");
            var bytes = new byte[count + 4];
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(0, 4), count);
            Utf8.GetBytes(value.AsSpan(), bytes.AsSpan(4));
            return bytes;
        }

        public static string ReadFrame(Stream stream)
        {
            Span<byte> size = stackalloc byte[4];
            stream.ReadExactly(size);
            int count = BinaryPrimitives.ReadInt32LittleEndian(size);
            if (count is <= 0 or > 65536) throw new IOException("InvalidFrame");
            var bytes = new byte[count];
            stream.ReadExactly(bytes);
            return Utf8.GetString(bytes);
        }

        public static void ValidateJsonObject(string value, int depth)
        {
            using var document = JsonDocument.Parse(value, new JsonDocumentOptions { MaxDepth = depth });
            if (document.RootElement.ValueKind != JsonValueKind.Object) throw new IOException("InvalidFrame");
            Walk(document.RootElement);
            static void Walk(JsonElement element)
            {
                if (element.ValueKind == JsonValueKind.Object)
                {
                    var fields = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var field in element.EnumerateObject())
                    {
                        if (!fields.Add(field.Name)) throw new IOException("InvalidFrame");
                        Walk(field.Value);
                    }
                }
                else if (element.ValueKind == JsonValueKind.Array)
                    foreach (var item in element.EnumerateArray()) Walk(item);
            }
        }

        public static Task<string> ReadFrameAsync(Stream stream) => Task.Run(() => ReadFrame(stream));
        internal static bool BeforeCutoff(Func<long> now, long deadline, CancellationToken stop)
            => !stop.IsCancellationRequested && now() < deadline;

        public static Task WriteFrameAsync(Stream stream, string value, long deadline, CancellationToken stop)
        {
            if (!BeforeCutoff(() => Environment.TickCount64, deadline, stop))
                return Task.FromException(new IOException("SupervisorUnavailable"));
            return Task.Run(() =>
            {
            byte[] frame = Frame(value);
            if (!BeforeCutoff(() => Environment.TickCount64, deadline, stop))
                throw new IOException("SupervisorUnavailable");
            stream.Write(frame, 0, frame.Length);
            stream.Flush();
            });
        }

        public static void CheckSoftware()
        {
            static void Check(bool test, string reason) { if (!test) throw new InvalidOperationException(reason); }
            var client = new VerificationProcess.Host(26100, true, 0x8664);
            var caller = new VerificationProcess.Identity(43, "2026-01-01T10:00:00Z", 0, 0x8664);
            Check(VerificationProcess.Admission(client, caller, "Eligible") == "Eligible" &&
                VerificationProcess.Admission(client, caller, "AmbientJobUnsupported") == "AmbientJobUnsupported" &&
                VerificationProcess.Admission(client, caller, "EligibilityUnavailable") == "EligibilityUnavailable" &&
                VerificationProcess.Admission(client, caller with { ProcessMachine = 0x8664 }, "Eligible") == "WrongArchitecture" &&
                VerificationProcess.Admission(client with { Client = false }, caller, "Eligible") == "WrongArchitecture",
                "Admission did not enforce independent job and native client facts");
            var stopFirst = new VerificationProcess.Observation(caller, "Resumed", new("Overflow", null, null, null),
                false, false, null, null, "StopRequested");
            var probe = new TaskCompletionSource<string>();
            var receive = PendingSnapshot(stopFirst, probe.Task, new TaskCompletionSource<bool>().Task);
            Check(!receive.IsCompleted, "Stop notification froze the pending receipt before the probe");
            var finished = stopFirst with { RootSignaled = true, TreeEmpty = true, EndedUtc = "later exit" };
            const string bound = "2026-01-01T10:00:01Z";
            probe.SetResult(bound);
            var receipt = receive.GetAwaiter().GetResult();
            Check(receipt.Launch == finished.Launch && receipt.AliveThroughUtc == bound &&
                receipt.EndedUtc == null && !receipt.RootSignaled &&
                PendingSnapshot(stopFirst, probe.Task, Task.CompletedTask).Result == receipt &&
                PendingSnapshot(stopFirst, new TaskCompletionSource<string>().Task, Task.CompletedTask).Result.AliveThroughUtc == null,
                "Pending evidence lost a probe or borrowed a terminal exit");
            foreach (string fault in new[] { "Overflow", "InvalidUtf8", "ReadFailed" })
            {
                var sibling = VerificationProcess.StreamCapture(fault, "unvalidated", "Complete", "validated");
                var result = VerificationProcess.FinalizeCapture(sibling, null, true);
                Check(result.Status == fault && result.Stdout == null && result.Stderr == "validated" && result.ExitCode == null,
                    "One invalid stream erased the validated sibling or fabricated an exit");
            }
            var noExit = VerificationProcess.FinalizeCapture(VerificationProcess.StreamCapture("Complete", "out", "Complete", "err"), null, false);
            Check(noExit.Status == "ExitCodeUnavailable" && noExit.Stdout == "out" && noExit.Stderr == "err",
                "Unknown exit erased decoded streams");
            var owner = new Custody();
            var launch = new VerificationProcess.Identity(43, "2026-01-01T10:00:00.0000000Z", 0, 0x8664);
            var original = new VerificationProcess.Capture("Overflow", null, null, null);
            int releases = 0;
            bool Reduce(uint wait, bool? empty)
            {
                owner.Observe(wait, empty);
                return owner.Release(() => releases++);
            }
            string framed = ReadFrame(new MemoryStream(Frame("prepare")));
            Check(framed == "prepare", "Frame did not round-trip");
            using (var stream = new MemoryStream())
            using (var stop = new CancellationTokenSource())
            {
                stop.Cancel();
                Check(WriteFrameAsync(stream, "late START", long.MaxValue, stop.Token).IsFaulted &&
                    WriteFrameAsync(stream, "expired START", 0, CancellationToken.None).IsFaulted && stream.Length == 0,
                    "A sealed sender wrote a late frame");
            }
            foreach (byte[] bytes in new[] { new byte[3], new byte[] { 1, 0, 1, 0 },
                new byte[] { 2, 0, 0, 0, 1 }, new byte[] { 1, 0, 0, 0, 0xff } })
            {
                try { ReadFrame(new MemoryStream(bytes)); throw new InvalidOperationException("Bad frame accepted"); }
                catch (Exception e) when (e is IOException or DecoderFallbackException) { }
            }
            try { ValidateJsonObject("{\"sequence\":5,\"Sequence\":6}", 8); throw new InvalidOperationException("Duplicate field accepted"); }
            catch (IOException e) when (e.Message == "InvalidFrame") { }
            for (int stream = 0; stream < 2; stream++)
            {
                using var captured = new MemoryStream();
                AppendCapture(captured, new byte[1024 * 1024]);
                try { AppendCapture(captured, new byte[1]); throw new InvalidOperationException("Capture over cap accepted"); }
                catch (IOException e) when (e.Message == "Overflow") { }
                try { _ = Utf8.GetString(new byte[] { 0xc3, 0x28 }); throw new InvalidOperationException("Invalid UTF-8 accepted"); }
                catch (DecoderFallbackException) { }
            }
            Check(!Reduce(258, true) && !Reduce(uint.MaxValue, true) &&
                !Reduce(0, false) && !Reduce(0, null) && releases == 0,
                "Any unconfirmed root or job result must retain custody");
            var pending = new VerificationProcess.Observation(launch, "Resumed", original, true, false, null, null, "StopRequested");
            Check(pending.Launch == launch && pending.EndedUtc == null && pending.Capture == original,
                "Capture error erased launch or invented exit");
            var born = DateTime.Parse(launch.StartedUtc).ToUniversalTime();
            var before = born.AddSeconds(1);
            Check(AliveBound(born, before, before, 258, 3, 5, 6) == before.ToString("O") &&
                AliveBound(born, before, before, 258, 3, 6, 6) == null &&
                AliveBound(born, before, before, uint.MaxValue, 3, 5, 6) == null &&
                AliveBound(born, before, born, 258, 3, 5, 6) == null, "Alive-through evidence was not conservative");
            Check(Reduce(0, true) && !Reduce(0, true) && releases == 1, "Release not exactly once");
        }

    }

        // Exactly one record. A short write has no fallback slot that might describe
        // an older, free generation. Adopt an unresolved record only after external fencing.
        public sealed class Reservation : IDisposable
        {
            private const int Size = 512;
            private const int Body = Size - 32;
            private readonly Stream stream;
            private readonly Action flush;
            private readonly string environment;
            private Record prior, active;
            private bool sealedDispatch;
            private bool commitMayHaveOccurred;
            private readonly object admission = new();
            private sealed record Record(string Environment, long Generation, string State,
                string Run, uint Pid, string Birth);
            public long Generation => active?.Generation ?? 0;
            public bool Accepted { get; private set; }

            public static Reservation Open(string file, string environment)
            {
                // Hold the ancestry separately; the record itself must be opened exactly once,
                // with no sharing, and all validation/update must use that handle.
                var held = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
                try
                {
                    LocalPins.Verify(held.SafeFileHandle, file, false);
                    return new Reservation(held, () => held.Flush(true), environment);
                }
                catch { held.Dispose(); throw; }
            }
            private Reservation(Stream stream, Action flush, string environment)
            {
                this.stream = stream;
                this.flush = flush;
                this.environment = environment;
                prior = Read();
                if (prior.State != "Free") throw new IOException("CustodyPending");
            }
            private static bool IsId(string id) => id?.Length == 32 && id.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
            private Record Read()
            {
                if (stream.Length != Size) throw new IOException("LedgerUnavailable");
                var bytes = new byte[Size];
                stream.Position = 0;
                stream.ReadExactly(bytes);
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes.AsSpan(0, Body)), bytes.AsSpan(Body)))
                    throw new IOException("LedgerUnavailable");
                int used = Array.IndexOf(bytes, (byte)0, 0, Body);
                if (used < 1 || bytes.Skip(used).Take(Body - used).Any(value => value != 0))
                    throw new IOException("LedgerUnavailable");
                string[] fields = Custody.Utf8.GetString(bytes, 0, used).Split('\t');
                if (fields.Length != 7 || fields[0] != "IDVR1" || !IsId(fields[1]) || fields[1] != environment ||
                    !long.TryParse(fields[2], out long generation) || generation < 0 ||
                    fields[3] is not ("Free" or "Reserved" or "Accepted") || !uint.TryParse(fields[5], out uint pid) ||
                    (fields[3] == "Free" ? fields[4] != "-" || pid != 0 || fields[6] != "-"
                        : !IsId(fields[4]) || pid == 0 || !DateTime.TryParseExact(fields[6], "O", null,
                            System.Globalization.DateTimeStyles.RoundtripKind, out var birth) || birth.Kind != DateTimeKind.Utc))
                    throw new IOException("LedgerUnavailable");
                return new Record(fields[1], generation, fields[3], fields[4], pid, fields[6]);
            }
            private static byte[] Encode(Record value)
            {
                var bytes = new byte[Size];
                string text = FormattableString.Invariant($"IDVR1\t{value.Environment}\t{value.Generation}\t{value.State}\t{value.Run}\t{value.Pid}\t{value.Birth}");
                Custody.Utf8.GetBytes(text.AsSpan(), bytes.AsSpan(0, Body));
                SHA256.HashData(bytes.AsSpan(0, Body), bytes.AsSpan(Body));
                return bytes;
            }
            private void Write(Record value)
            {
                var bytes = Encode(value);
                stream.Position = 0;
                stream.Write(bytes, 0, Size);
                flush();
                if (Read() != value) throw new IOException("LedgerUnavailable");
            }
            public long Reserve(string run, VerificationProcess.Identity owner, long now, long deadline)
            {
                if (sealedDispatch || active != null || now >= deadline || !IsId(run) || owner.Pid == 0 ||
                    owner.StartedUtc == null || Read() != prior) throw new IOException("LedgerUnavailable");
                active = new Record(environment, checked(prior.Generation + 1), "Reserved", run, owner.Pid, owner.StartedUtc);
                Write(active);
                return active.Generation;
            }
            public bool Accept(string run, long generation, long deadline, CancellationToken stop)
                => AcceptCore(run, generation, () => Environment.TickCount64, deadline, stop);

            private bool AcceptCore(string run, long generation, Func<long> now, long deadline, CancellationToken stop = default)
            {
                lock (admission)
                {
                    if (sealedDispatch || commitMayHaveOccurred || active == null || run != active.Run || generation != active.Generation ||
                        !Custody.BeforeCutoff(now, deadline, stop) || Read() != active || !Custody.BeforeCutoff(now, deadline, stop))
                        return false;
                    commitMayHaveOccurred = true;
                    active = active with { State = "Accepted" };
                    Write(active);
                    return Accepted = Custody.BeforeCutoff(now, deadline, stop);
                }
            }
            public bool Reconcile(bool proof)
            {
                lock (admission)
                {
                    sealedDispatch = true;
                    if (active == null || (commitMayHaveOccurred && !proof) || Read() != active) return false;
                    Write(new Record(environment, active.Generation, "Free", "-", 0, "-"));
                    active = null;
                    return true;
                }
            }
            // Dispose does not change disposition, even if a lock unexpectedly goes away.
            public void Dispose() => stream.Dispose();

            public static void CheckSoftware()
            {
                var env = new string('a', 32);
                var run = new string('b', 32);
                var owner = new VerificationProcess.Identity(43, "2026-01-01T10:00:00.0000000Z", 0, 0x8664);
                using var storage = new MemoryStream(Encode(new Record(env, 0, "Free", "-", 0, "-")));
                var a = new Reservation(storage, () => { }, env);
                var generation = a.Reserve(run, owner, 1, 10);
                void RefuseB()
                {
                    try { _ = new Reservation(storage, () => { }, env); throw new InvalidOperationException("Competing owner admitted"); }
                    catch (IOException e) when (e.Message == "CustodyPending") { }
                }
                RefuseB(); // even a modeled lost lock cannot override the record
                if (a.AcceptCore(run, generation, () => 10, 10)) throw new InvalidOperationException("Late START admitted");
                a.Reconcile(false);
                var b = new Reservation(storage, () => { }, env);
                if (a.AcceptCore(run, generation, () => 2, 10)) throw new InvalidOperationException("Disarmed START admitted");
                string second = new string('c', 32);
                long next = b.Reserve(second, owner, 11, 20);
                if (!b.AcceptCore(second, next, () => 12, 20) || b.AcceptCore(second, next, () => 13, 20))
                    throw new InvalidOperationException("START did not commit exactly once");
                if (b.Reconcile(false)) throw new InvalidOperationException("Reconciled without teardown proof");
                RefuseB(); // missing ACK, expiration and an unresolved accepted generation
                if (!b.Reconcile(true) || b.Reconcile(true))
                    throw new InvalidOperationException("Exact generation did not reconcile once");
                long tick = 2;
                var delayed = new Reservation(storage, () => tick++, env);
                next = delayed.Reserve(run, owner, 1, 4);
                if (delayed.AcceptCore(run, next, () => tick, 4) || delayed.Reconcile(false))
                    throw new InvalidOperationException("Late durable START granted dispatch or lost its fence");
                RefuseB();
                if (!delayed.Reconcile(true)) throw new InvalidOperationException("No-dispatch reconciliation failed");
                bool failFree = false;
                using var faultStorage = new MemoryStream(Encode(new Record(env, 0, "Free", "-", 0, "-")));
                var teardown = new Reservation(faultStorage, () => { if (failFree) throw new IOException("FlushFailed"); }, env);
                next = teardown.Reserve(run, owner, 1, 4);
                if (!teardown.AcceptCore(run, next, () => 2, 4)) throw new InvalidOperationException("Setup START refused");
                failFree = true;
                try { teardown.Reconcile(true); throw new InvalidOperationException("Failed Free flush confirmed reconciliation"); }
                catch (IOException e) when (e.Message == "FlushFailed") { }
                var c = new Reservation(storage, () => throw new IOException("FlushFailed"), env);
                try { c.Reserve(run, owner, 21, 30); throw new InvalidOperationException("Failed flush authorized a reservation"); }
                catch (IOException e) when (e.Message == "FlushFailed") { }
                RefuseB();
                storage.Position = 0;
                storage.WriteByte(0xff);
                try { _ = new Reservation(storage, () => { }, env); throw new InvalidOperationException("Torn record was accepted"); }
                catch (IOException e) when (e.Message == "LedgerUnavailable") { }
                using var missing = new MemoryStream();
                try { _ = new Reservation(missing, () => { }, env); throw new InvalidOperationException("A missing ledger was provisioned"); }
                catch (IOException e) when (e.Message == "LedgerUnavailable") { }
            }

        }

            public sealed class LocalPins : IDisposable
            {
                private readonly Dictionary<string, Entry> pins = new(StringComparer.OrdinalIgnoreCase);
                private readonly List<Entry> order = new();
                private bool disposed;
                private sealed record Entry(string Path, bool Directory, SafeFileHandle Handle, string Id);
                public sealed record ReadResult(string Sha, byte[] Bytes);
                public sealed record Stage(string Digest, string Binding);
                private static readonly string[] sources =
                {
                    "scripts/PayloadLease.cs", "scripts/Publish-Portable.ps1", "tests/Test-Portable.SelfTest.ps1",
                    "tests/Test-Portable.ps1", "tests/Test-WindowsNative.ps1", "tests/VerificationCommon.ps1",
                    "tests/VerificationProcess.cs", "tests/VerificationSupervisor.SelfTest.ps1", "tests/VerificationSupervisor.ps1"
                };
                public static string[] SourceNames() => (string[])sources.Clone();

                public static string Canonical(string raw)
                {
                    if (string.IsNullOrEmpty(raw) || raw.Length < 3 || raw[1] != ':' || raw[2] != '\\' ||
                        !char.IsAsciiLetter(raw[0]) || raw.Contains('/') ||
                        raw.Length > 240 || raw.IndexOf(':', 2) != -1) throw new IOException("InvalidOutputRoot");
                    string path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw));
                    if (!string.Equals(path, Path.TrimEndingDirectorySeparator(raw), StringComparison.OrdinalIgnoreCase))
                        throw new IOException("InvalidOutputRoot");
                    foreach (string part in path.Substring(3).Split('\\'))
                        if (part.EndsWith(' ') || part.EndsWith('.') || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                            throw new IOException("InvalidOutputRoot");
                    var drive = new DriveInfo(path.Substring(0, 3));
                    if (drive.DriveType != DriveType.Fixed || drive.DriveFormat != "NTFS") throw new IOException("InvalidOutputRoot");
                    return path;
                }

                public void PinDirectory(string path) => Add(Canonical(path), true);
                public string PinDirectoryIdentity(string path) => Add(Canonical(path), true).Id;
                public void PinFile(string path) => Add(Canonical(path), false);

                private Entry Add(string path, bool directory)
                {
                    ObjectDisposedException.ThrowIf(disposed, this);
                    if (pins.TryGetValue(path, out var item))
                        return item.Directory == directory ? item : throw new IOException("InvalidOutputRoot");
                    string parent = Path.GetDirectoryName(path);
                    if (parent != null) Add(parent, true);
                    var handle = Open(path, directory);
                    try
                    {
                        var id = Verify(handle, path, directory);
                        if (parent != null && id.Substring(0, 16) != pins[parent].Id.Substring(0, 16))
                            throw new IOException("InvalidOutputRoot");
                        var held = new Entry(path, directory, handle, id);
                        order.Add(held);
                        pins.Add(path, held);
                        return held;
                    }
                    catch { handle.Dispose(); throw; }
                }
                private static SafeFileHandle Open(string path, bool directory)
                {
                    // Attribute-only access does not participate in delete
                    // sharing checks. List access makes this a rename fence.
                    var handle = CreateFileW(path, directory ? 0x81u : 0x80000000u, directory ? 3u : 1u,
                        IntPtr.Zero, 3, directory ? 0x02200000u : 0x00200000u, IntPtr.Zero);
                    if (!handle.IsInvalid) return handle;
                    handle.Dispose();
                    throw new IOException("FileUnavailable");
                }
                internal static string Verify(SafeFileHandle handle, string path, bool directory)
                {
                    if (!GetFileInformationByHandle(handle, out ByHandle attributes) ||
                        !GetFileInformationByHandleEx(handle, 18, out FileId id, 24) ||
                        (attributes.Attributes & 0x440) != 0 || ((attributes.Attributes & 0x10) != 0) != directory ||
                        (!directory && attributes.Links != 1))
                        throw new IOException("FileUnavailable");
                    var final = new StringBuilder(512);
                    uint size = GetFinalPathNameByHandleW(handle, final, (uint)final.Capacity, 0);
                    if (size == 0 || size >= final.Capacity || !string.Equals(final.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase))
                        throw new IOException("FileUnavailable");
                    return FormattableString.Invariant($"{id.Volume:x16}{id.Low:x16}{id.High:x16}");
                }

                public void Check()
                {
                    ObjectDisposedException.ThrowIf(disposed, this);
                    foreach (var held in order)
                    {
                        using var named = Open(held.Path, held.Directory);
                        if (Verify(named, held.Path, held.Directory) != held.Id) throw new IOException("FileUnavailable");
                    }
                }

                public ReadResult Read(string raw, long max, long deadline, bool materialize)
                {
                    var item = Add(Canonical(raw), false);
                    long expected = RandomAccess.GetLength(item.Handle);
                    var result = ReadChecked(expected, max, deadline, materialize, () => Environment.TickCount64,
                        (block, offset) => RandomAccess.Read(item.Handle, block, offset));
                    if (Verify(item.Handle, item.Path, false) != item.Id || Environment.TickCount64 >= deadline)
                        throw new IOException("EvidenceUnavailable");
                    return result;
                }

                private static ReadResult ReadChecked(long expected, long max, long deadline, bool materialize,
                    Func<long> clock, Func<byte[], long, int> read)
                {
                    if (expected <= 0 || expected > max) throw new IOException("EvidenceUnavailable");
                    using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    var bytes = materialize ? new byte[checked((int)expected)] : null;
                    var block = new byte[65536];
                    long total = 0;
                    for (;;)
                    {
                        if (clock() >= deadline) throw new IOException("EvidenceUnavailable");
                        int count = read(block, total);
                        if (count == 0) break;
                        if (total + count > expected) throw new IOException("EvidenceUnavailable");
                        sha.AppendData(block, 0, count);
                        if (bytes != null) block.AsSpan(0, count).CopyTo(bytes.AsSpan((int)total));
                        total += count;
                    }
                    if (total != expected || clock() >= deadline)
                        throw new IOException("EvidenceUnavailable");
                    return new ReadResult(Convert.ToHexStringLower(sha.GetHashAndReset()), bytes);
                }

                public static Task<ReadResult> ReadAsync(string path, long cap, long deadline, bool materialize) => Task.Run(() =>
                {
                    using var held = new LocalPins();
                    return held.Read(path, cap, deadline, materialize);
                });

                public static void CheckSoftware()
                {
                    long tick = 0;
                    var bytes = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
                    int ReadBytes(byte[] block, long offset)
                    {
                        int count = Math.Min(3, (int)(bytes.Length - offset));
                        bytes.AsSpan((int)offset, count).CopyTo(block);
                        return count;
                    }
                    var result = ReadChecked(16, 16, 10, true, () => tick, ReadBytes);
                    if (!result.Bytes.SequenceEqual(bytes) || result.Sha != Convert.ToHexStringLower(SHA256.HashData(bytes)))
                        throw new InvalidOperationException("Exact-cap bytes did not yield a complete hash");
                    void Refuse(long length, Func<byte[], long, int> read)
                    {
                        try { _ = ReadChecked(length, 16, 10, false, () => tick, read); }
                        catch (IOException e) when (e.Message == "EvidenceUnavailable") { return; }
                        throw new InvalidOperationException("An incomplete, changed, or late source was credited");
                    }
                    Refuse(17, ReadBytes);
                    Refuse(15, ReadBytes);
                    Refuse(16, (_, _) => 0);
                    Refuse(16, (block, offset) => { tick = 10; return ReadBytes(block, offset); });
                }

                public Stage PinStage(string directory, long deadline)
                {
                    var names = SourceNames();
                    Array.Sort(names, StringComparer.Ordinal);
                    var content = new StringBuilder();
                    var identity = new StringBuilder();
                    directory = Canonical(directory);
                    ProtectAcl(directory, true, true);
                    identity.Append(Add(directory, true).Id).Append('\n');
                    foreach (var relative in new[] { "scripts", "tests" })
                    {
                        string path = Path.Combine(directory, relative);
                        identity.Append(Add(path, true).Id).Append('\n');
                        ProtectAcl(path, true, true);
                    }
                    foreach (string relative in names)
                    {
                        var path = Path.Combine(directory, relative.Replace('/', '\\'));
                        string sha = Read(path, 1024 * 1024, deadline, false).Sha;
                        ProtectAcl(path, false, true);
                        content.Append(relative).Append('\t').Append(sha).Append('\n');
                        identity.Append(relative).Append('\t').Append(pins[path].Id).Append('\n');
                    }
                    Check();
                    return new Stage(Hash(content.ToString()), Hash(identity.ToString()));
                }

                private static string Hash(string input) => Convert.ToHexStringLower(SHA256.HashData(Custody.Utf8.GetBytes(input)));
                public static void ProtectAcl(string path, bool directory, bool immutable)
                {
                    var sec = directory ? (FileSystemSecurity)new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
                    using var account = WindowsIdentity.GetCurrent();
                    var me = account.User;
                    var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                    var admin = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    var owner = sec.GetOwner(typeof(SecurityIdentifier));
                    if (owner == null || (!owner.Equals(system) && !owner.Equals(admin) && (immutable || !owner.Equals(me))))
                        throw new IOException("ProtectionUnavailable");
                    const FileSystemRights mutations = FileSystemRights.Write | FileSystemRights.Delete |
                        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
                    foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                    {
                        if (rule.AccessControlType != AccessControlType.Allow) continue;
                        var sid = rule.IdentityReference;
                        if (sid.Equals(system) || sid.Equals(admin)) continue;
                        if ((!immutable && !sid.Equals(me)) || (immutable && (rule.FileSystemRights & mutations) != 0))
                            throw new IOException("ProtectionUnavailable");
                    }
                }

                    public static void ProtectLedgerAcl(string path)
                    {
                        ProtectAcl(path, false, false);
                        var sec = new FileInfo(path).GetAccessControl();
                        var owner = (SecurityIdentifier)sec.GetOwner(typeof(SecurityIdentifier));
                        if (owner == null || (!owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) &&
                            !owner.IsWellKnown(WellKnownSidType.LocalSystemSid))) throw new IOException("ProtectionUnavailable");
                        using var identity = WindowsIdentity.GetCurrent();
                        const FileSystemRights forbidden = FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
                        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                            if (rule.AccessControlType == AccessControlType.Allow && rule.IdentityReference.Equals(identity.User) &&
                                (rule.FileSystemRights & forbidden) != 0) throw new IOException("ProtectionUnavailable");
                    }

                public void Dispose()
                {
                    if (disposed) return;
                    disposed = true;
                    for (int i = order.Count - 1; i >= 0; i--) order[i].Handle.Dispose();
                }

                [StructLayout(LayoutKind.Sequential)]
                private struct ByHandle
                {
                    public uint Attributes, CreateLow, CreateHigh, AccessLow, AccessHigh, WriteLow, WriteHigh,
                        Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
                }
                [StructLayout(LayoutKind.Sequential)]
                private struct FileId { public ulong Volume, Low, High; }
                [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
                private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
                    uint creation, uint flags, IntPtr template);
                [DllImport("kernel32.dll", ExactSpelling = true)]
                private static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandle information);
                [DllImport("kernel32.dll", ExactSpelling = true)]
                private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, out FileId information, uint size);
                [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
                private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);
            }
}
