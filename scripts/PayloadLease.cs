using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace InferenceDoctor.Verification
{
    // Not a sandbox: directory membership is checked, not locked. The caller owns staging.
    public sealed class PayloadLease : IDisposable
    {
        private readonly Dictionary<string, Entry> entries = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<Entry> order = new();
        private readonly string root;
        private readonly bool exact;
        private readonly Dictionary<string, string> expected = new(StringComparer.OrdinalIgnoreCase);
        private bool invalid;
        private bool disposed;

        private sealed record Entry(string Path, bool Directory, SafeFileHandle Handle, FileIdentity Identity);

        public PayloadLease(string path, IDictionary<string, string> inventory, bool exact)
        {
            if (!OperatingSystem.IsWindows()) throw new IOException("PayloadProtectionUnavailable");
            root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            this.exact = exact;
            try
            {
                foreach (var item in inventory)
                {
                    if (item.Key.Length == 0 || item.Key.Contains('\\') || item.Key.Contains(':') ||
                        Array.Exists(item.Key.Split('/'), piece => piece is "" or "." or ".."))
                        throw new IOException("PayloadDrift");
                    expected.Add(item.Key, item.Value);
                }
                PinDirectory(root);
                if (exact) CheckMembership();
                foreach (var name in expected.Keys)
                {
                    var full = Path.Combine(root, name);
                    PinDirectory(Path.GetDirectoryName(full));
                    Pin(full, false);
                }
                Check();
            }
            catch { Dispose(); throw; }
        }

        private void PinDirectory(string path)
        {
            if (entries.ContainsKey(path)) return;
            var parent = Path.GetDirectoryName(path);
            if (parent == null)
            {
                if (path.Length != 3 || path[1] != ':' || GetDriveTypeW(path) != 3)
                    throw new IOException("PayloadProtectionUnavailable");
            }
            else PinDirectory(parent);
            Pin(path, true);
        }

        private void Pin(string path, bool directory)
        {
            var handle = Open(path, directory);
            try
            {
                var identity = Identity(handle, directory);
                if (order.Count != 0 && order[0].Identity.Volume != identity.Volume)
                    throw new IOException("PayloadDrift");
                var entry = new Entry(path, directory, handle, identity);
                entries.Add(path, entry);
                order.Add(entry);
            }
            catch { handle.Dispose(); throw; }
        }

        private static SafeFileHandle Open(string path, bool directory)
        {
            var handle = CreateFileW(path, directory ? 0x81u : 0x80000000u,
                directory ? 3u : 1u, IntPtr.Zero, 3,
                directory ? 0x02200000u : 0x00200000u, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new IOException(error is 2 or 3 ? "PayloadDrift" : "PayloadProtectionUnavailable",
                    new Win32Exception(error));
            }
            return handle;
        }

        private static FileIdentity Identity(SafeFileHandle handle, bool directory)
        {
            if (!GetAttributes(handle, 9, out var tags, 8) ||
                !GetIdentity(handle, 18, out var identity, 24))
                throw new IOException("PayloadProtectionUnavailable");
            if ((tags.Attributes & (0x400 | 0x40)) != 0 ||
                ((tags.Attributes & 0x10) != 0) != directory)
                throw new IOException("PayloadDrift");
            return identity;
        }

        private void CheckMembership()
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var dirs = new Stack<string>();
            var expectedDirs = new HashSet<string>(StringComparer.Ordinal);
            foreach (var file in expected.Keys)
            {
                var part = file;
                while (part.Contains('/'))
                {
                    part = part.Substring(0, part.LastIndexOf('/'));
                    expectedDirs.Add(part);
                }
            }
            dirs.Push(root);
            while (dirs.Count > 0)
            {
                foreach (var full in Directory.EnumerateFileSystemEntries(dirs.Pop()))
                {
                    var attr = File.GetAttributes(full);
                    var name = Path.GetRelativePath(root, full).Replace('\\', '/');
                    if ((attr & FileAttributes.ReparsePoint) != 0) throw new IOException("PayloadDrift");
                    if ((attr & FileAttributes.Directory) != 0)
                    {
                        if (!expectedDirs.Contains(name)) throw new IOException("PayloadDrift");
                        PinDirectory(full);
                        dirs.Push(full);
                    }
                    else if (!seen.Add(name)) throw new IOException("PayloadDrift");
                }
            }
            if (!seen.SetEquals(expected.Keys)) throw new IOException("PayloadDrift");
        }

        public void Check()
        {
            if (invalid || disposed) throw new IOException("PayloadProtectionUnavailable");
            try
            {
                foreach (var entry in order)
                {
                    using var named = Open(entry.Path, entry.Directory);
                    if (!entry.Identity.Equals(Identity(named, entry.Directory)))
                        throw new IOException("PayloadDrift");
                }
                if (exact) CheckMembership();
                foreach (var pair in expected)
                {
                    using var stream = Read(pair.Key);
                    if (!String.Equals(Convert.ToHexString(SHA256.HashData(stream)), pair.Value,
                        StringComparison.OrdinalIgnoreCase)) throw new IOException("PayloadDrift");
                }
            }
            catch (Exception e)
            {
                invalid = true;
                if (e.Message is "PayloadDrift" or "PayloadProtectionUnavailable") throw;
                throw new IOException(e is FileNotFoundException or DirectoryNotFoundException
                    ? "PayloadDrift" : "PayloadProtectionUnavailable", e);
            }
        }

        public Stream Read(string name)
        {
            if (invalid || disposed || !expected.ContainsKey(name))
                throw new IOException("PayloadProtectionUnavailable");
            // Borrow the underlying handle without closing it when the stream is disposed.
            // Sequential callers own the lease for the full lifetime of the borrowed stream.
            return new HeldReadStream(entries[Path.Combine(root, name)].Handle);
        }

        private sealed class HeldReadStream(SafeFileHandle handle) : Stream
        {
            private long position;
            public override bool CanRead => true;
            public override bool CanSeek => true;
            public override bool CanWrite => false;
            public override long Length => RandomAccess.GetLength(handle);
            public override long Position { get => position; set => position = value >= 0 ? value : throw new IOException(); }
            public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
            public override int Read(Span<byte> buffer)
            {
                int count = RandomAccess.Read(handle, buffer, position);
                position += count;
                return count;
            }
            public override long Seek(long offset, SeekOrigin origin) => Position = checked(offset + (origin switch
            {
                SeekOrigin.Begin => 0, SeekOrigin.Current => position, SeekOrigin.End => Length,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            }));
            public override void Flush() { }
            public override void SetLength(long value) => throw new NotSupportedException();
            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            for (int i = order.Count - 1; i >= 0; --i) order[i].Handle.Dispose();
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct AttributeTag { public uint Attributes, Tag; }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileIdentity : IEquatable<FileIdentity>
        {
            public ulong Volume, Low, High;
            public bool Equals(FileIdentity other) => Volume == other.Volume && Low == other.Low && High == other.High;
        }

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
            uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint GetDriveTypeW(string path);

        [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
        private static extern bool GetIdentity(SafeFileHandle handle, int type, out FileIdentity info, uint size);

        [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", SetLastError = true)]
        private static extern bool GetAttributes(SafeFileHandle handle, int type, out AttributeTag info, uint size);
    }
}
