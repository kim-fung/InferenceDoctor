using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace InferenceDoctor;

internal sealed unsafe partial class WindowsLocalFile(Action<int>? heldDirectory = null) : ILocalFile
{
    private const uint ShareRead = 1, ShareWrite = 2, Synchronize = 0x00100000, ReadAttributes = 0x80;
    private const uint Directory = 1, NonDirectory = 0x40, Synchronous = 0x20, OpenReparsePoint = 0x00200000;
    private const uint DirectoryAttribute = 0x10, ReparseAttribute = 0x400;

    public InputStatus TryOpen(string path, CancellationToken token, out ILocalLogHandle? handle)
    {
        handle = null;
        if (!OperatingSystem.IsWindows())
            return InputStatus.Unavailable;

        Span<char> mapping = stackalloc char[4096];
        uint count;
        fixed (char* buffer = mapping)
            count = QueryDosDevice(path[..2], buffer, (uint)mapping.Length);
        if (count == 0)
            return InputStatus.Unavailable;
        var end = mapping[..(int)count].IndexOf('\0');
        if (end < 0)
            return InputStatus.Unavailable;
        var target = mapping[..end];
        const string prefix = @"\Device\HarddiskVolume";
        if (!target.StartsWith(prefix.AsSpan(), StringComparison.OrdinalIgnoreCase) || target.Length <= prefix.Length ||
            !uint.TryParse(target[prefix.Length..], System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out _))
            return InputStatus.UnsafePath;

        List<SafeFileHandle> directories = [];
        SafeFileHandle? file = null;
        try
        {
            token.ThrowIfCancellationRequested();
            var status = Open(target.ToString() + "\\", null, directory: true, out var root);
            if (status != InputStatus.Ready)
                return status;
            directories.Add(root!);
            if (!LocalDisk(root!) || !Ordinary(root!, true))
                return InputStatus.UnsafePath;
            var parts = path[3..].Split('\\');
            for (var index = 0; index < parts.Length; index++)
            {
                token.ThrowIfCancellationRequested();
                var parent = directories[^1];
                var isDirectory = index != parts.Length - 1;
                status = Open(parts[index], parent, isDirectory, out var next);
                if (status != InputStatus.Ready)
                    return status;
                if (isDirectory)
                    directories.Add(next!);
                else
                    file = next;
                if (!Ordinary(next!, isDirectory))
                    return InputStatus.UnsafePath;
                if (isDirectory)
                    heldDirectory?.Invoke(index + 1);
            }
            handle = new OpenLog(file!, [.. directories]);
            file = null;
            directories.Clear();
            return InputStatus.Ready;
        }
        finally
        {
            file?.Dispose();
            foreach (var directory in directories)
                directory.Dispose();
        }
    }

    private static InputStatus Open(string name, SafeFileHandle? parent, bool directory, out SafeFileHandle? handle)
    {
        fixed (char* text = name)
        {
            var unicode = new UnicodeString(checked((ushort)(name.Length * 2)), text);
            var attributes = new ObjectAttributes(&unicode, parent?.DangerousGetHandle() ?? 0);
            var status = NtOpenFile(out var candidate,
                Synchronize | ReadAttributes | (directory ? 0x20u : 1u), &attributes, out _,
                directory ? ShareRead | ShareWrite : ShareRead, (directory ? Directory : NonDirectory) | Synchronous | OpenReparsePoint);
            GC.KeepAlive(parent);
            if (status >= 0 && !candidate.IsInvalid)
            {
                handle = candidate;
                return InputStatus.Ready;
            }
            candidate?.Dispose();
            handle = null;
            return unchecked((uint)status) switch
            {
                0xC0000034 or 0xC000003A or 0xC000000F => InputStatus.Missing,
                0xC0000022 => InputStatus.Denied,
                0xC0000043 or 0xC0000054 => InputStatus.Busy,
                0xC000050B or 0xC00000BA or 0xC0000103 or 0xC0000033 => InputStatus.UnsafePath,
                _ => InputStatus.Unavailable
            };
        }
    }

    private static bool LocalDisk(SafeFileHandle root)
    {
        DeviceInfo info = default;
        return NtQueryVolumeInformationFile(root, out _, &info, (uint)sizeof(DeviceInfo), 4) >= 0 &&
            info.DeviceType == 7 && (info.Characteristics & 0x10) == 0;
    }

    private static bool Ordinary(SafeFileHandle handle, bool directory)
    {
        AttributeTag tag = default;
        return GetFileType(handle) == 1 && GetFileInformationByHandleEx(handle, 9, &tag, (uint)sizeof(AttributeTag)) &&
            (tag.Attributes & ReparseAttribute) == 0 && ((tag.Attributes & DirectoryAttribute) != 0) == directory;
    }

    private sealed class OpenLog(SafeFileHandle file, SafeFileHandle[] ancestors) : ILocalLogHandle
    {
        public Stream Content { get; } = new FileStream(file, FileAccess.Read);

        public bool TryGetIdentity(out LocalFileIdentity identity)
        {
            FileId id = default;
            BasicInfo basic = default;
            StandardInfo standard = default;
            if (GetFileInformationByHandleEx(file, 18, &id, (uint)sizeof(FileId)) &&
                GetFileInformationByHandleEx(file, 0, &basic, (uint)sizeof(BasicInfo)) &&
                GetFileInformationByHandleEx(file, 1, &standard, (uint)sizeof(StandardInfo)) &&
                standard.Directory == 0 && standard.DeletePending == 0)
            {
                identity = new(id.Volume, id.Low, id.High, standard.EndOfFile, basic.Write, basic.Change);
                return true;
            }
            identity = default;
            return false;
        }

        public void Dispose()
        {
            try { Content.Dispose(); }
            finally
            {
                foreach (var ancestor in ancestors)
                    ancestor.Dispose();
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)] private struct UnicodeString(ushort size, char* text) { public ushort Size = size, Capacity = size; public char* Text = text; }
    [StructLayout(LayoutKind.Sequential)] private struct ObjectAttributes(UnicodeString* name, nint parent)
    {
        public uint Size = (uint)sizeof(ObjectAttributes);
        public nint Root = parent;
        public UnicodeString* Name = name;
        public uint Attributes = 0x1040; // OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE
        public nint SecurityDescriptor = 0, SecurityQualityOfService = 0;
    }
    [StructLayout(LayoutKind.Sequential)] private struct IoStatusBlock { public nint Status; public nuint Information; }
    [StructLayout(LayoutKind.Sequential)] private struct AttributeTag { public uint Attributes, Tag; }
    [StructLayout(LayoutKind.Sequential)] private struct DeviceInfo { public uint DeviceType, Characteristics; }
    [StructLayout(LayoutKind.Sequential)] private struct FileId { public ulong Volume, Low, High; }
    [StructLayout(LayoutKind.Sequential)] private struct BasicInfo { public long Created, Access, Write, Change; public uint Attributes; }
    [StructLayout(LayoutKind.Sequential)] private struct StandardInfo { public long AllocationSize, EndOfFile; public uint Links; public byte DeletePending, Directory; }

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint QueryDosDevice(string device, char* target, uint capacity);
    [LibraryImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int NtOpenFile(out SafeFileHandle handle, uint access, ObjectAttributes* attributes,
        out IoStatusBlock status, uint share, uint options);
    [LibraryImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int NtQueryVolumeInformationFile(SafeFileHandle handle, out IoStatusBlock status,
        DeviceInfo* info, uint length, int informationClass);
    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetFileType(SafeFileHandle handle);
    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass, void* info, uint size);
}
