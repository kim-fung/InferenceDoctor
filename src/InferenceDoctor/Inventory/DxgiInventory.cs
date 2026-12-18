using System.Runtime.InteropServices;

namespace InferenceDoctor;

internal enum InventoryAvailability { Complete, Incomplete, Unavailable }
internal readonly record struct AdapterEvidence(int Ordinal, bool IsSoftware, ulong? DedicatedVideoBytes, ulong? SharedSystemBytes);
internal readonly record struct InventorySnapshot(InventoryAvailability Availability, IReadOnlyList<AdapterEvidence> Adapters)
{
    internal static InventorySnapshot Unavailable => new(InventoryAvailability.Unavailable, []);
}

internal readonly record struct AdapterDescriptor(uint Flags, ulong? DedicatedVideoBytes, ulong? SharedSystemBytes);

internal interface IDxgiSession : IDisposable
{
    int ReadAdapter(uint index, out AdapterDescriptor descriptor);
}

internal static partial class DxgiInventory
{
    private const int NotFound = unchecked((int)0x887A0002);
    internal static InventorySnapshot Collect() => Collect(OperatingSystem.IsWindows() ? NativeSession.Open() : null);

    internal static InventorySnapshot Collect(IDxgiSession? session)
    {
        if (session is null)
            return InventorySnapshot.Unavailable;

        using (session)
        {
            List<AdapterEvidence> adapters = [];
            for (uint index = 0; index < 256; index++)
            {
                var result = session.ReadAdapter(index, out var descriptor);
                if (result == NotFound)
                    return new(InventoryAvailability.Complete, adapters);
                if (result < 0)
                    return new(InventoryAvailability.Incomplete, adapters);
                adapters.Add(new((int)index + 1, (descriptor.Flags & 2) != 0,
                    descriptor.DedicatedVideoBytes, descriptor.SharedSystemBytes));
            }
            return new(InventoryAvailability.Incomplete, adapters);
        }
    }

    internal static int[] GetDescriptorLayout() =>
        [Marshal.SizeOf<DxgiAdapterDesc1>(),
         (int)Marshal.OffsetOf<DxgiAdapterDesc1>(nameof(DxgiAdapterDesc1.DedicatedVideoMemory)),
         (int)Marshal.OffsetOf<DxgiAdapterDesc1>(nameof(DxgiAdapterDesc1.DedicatedSystemMemory)),
         (int)Marshal.OffsetOf<DxgiAdapterDesc1>(nameof(DxgiAdapterDesc1.SharedSystemMemory)),
         (int)Marshal.OffsetOf<DxgiAdapterDesc1>(nameof(DxgiAdapterDesc1.AdapterLuid)),
         (int)Marshal.OffsetOf<DxgiAdapterDesc1>(nameof(DxgiAdapterDesc1.Flags))];

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct DxgiAdapterDesc1
    {
        public fixed ushort Description[128];
        public uint VendorId, DeviceId, SubSysId, Revision;
        public nuint DedicatedVideoMemory, DedicatedSystemMemory, SharedSystemMemory;
        public Luid AdapterLuid;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [LibraryImport("dxgi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CreateDXGIFactory1(in Guid iid, out nint factory);

    private sealed unsafe class NativeSession(nint factory) : IDxgiSession
    {
        private nint factory = factory;

        internal static NativeSession? Open()
        {
            var iid = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
            try
            {
                var result = CreateDXGIFactory1(in iid, out var factory);
                return result >= 0 && factory != 0 ? new NativeSession(factory) : null;
            }
            catch (DllNotFoundException) { return null; }
            catch (EntryPointNotFoundException) { return null; }
        }

        public int ReadAdapter(uint index, out AdapterDescriptor descriptor)
        {
            const int failure = unchecked((int)0x80004005);
            descriptor = default;
            var enumerate = (delegate* unmanaged[Stdcall]<nint, uint, nint*, int>)Slot(factory, 12);
            nint adapter = 0;
            var result = enumerate(factory, index, &adapter);
            if (result < 0)
                return result;
            if (adapter == 0)
                return failure;
            try
            {
                var getDesc = (delegate* unmanaged[Stdcall]<nint, DxgiAdapterDesc1*, int>)Slot(adapter, 10);
                DxgiAdapterDesc1 raw = default;
                result = getDesc(adapter, &raw);
                if (result < 0)
                    return result == NotFound ? failure : result;
                descriptor = new(raw.Flags, raw.DedicatedVideoMemory, raw.SharedSystemMemory);
                return result;
            }
            finally { Release(adapter); }
        }

        public void Dispose()
        {
            if (factory != 0)
                Release(Interlocked.Exchange(ref factory, 0));
        }

        private static nint Slot(nint instance, int index) => (*(nint**)instance)[index];
        private static void Release(nint instance) =>
            ((delegate* unmanaged[Stdcall]<nint, uint>)Slot(instance, 2))(instance);
    }
}
