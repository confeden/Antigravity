using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

// Executed only in the owned metadata child. Never activate the registry class.
public sealed class DesktopRelayActivation : IDisposable
{
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private struct ActCtx
    {
        internal uint Size, Flags;
        internal string Source;
        internal ushort Architecture, Language;
        internal string Directory, Resource, Application;
        internal IntPtr Module;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AssemblyData
    {
        internal IntPtr Information, Section;
        internal uint SectionLength;
        internal IntPtr Global;
        internal uint GlobalLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SectionData
    {
        internal uint Size, Format;
        internal IntPtr Data;
        internal uint Length;
        internal IntPtr Global;
        internal uint GlobalLength;
        internal IntPtr SectionBase;
        internal uint TotalLength;
        internal IntPtr Context;
        internal uint Roster, Flags;
        internal AssemblyData Metadata;
    }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern IntPtr CreateActCtxW(ref ActCtx context);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool ActivateActCtx(IntPtr context, out UIntPtr cookie);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool DeactivateActCtx(uint flags, UIntPtr cookie);
    [DllImport("kernel32.dll")]
    private static extern void ReleaseActCtx(IntPtr context);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool FindActCtxSectionGuid(uint flags, IntPtr reserved, uint section, ref Guid key, ref SectionData data);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool FindActCtxSectionStringW(uint flags, IntPtr reserved, uint section, string key, ref SectionData data);
    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(ref Guid clsid, IntPtr outer, uint context, ref Guid iid, out IntPtr instance);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool SetDefaultDllDirectories(uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string module);
    [DllImport("kernel32.dll", EntryPoint="GetModuleHandleExW", SetLastError=true)]
    private static extern bool ModuleFromAddress(uint flags, IntPtr address, out IntPtr module);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern uint GetModuleFileNameW(IntPtr module, StringBuilder name, uint size);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, byte[] data, uint size);

    private const string DllName = "taskschd.dll";
    private IntPtr handle;
    private UIntPtr cookie;
    private bool active;
    private object service;
    public object Service { get { return service; } }

    public DesktopRelayActivation(string manifest, string stagedDll, string nativeId)
    {
        if (!SetDefaultDllDirectories(0x800)) throw Error("System32-only DLL search");
        if (GetModuleHandleW(DllName) != IntPtr.Zero) throw new InvalidOperationException("Task Scheduler module already loaded");
        var clsid = new Guid("0f87369f-a4e5-4cfc-bd3e-73e6154572dd");
        var taskService = new Guid("2faba4c7-4da9-4013-9697-20cc3fd40f85");
        var context = new ActCtx { Size=(uint)Marshal.SizeOf(typeof(ActCtx)), Flags=4,
            Source=manifest, Directory=Environment.SystemDirectory };
        handle = CreateActCtxW(ref context);
        if (handle.ToInt64() == -1) throw Error("CreateActCtx");
        try
        {
            if (!ActivateActCtx(handle, out cookie)) throw Error("ActivateActCtx");
            active = true;
            var data = Section();
            if (!FindActCtxSectionGuid(1, IntPtr.Zero, 4, ref clsid, ref data)) throw Error("Task Scheduler class in activation context");
            RequireOwnContext(data.Context);
            data = Section();
            if (!FindActCtxSectionStringW(1, IntPtr.Zero, 2, DllName, ref data)) throw Error("Task Scheduler DLL in activation context");
            RequireOwnContext(data.Context);
            IntPtr instance;
            int result = CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref taskService, out instance);
            if (result < 0) Marshal.ThrowExceptionForHR(result);
            if (instance == IntPtr.Zero) throw new InvalidOperationException("Task Scheduler interface absent");
            try
            {
                VerifyModule(instance, stagedDll, nativeId);
                service = Marshal.GetObjectForIUnknown(instance);
            }
            finally { Marshal.Release(instance); }
        }
        catch { Dispose(); throw; }
    }

    private static SectionData Section() { return new SectionData { Size=(uint)Marshal.SizeOf(typeof(SectionData)) }; }
    private static Win32Exception Error(string operation) { return new Win32Exception(Marshal.GetLastWin32Error(), operation); }

    private void RequireOwnContext(IntPtr observed)
    {
        try
        {
            if (observed != handle) throw new InvalidOperationException("Task Scheduler mapping belongs to a different activation context");
        }
        finally { if (observed != IntPtr.Zero) ReleaseActCtx(observed); }
    }

    private static void VerifyModule(IntPtr instance, string expectedPath, string expectedId)
    {
        var vtable = Marshal.ReadIntPtr(instance);
        IntPtr folder, connect;
        // SDK ITaskService vtable indices after IUnknown and IDispatch.
        if (!ModuleFromAddress(6, Marshal.ReadIntPtr(vtable, 7 * IntPtr.Size), out folder)
            || !ModuleFromAddress(6, Marshal.ReadIntPtr(vtable, 10 * IntPtr.Size), out connect)
            || folder != connect) throw new InvalidOperationException("Task Scheduler interface module is ambiguous");
        var filename = new StringBuilder(32768);
        uint length = GetModuleFileNameW(connect, filename, (uint)filename.Capacity);
        if (length == 0 || length >= filename.Capacity
            || !String.Equals(filename.ToString(), expectedPath, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Task Scheduler interface did not originate from the qualified private DLL");
        using (var file = new FileStream(expectedPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var identity = new byte[24];
            if (!GetFileInformationByHandleEx(file.SafeFileHandle, 18, identity, 24)) throw Error("Task Scheduler loaded native identity");
            var wire = BitConverter.ToString(identity).Replace("-", "").ToLowerInvariant();
            if (!String.Equals(wire, expectedId, StringComparison.Ordinal))
                throw new InvalidOperationException("Task Scheduler loaded native identity changed");
        }
    }

    public void Dispose()
    {
        try
        {
            if (service != null) { Marshal.FinalReleaseComObject(service); service=null; }
        }
        finally
        {
            try
            {
                if (active && !DeactivateActCtx(0, cookie)) throw Error("DeactivateActCtx");
                active = false;
            }
            finally
            {
                if (handle != IntPtr.Zero && handle.ToInt64() != -1) { ReleaseActCtx(handle); handle=IntPtr.Zero; }
            }
        }
    }
}
