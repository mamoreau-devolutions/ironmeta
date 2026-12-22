using System.Runtime.InteropServices;
using Devolutions.Sspi;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>
/// A <c>SecHandle</c> in native memory, so that its address stays the same for its whole life. The native library writes
/// to it even when it fails, so releasing it always looks at what it holds.
/// </summary>
internal abstract unsafe class SafeSecHandle : SafeHandle
{
    protected SafeSecHandle(SspiLibrary library)
        : base(0, ownsHandle: true)
    {
        Library = library;
        SetHandle((nint)NativeMemory.AllocZeroed((nuint)sizeof(SecHandle)));
    }

    /// <summary>The library that fills this handle and frees it.</summary>
    internal SspiLibrary Library { get; }

    public override bool IsInvalid => handle == 0;

    /// <summary>Only between <c>DangerousAddRef</c> and <c>DangerousRelease</c>: see <see cref="Lease"/>.</summary>
    internal SecHandle* Pointer => (SecHandle*)handle;

    /// <summary>Keeps the handle alive during a native call, also when it is disposed meanwhile.</summary>
    internal Lease Use() => new(this);

    protected sealed override bool ReleaseHandle()
    {
        Release(Pointer);
        NativeMemory.Free(Pointer);
        return true;
    }

    protected abstract void Release(SecHandle* pointer);

    internal readonly ref struct Lease
    {
        private readonly SafeSecHandle _owner;

        internal Lease(SafeSecHandle owner)
        {
            var added = false;
            owner.DangerousAddRef(ref added);
            _owner = owner;
        }

        internal SecHandle* Pointer => _owner.Pointer;

        public void Dispose() => _owner.DangerousRelease();
    }
}

/// <summary>A security context. Empty until the first authentication step.</summary>
internal sealed unsafe class SafeContextHandle(SspiLibrary library) : SafeSecHandle(library)
{
    protected override void Release(SecHandle* pointer) => _ = Library.DeleteContext(pointer);
}

/// <summary>Credentials registered with the native library, which keeps its own copy of them.</summary>
internal sealed unsafe class SafeCredentialsHandle(SspiLibrary library) : SafeSecHandle(library)
{
    protected override void Release(SecHandle* pointer) => _ = Library.FreeCredentials(pointer);
}
