using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Devolutions.IronSspi.Windows;

/// <summary>
/// A <see cref="SecHandle"/> in native memory, so that its address stays the same for its whole life. Windows may write to it
/// even when a call fails, so releasing it looks at what it holds.
/// </summary>
[SupportedOSPlatform("windows")]
internal abstract unsafe class SafeSecHandle : SafeHandle
{
    protected SafeSecHandle()
        : base(0, ownsHandle: true) => SetHandle((nint)NativeMemory.AllocZeroed((nuint)sizeof(SecHandle)));

    public override bool IsInvalid => handle == 0;

    /// <summary>Keeps the handle alive during a call, also when it is disposed meanwhile.</summary>
    internal Lease Use() => new(this);

    protected sealed override bool ReleaseHandle()
    {
        var pointer = (SecHandle*)handle;
        if (pointer->IsSet)
        {
            Release(pointer);
        }

        NativeMemory.Free(pointer);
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

        internal SecHandle* Pointer => (SecHandle*)_owner.handle;

        public void Dispose() => _owner.DangerousRelease();
    }
}

/// <summary>A security context. Empty until the first step.</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class SafeContextHandle : SafeSecHandle
{
    protected override void Release(SecHandle* pointer) => _ = Secur32.DeleteSecurityContext(pointer);
}

/// <summary>The credentials of a user.</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class SafeCredentialsHandle : SafeSecHandle
{
    protected override void Release(SecHandle* pointer) => _ = Secur32.FreeCredentialsHandle(pointer);
}
