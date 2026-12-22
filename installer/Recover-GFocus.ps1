# Run elevated after uninstall. This only targets GFocus's reserved WFP keys.
$ErrorActionPreference = 'Stop'
if (Get-Service -Name Gnyida,GnyidaGuard -ErrorAction SilentlyContinue | Where-Object Status -ne Stopped) {
    throw 'Gnyida is still running. Finish uninstall before recovery.'
}
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class GFocusRecovery {
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr server, uint auth, IntPtr identity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
    static void Check(uint status) {
        if (status != 0) throw new InvalidOperationException("WFP error 0x" + status.ToString("X8"));
    }
    public static void Remove() {
        IntPtr engine;
        Check(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out engine));
        try {
            Guid layer = new Guid("6b1d2f4e-8a37-4c95-b0e2-3f7a9c5d1e00");
            byte[] bytes = layer.ToByteArray();
            uint failure = 0;
            for (int i = 1; i <= 2048; i++) {
                bytes[14] = (byte)(i >> 8);
                bytes[15] = (byte)i;
                Guid key = new Guid(bytes);
                uint result = FwpmFilterDeleteByKey0(engine, ref key);
                if (result != 0 && result != 0x80320003) failure = result;
            }
            Check(failure);
            uint deleted = FwpmSubLayerDeleteByKey0(engine, ref layer);
            if (deleted != 0x80320007) Check(deleted);
        } finally { FwpmEngineClose0(engine); }
    }
}
"@
[GFocusRecovery]::Remove()
Write-Output 'GFocus persistent filters removed or already absent.'
