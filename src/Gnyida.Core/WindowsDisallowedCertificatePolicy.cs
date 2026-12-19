using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Gnyida.Core
{
    /// <summary>Identifies certificates explicitly disallowed by the machine certificate store.</summary>
    internal static class WindowsDisallowedCertificatePolicy
    {
        internal static string Identity(byte[] encodedCertificate)
        {
            using var sha = SHA256.Create();
            return Convert.ToBase64String(sha.ComputeHash(encodedCertificate));
        }

        internal static HashSet<string> ReadMachineIdentities()
        {
            var identities = new HashSet<string>(StringComparer.Ordinal);
            using var store = new X509Store(StoreName.Disallowed, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var cert in store.Certificates)
            {
                using (cert) identities.Add(Identity(cert.RawData));
            }
            return identities;
        }

        internal static bool IsMachineDisallowed(byte[] encodedCertificate)
        {
            using var store = new X509Store(StoreName.Disallowed, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var cert in store.Certificates)
            {
                using (cert)
                    if (cert.RawData.SequenceEqual(encodedCertificate)) return true;
            }
            return false;
        }
    }
}
