using System;
using System.Security.Cryptography;
namespace Gnyida.Core
{
    /// <summary>
    /// Windows data protection through the framework's <see cref="ProtectedData"/>, which makes the same operating-system
    /// call the hand-written copies in the stores used to make, with the same blob format (existing files still decrypt).
    ///
    /// Why not a direct import of the native functions: Gnyida.Core carried three private copies of the crypt32 declarations.
    /// A decrypt-data import in an unsigned assembly is one of the strongest features reputation engines use to label
    /// credential stealers, and the framework call keeps the import in a signed Microsoft assembly instead.
    /// It also removes a heap mismatch: one copy released the system-allocated output with the wrong free function.
    /// </summary>
    internal static class Dpapi
    {
        /// <summary>Encrypts <paramref name="data"/>, or returns null when the operating system refuses.</summary>
        internal static byte[]? TryProtect(byte[] data, DataProtectionScope scope)
        {
            try { return ProtectedData.Protect(data, null, scope); }
            catch (CryptographicException) { return null; }
        }
        /// <summary>Decrypts <paramref name="data"/>, or returns null when it is not a valid blob for this scope.</summary>
        internal static byte[]? TryUnprotect(byte[] data, DataProtectionScope scope)
        {
            try { return ProtectedData.Unprotect(data, null, scope); }
            catch (CryptographicException) { return null; }
        }
    }
}
