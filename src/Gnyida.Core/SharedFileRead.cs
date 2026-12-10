using System.IO;

namespace Gnyida.Core
{
    /// <summary>
    /// Read-only opens of files Gnyida does not own (a process image, a loaded module, a shortcut).
    /// <see cref="File.OpenRead"/> and <see cref="File.ReadAllBytes"/> use FileShare.Read, which denies
    /// every other writer and deleter while the handle is open. An installer (Git, Inno Setup, NSIS) that is
    /// still writing, renaming or deleting its freshly extracted temp executable then fails with Win32 error 32,
    /// "the process cannot access the file because it is being used by another process". These helpers
    /// share read, write and delete so inspecting a file never blocks the program that owns it.
    /// </summary>
    internal static class SharedFileRead
    {
        public static FileStream OpenRead(string path)
            => new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

        public static byte[] ReadAllBytes(string path)
        {
            using var fs = OpenRead(path);
            using var ms = new MemoryStream(fs.CanSeek && fs.Length <= int.MaxValue ? (int)fs.Length : 0);
            fs.CopyTo(ms);
            return ms.ToArray();
        }
    }
}
