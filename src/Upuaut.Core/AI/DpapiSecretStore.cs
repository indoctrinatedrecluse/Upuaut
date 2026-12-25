using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Upuaut.Core.AI;

/// <summary>Abstraction for protecting and unprotecting API keys at rest.</summary>
public interface ISecretProtector
{
    string Protect(string plaintext);
    string Unprotect(string protectedValue);
}

/// <summary>Current-user Windows DPAPI secret store. Zeroes intermediate plaintext buffers in memory.</summary>
public sealed class DpapiSecretStore : ISecretProtector
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Upuaut.LogLab.LocalAssistant.v1");

    public string Protect(string plaintext)
    {
        ArgumentException.ThrowIfNullOrEmpty(plaintext);
        var protectedBytes = TransformDpapi(Encoding.UTF8.GetBytes(plaintext), protect: true);
        try
        {
            return Convert.ToBase64String(protectedBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }

    public string Unprotect(string protectedValue)
    {
        ArgumentException.ThrowIfNullOrEmpty(protectedValue);
        byte[]? clearBytes = null;
        try
        {
            clearBytes = TransformDpapi(Convert.FromBase64String(protectedValue), protect: false);
            return Encoding.UTF8.GetString(clearBytes);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or Win32Exception)
        {
            throw new InvalidOperationException(
                "The saved API key could not be decrypted for this Windows account. Re-enter the key in AI settings.");
        }
        finally
        {
            if (clearBytes is not null)
                CryptographicOperations.ZeroMemory(clearBytes);
        }
    }

    private static byte[] TransformDpapi(byte[] input, bool protect)
    {
        var inputPointer = IntPtr.Zero;
        var entropyPointer = IntPtr.Zero;
        DataBlob outputBlob = default;
        try
        {
            inputPointer = Marshal.AllocHGlobal(input.Length);
            entropyPointer = Marshal.AllocHGlobal(Entropy.Length);
            Marshal.Copy(input, 0, inputPointer, input.Length);
            Marshal.Copy(Entropy, 0, entropyPointer, Entropy.Length);

            var inputBlob = new DataBlob(input.Length, inputPointer);
            var entropyBlob = new DataBlob(Entropy.Length, entropyPointer);
            var success = protect
                ? CryptProtectData(ref inputBlob, "Upuaut shared AI API key", ref entropyBlob, IntPtr.Zero, IntPtr.Zero, 1, out outputBlob)
                : CryptUnprotectData(ref inputBlob, IntPtr.Zero, ref entropyBlob, IntPtr.Zero, IntPtr.Zero, 1, out outputBlob);

            if (!success)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            var output = new byte[outputBlob.Size];
            Marshal.Copy(outputBlob.Data, output, 0, output.Length);
            return output;
        }
        finally
        {
            if (inputPointer != IntPtr.Zero)
            {
                var zeroInput = new byte[input.Length];
                Marshal.Copy(zeroInput, 0, inputPointer, zeroInput.Length);
                CryptographicOperations.ZeroMemory(zeroInput);
                Marshal.FreeHGlobal(inputPointer);
            }

            if (entropyPointer != IntPtr.Zero)
                Marshal.FreeHGlobal(entropyPointer);

            if (outputBlob.Data != IntPtr.Zero)
            {
                var zeroOutput = new byte[outputBlob.Size];
                Marshal.Copy(zeroOutput, 0, outputBlob.Data, zeroOutput.Length);
                CryptographicOperations.ZeroMemory(zeroOutput);
                LocalFree(outputBlob.Data);
            }

            CryptographicOperations.ZeroMemory(input);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob(int size, IntPtr data)
    {
        public int Size = size;
        public IntPtr Data = data;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DataBlob input,
        string? description,
        ref DataBlob optionalEntropy,
        IntPtr reserved,
        IntPtr prompt,
        uint flags,
        out DataBlob output);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DataBlob input,
        IntPtr description,
        ref DataBlob optionalEntropy,
        IntPtr reserved,
        IntPtr prompt,
        uint flags,
        out DataBlob output);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
