using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto;
using Paymastech.SkLogin.Crypto;

namespace Paymastech.SkLogin;

/// <summary>
/// Encryption of request entries for a store outside the process.
///
/// Between the app's envelope and the poll of the page an entry holds what the user sent: a card number, a
/// password. In process memory that is the same exposure as the request handler itself. In Redis or a database it
/// is one more place where the values lie in the clear: dumps, replicas, MONITOR, whoever administers the store.
/// So a shared store keeps the entry sealed, with a key only the service processes have.
///
/// The key comes from the server identity (HKDF-SHA256 of the X25519 private key, info
/// "sk-login/store-entry/v1"), so every replica started with the same seed phrase reads the entries of the others
/// and there is no second secret to distribute. The entry is JSON under XChaCha20-Poly1305 with a random 24-byte
/// nonce; the sid goes in as associated data, so an entry copied under another key does not open. The result is
/// base64(nonce || ciphertext || tag).
/// </summary>
public sealed class EntrySeal
{
    private static readonly byte[] KeyInfo = Encoding.UTF8.GetBytes("sk-login/store-entry/v1");
    private readonly byte[] _key;

    public EntrySeal(IdentityKeys identity)
    {
        _key = Identity.HkdfSha256(identity.X25519Private, KeyInfo);
    }

    /// <summary>The entry as an opaque string. Everything in it must survive System.Text.Json (the admitted user too).</summary>
    public string Seal<TEntry>(TEntry entry) where TEntry : class, ISidEntry
    {
        var nonce = RandomNumberGenerator.GetBytes(XChaCha20Poly1305.NonceLength);
        var box = XChaCha20Poly1305.Encrypt(_key, nonce, JsonSerializer.SerializeToUtf8Bytes(entry), Encoding.UTF8.GetBytes(entry.Sid));
        return Convert.ToBase64String(nonce.Concat(box).ToArray());
    }

    /// <exception cref="InvalidOperationException">the string was sealed for another sid or by another identity:
    /// replicas that share a store must share the seed phrase</exception>
    public TEntry Open<TEntry>(string sid, string sealedEntry) where TEntry : class, ISidEntry
    {
        var bytes = Convert.FromBase64String(sealedEntry);
        byte[] clear;
        try
        {
            clear = XChaCha20Poly1305.Decrypt(_key, bytes[..XChaCha20Poly1305.NonceLength], bytes[XChaCha20Poly1305.NonceLength..], Encoding.UTF8.GetBytes(sid));
        }
        catch (InvalidCipherTextException)
        {
            throw new InvalidOperationException("SkLogin: a stored request does not open with this server identity (replicas sharing a store must share the seed phrase)");
        }
        return JsonSerializer.Deserialize<TEntry>(clear)!;
    }
}
