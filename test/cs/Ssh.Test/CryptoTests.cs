using Microsoft.DevTunnels.Ssh.Algorithms;
using System;
using System.Linq;
using System.Reflection;
using System.Text;
using Xunit;

namespace Microsoft.DevTunnels.Ssh.Test;

public class CryptoTests
{
#if SSH_ENABLE_MLKEM
	[Fact]
	public void MlKemAvailabilityAndPreference()
	{
		var kem = SshAlgorithms.KeyExchange.MlKem768Nistp256;
#if NET10_0_OR_GREATER
		Assert.Equal(System.Security.Cryptography.MLKem.IsSupported, kem.IsAvailable);
#endif
		var config = new SshSessionConfiguration();
		Assert.Same(kem, config.KeyExchangeAlgorithms.First());
		Assert.Contains(SshAlgorithms.KeyExchange.EcdhNistp256, config.KeyExchangeAlgorithms);
		Assert.Contains(SshAlgorithms.KeyExchange.DHGroup14Sha256, config.KeyExchangeAlgorithms);
	}

	[SkippableFact]
	public void MlKemHybridExchange()
	{
		var algorithm = SshAlgorithms.KeyExchange.MlKem768Nistp256;
		Skip.IfNot(algorithm.IsAvailable, "ML-KEM is unavailable.");
		using var client = algorithm.CreateKeyExchange();
		using var server = (IKeyEncapsulation)algorithm.CreateKeyExchange();
		var init = client.StartKeyExchange();
		Assert.Equal(1184 + 65, init.Count);
		Assert.Equal(4, init[1184]);
		var reply = server.Encapsulate(init, out var expected);
		Assert.Equal(1088 + 65, reply.Count);
		Assert.Equal(4, reply[1088]);
		Assert.Equal(32, expected.Count);
		Assert.Equal(expected, client.DecryptKeyExchange(reply));

		Assert.Throws<SshConnectionException>(() => client.DecryptKeyExchange(reply.Slice(1, reply.Count - 1)));
		Assert.Throws<SshConnectionException>(() => server.Encapsulate(new Buffer(init.Count + 1), out _));
		var invalidKey = init.Copy();
		invalidKey[0] = 0xff;
		invalidKey[1] |= 0x0f; // First 12-bit coefficient exceeds the ML-KEM modulus.
		Assert.Throws<SshConnectionException>(() => server.Encapsulate(invalidKey, out _));
		init[1184] = 0;
		Assert.Throws<SshConnectionException>(() => server.Encapsulate(init, out _));
	}
#endif

#if SSH_ENABLE_MLDSA
	[Fact]
	public void MlDsaAvailabilityAndPreference()
	{
		var dsa = SshAlgorithms.PublicKey.MlDsa65;
		var composite = SshAlgorithms.PublicKey.MlDsa44Ed25519;
#if NET10_0_OR_GREATER
		Assert.Equal(System.Security.Cryptography.MLDsa.IsSupported, dsa.IsAvailable);
#pragma warning disable SYSLIB5006 // Composite ML-DSA is experimental in .NET 10.
		Assert.Equal(System.Security.Cryptography.CompositeMLDsa.IsAlgorithmSupported(
			System.Security.Cryptography.CompositeMLDsaAlgorithm.MLDsa44WithEd25519), composite.IsAvailable);
#pragma warning restore SYSLIB5006
#endif
		var config = new SshSessionConfiguration();
		Assert.Same(composite, config.PublicKeyAlgorithms.First());
		Assert.Contains(dsa, config.PublicKeyAlgorithms.TakeWhile(a => a is MlDsa));
		Assert.Contains(SshAlgorithms.PublicKey.RsaWithSha512, config.PublicKeyAlgorithms);
		Assert.Contains(SshAlgorithms.PublicKey.ECDsaSha2Nistp256, config.PublicKeyAlgorithms);
	}

	[SkippableTheory]
	[InlineData(MlDsa.MlDsa44, 2420)]
	[InlineData(MlDsa.MlDsa65, 3309)]
	[InlineData(MlDsa.MlDsa87, 4627)]
	[InlineData(MlDsa.MlDsa44Ed25519, 2484)]
	public void MlDsaSignVerify(string name, int signatureSize)
	{
		var algorithm = GetAlgorithmByName<PublicKeyAlgorithm>(typeof(SshAlgorithms.PublicKey), name);
		Skip.IfNot(algorithm.IsAvailable, $"{name} is unavailable.");
		using var generated = algorithm.GenerateKeyPair();
		using var privateKey = KeyPair.ImportKey(KeyPair.ExportPrivateKey(generated));
		using var publicKey = KeyPair.ImportKey(KeyPair.ExportPublicKey(generated));
		Assert.False(publicKey.HasPrivateKey);
		Assert.Throws<InvalidOperationException>(() => algorithm.CreateSigner(publicKey));
		using var signer = algorithm.CreateSigner(privateKey);
		using var verifier = algorithm.CreateVerifier(publicKey);
		var signature = new Buffer(signatureSize);
		Buffer message = Encoding.ASCII.GetBytes("SSH signature test");
		signer.Sign(message, signature);
		Assert.True(verifier.Verify(message, signature));
		Assert.False(verifier.Verify(Buffer.Empty, signature));
		signature[0] ^= 1;
		Assert.False(verifier.Verify(message, signature));
		signature[0] ^= 1;
		signature[signature.Count - 1] ^= 1;
		Assert.False(verifier.Verify(message, signature));
	}
#endif

	[Theory]
	[InlineData(DiffieHellman.DHGroup14Sha256)]
	[InlineData(DiffieHellman.DHGroup16Sha512)]
#if SSH_ENABLE_ECDH
	[InlineData(ECDiffieHellman.EcdhNistp256)]
	[InlineData(ECDiffieHellman.EcdhNistp384)]
	[InlineData(ECDiffieHellman.EcdhNistp521)]
#endif
	public void KeyExchange(string kexAlg)
	{
		var alg = GetAlgorithmByName<KeyExchangeAlgorithm>(
			typeof(SshAlgorithms.KeyExchange), kexAlg);
		Assert.True(alg.IsAvailable, $"Algorithm not available: {kexAlg}");

		using var kexA = alg.CreateKeyExchange();
		using var kexB = alg.CreateKeyExchange();

		var exchangeA = kexA.StartKeyExchange();
		var exchangeB = kexB.StartKeyExchange();

		var secretA = kexA.DecryptKeyExchange(exchangeB);
		var secretB = kexB.DecryptKeyExchange(exchangeA);

		Assert.True(secretB.Equals(secretA));
	}

	[Theory]
	[InlineData(Rsa.RsaWithSha256, 1024)]
	[InlineData(Rsa.RsaWithSha512, 2048)]
	[InlineData(Rsa.RsaWithSha512, 4096)]
	[InlineData(ECDsa.ECDsaSha2Nistp256, null)]
	[InlineData(ECDsa.ECDsaSha2Nistp384, null)]
	[InlineData(ECDsa.ECDsaSha2Nistp521, null)]
	public void SignVerify(string pkAlg, int? keySize)
	{
		var alg = GetAlgorithmByName<PublicKeyAlgorithm>(
			typeof(SshAlgorithms.PublicKey), pkAlg);
		Assert.True(alg.IsAvailable, $"Algorithm not available: {pkAlg}");

		var keyPair = alg.GenerateKeyPair(keySize);

		Buffer data = Encoding.UTF8.GetBytes("test");
		var signer = alg.CreateSigner(keyPair);

		var signature = new Buffer(signer.DigestLength);
		signer.Sign(data, signature);

		var verifier = alg.CreateVerifier(keyPair);
		var verified = verifier.Verify(data, signature);
		Assert.True(verified);
	}

	[Theory]
	[InlineData("aes256-cbc")]
	[InlineData("aes256-ctr")]
#if SSH_ENABLE_AESGCM
	[InlineData("aes256-gcm@openssh.com")]
#endif
	public void EncryptDecrypt(string encAlg)
	{
		var alg = GetAlgorithmByName<EncryptionAlgorithm>(
			typeof(SshAlgorithms.Encryption), encAlg);
		Assert.True(alg.IsAvailable, $"Algorithm not available: {encAlg}");

		var key = new Buffer(alg.KeyLength);
		var iv = new Buffer(alg.BlockLength);

		var random = SshAlgorithms.Random;
		random.GetBytes(key);
		random.GetBytes(iv);

		var cipher = alg.CreateCipher(true, key, iv);
		var decipher = alg.CreateCipher(false, key, iv);

		var plaintext = new Buffer(3 * alg.BlockLength);
		for (int i = 0; i < plaintext.Count; i++)
		{
			plaintext[i] = (byte)i;
		}

		var ciphertext = new Buffer(plaintext.Count);
		cipher.Transform(plaintext, ciphertext);
		Assert.False(ciphertext.SequenceEqual(plaintext));

		var signer = cipher as IMessageSigner;
		var verifier = decipher as IMessageVerifier;
		if (signer?.AuthenticatedEncryption == true)
		{
			var tag = new Buffer(signer.DigestLength);
			signer.Sign(plaintext, tag);
			verifier.Verify(ciphertext, tag);
		}

		var plaintext2 = new Buffer(ciphertext.Count);
		decipher.Transform(ciphertext, plaintext2);
		Assert.True(plaintext2.SequenceEqual(plaintext));
	}

	[Theory]
	[InlineData("hmac-sha2-256")]
	[InlineData("hmac-sha2-512")]
	[InlineData("hmac-sha2-256-etm@openssh.com")]
	[InlineData("hmac-sha2-512-etm@openssh.com")]
	public void Hmac(string hmacAlg)
	{
		var alg = GetAlgorithmByName<HmacAlgorithm>(
			typeof(SshAlgorithms.Hmac), hmacAlg);
		Assert.True(alg.IsAvailable, $"Algorithm not available: {hmacAlg}");

		var key = new Buffer(alg.KeyLength);

		var random = SshAlgorithms.Random;
		random.GetBytes(key);

		var signer = alg.CreateSigner(key);
		var verifier = alg.CreateVerifier(key);

		var data = new Buffer(16);
		for (int i = 0; i < data.Count; i++)
		{
			data[i] = (byte)i;
		}

		var signature = new Buffer(signer.DigestLength);
		signer.Sign(data, signature);

		var verified = verifier.Verify(data, signature);
		Assert.True(verified);

	}

	private static T GetAlgorithmByName<T>(Type algorithmClass, string name)
		where T : SshAlgorithm
	{
		return algorithmClass.GetProperties(BindingFlags.Public | BindingFlags.Static)
			.Select((p) => p.GetValue(null))
			.Cast<T>()
			.FirstOrDefault((a) => a?.Name == name) ??
			throw new ArgumentException($"Algorithm not found: {name}");
	}
}
