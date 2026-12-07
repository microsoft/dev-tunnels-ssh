// Copyright (c) Microsoft. All rights reserved.

#if SSH_ENABLE_MLKEM
using System;
using System.Security.Cryptography;
using Ecdh = System.Security.Cryptography.ECDiffieHellman;

namespace Microsoft.DevTunnels.Ssh.Algorithms;

/// <summary>RFC 10042 hybrid ML-KEM-768 and NIST P-256 key exchange.</summary>
public sealed class MlKem : KeyExchangeAlgorithm
{
	public const string MlKem768Nistp256 = "mlkem768nistp256-sha256";

	private static readonly RuntimeCryptoAlgorithm Kem = new RuntimeCryptoAlgorithm("MLKem", "MLKem768");

	public MlKem() : base(MlKem768Nistp256, 768, HmacAlgorithm.Sha256, 32) { }

	public override bool IsAvailable => Kem.IsSupported && ECDiffieHellman.DeriveRawSecretAgreement != null;

	public override IKeyExchange CreateKeyExchange() => IsAvailable ? new Exchange() :
		throw new PlatformNotSupportedException($"{Name} is unavailable.");

	private sealed class Exchange : IKeyEncapsulation
	{
		private const int EncapsulationKeySize = 1184;
		private const int CiphertextSize = 1088;
		private const int PointSize = 65;
		private readonly Ecdh ecdh = Ecdh.Create(ECCurve.NamedCurves.nistP256);
		private readonly SHA256 hash = SHA256.Create();
		private IDisposable? clientKey;
		private delegate void EncapsulateBytes(Span<byte> ciphertext, Span<byte> secret);
		private delegate void DecapsulateBytes(ReadOnlySpan<byte> ciphertext, Span<byte> secret);

		public int DigestLength => 32;

		public Buffer StartKeyExchange()
		{
			if (this.clientKey != null) throw new InvalidOperationException("Exchange already started.");
			this.clientKey = Kem.CreateKey();
			var init = CreateExchangeValue(EncapsulationKeySize);
			Kem.Bind<Func<byte[]>>(this.clientKey, "ExportEncapsulationKey")().CopyTo(init.Array, 0);
			return init;
		}

		public Buffer Encapsulate(Buffer clientExchangeValue, out Buffer sharedSecret)
		{
			CheckExchangeValue(clientExchangeValue, EncapsulationKeySize);
			var secrets = new Buffer(64);
			try
			{
				var publicKey = clientExchangeValue.Slice(0, EncapsulationKeySize);
				using var key = Kem.CreateKey("ImportEncapsulationKey", publicKey.ToArray());
				var reply = CreateExchangeValue(CiphertextSize);
				Kem.Bind<EncapsulateBytes>(key, "Encapsulate", typeof(Span<byte>), typeof(Span<byte>))(
					reply.Span.Slice(0, CiphertextSize), secrets.Span.Slice(0, 32));
				sharedSecret = CombineSecrets(clientExchangeValue, EncapsulationKeySize, secrets);
				return reply;
			}
			catch (CryptographicException ex)
			{
				throw new SshConnectionException("Invalid hybrid key exchange init.", SshDisconnectReason.KeyExchangeFailed, ex);
			}
			finally
			{
				secrets.Clear();
			}
		}

		public Buffer DecryptKeyExchange(Buffer exchangeValue)
		{
			if (this.clientKey == null) throw new InvalidOperationException("Exchange not started.");
			CheckExchangeValue(exchangeValue, CiphertextSize);
			var secrets = new Buffer(64);
			try
			{
				Kem.Bind<DecapsulateBytes>(this.clientKey, "Decapsulate", typeof(ReadOnlySpan<byte>), typeof(Span<byte>))(
					exchangeValue.Span.Slice(0, CiphertextSize), secrets.Span.Slice(0, 32));
				return CombineSecrets(exchangeValue, CiphertextSize, secrets);
			}
			catch (CryptographicException ex)
			{
				throw new SshConnectionException("Invalid hybrid key exchange reply.", SshDisconnectReason.KeyExchangeFailed, ex);
			}
			finally
			{
				secrets.Clear();
			}
		}

		private static void CheckExchangeValue(Buffer value, int kemSize)
		{
			if (value.Count != kemSize + PointSize || value[kemSize] != 4)
			{
				throw new SshConnectionException(
					"Expected ML-KEM data and an uncompressed P-256 point.",
					SshDisconnectReason.KeyExchangeFailed);
			}
		}

		private Buffer CreateExchangeValue(int kemSize)
		{
			var point = this.ecdh.ExportParameters(false).Q;
			var value = new Buffer(kemSize + PointSize);
			value[kemSize] = 4;
			point.X!.CopyTo(value.Array, kemSize + 1);
			point.Y!.CopyTo(value.Array, kemSize + 33);
			return value;
		}

		private Buffer CombineSecrets(Buffer value, int kemSize, Buffer secrets)
		{
			using var peer = Ecdh.Create(new ECParameters
			{
				Curve = ECCurve.NamedCurves.nistP256,
				Q = new ECPoint
				{
					X = value.Slice(kemSize + 1, 32).ToArray(),
					Y = value.Slice(kemSize + 33, 32).ToArray(),
				},
			});
			using var publicKey = peer.PublicKey;
			var raw = ECDiffieHellman.DeriveRawSecretAgreement!(this.ecdh, publicKey);
			try
			{
				if (raw.Length != 32) throw new CryptographicException("Invalid P-256 secret length.");
				raw.CopyTo(secrets.Array, 32);
				return this.hash.ComputeHash(secrets.Array);
			}
			finally
			{
				CryptographicOperations.ZeroMemory(raw);
			}
		}

		public void Sign(Buffer data, Buffer signature)
		{
			if (signature.Count != DigestLength) throw new ArgumentException("Invalid digest length.");
			if (!this.hash.TryComputeHash(data.Span, signature.Span, out _))
				throw new CryptographicException("Could not hash exchange data.");
		}

		public void Dispose()
		{
			this.clientKey?.Dispose();
			this.ecdh.Dispose();
			this.hash.Dispose();
		}
	}
}
#endif
