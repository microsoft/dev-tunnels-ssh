// Copyright (c) Microsoft. All rights reserved.

#if SSH_ENABLE_MLDSA
using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.DevTunnels.Ssh.IO;

namespace Microsoft.DevTunnels.Ssh.Algorithms;

/// <summary>Pure ML-DSA or the OpenSSH ML-DSA-44/Ed25519 composite signature scheme.</summary>
public sealed class MlDsa : PublicKeyAlgorithm
{
	public const string MlDsa44 = "ssh-mldsa-44";
	public const string MlDsa65 = "ssh-mldsa-65";
	public const string MlDsa87 = "ssh-mldsa-87";
	public const string MlDsa44Ed25519 = "ssh-mldsa44-ed25519";

	private readonly RuntimeCryptoAlgorithm api;
	private readonly string typeName;
	private readonly int publicKeySize;
	private readonly int signatureSize;

	public MlDsa(string name)
		: base(name, name, name == MlDsa44Ed25519 ? HmacAlgorithm.Sha512 : "SHAKE256")
	{
		string parameterSet;
		(parameterSet, this.publicKeySize, this.signatureSize) = name switch
		{
			MlDsa44 => ("MLDsa44", 1312, 2420),
			MlDsa65 => ("MLDsa65", 1952, 3309),
			MlDsa87 => ("MLDsa87", 2592, 4627),
			MlDsa44Ed25519 => ("MLDsa44WithEd25519", 1312 + 32, 2420 + 64),
			_ => throw new ArgumentException("Unknown ML-DSA algorithm.", nameof(name)),
		};
		bool composite = name == MlDsa44Ed25519;
		this.typeName = composite ? "CompositeMLDsa" : "MLDsa";
		this.api = new RuntimeCryptoAlgorithm(this.typeName, parameterSet, composite);
	}

	public override bool IsAvailable => this.api.IsSupported;

	public override IKeyPair CreateKeyPair() => new KeyPair(this);

	public override IKeyPair GenerateKeyPair(int? keySizeInBits = null)
	{
		if (keySizeInBits != null)
			throw new ArgumentException("The parameter set determines the key size.", nameof(keySizeInBits));
		return new KeyPair(this, this.api.CreateKey());
	}

	public override ISigner CreateSigner(IKeyPair keyPair)
	{
		if (keyPair is not KeyPair key || key.KeyAlgorithmName != Name)
			throw new ArgumentException($"Expected a {Name} key.", nameof(keyPair));
		if (!key.HasPrivateKey) throw new InvalidOperationException("A private key is required.");
		return new SignerVerifier(this, key);
	}

	public override IVerifier CreateVerifier(IKeyPair keyPair) =>
		keyPair is KeyPair key && key.KeyAlgorithmName == Name ? new SignerVerifier(this, key) :
		throw new ArgumentException($"Expected a {Name} key.", nameof(keyPair));

	/// <summary>Imports the raw private seed (both concatenated seeds for the composite).</summary>
	public KeyPair ImportPrivateKey(Buffer bytes)
	{
		string method = Name == MlDsa44Ed25519 ? "ImportCompositeMLDsaPrivateKey" : "ImportMLDsaPrivateSeed";
		return new KeyPair(this, this.api.CreateKey(method, bytes.ToArray()));
	}

	/// <summary>Imports a PKCS#8 private key or a SubjectPublicKeyInfo structure.</summary>
	public KeyPair ImportPkcs8Key(Buffer bytes, bool includePrivate) =>
		new KeyPair(this, this.api.ImportEncodedKey(bytes.ToArray(), includePrivate), includePrivate);

#pragma warning disable CA1034 // Nested types should not be visible
	public sealed class KeyPair : IKeyPair
#pragma warning restore CA1034 // Nested types should not be visible
	{
		private readonly MlDsa algorithm;
		private IDisposable? key;

		internal KeyPair(MlDsa algorithm, IDisposable? key = null, bool hasPrivateKey = true)
		{
			this.algorithm = algorithm;
			this.key = key;
			HasPrivateKey = key != null && hasPrivateKey;
		}

		internal IDisposable Key => this.key ?? throw new InvalidOperationException("No key is loaded.");
		public string KeyAlgorithmName => this.algorithm.Name;
		public bool HasPrivateKey { get; private set; }
		public string? Comment { get; set; }

		public void SetPublicKeyBytes(Buffer keyBytes)
		{
			var reader = new SshDataReader(keyBytes);
			if (reader.ReadString(Encoding.ASCII) != KeyAlgorithmName)
				throw new ArgumentException("Mismatched public key algorithm.", nameof(keyBytes));
			var bytes = reader.ReadBinary();
			if (bytes.Count != this.algorithm.publicKeySize || reader.Available != 0)
				throw new ArgumentException("Invalid public key length.", nameof(keyBytes));

			var newKey = this.algorithm.api.CreateKey($"Import{this.algorithm.typeName}PublicKey", bytes.ToArray());
			this.key?.Dispose();
			this.key = newKey;
			HasPrivateKey = false;
		}

		public Buffer GetPublicKeyBytes(string? algorithmName = null)
		{
			if (algorithmName != null && algorithmName != KeyAlgorithmName)
				throw new ArgumentException("Mismatched public key algorithm.", nameof(algorithmName));
			var writer = new SshDataWriter();
			writer.Write(KeyAlgorithmName, Encoding.ASCII);
			writer.WriteBinary(this.algorithm.api.Bind<Func<byte[]>>(Key, $"Export{this.algorithm.typeName}PublicKey")());
			return writer.ToBuffer();
		}

		/// <summary>Exports the raw private seed (both concatenated seeds for the composite).</summary>
		public Buffer ExportPrivateKey()
		{
			if (!HasPrivateKey) throw new InvalidOperationException("A private key is required.");
			string method = KeyAlgorithmName == MlDsa44Ed25519 ? "ExportCompositeMLDsaPrivateKey" : "ExportMLDsaPrivateSeed";
			return this.algorithm.api.Bind<Func<byte[]>>(Key, method)();
		}

		/// <summary>Exports a PKCS#8 private key or a SubjectPublicKeyInfo structure.</summary>
		public Buffer ExportPkcs8Key(bool includePrivate) =>
			this.algorithm.api.Bind<Func<byte[]>>(Key, includePrivate ? "ExportPkcs8PrivateKey" : "ExportSubjectPublicKeyInfo")();

		public void Dispose()
		{
			this.key?.Dispose();
			this.key = null;
			HasPrivateKey = false;
		}
	}

	private sealed class SignerVerifier : ISigner, IVerifier
	{
		private readonly Func<byte[], byte[], byte[]> sign;
		private readonly Func<byte[], byte[], byte[], bool> verify;

		public SignerVerifier(MlDsa algorithm, KeyPair key)
		{
			DigestLength = algorithm.signatureSize;
			this.sign = algorithm.api.Bind<Func<byte[], byte[], byte[]>>(
				key.Key, "SignData", typeof(byte[]), typeof(byte[]));
			this.verify = algorithm.api.Bind<Func<byte[], byte[], byte[], bool>>(
				key.Key, "VerifyData", typeof(byte[]), typeof(byte[]), typeof(byte[]));
		}

		public int DigestLength { get; }

		public void Sign(Buffer data, Buffer signature)
		{
			if (signature.Count != DigestLength) throw new ArgumentException("Invalid signature buffer size.");
			Buffer bytes = this.sign(data.ToArray(), Array.Empty<byte>());
			if (bytes.Count != DigestLength) throw new CryptographicException("Invalid ML-DSA signature size.");
			bytes.CopyTo(signature);
		}

		public bool Verify(Buffer data, Buffer signature) => signature.Count == DigestLength &&
			this.verify(data.ToArray(), signature.ToArray(), Array.Empty<byte>());

		public void Dispose() { } // The key belongs to the caller.
	}
}
#endif
