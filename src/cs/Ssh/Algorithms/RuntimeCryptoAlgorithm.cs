// Copyright (c) Microsoft. All rights reserved.

#if SSH_ENABLE_MLKEM || SSH_ENABLE_MLDSA
using System;
using System.Reflection;
using System.Security.Cryptography;

namespace Microsoft.DevTunnels.Ssh.Algorithms;

/// <summary>Accesses the public .NET 10 key factories without changing the library target.</summary>
internal sealed class RuntimeCryptoAlgorithm
{
	private readonly Type? keyType;
	private readonly object? algorithm;

	public RuntimeCryptoAlgorithm(string typeName, string parameterSet, bool composite = false)
	{
		var assembly = typeof(AsymmetricAlgorithm).Assembly;
		this.keyType = assembly.GetType($"System.Security.Cryptography.{typeName}");
		if (this.keyType == null) return;

		var algorithmType = assembly.GetType(this.keyType.FullName + "Algorithm", throwOnError: true)!;
		this.algorithm = algorithmType.GetProperty(parameterSet)!.GetValue(null)!;
		IsSupported = composite ?
			(bool)Invoke(this.keyType.GetMethod("IsAlgorithmSupported", new[] { algorithmType })!, new[] { this.algorithm }) :
			(bool)this.keyType.GetProperty("IsSupported")!.GetValue(null)!;
	}

	public bool IsSupported { get; }

	public IDisposable CreateKey(string method = "GenerateKey", byte[]? bytes = null)
	{
		if (!IsSupported) throw new PlatformNotSupportedException("Crypto algorithm is unavailable.");
		var algorithmType = this.algorithm!.GetType();
		var types = bytes == null ? new[] { algorithmType } : new[] { algorithmType, typeof(byte[]) };
		var arguments = bytes == null ? new[] { this.algorithm } : new[] { this.algorithm, bytes };
		return (IDisposable)Invoke(this.keyType!.GetMethod(method, types)!, arguments);
	}

	public IDisposable ImportEncodedKey(byte[] bytes, bool includePrivate)
	{
		if (!IsSupported) throw new PlatformNotSupportedException("Crypto algorithm is unavailable.");
		string method = includePrivate ? "ImportPkcs8PrivateKey" : "ImportSubjectPublicKeyInfo";
		var key = (IDisposable)Invoke(this.keyType!.GetMethod(method, new[] { typeof(byte[]) })!, new object[] { bytes });
		if (!Equals(this.keyType.GetProperty("Algorithm")!.GetValue(key), this.algorithm))
		{
			key.Dispose();
			throw new CryptographicException("Key does not match the selected algorithm.");
		}

		return key;
	}

	public T Bind<T>(IDisposable key, string method, params Type[] parameters) where T : Delegate
		=> (T)this.keyType!.GetMethod(method, parameters)!.CreateDelegate(typeof(T), key);

	private static object Invoke(MethodInfo method, object[] arguments)
		=> method.Invoke(null, BindingFlags.DoNotWrapExceptions, null, arguments, null)!;
}
#endif
