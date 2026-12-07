// Copyright (c) Microsoft. All rights reserved.

namespace Microsoft.DevTunnels.Ssh.Algorithms;

public interface IKeyExchange : ISigner
{
	Buffer StartKeyExchange();
	Buffer DecryptKeyExchange(Buffer exchangeValue);
}

/// <summary>A key exchange whose server reply depends on the client's encapsulation key.</summary>
public interface IKeyEncapsulation : IKeyExchange
{
	Buffer Encapsulate(Buffer clientExchangeValue, out Buffer sharedSecret);
}
