using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

internal static class DotnetBench
{
    private const int Keygen = 0, Encap = 1, Decap = 2, Sign = 3;
    private static readonly MLKemParameters Kem = MLKemParameters.ml_kem_768;
    private static readonly MLDsaParameters Ml = MLDsaParameters.ml_dsa_65;
    private static readonly SlhDsaParameters Slh = SlhDsaParameters.slh_dsa_sha2_128s;

    // This source supplies only the public randomness from the selected NIST vector.
    private sealed class VectorRandom(byte[] bytes)
        : SecureRandom(new DigestRandomGenerator(new Sha256Digest()))
    {
        private int offset;
        public override void NextBytes(byte[] output) => NextBytes(output.AsSpan());
        public override void NextBytes(byte[] output, int off, int len) => NextBytes(output.AsSpan(off, len));
        public override void NextBytes(Span<byte> output)
        {
            bytes.AsSpan(offset, output.Length).CopyTo(output);
            offset += output.Length;
        }
    }

    private static byte[] Join(byte[] first, byte[] second)
    {
        var result = new byte[first.Length + second.Length];
        first.CopyTo(result, 0);
        second.CopyTo(result, first.Length);
        return result;
    }

    private static byte[] Run(int algorithm, int op, byte[][] fields)
    {
        if (algorithm == 0)
        {
            switch (op)
            {
                case Keygen:
                    var key = MLKemPrivateKeyParameters.FromSeed(Kem, fields[0]);
                    return Join(key.GetPublicKeyEncoded(), key.GetEncoded());
                case Encap:
                    var encapsulator = new MLKemEncapsulator(Kem);
                    encapsulator.Init(new ParametersWithRandom(
                        MLKemPublicKeyParameters.FromEncoding(Kem, fields[0]), new VectorRandom(fields[1])));
                    var result = new byte[encapsulator.EncapsulationLength + encapsulator.SecretLength];
                    encapsulator.Encapsulate(result.AsSpan(0, encapsulator.EncapsulationLength),
                                             result.AsSpan(encapsulator.EncapsulationLength));
                    return result;
                case Decap:
                    var decapsulator = new MLKemDecapsulator(Kem);
                    decapsulator.Init(MLKemPrivateKeyParameters.FromEncoding(Kem, fields[0]));
                    var secret = new byte[decapsulator.SecretLength];
                    decapsulator.Decapsulate(fields[1], secret);
                    return secret;
                default:
                    throw new ArgumentException("Invalid KEM operation");
            }
        }
        if (op == Keygen)
        {
            if (algorithm == 1)
            {
                var key = MLDsaPrivateKeyParameters.FromSeed(Ml, fields[0]);
                return Join(key.GetPublicKeyEncoded(), key.GetEncoded());
            }
            var generator = new SlhDsaKeyPairGenerator();
            generator.Init(new SlhDsaKeyGenerationParameters(new VectorRandom(fields[0]), Slh));
            var pair = generator.GenerateKeyPair();
            return Join(((SlhDsaPublicKeyParameters)pair.Public).GetEncoded(),
                        ((SlhDsaPrivateKeyParameters)pair.Private).GetEncoded());
        }
        bool sign = op == Sign;
        ISigner signer;
        ICipherParameters signingKey;
        if (algorithm == 1)
        {
            signer = new MLDsaSigner(Ml, deterministic: true);
            signingKey = sign ? MLDsaPrivateKeyParameters.FromEncoding(Ml, fields[0]) :
                MLDsaPublicKeyParameters.FromEncoding(Ml, fields[0]);
        }
        else
        {
            signer = new SlhDsaSigner(Slh, deterministic: true);
            signingKey = sign ? SlhDsaPrivateKeyParameters.FromEncoding(Slh, fields[0]) :
                SlhDsaPublicKeyParameters.FromEncoding(Slh, fields[0]);
        }
        signer.Init(sign, new ParametersWithContext(signingKey, fields[2]));
        signer.BlockUpdate(fields[1], 0, fields[1].Length);
        return sign ? signer.GenerateSignature() : new byte[]{(byte)(signer.VerifySignature(fields[3]) ? 1 : 0)};
    }

    private static void Main(string[] args)
    {
        byte[] input = File.ReadAllBytes(args[0]);
        long repeats = BinaryPrimitives.ReadInt64BigEndian(input);
        int algorithm = input[8], op = input[9], offset = 10;
        var fields = new byte[4][];
        for (int i = 0; i < fields.Length; ++i)
        {
            int length = checked((int)BinaryPrimitives.ReadInt64BigEndian(input.AsSpan(offset)));
            offset += 8;
            fields[i] = input.AsSpan(offset, length).ToArray();
            offset += length;
        }
        int warmup = algorithm == 2 && (op == Keygen || op == Sign) ? 1 : 1000;
        for (int i = 0; i < warmup; ++i) Run(algorithm, op, fields);
        byte[] result = Array.Empty<byte>();
        long start = Stopwatch.GetTimestamp();
        for (long i = 0; i < repeats; ++i) result = Run(algorithm, op, fields);
        long elapsed = (long)((Stopwatch.GetTimestamp() - start) * (1e9 / Stopwatch.Frequency));
        var output = new byte[result.Length + 8];
        BinaryPrimitives.WriteInt64BigEndian(output, elapsed);
        result.CopyTo(output, 8);
        File.WriteAllBytes(args[1], output);
    }
}
