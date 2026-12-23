import java.io.*;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;

public final class JavaBench {
    private static final int KEYGEN = 0, ENCAP = 1, DECAP = 2, SIGN = 3;
    private static final MLKEMParameters KEM = MLKEMParameters.ml_kem_768;
    private static final MLDSAParameters ML = MLDSAParameters.ml_dsa_65;
    private static final SLHDSAParameters SLH = SLHDSAParameters.sha2_128s;
    private static final SecureRandom RANDOM = new SecureRandom();

    private static byte[] combine(byte[] first, byte[] second) {
        byte[] out = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, out, first.length, second.length);
        return out;
    }

    private static byte[] run(int algorithm, int op, byte[][] f) throws Exception {
        if (algorithm == 0) {
            switch (op) {
                case KEYGEN:
                    var key = new MLKEMPrivateKeyParameters(KEM, f[0]);
                    return combine(key.getPublicKey(), key.getEncoded());
                case ENCAP:
                    SecretWithEncapsulation result = MLKEMGenerator.internalGenerateEncapsulated(
                        new MLKEMPublicKeyParameters(KEM, f[0]), f[1]);
                    try {
                        return combine(result.getEncapsulation(), result.getSecret());
                    } finally {
                        result.destroy();
                    }
                case DECAP:
                    return new MLKEMExtractor(new MLKEMPrivateKeyParameters(KEM, f[0])).extractSecret(f[1]);
                default:
                    throw new IllegalArgumentException("Invalid KEM operation");
            }
        }
        if (algorithm == 1) {
            if (op == KEYGEN) {
                var key = new MLDSAPrivateKeyParameters(ML, f[0]);
                return combine(key.getPublicKey(), key.getEncoded());
            }
            boolean sign = op == SIGN;
            CipherParameters key = sign ? new MLDSAPrivateKeyParameters(ML, f[0]) :
                new MLDSAPublicKeyParameters(ML, f[0]);
            var signer = new MLDSASigner();
            signer.init(sign, new ParametersWithContext(key, f[2]));
            signer.update(f[1], 0, f[1].length);
            return sign ? signer.generateSignature() : new byte[]{(byte)(signer.verifySignature(f[3]) ? 1 : 0)};
        }
        if (op == KEYGEN) {
            var generator = new SLHDSAKeyPairGenerator();
            generator.init(new SLHDSAKeyGenerationParameters(RANDOM, SLH));
            AsymmetricCipherKeyPair pair = generator.internalGenerateKeyPair(
                Arrays.copyOfRange(f[0], 0, 16), Arrays.copyOfRange(f[0], 16, 32),
                Arrays.copyOfRange(f[0], 32, 48));
            return combine(((SLHDSAPublicKeyParameters)pair.getPublic()).getEncoded(),
                           ((SLHDSAPrivateKeyParameters)pair.getPrivate()).getEncoded());
        }
        boolean sign = op == SIGN;
        CipherParameters key = sign ? new SLHDSAPrivateKeyParameters(SLH, f[0]) :
            new SLHDSAPublicKeyParameters(SLH, f[0]);
        var signer = new SLHDSASigner();
        signer.init(sign, new ParametersWithContext(key, f[2]));
        return sign ? signer.generateSignature(f[1]) :
            new byte[]{(byte)(signer.verifySignature(f[1], f[3]) ? 1 : 0)};
    }

    public static void main(String[] args) throws Exception {
        long repeats;
        int algorithm, op;
        byte[][] fields = new byte[4][];
        try (var input = new DataInputStream(new BufferedInputStream(new FileInputStream(args[0])))) {
            repeats = input.readLong();
            algorithm = input.readUnsignedByte();
            op = input.readUnsignedByte();
            for (int i = 0; i < fields.length; ++i) {
                int length = Math.toIntExact(input.readLong());
                fields[i] = input.readNBytes(length);
                if (fields[i].length != length) throw new EOFException();
            }
        }
        int warmup = algorithm == 2 && (op == KEYGEN || op == SIGN) ? 1 : 1000;
        for (int i = 0; i < warmup; ++i) run(algorithm, op, fields);
        byte[] result = null;
        long start = System.nanoTime();
        for (long i = 0; i < repeats; ++i) result = run(algorithm, op, fields);
        long elapsed = System.nanoTime() - start;
        try (var output = new DataOutputStream(new FileOutputStream(args[1]))) {
            output.writeLong(elapsed);
            output.write(result);
        }
    }
}
