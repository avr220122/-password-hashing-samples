import java.security.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

public class PasswordLab {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static volatile boolean sink;
    static byte[] bytes(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static byte[] digest(String algorithm, String s) {
        try { return MessageDigest.getInstance(algorithm).digest(bytes(s)); }
        catch (GeneralSecurityException ex) { throw new IllegalStateException(ex); }
    }
    static byte[] argon(String password, byte[] salt) {
        var parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt).withMemoryAsKB(19456).withIterations(2)
            .withParallelism(1).build();
        var generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] hash = new byte[32];
        generator.generateBytes(bytes(password), hash);
        return hash;
    }
    interface Check { boolean matches(String candidate); }
    static void run(String name, Check check, int count) {
        String[] candidates = {"Labor-01", "Labor-02", "Labor-03", "Labor-04",
            "Labor-05", "Labor-06", "Labor-07", "Labor-08"};
        int found = -1;
        for (int i = 0; i < candidates.length; i++) {
            if (check.matches(candidates[i])) { found = i + 1; break; }
        }
        if (found != 7) throw new IllegalStateException("Unexpected verification result");
        for (int i = 0; i < Math.min(count, 10000); i++) {
            if (i >= 12 && count < 100) break;
            sink = check.matches(candidates[i % candidates.length]);
        }
        double[] rates = new double[3];
        for (int round = 0; round < 3; round++) {
            long start = System.nanoTime();
            for (int i = 0; i < count; i++)
                sink = check.matches(candidates[i % candidates.length]);
            rates[round] = count / ((System.nanoTime() - start) / 1e9);
        }
        Arrays.sort(rates);
        System.out.printf(Locale.ROOT, "%s; %d; %.3f; %.6f; %d%n",
            name, count, rates[1], 1000/rates[1], found);
    }
    public static void main(String[] args) {
        String password = "Labor-07";
        byte[] salt = new byte[16]; RANDOM.nextBytes(salt);
        byte[] salt2 = new byte[16]; RANDOM.nextBytes(salt2);
        byte[] md5 = digest("MD5", password);
        byte[] sha = digest("SHA-256", password);
        String bcrypt = OpenBSDBCrypt.generate(bytes(password), salt, 10);
        byte[] argon = argon(password, salt2);
        System.out.println("Java: " + System.getProperty("java.version"));
        System.out.println("OS: " + System.getProperty("os.name") + "/" + System.getProperty("os.arch"));
        System.out.println("Verfahren; Versuche/Runde; Versuche/s; ms/Versuch; Treffer Nr.");
        run("MD5", s -> MessageDigest.isEqual(md5, digest("MD5", s)), 200000);
        run("SHA-256", s -> MessageDigest.isEqual(sha, digest("SHA-256", s)), 200000);
        run("bcrypt cost 10", s -> OpenBSDBCrypt.checkPassword(bcrypt, bytes(s)), 12);
        run("Argon2id m=19456 t=2 p=1", s -> MessageDigest.isEqual(argon, argon(s, salt2)), 12);
    }
}
