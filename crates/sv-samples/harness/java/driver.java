import java.util.*;

class Main {
    static void show(boolean fresh) throws Exception {
@db         String line;
@db         try (var connection = Database.openConnection(); var command = connection.createStatement()) {
@db             var rows = command.executeQuery(System.getenv("SQL"));
@db             rows.next();
@db             line = rows.getString(1);
@db         }
@api         var value = Api.callApi();
@api         var line = value.statusCode() == 200 ? value.body() : "refused";
@cert,once         var value = ClientCertificate.load();
@cert,rot         var value = ClientCertificate.load(fresh);
@cert         Objects.requireNonNull(value.getKey("vault", new char[0]));
@cert         var line = ((java.security.cert.X509Certificate) value.getCertificate("vault")).getSubjectX500Principal().getName();
@ssh,once         var value = SshKey.load();
@ssh,rot         var value = SshKey.load(fresh);
@ssh         var line = Base64.getEncoder().encodeToString(
@ssh             new net.schmizz.sshj.common.Buffer.PlainBuffer().putPublicKey(value.getPublic()).getCompactData());
@fields,once         var value = VaultSecret.readFields();
@fields,rot         var value = VaultSecret.readFields(fresh);
@fields         var lines = new ArrayList<String>();
@fields         value.forEach((k, v) -> lines.add(k + "\t" + v));
@fields         var line = String.join("\n", lines);
        System.out.print("==\n" + line + "\n");
    }

@rot     static void tell(String what) throws Exception {
@rot         if (new ProcessBuilder("sh", "-c", System.getenv(what)).start().waitFor() != 0) {
@rot             throw new Exception(what);
@rot         }
@rot     }

    public static void main(String[] args) throws Exception {
        show(false);
@rot         show(false);
@rot         tell("ROTATE");
@rot         show(false);
@rot,value         show(true);
@rot,signs         tell("BREAK");
@rot,signs         try {
@rot,signs             show(false);
@rot,signs         } catch (java.sql.SQLException e) {
@rot,signs             System.err.println(e.getMessage());
@rot,signs             System.out.print("==\nrefused\n");
@rot,signs         }
    }
}
