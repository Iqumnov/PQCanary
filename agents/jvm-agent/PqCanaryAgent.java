import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.Security;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import jdk.jfr.consumer.RecordingStream;

/**
 * PQCanary JVM Runtime Cryptographic Telemetry & Policy Agent (Java 14–21+).
 *
 * Attach at startup via:
 *   java -javaagent:pqcanary-agent.jar[=/path/to/trace.jsonl] -jar app.jar
 *
 * Inspects live registered JCA/JCE Security Providers (Cipher, MessageDigest,
 * KeyPairGenerator, Signature, KeyAgreement, KEM, SSLContext, Mac), streams live
 * JDK Flight Recorder (`jdk.SecurityProviderService` and `jdk.TLSHandshake`)
 * runtime invocations on a bounded daemon thread, audits TLS protocols/cipher suites
 * without locking in `SSLContext.getDefault()` before app TrustStore configuration,
 * and applies optional PQCANARY_JVM_ENFORCE_GROUPS policy during `premain`, emitting
 * unified PQCanary JSONL records compatible with `pqcanary telemetry-ingest`.
 */
public final class PqCanaryAgent {

    private static final Set<String> AUDITED_SERVICES = new HashSet<>(Arrays.asList(
        "Cipher",
        "MessageDigest",
        "KeyPairGenerator",
        "Signature",
        "KeyAgreement",
        "KEM",
        "SSLContext",
        "Mac",
        "SecretKeyFactory"
    ));

    private static final Object WRITE_LOCK = new Object();
    private static final AtomicBoolean JFR_STARTED = new AtomicBoolean(false);

    private PqCanaryAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        executeAudit(agentArgs, "premain");
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        executeAudit(agentArgs, "agentmain");
    }

    private static void executeAudit(String agentArgs, String phase) {
        String tracePath = resolveTracePath(agentArgs);
        String enforcedGroups = System.getenv("PQCANARY_JVM_ENFORCE_GROUPS");
        boolean enforcedInPremain = false;
        if ("premain".equals(phase) && enforcedGroups != null && !enforcedGroups.isEmpty()) {
            System.setProperty("jdk.tls.namedGroups", enforcedGroups);
            enforcedInPremain = true;
        }

        long pid = ProcessHandle.current().pid();
        String comm = "java";
        StringBuilder sb = new StringBuilder(16384);

        // 1. Live JCA / JCE Security Provider & Service Registry Capability Inventory
        //    Emitted with mode="inventory" so passive registered providers are never confused
        //    with actively invoked runtime calls captured via JFR.
        Provider[] providers = Security.getProviders();
        if (providers != null) {
            for (Provider provider : providers) {
                String provName = provider.getName() + "/" + provider.getVersionStr();
                for (Provider.Service svc : provider.getServices()) {
                    if (!AUDITED_SERVICES.contains(svc.getType())) {
                        continue;
                    }
                    String api = "JCA.Inventory." + svc.getType() + "." + phase;
                    appendJsonl(sb, pid, comm, api, svc.getAlgorithm(), provName, "inventory", null);
                }
            }
        }

        // 2. Isolated SSLContext TLS Protocol, Cipher Suite & Named Groups Audit
        //    (Uses a fresh SSLContext.getInstance("TLS") rather than SSLContext.getDefault() so
        //     application-configured javax.net.ssl.trustStore/keyStore properties in main() are untouched.)
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, null, null);
            SSLParameters params = ctx.getDefaultSSLParameters();
            String[] protocols = params.getProtocols();
            if (protocols != null) {
                for (String proto : protocols) {
                    appendJsonl(sb, pid, comm, "SSLContext.defaultProtocol", proto, ctx.getProvider().getName(), "inventory", null);
                }
            }
            String[] ciphers = params.getCipherSuites();
            if (ciphers != null) {
                for (String suite : ciphers) {
                    appendJsonl(sb, pid, comm, "SSLContext.defaultCipherSuite", suite, ctx.getProvider().getName(), "inventory", null);
                }
            }
            String activeGroups = System.getProperty("jdk.tls.namedGroups");
            if (enforcedInPremain) {
                appendJsonl(sb, pid, comm, "JSSE.jdk.tls.namedGroups", enforcedGroups, "JSSE", "enforce", enforcedGroups);
            } else if (activeGroups != null && !activeGroups.isEmpty()) {
                appendJsonl(sb, pid, comm, "JSSE.jdk.tls.namedGroups", activeGroups, "JSSE", "observe", null);
            }
        } catch (Throwable ignored) {
            // Do not crash target JVM if custom SSLContext provider throws during attach
        }

        writeOutput(tracePath, sb.toString());

        // 3. Live Runtime Call Interception via JDK Flight Recorder (JFR) Event Streaming
        if (JFR_STARTED.compareAndSet(false, true)) {
            try {
                JfrStreamRunner.start(tracePath, pid, comm);
            } catch (Throwable ignored) {
                // Gracefully degrade on minimal JREs compiled without jdk.jfr module
            }
        }
    }

    /** Lazily loaded inner class so minimal JREs without jdk.jfr do not hit NoClassDefFoundError. */
    private static final class JfrStreamRunner {
        static void start(String tracePath, long pid, String comm) {
            RecordingStream rs = new RecordingStream();
            rs.setReuse(true);
            rs.setMaxSize(50L * 1024L * 1024L);
            rs.setMaxAge(Duration.ofMinutes(5));
            rs.enable("jdk.SecurityProviderService").withThreshold(Duration.ZERO);
            rs.enable("jdk.TLSHandshake").withThreshold(Duration.ZERO);

            rs.onEvent("jdk.SecurityProviderService", evt -> {
                try {
                    String svcType = evt.getString("type");
                    String algo = evt.getString("algorithm");
                    String prov = evt.getString("provider");
                    if (svcType != null && algo != null && AUDITED_SERVICES.contains(svcType)) {
                        String caller = extractCallerFrame(evt.getStackTrace());
                        String provAttr = prov != null ? prov : "JCA";
                        if (caller != null) {
                            provAttr = provAttr + "@" + caller;
                        }
                        StringBuilder line = new StringBuilder(256);
                        appendJsonl(line, pid, comm, "JFR.SecurityProviderService." + svcType, algo,
                            provAttr, "observe", null);
                        writeOutput(tracePath, line.toString());
                    }
                } catch (Throwable ignored) {
                    // Never let malformed/missing JFR fields terminate the live stream
                }
            });

            rs.onEvent("jdk.TLSHandshake", evt -> {
                try {
                    String proto = evt.getString("protocolVersion");
                    String suite = evt.getString("cipherSuite");
                    String peer = evt.getString("peerHost");
                    String caller = extractCallerFrame(evt.getStackTrace());
                    String providerLabel = peer != null ? peer : "SunJSSE";
                    if (caller != null) {
                        providerLabel = providerLabel + "@" + caller;
                    }
                    StringBuilder lines = new StringBuilder(512);
                    if (proto != null && !proto.isEmpty()) {
                        appendJsonl(lines, pid, comm, "JFR.TLSHandshake.protocol", proto, providerLabel, "observe", null);
                    }
                    if (suite != null && !suite.isEmpty()) {
                        appendJsonl(lines, pid, comm, "JFR.TLSHandshake.cipherSuite", suite, providerLabel, "observe", null);
                    }
                    if (lines.length() > 0) {
                        writeOutput(tracePath, lines.toString());
                    }
                } catch (Throwable ignored) {
                    // Never let malformed/missing JFR fields terminate the live stream
                }
            });

            // Explicit daemon thread so RecordingStream never blocks target JVM exit
            Thread jfrThread = new Thread(() -> {
                try {
                    rs.start();
                } catch (Throwable ignored) {
                    // Stream closed on shutdown
                } finally {
                    try {
                        rs.close();
                    } catch (Throwable ignored) {
                        // Already closed
                    }
                }
            }, "pqcanary-jfr-stream");
            jfrThread.setDaemon(true);
            jfrThread.start();

            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                try {
                    rs.close();
                } catch (Throwable ignored) {
                    // Non-fatal on JVM shutdown
                }
            }, "pqcanary-jfr-shutdown"));
        }

        private static String extractCallerFrame(jdk.jfr.consumer.RecordedStackTrace st) {
            if (st == null || st.getFrames() == null) {
                return null;
            }
            for (jdk.jfr.consumer.RecordedFrame frame : st.getFrames()) {
                if (!frame.isJavaFrame() || frame.getMethod() == null || frame.getMethod().getType() == null) {
                    continue;
                }
                String clsName = frame.getMethod().getType().getName();
                if (clsName == null
                    || clsName.startsWith("java.")
                    || clsName.startsWith("javax.")
                    || clsName.startsWith("sun.")
                    || clsName.startsWith("jdk.")
                    || clsName.startsWith("com.sun.")
                    || clsName.startsWith("PqCanaryAgent")) {
                    continue;
                }
                String methodName = frame.getMethod().getName();
                int line = frame.getLineNumber();
                return line > 0 ? (clsName + "." + methodName + ":" + line) : (clsName + "." + methodName);
            }
            return null;
        }
    }

    private static String resolveTracePath(String agentArgs) {
        if (agentArgs != null && !agentArgs.trim().isEmpty()) {
            return agentArgs.trim();
        }
        String envPath = System.getenv("PQCANARY_TRACE_FILE");
        if (envPath != null && !envPath.trim().isEmpty()) {
            return envPath.trim();
        }
        return null;
    }

    private static void appendJsonl(
        StringBuilder sb,
        long pid,
        String comm,
        String api,
        String algorithm,
        String provider,
        String mode,
        String enforcedOverride
    ) {
        long nowMs = System.currentTimeMillis();
        sb.append("{\"ts_unix_ms\":").append(nowMs)
          .append(",\"pid\":").append(pid)
          .append(",\"comm\":\"").append(jsonEscape(comm)).append('"')
          .append(",\"agent\":\"jvm-agent\"")
          .append(",\"api\":\"").append(jsonEscape(api)).append('"')
          .append(",\"algorithm\":\"").append(jsonEscape(algorithm)).append('"')
          .append(",\"provider\":\"").append(jsonEscape(provider)).append('"')
          .append(",\"mode\":\"").append(jsonEscape(mode)).append('"')
          .append(",\"enforced_override\":");
        if (enforcedOverride != null && !enforcedOverride.isEmpty()) {
            sb.append('"').append(jsonEscape(enforcedOverride)).append('"');
        } else {
            sb.append("null");
        }
        sb.append("}\n");
    }

    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }

    private static void writeOutput(String tracePath, String payload) {
        byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
        synchronized (WRITE_LOCK) {
            if (tracePath != null) {
                try (OutputStream os = new FileOutputStream(tracePath, true)) {
                    os.write(bytes);
                    os.flush();
                } catch (IOException ignored) {
                    // Non-fatal to target JVM
                }
            } else {
                System.err.print(payload);
            }
        }
    }
}
