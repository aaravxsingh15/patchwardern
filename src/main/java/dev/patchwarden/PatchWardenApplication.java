package dev.patchwarden;

import dev.patchwarden.cli.Cli;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Entry point. With a command such as {@code scan-diff} it runs as a command-line tool;
 * with no arguments it starts the webhook server for the GitHub App.
 */
@SpringBootApplication
@EnableConfigurationProperties(PatchWardenProperties.class)
public class PatchWardenApplication {

    public static void main(String[] args) {
        useWorkingSocketDirOnWindows();
        if (args.length > 0 && Cli.isCommand(args[0])) {
            System.exit(Cli.run(args));
        }
        SpringApplication.run(PatchWardenApplication.class, args);
    }

    /**
     * On Windows the JDK HTTP client opens an internal AF_UNIX socket in the temp folder. Some machines
     * block that (security software, policies), and every request then fails with "Unable to establish
     * loopback connection". Unless the user chose a folder, use ~/.patchwarden instead.
     */
    static void useWorkingSocketDirOnWindows() {
        if (!System.getProperty("os.name", "").startsWith("Windows")
                || System.getProperty("jdk.net.unixdomain.tmpdir") != null) {
            return;
        }
        try {
            java.nio.file.Path dir = java.nio.file.Path.of(System.getProperty("user.home"), ".patchwarden");
            java.nio.file.Files.createDirectories(dir);
            System.setProperty("jdk.net.unixdomain.tmpdir", dir.toString());
        } catch (java.io.IOException | RuntimeException ignored) {
            // Fall back to the JDK default.
        }
    }
}
