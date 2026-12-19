package dev.patchwarden.scan;

import dev.patchwarden.model.Finding;
import dev.patchwarden.model.RiskLevel;
import dev.patchwarden.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ScannerTest {

    private static Finding f(Severity s, String title, String file) {
        return new Finding("t", s, title, "d", file, 1, null);
    }

    @Test
    void levels() {
        assertThat(Scanner.level(0, List.of())).isEqualTo(RiskLevel.GREEN);
        assertThat(Scanner.level(3, List.of(f(Severity.LOW, "a", "x")))).isEqualTo(RiskLevel.GREEN);
        assertThat(Scanner.level(25, List.of(f(Severity.HIGH, "a", "x")))).isEqualTo(RiskLevel.YELLOW);
        assertThat(Scanner.level(50, List.of(f(Severity.CRITICAL, "a", "x")))).isEqualTo(RiskLevel.RED);
    }

    @Test
    void repeatsCountForLessAndScoreIsCapped() {
        List<Finding> lows = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            lows.add(f(Severity.MEDIUM, "same", "file" + i));
        }
        // 10 + 5 + 3.33 + 2.5
        assertThat(Scanner.score(lows)).isEqualTo(21);
        List<Finding> criticals = List.of(f(Severity.CRITICAL, "a", "x"), f(Severity.CRITICAL, "b", "x"), f(Severity.CRITICAL, "c", "x"));
        assertThat(Scanner.score(criticals)).isEqualTo(100);
    }

    @Test
    void dedupesPerFile() {
        List<Finding> many = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            many.add(f(Severity.LOW, "noisy", "same.js"));
        }
        assertThat(Scanner.dedupe(many)).hasSize(Scanner.MAX_REPEATS_PER_FILE);
    }
}
