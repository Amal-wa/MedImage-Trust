package tn.medimagetrust.iam.testsupport;

import java.util.ArrayList;
import java.util.List;
import tn.medimagetrust.common.log.SafeLog;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Capture des lignes de {@link SafeLog} dans les tests. Hors de WildFly, {@link System.Logger} s'appuie sur
 * {@code java.util.logging} : on y accroche un gestionnaire (tests seulement ; la règle ArchUnit 13 ne porte que sur
 * le code de production).
 */
public final class LogCapture extends Handler implements AutoCloseable {

    private final Logger logger = Logger.getLogger(SafeLog.LOGGER_NAME);
    private final List<String> lines = new ArrayList<>();
    private final Level previous;

    public LogCapture() {
        previous = logger.getLevel();
        logger.setLevel(Level.ALL);
        logger.addHandler(this);
    }

    @Override
    public synchronized void publish(LogRecord record) {
        lines.add(record.getMessage());
    }

    public synchronized List<String> lines() {
        return List.copyOf(lines);
    }

    @Override
    public void flush() {
    }

    @Override
    public void close() {
        logger.removeHandler(this);
        logger.setLevel(previous);
    }
}
