package com.lab3.dbsecurity.audit;

import static com.lab3.dbsecurity.db.Procedures.p;

import com.lab3.dbsecurity.config.RequestIdFilter;
import com.lab3.dbsecurity.db.Procedures;
import java.sql.Types;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.stereotype.Service;

/**
 * Application-asserted security events (authentication and integrity verification). Data changes
 * are audited by the stored procedure that performs them, inside the same transaction.
 *
 * <p>Events never contain passwords, password hashes, session ids, private keys or ciphertext.
 * A failure to write the audit row is logged and does not change the outcome of the request.
 */
@Service
public class AuditService {

  private static final Logger log = LoggerFactory.getLogger("security.audit");

  public enum Outcome {
    SUCCESS,
    DENIED,
    FAILURE
  }

  private final Procedures procedures;

  public AuditService(Procedures procedures) {
    this.procedures = procedures;
  }

  public void record(String actor, String action, String targetType, String targetId, Outcome outcome, String detail) {
    String requestId = RequestIdFilter.current();
    log.info(
        "event={} outcome={} actor={} target={}:{} detail={}",
        action, outcome, safe(actor), safe(targetType), safe(targetId), safe(detail));
    try {
      procedures.execute(
          "USP_AUDIT_WRITE",
          p("ACTOR", Types.VARCHAR, actor),
          p("ACTION", Types.VARCHAR, action),
          p("TARGET_TYPE", Types.VARCHAR, targetType),
          p("TARGET_ID", Types.NVARCHAR, targetId),
          p("OUTCOME", Types.VARCHAR, outcome.name()),
          p("REQUEST_ID", Types.VARCHAR, requestId),
          p("DETAIL", Types.NVARCHAR, truncate(detail)));
    } catch (DataAccessException e) {
      log.error("event=audit.write_failed action={}", action, e);
    }
  }

  /** Removes CR/LF and bounds length so logged values cannot forge log lines. */
  static String safe(String value) {
    if (value == null) {
      return "-";
    }
    String cleaned = value.replaceAll("[\\r\\n\\t]", "_");
    return cleaned.length() > 120 ? cleaned.substring(0, 120) + "..." : cleaned;
  }

  private static String truncate(String value) {
    return value == null || value.length() <= 400 ? value : value.substring(0, 400);
  }
}
