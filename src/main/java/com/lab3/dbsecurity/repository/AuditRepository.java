package com.lab3.dbsecurity.repository;

import static com.lab3.dbsecurity.db.Procedures.p;

import com.lab3.dbsecurity.db.Procedures;
import com.lab3.dbsecurity.dto.Views;
import java.sql.Types;
import java.util.List;
import org.springframework.stereotype.Repository;

@Repository
public class AuditRepository {

  private final Procedures procedures;

  public AuditRepository(Procedures procedures) {
    this.procedures = procedures;
  }

  public List<Views.AuditEvent> latest(String actor, int top) {
    return procedures.query(
        "USP_AUDIT_LIST",
        (rs, i) ->
            new Views.AuditEvent(
                rs.getLong("ID"), rs.getTimestamp("EVENT_TIME").toLocalDateTime(), rs.getString("ACTOR_MANV"),
                rs.getString("ACTION"), rs.getString("TARGET_TYPE"), rs.getString("TARGET_ID"),
                rs.getString("OUTCOME"), rs.getString("REQUEST_ID"), rs.getString("DETAIL")),
        p("ACTOR", Types.VARCHAR, actor),
        p("TOP", Types.INTEGER, top));
  }

  public boolean ping() {
    return procedures.queryOne("USP_HEALTH_PING", (rs, i) -> rs.getInt("OK")).orElse(0) == 1;
  }
}
