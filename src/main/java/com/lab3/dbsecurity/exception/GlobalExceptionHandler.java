package com.lab3.dbsecurity.exception;

import com.lab3.dbsecurity.config.RequestIdFilter;
import com.lab3.dbsecurity.model.ApiResponse;
import java.sql.SQLException;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.BindException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import jakarta.validation.ConstraintViolationException;

/**
 * Maps failures to client responses without exposing internals.
 *
 * <p>Stored procedures raise errors 50400/50403/50404/50409 with messages written for end users;
 * those are mapped by error number. Any other SQL error (constraint names, object names, login or
 * permission details) is logged with the request id and replaced by a generic message.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

  private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

  static final Map<Integer, HttpStatus> APPLICATION_SQL_ERRORS =
      Map.of(
          50400, HttpStatus.BAD_REQUEST,
          50403, HttpStatus.FORBIDDEN,
          50404, HttpStatus.NOT_FOUND,
          50409, HttpStatus.CONFLICT);

  @ExceptionHandler(ApiException.class)
  public ResponseEntity<ApiResponse<Void>> handleApi(ApiException e) {
    ResponseEntity.BodyBuilder builder = ResponseEntity.status(e.status());
    if (e.retryAfter() != null) {
      builder.header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1, e.retryAfter().toSeconds())));
    }
    return builder.body(ApiResponse.error(e.getMessage()));
  }

  @ExceptionHandler(BindException.class)
  public ResponseEntity<ApiResponse<Void>> handleValidation(BindException e) {
    String message =
        e.getBindingResult().getFieldErrors().stream()
            .findFirst()
            .map(error -> error.getDefaultMessage() == null ? "Invalid input." : error.getDefaultMessage())
            .orElse("Invalid input.");
    return ResponseEntity.badRequest().body(ApiResponse.error(message));
  }

  @ExceptionHandler({
    HttpMessageNotReadableException.class,
    MissingServletRequestParameterException.class,
    HandlerMethodValidationException.class,
    ConstraintViolationException.class
  })
  public ResponseEntity<ApiResponse<Void>> handleUnreadable(Exception e) {
    return ResponseEntity.badRequest().body(ApiResponse.error("Invalid request."));
  }

  @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
  public ResponseEntity<ApiResponse<Void>> handleMethod(HttpRequestMethodNotSupportedException e) {
    return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED).body(ApiResponse.error("Method not allowed."));
  }

  @ExceptionHandler(AccessDeniedException.class)
  public ResponseEntity<ApiResponse<Void>> handleAccessDenied(AccessDeniedException e) {
    return ResponseEntity.status(HttpStatus.FORBIDDEN).body(ApiResponse.error("You do not have permission to perform this action."));
  }

  @ExceptionHandler(AuthenticationException.class)
  public ResponseEntity<ApiResponse<Void>> handleAuthentication(AuthenticationException e) {
    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(ApiResponse.error("You are not signed in."));
  }

  @ExceptionHandler(DataAccessException.class)
  public ResponseEntity<ApiResponse<Void>> handleDataAccess(DataAccessException e) {
    SQLException sql = findSqlException(e);
    if (sql != null && APPLICATION_SQL_ERRORS.containsKey(sql.getErrorCode())) {
      return ResponseEntity.status(APPLICATION_SQL_ERRORS.get(sql.getErrorCode()))
          .body(ApiResponse.error(firstLine(sql.getMessage())));
    }
    log.error("event=db.error sqlState={} errorCode={}", sql == null ? null : sql.getSQLState(), sql == null ? null : sql.getErrorCode(), e);
    return internalError("A database error occurred.");
  }

  @ExceptionHandler(NoResourceFoundException.class)
  public ResponseEntity<ApiResponse<Void>> handleNotFound(NoResourceFoundException e) {
    return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiResponse.error("Resource not found."));
  }

  @ExceptionHandler(Exception.class)
  public ResponseEntity<ApiResponse<Void>> handleGeneral(Exception e) {
    log.error("event=unhandled.exception type={}", e.getClass().getName(), e);
    return internalError("System error. Please try again later.");
  }

  private ResponseEntity<ApiResponse<Void>> internalError(String message) {
    String requestId = RequestIdFilter.current();
    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
        .body(ApiResponse.error(requestId == null ? message : message + " Reference: " + requestId));
  }

  static SQLException findSqlException(Throwable e) {
    for (Throwable t = e; t != null; t = t.getCause()) {
      if (t instanceof SQLException sql) {
        return sql;
      }
    }
    return null;
  }

  private static String firstLine(String message) {
    if (message == null) {
      return "Request failed.";
    }
    int newline = message.indexOf('\n');
    return (newline > 0 ? message.substring(0, newline) : message).trim();
  }
}
