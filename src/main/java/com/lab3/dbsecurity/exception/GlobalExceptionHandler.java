package com.lab3.dbsecurity.exception;

import com.lab3.dbsecurity.model.ApiResponse;
import java.sql.SQLException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.BindException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice
public class GlobalExceptionHandler {

  private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

  @ExceptionHandler(BusinessException.class)
  public ResponseEntity<ApiResponse<Void>> handleBusiness(BusinessException e) {
    return ResponseEntity.badRequest().body(ApiResponse.error(e.getMessage()));
  }

  @ExceptionHandler(MethodArgumentNotValidException.class)
  public ResponseEntity<ApiResponse<Void>> handleMethodArgumentNotValid(
      MethodArgumentNotValidException e) {
    return ResponseEntity.badRequest().body(ApiResponse.error(firstValidationMessage(e)));
  }

  @ExceptionHandler(BindException.class)
  public ResponseEntity<ApiResponse<Void>> handleBindException(BindException e) {
    return ResponseEntity.badRequest().body(ApiResponse.error(firstValidationMessage(e)));
  }

  @ExceptionHandler(HttpMessageNotReadableException.class)
  public ResponseEntity<ApiResponse<Void>> handleHttpMessageNotReadable(
      HttpMessageNotReadableException e) {
    return ResponseEntity.badRequest().body(ApiResponse.error("Invalid request body."));
  }

  @ExceptionHandler(UnauthorizedException.class)
  public ResponseEntity<ApiResponse<Void>> handleUnauthorized(UnauthorizedException e) {
    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(ApiResponse.error(e.getMessage()));
  }

  @ExceptionHandler(OwnershipException.class)
  public ResponseEntity<ApiResponse<Void>> handleOwnership(OwnershipException e) {
    return ResponseEntity.status(HttpStatus.FORBIDDEN).body(ApiResponse.error(e.getMessage()));
  }

  @ExceptionHandler(NotFoundException.class)
  public ResponseEntity<ApiResponse<Void>> handleNotFound(NotFoundException e) {
    return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiResponse.error(e.getMessage()));
  }

  @ExceptionHandler(DuplicateKeyException.class)
  public ResponseEntity<ApiResponse<Void>> handleDuplicate(DuplicateKeyException e) {
    return ResponseEntity.badRequest()
        .body(ApiResponse.error("The data already exists. Please check the identifier."));
  }

  @ExceptionHandler(DataAccessException.class)
  public ResponseEntity<ApiResponse<Void>> handleDataAccess(DataAccessException e) {
    String message = extractSqlMessage(e);
    log.warn("DataAccessException: {}", message);
    return ResponseEntity.status(resolveDataAccessStatus(message)).body(ApiResponse.error(message));
  }

  @ExceptionHandler(NoResourceFoundException.class)
  public ResponseEntity<ApiResponse<Void>> handleNoResourceFound(NoResourceFoundException e) {
    return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ApiResponse.error("Resource not found."));
  }

  @ExceptionHandler(Exception.class)
  public ResponseEntity<ApiResponse<Void>> handleGeneral(Exception e) {
    log.error("Unhandled exception", e);
    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
        .body(ApiResponse.error("System error. Please try again later."));
  }

  private String extractSqlMessage(DataAccessException e) {
    Throwable cause = e;
    while (cause.getCause() != null) {
      cause = cause.getCause();
    }
    if (cause instanceof SQLException sqlEx) {
      String msg = sqlEx.getMessage();
      if (msg == null) return "Database error.";
      int nl = msg.indexOf('\n');
      return (nl > 0 ? msg.substring(0, nl) : msg).trim();
    }
    return "Database error. Please try again.";
  }

  private String firstValidationMessage(BindException e) {
    return e.getBindingResult().getFieldErrors().stream()
        .findFirst()
        .map(error -> error.getDefaultMessage() == null ? "Invalid input." : error.getDefaultMessage())
        .orElse("Invalid input.");
  }

  private HttpStatus resolveDataAccessStatus(String message) {
    String normalized = message == null ? "" : message.toLowerCase();
    if (normalized.contains("not signed in") || normalized.contains("sign in again")) {
      return HttpStatus.UNAUTHORIZED;
    }
    if (normalized.contains("do not have permission") || normalized.contains("permission")) {
      return HttpStatus.FORBIDDEN;
    }
    if (normalized.contains("public key") || normalized.contains("grade encryption failed")) {
      return HttpStatus.INTERNAL_SERVER_ERROR;
    }
    if (normalized.contains("does not exist") || normalized.contains("not found")) {
      return HttpStatus.NOT_FOUND;
    }
    return HttpStatus.BAD_REQUEST;
  }
}
