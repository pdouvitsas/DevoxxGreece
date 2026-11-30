package com.ps.controller;

import jakarta.servlet.http.HttpServletRequest;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;


//server side: a fake "publications API" that accepts a manuscript and returns a receipt.
@RestController
public class ManuscriptController {

    public record Receipt(String id, String title, int bytes, String sha256Prefix,
                          boolean secureTransport, String tlsCipherSuite) {}

    @PostMapping("/api/manuscripts")
    public Receipt upload(@RequestBody byte[] body,
                          @RequestHeader(value = "X-Title", defaultValue = "untitled") String title,
                          HttpServletRequest request) throws NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
        Object cipher = request.getAttribute("jakarta.servlet.request.cipher_suite");
        return new Receipt(UUID.randomUUID().toString(), title, body.length,
                HexFormat.of().formatHex(digest, 0, 6), request.isSecure(),
                cipher == null ? "" : cipher.toString());
    }
}
