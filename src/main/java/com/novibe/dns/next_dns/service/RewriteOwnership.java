package com.novibe.dns.next_dns.service;

import com.novibe.common.base_structures.DnsProfile;
import com.novibe.common.exception.DnsApiException;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Collection;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING;

/**
 * The cache can be read by other workflows. Store only opaque, keyed tags, never
 * credentials, profile IDs, hostnames or addresses. A changed ID or answer loses ownership.
 * One instance is used by one sequential profile sync.
 */
public final class RewriteOwnership {

    private final Mac mac;
    private final Path file;
    private final String profile;
    private final Set<String> tags = new HashSet<>();

    public RewriteOwnership(Path directory, DnsProfile profile) {
        try {
            mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(profile.authSecret().getBytes(UTF_8), "HmacSHA256"));
        } catch (GeneralSecurityException e) {
            throw new DnsApiException("Cannot initialize NextDNS ownership tracking");
        }
        this.profile = digest("dnsconf-profile-v1", profile.clientId());
        file = directory.resolve(this.profile + ".state");
        try {
            if (!Files.notExists(file)) {
                for (String line : Files.readAllLines(file, UTF_8)) {
                    if (!line.matches("[0-9a-f]{64}")) {
                        throw new DnsApiException("Invalid NextDNS ownership file. Inspect or remove the file before syncing.");
                    }
                    tags.add(line);
                }
            }
        } catch (IOException e) {
            throw new DnsApiException("Cannot read NextDNS ownership file");
        }
    }

    boolean owns(RewriteDto record) {
        return tags.contains(tag(record));
    }

    // Check writability and prune missing/edited records before the first API mutation.
    void start(Collection<RewriteDto> managed) {
        tags.clear();
        managed.forEach(record -> tags.add(tag(record)));
        save();
    }

    void created(RewriteDto record) {
        tags.add(tag(record));
        save();
    }

    void deleted(RewriteDto record) {
        tags.remove(tag(record));
        save();
    }

    private String tag(RewriteDto record) {
        return digest("dnsconf-rewrite-v1", profile, record.id(), record.name(), record.content());
    }

    private String digest(String... fields) {
        for (String field : fields) {
            byte[] bytes = field.getBytes(UTF_8);
            mac.update(Integer.toString(bytes.length).getBytes(UTF_8));
            mac.update((byte) ':');
            mac.update(bytes);
        }
        return HexFormat.of().formatHex(mac.doFinal());
    }

    private void save() {
        try {
            Files.createDirectories(file.getParent());
            Path tmp = Files.createTempFile(file.getParent(), "rewrite-", ".tmp");
            try {
                Files.write(tmp, tags, UTF_8);
                Files.move(tmp, file, ATOMIC_MOVE, REPLACE_EXISTING);
            } finally {
                Files.deleteIfExists(tmp);
            }
        } catch (IOException e) {
            throw new DnsApiException("Cannot persist NextDNS ownership. Sync stopped. Check disk access before retrying.");
        }
    }
}
