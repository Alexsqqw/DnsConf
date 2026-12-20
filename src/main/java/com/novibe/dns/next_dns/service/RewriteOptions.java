package com.novibe.dns.next_dns.service;

import com.novibe.common.exception.DnsApiException;
import com.novibe.common.util.EnvParser;

import java.net.IDN;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static java.util.stream.Collectors.toUnmodifiableSet;

public record RewriteOptions(int limit, Overflow overflow, List<String> priority,
                             List<String> protect, Set<String> adopt, boolean dryRun) {

    public static final int MAX_REWRITES = 500;

    public enum Overflow { FAIL, TRUNCATE }

    public RewriteOptions {
        if (limit < 1 || limit > MAX_REWRITES) {
            throw new DnsApiException("NEXTDNS_REWRITE_LIMIT must be between 1 and " + MAX_REWRITES);
        }
        priority = List.copyOf(priority);
        protect = List.copyOf(protect);
        adopt = Set.copyOf(adopt);
    }

    public static RewriteOptions from(Map<String, String> env) {
        int limit;
        try {
            limit = Integer.parseInt(value(env, "NEXTDNS_REWRITE_LIMIT", Integer.toString(MAX_REWRITES)));
        } catch (NumberFormatException e) {
            throw new DnsApiException("NEXTDNS_REWRITE_LIMIT must be an integer between 1 and " + MAX_REWRITES);
        }
        Overflow overflow;
        try {
            overflow = Overflow.valueOf(value(env, "NEXTDNS_OVERFLOW", "FAIL").toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new DnsApiException("NEXTDNS_OVERFLOW must be FAIL or TRUNCATE");
        }
        Set<String> adopt = EnvParser.parse(env.get("NEXTDNS_ADOPT")).stream()
                .map(s -> s.equals("*") ? s : hostname(s))
                .collect(toUnmodifiableSet());
        return new RewriteOptions(limit, overflow, domains(env.get("PRIORITY_REDIRECT")),
                domains(env.get("NEXTDNS_PROTECT")), adopt, dryRun(env));
    }

    public static boolean dryRun(Map<String, String> env) {
        return switch (value(env, "NEXTDNS_DRY_RUN", "false").toLowerCase(Locale.ROOT)) {
            case "true" -> true;
            case "false" -> false;
            default -> throw new DnsApiException("NEXTDNS_DRY_RUN must be true or false");
        };
    }

    private static String value(Map<String, String> env, String key, String fallback) {
        String value = env.get(key);
        return value == null || value.isBlank() ? fallback : value.strip();
    }

    private static List<String> domains(String value) {
        return EnvParser.parse(value).stream().map(RewriteOptions::hostname).distinct().toList();
    }

    static String hostname(String name) {
        try {
            String ascii = IDN.toASCII(name.strip(), IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
            if (ascii.endsWith(".")) ascii = ascii.substring(0, ascii.length() - 1);
            if (!ascii.isEmpty() && ascii.length() <= 253) return ascii;
        } catch (IllegalArgumentException ignored) {
            // Do not log untrusted source lines or private names.
        }
        throw new DnsApiException("Invalid hostname in NextDNS rewrite source or options");
    }

    int priorityOf(String domain) {
        for (int i = 0; i < priority.size(); i++) {
            if (matches(domain, priority.get(i))) return i;
        }
        return priority.size();
    }

    boolean protectedName(String domain) {
        return protect.stream().anyMatch(parent -> matches(domain, parent));
    }

    private static boolean matches(String domain, String parent) {
        return domain.equals(parent) || domain.endsWith("." + parent);
    }
}
