package com.novibe.dns.next_dns.service;

import com.novibe.common.base_structures.BypassRoute;
import com.novibe.common.exception.DnsApiException;
import com.novibe.dns.next_dns.http.dto.request.CreateRewriteDto;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;

import java.net.InetAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/** A pure preflight. The number of POSTs alone says nothing about available capacity. */
record RewritePlan(List<RewriteDto> managed, List<Change> changes, int adopted, int protectedCount,
                   int conflicts, int required, int skipped, int limit, boolean blocked) {

    // Replacement pairs bound the number of records at risk if a full profile needs a free slot.
    record Change(RewriteDto before, CreateRewriteDto after) { }

    static RewritePlan build(List<BypassRoute> routes, List<RewriteDto> existing,
                             Predicate<RewriteDto> owns, Predicate<String> excluded, RewriteOptions options) {
        if (routes.isEmpty()) {
            throw new DnsApiException("No valid redirects in source. Refusing to clear NextDNS rewrites.");
        }
        Map<String, CreateRewriteDto> desired = new LinkedHashMap<>();
        for (BypassRoute route : routes) {
            String domain = RewriteOptions.hostname(route.website());
            if (!excluded.test(domain)) {
                if (!isAddress(route.ip())) throw new DnsApiException("Invalid rewrite IP address");
                desired.putIfAbsent(domain, new CreateRewriteDto(domain, route.ip()));
            }
        }

        // Count actual records, including multi-address hosts, rather than distinct names.
        Map<String, List<RewriteDto>> current = groupByName(existing);
        Map<String, RewriteDto> managed = new LinkedHashMap<>();
        int adopted = 0;
        int conflicts = 0;
        for (var entry : current.entrySet()) {
            String name = entry.getKey();
            RewriteDto record = entry.getValue().getFirst();
            boolean unique = entry.getValue().size() == 1;
            boolean eligible = unique && isAddress(record.content()) && !options.protectedName(name);
            if (eligible && owns.test(record)) {
                managed.put(name, record);
            } else if (eligible && desired.containsKey(name)
                    && (options.adopt().contains("*") || options.adopt().contains(name))) {
                managed.put(name, record);
                adopted++;
            } else {
                CreateRewriteDto requested = desired.remove(name);
                if (requested != null && entry.getValue().stream().noneMatch(r -> sameAnswer(r, requested))) {
                    conflicts++;
                }
            }
        }

        int protectedCount = existing.size() - managed.size();
        int required = protectedCount + desired.size();
        int capacity = Math.max(0, options.limit() - protectedCount);
        int skipped = Math.max(0, desired.size() - capacity);
        boolean blocked = required > options.limit()
                && (options.overflow() == RewriteOptions.Overflow.FAIL || capacity == 0);

        // Stream sorting is stable. Ties keep the order of sources and lines, including first-IP wins.
        List<CreateRewriteDto> selected = desired.values().stream()
                .sorted(Comparator.comparingInt(r -> options.priorityOf(r.name())))
                .limit(capacity)
                .toList();
        List<Change> changes = blocked ? List.of() : diff(managed, selected);
        return new RewritePlan(List.copyOf(managed.values()), changes, adopted, protectedCount,
                conflicts, required, skipped, options.limit(), blocked);
    }

    private static Map<String, List<RewriteDto>> groupByName(List<RewriteDto> existing) {
        Map<String, List<RewriteDto>> grouped = new LinkedHashMap<>();
        Set<String> ids = new HashSet<>();
        for (RewriteDto record : existing) {
            if (record == null || record.id() == null || !record.id().matches("[A-Za-z0-9_-]+")
                    || !ids.add(record.id()) || record.name() == null || record.name().isBlank()
                    || record.content() == null || record.content().isBlank()) {
                throw new DnsApiException("Incomplete or duplicate NextDNS record. Refusing to apply changes.");
            }
            grouped.computeIfAbsent(RewriteOptions.hostname(record.name()), ignored -> new ArrayList<>()).add(record);
        }
        return grouped;
    }

    private static List<Change> diff(Map<String, RewriteDto> managed, List<CreateRewriteDto> selected) {
        Map<String, RewriteDto> remaining = new LinkedHashMap<>(managed);
        List<Change> changes = new ArrayList<>();
        List<CreateRewriteDto> additions = new ArrayList<>();
        for (CreateRewriteDto target : selected) {
            RewriteDto old = remaining.remove(target.name());
            if (old == null) {
                additions.add(target);
            } else if (!sameAnswer(old, target)) {
                changes.add(new Change(old, target));
            }
        }
        ArrayDeque<RewriteDto> stale = new ArrayDeque<>(remaining.values());
        for (CreateRewriteDto addition : additions) {
            changes.add(new Change(stale.pollFirst(), addition));
        }
        stale.forEach(old -> changes.add(new Change(old, null)));
        return List.copyOf(changes);
    }

    private static boolean isAddress(String value) {
        try {
            InetAddress.ofLiteral(value);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    static boolean sameAnswer(RewriteDto existing, CreateRewriteDto target) {
        return existing.content().equals(target.content()) || (isAddress(existing.content())
                && InetAddress.ofLiteral(existing.content()).equals(InetAddress.ofLiteral(target.content())));
    }

    String summary() {
        long creates = changes.stream().filter(change -> change.after() != null).count();
        long deletes = changes.stream().filter(change -> change.before() != null).count();
        return ("NextDNS rewrites: current=%d, protected=%d, conflicts=%d, adopted=%d, required=%d, "
                + "limit=%d, over=%d, create=%d, delete=%d, planned=%d")
                .formatted(protectedCount + managed.size(), protectedCount, conflicts, adopted, required,
                        limit, Math.max(0, required - limit), creates, deletes, protectedCount + managed.size() + creates - deletes);
    }

    void requireApplicable() {
        if (blocked) {
            throw new DnsApiException(summary() + ". No changes made. Reduce REDIRECT, review protected records "
                    + "or explicitly select NEXTDNS_OVERFLOW=TRUNCATE with available managed slots.");
        }
    }
}
