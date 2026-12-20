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
        List<RewriteDto> surplus = new ArrayList<>();
        int adopted = 0;
        int conflicts = 0;
        for (var entry : current.entrySet()) {
            String name = entry.getKey();
            List<RewriteDto> records = entry.getValue();
            CreateRewriteDto requested = desired.get(name);
            boolean eligible = !options.protectedName(name) && records.stream().allMatch(r -> isAddress(r.content()));
            if (eligible && records.stream().allMatch(owns)) {
                // A previous POST may have succeeded before the old answer could be deleted.
                // Only reconcile multiple answers if every one has a matching ownership tag.
                RewriteDto keep = records.stream().filter(r -> requested != null && requested.matchesAnswer(r.content()))
                        .findFirst().orElse(records.getFirst());
                managed.put(name, keep);
                records.stream().filter(r -> !r.equals(keep)).forEach(surplus::add);
            } else if (eligible && records.size() == 1 && requested != null
                    && (options.adopt().contains("*") || options.adopt().contains(name))) {
                managed.put(name, records.getFirst());
                adopted++;
            } else {
                desired.remove(name);
                if (requested != null && records.stream().noneMatch(r -> requested.matchesAnswer(r.content()))) conflicts++;
            }
        }
        desired.keySet().removeIf(options::protectedName);
        List<RewriteDto> owned = new ArrayList<>(managed.values());
        owned.addAll(surplus);
        int protectedCount = existing.size() - owned.size();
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
        List<Change> changes = blocked ? List.of() : diff(managed, selected, surplus);
        return new RewritePlan(List.copyOf(owned), changes, adopted, protectedCount,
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

    private static List<Change> diff(Map<String, RewriteDto> managed, List<CreateRewriteDto> selected,
                                     List<RewriteDto> surplus) {
        Map<String, RewriteDto> remaining = new LinkedHashMap<>(managed);
        List<Change> changes = new ArrayList<>();
        List<CreateRewriteDto> additions = new ArrayList<>();
        for (CreateRewriteDto target : selected) {
            RewriteDto old = remaining.remove(target.name());
            if (old == null) {
                additions.add(target);
            } else if (!target.matchesAnswer(old.content())) {
                changes.add(new Change(old, target));
            }
        }
        ArrayDeque<RewriteDto> stale = new ArrayDeque<>(surplus);
        stale.addAll(remaining.values());
        for (CreateRewriteDto addition : additions) {
            changes.add(new Change(stale.pollFirst(), addition));
        }
        stale.forEach(old -> changes.add(new Change(old, null)));
        return List.copyOf(changes);
    }

    private static boolean isAddress(String value) {
        if (value == null) return false;
        try {
            InetAddress.ofLiteral(value);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private long creates() {
        return changes.stream().filter(change -> change.after() != null).count();
    }

    private long deletes() {
        return changes.stream().filter(change -> change.before() != null).count();
    }

    private long planned() {
        return protectedCount + managed.size() + creates() - deletes();
    }

    String summary() {
        return ("NextDNS rewrites: current=%d, protected=%d, conflicts=%d, adopted=%d, required=%d, "
                + "limit=%d, over=%d, create=%d, delete=%d, planned=%d")
                .formatted(protectedCount + managed.size(), protectedCount, conflicts, adopted, required,
                        limit, Math.max(0, required - limit), creates(), deletes(), planned());
    }

    String markdown(int profileNumber, RewriteOptions options) {
        String result = blocked ? "BLOCKED" : skipped > 0 ? "TRUNCATED" : "FITS";
        return """
                ### NextDNS profile %d — %s (%s, %s)

                | Current | Protected | Adopt | Required | Limit | Over | POST | DELETE | Planned |
                | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
                | %d | %d | %d | %d | %d | %d | %d | %d | %d |

                Protected name conflicts: %d. Counts describe the plan before writes.

                """.formatted(profileNumber, options.dryRun() ? "preview" : "plan", options.overflow(), result,
                protectedCount + managed.size(), protectedCount, adopted, required, limit, Math.max(0, required - limit),
                creates(), deletes(), planned(), conflicts);
    }

    void requireApplicable() {
        if (!blocked) return;
        String hint = protectedCount >= limit
                ? "No available managed slots. Review protected records and preview a one-time import if appropriate."
                : "Reduce REDIRECT, add exclusions or explicitly select NEXTDNS_OVERFLOW=TRUNCATE.";
        throw new DnsApiException(summary() + ". No changes made to this profile. " + hint);
    }
}
