package com.novibe.dns.next_dns.service;

import com.novibe.common.base_structures.BypassRoute;
import com.novibe.common.exception.DnsApiException;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;

class RewritePlanTest {

    private static final RewriteOptions STRICT = RewriteOptions.from(Map.of());
    private static final String IP = "192.0.2.1";

    static List<BypassRoute> routes(int count) {
        return IntStream.range(0, count).mapToObj(i -> new BypassRoute(IP, "host" + i + ".example")).toList();
    }

    static List<RewriteDto> existing(int count) {
        return IntStream.range(0, count).mapToObj(i -> new RewriteDto("id" + i, "host" + i + ".example", IP)).toList();
    }

    @ParameterizedTest
    @ValueSource(ints = {499, 500, 501})
    void preflightsTheFinalSize(int count) {
        var plan = RewritePlan.build(routes(count), existing(100), r -> true, d -> false, STRICT);
        assertEquals(count, plan.required());
        assertEquals(count > 500, plan.blocked());
        if (count > 500) {
            assertThrows(DnsApiException.class, plan::requireApplicable);
            assertTrue(plan.changes().isEmpty());
        } else {
            assertEquals(count - 100, plan.changes().size());
        }
    }

    @Test
    void reproducesFullProfileWith174UpdatesAnd330NewNames() {
        var routes = routes(830);
        routes.subList(0, 174).forEach(route -> route.ip("192.0.2.2"));
        var strict = RewritePlan.build(routes, existing(500), r -> true, d -> false, STRICT);
        assertEquals(830, strict.required());
        assertTrue(strict.blocked());
        assertEquals(330, strict.skipped());
        assertTrue(strict.changes().isEmpty());

        var bounded = RewritePlan.build(routes, existing(500), r -> true, d -> false,
                RewriteOptions.from(Map.of("NEXTDNS_OVERFLOW", "TRUNCATE")));
        assertFalse(bounded.blocked());
        assertEquals(174, bounded.changes().size());
        assertEquals(330, bounded.skipped());
        assertTrue(bounded.changes().stream().allMatch(c -> c.before() != null && c.after() != null));
    }

    @Test
    void prioritizesBySuffixThenSourceOrderAndKeepsFirstAnswer() {
        var options = RewriteOptions.from(Map.of("NEXTDNS_REWRITE_LIMIT", "3",
                "NEXTDNS_OVERFLOW", "truncate", "PRIORITY_REDIRECT", "Preferred.example., second.example"));
        var inputs = List.of(new BypassRoute(IP, "unpreferred.example"), new BypassRoute(IP, "second.example"),
                new BypassRoute(IP, "first.preferred.example"), new BypassRoute("192.0.2.2", "FIRST.preferred.example."),
                new BypassRoute(IP, "next.preferred.example"), new BypassRoute(IP, "last.example"));
        var plan = RewritePlan.build(inputs, List.of(), r -> false, d -> false, options);
        assertEquals(List.of("first.preferred.example", "next.preferred.example", "second.example"),
                plan.changes().stream().map(c -> c.after().name()).toList());
        assertEquals(IP, plan.changes().getFirst().after().content());
        assertEquals(2, plan.skipped());
    }

    @Test
    void protectsCnamesAndEveryMultiAddressSlotEvenOnImport() {
        var options = RewriteOptions.from(Map.of("NEXTDNS_REWRITE_LIMIT", "5", "NEXTDNS_ADOPT", "*",
                "NEXTDNS_PROTECT", "host2.example"));
        var remote = List.of(new RewriteDto("a", "host0.example", "192.0.2.10"),
                new RewriteDto("b", "host0.example", "2001:db8::1"),
                new RewriteDto("c", "host1.example", "alias.example"),
                new RewriteDto("d", "host2.example", "192.0.2.11"),
                new RewriteDto("e", "host3.example", "192.0.2.12"));
        var plan = RewritePlan.build(routes(4), remote, r -> false, d -> false, options);
        assertEquals(4, plan.protectedCount());
        assertEquals(3, plan.conflicts());
        assertEquals(1, plan.adopted());
        assertEquals(5, plan.required());
        assertEquals(1, plan.changes().size());
        assertEquals("e", plan.changes().getFirst().before().id());
    }

    @Test
    void removesOnlyOwnedStaleAndExcludedRecords() {
        var plan = RewritePlan.build(routes(3), existing(5), r -> !r.id().equals("id1") && !r.id().equals("id4"),
                d -> d.equals("host1.example") || d.equals("host2.example"), STRICT);
        assertEquals(2, plan.protectedCount());
        assertEquals(List.of("id2", "id3"), plan.changes().stream().map(c -> c.before().id()).toList());
        assertTrue(plan.changes().stream().allMatch(c -> c.after() == null));
    }

    @Test
    void noFreeSlotCannotSilentlySucceedWhenEveryRecordIsProtected() {
        var plan = RewritePlan.build(routes(501), existing(500), r -> false, d -> false,
                RewriteOptions.from(Map.of("NEXTDNS_OVERFLOW", "TRUNCATE")));
        assertTrue(plan.blocked());
        assertTrue(plan.changes().isEmpty());
    }

    @Test
    void protectedNamesAreNotCreatedAndReportContainsOnlyCounts() {
        var options = RewriteOptions.from(Map.of("NEXTDNS_PROTECT", "host1.example", "NEXTDNS_DRY_RUN", "true"));
        var plan = RewritePlan.build(routes(2), List.of(), r -> false, d -> false, options);
        assertEquals(1, plan.changes().size());
        assertEquals("host0.example", plan.changes().getFirst().after().name());
        String report = plan.markdown(8, options);
        assertTrue(report.contains("profile 8"));
        assertTrue(report.contains("preview"));
        assertFalse(report.contains("host0"));
        assertFalse(report.contains(IP));
    }

    @Test
    void explicitImportOnlyMatchesExactRequestedNames() {
        var options = RewriteOptions.from(Map.of("NEXTDNS_ADOPT", "HOST1.example,host2.example"));
        var plan = RewritePlan.build(routes(2), existing(3), r -> false, d -> false, options);
        assertEquals(1, plan.adopted());
        assertEquals("id1", plan.managed().getFirst().id());
        assertTrue(plan.changes().isEmpty());
    }

    @Test
    void equivalentIpv6RepresentationsDoNotCauseUpdates() {
        var plan = RewritePlan.build(List.of(new BypassRoute("2001:db8::1", "test.example")),
                List.of(new RewriteDto("id", "test.example", "2001:db8:0:0:0:0:0:1")), r -> true, d -> false, STRICT);
        assertTrue(plan.changes().isEmpty());
    }

    @Test
    void invalidSettingsAndMissingInputsFailClosed() {
        for (String limit : List.of("-1", "0", "501", "1.5")) {
            assertThrows(DnsApiException.class, () -> RewriteOptions.from(Map.of("NEXTDNS_REWRITE_LIMIT", limit)));
        }
        assertThrows(DnsApiException.class, () -> RewriteOptions.from(Map.of("NEXTDNS_OVERFLOW", "guess")));
        assertThrows(DnsApiException.class, () -> RewriteOptions.from(Map.of("NEXTDNS_DRY_RUN", "typo")));
        assertThrows(DnsApiException.class, () -> RewritePlan.build(List.of(), existing(1), r -> true, d -> false, STRICT));
        assertThrows(DnsApiException.class, () -> RewritePlan.build(routes(1),
                List.of(existing(1).getFirst(), existing(1).getFirst()), r -> true, d -> false, STRICT));
    }
}
