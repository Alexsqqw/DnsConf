package com.novibe.dns.next_dns.service;

import com.novibe.common.base_structures.BypassRoute;
import com.novibe.common.base_structures.DnsProfile;
import com.novibe.common.exception.DnsApiException;
import com.novibe.common.service.ExcludeRedirectCheckService;
import com.novibe.dns.next_dns.http.NextDnsRewriteClient;
import com.novibe.dns.next_dns.http.dto.request.CreateRewriteDto;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.novibe.dns.next_dns.service.RewritePlanTest.existing;
import static com.novibe.dns.next_dns.service.RewritePlanTest.routes;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

class NextDnsRewriteServiceTest {

    private static final DnsProfile PROFILE = new DnsProfile("NEXTDNS", "first-profile", "test-secret", 1, null);
    private static final RewriteOptions STRICT = RewriteOptions.from(Map.of());

    @TempDir
    Path directory;
    private final MemoryApi api = new MemoryApi();
    private final NextDnsRewriteService service = new NextDnsRewriteService(api, mock(ExcludeRedirectCheckService.class));

    private RewriteOwnership ownership() {
        return new RewriteOwnership(directory, PROFILE);
    }

    @Test
    void strictOverflowMakesZeroWritesEvenWhenUpdatesAreNeeded() {
        api.remote.addAll(existing(500));
        ownership().start(api.remote);
        var routes = routes(830);
        routes.subList(0, 174).forEach(route -> route.ip("192.0.2.2"));
        var failure = assertThrows(DnsApiException.class, () -> service.synchronize(routes, STRICT, PROFILE, directory));
        assertTrue(failure.getMessage().contains("required=830"));
        assertTrue(failure.getMessage().contains("over=330"));
        assertEquals(List.of(), api.writes);
        assertEquals(existing(500), api.remote);
    }

    @Test
    void previewNeverWritesOrPersistsAdoption() throws IOException {
        api.remote.addAll(existing(1));
        var options = RewriteOptions.from(Map.of("NEXTDNS_DRY_RUN", "true", "NEXTDNS_ADOPT", "*"));
        service.synchronize(routes(2), options, PROFILE, directory);
        assertTrue(api.writes.isEmpty());
        try (var paths = Files.list(directory)) {
            assertEquals(0, paths.count());
        }
    }

    @Test
    void tagsSurviveRestartsAndDoNotRevealRecordData() throws IOException {
        service.synchronize(routes(2), STRICT, PROFILE, directory);
        var created = api.remote.getFirst();
        assertTrue(ownership().owns(created));
        assertFalse(new RewriteOwnership(directory, new DnsProfile("NEXTDNS", "second", "test-secret", 1, null)).owns(created));
        assertFalse(new RewriteOwnership(directory, new DnsProfile("NEXTDNS", "first-profile", "rotated", 1, null)).owns(created));
        try (var paths = Files.list(directory)) {
            var state = paths.findFirst().orElseThrow();
            assertTrue(state.getFileName().toString().matches("[a-f0-9]{64}\\.state"));
            assertTrue(Files.readAllLines(state).stream().allMatch(line -> line.matches("[a-f0-9]{64}")));
        }

        api.writes.clear();
        service.synchronize(routes(2), STRICT, PROFILE, directory);
        assertTrue(api.writes.isEmpty());
        service.synchronize(routes(1), STRICT, PROFILE, directory);
        assertEquals(List.of(created), api.remote);
    }

    @Test
    void manualEditsAndRecreationsLoseOwnership() {
        service.synchronize(routes(3), STRICT, PROFILE, directory);
        var edited = new RewriteDto(api.remote.get(0).id(), "host0.example", "192.0.2.55");
        var recreated = new RewriteDto("manual", "host1.example", "192.0.2.1");
        api.remote.set(0, edited);
        api.remote.set(1, recreated);
        service.synchronize(routes(1), STRICT, PROFILE, directory);
        assertEquals(List.of(edited, recreated), api.remote);
        assertFalse(ownership().owns(edited));
        assertFalse(ownership().owns(recreated));
    }

    @Test
    void truncationAt500ReservesManualSlotAndConvergesAfterImport() {
        api.remote.addAll(existing(500));
        var options = RewriteOptions.from(Map.of("NEXTDNS_OVERFLOW", "TRUNCATE", "NEXTDNS_ADOPT", "*",
                "PRIORITY_REDIRECT", "host829.example", "NEXTDNS_PROTECT", "host499.example"));
        service.synchronize(routes(830), options, PROFILE, directory);
        assertEquals(500, api.remote.size());
        assertTrue(api.remote.contains(existing(500).getLast()));
        assertEquals(List.of("DELETE id498", "POST host829.example"), api.writes);
        api.writes.clear();
        service.synchronize(routes(830), RewriteOptions.from(Map.of("NEXTDNS_OVERFLOW", "TRUNCATE",
                "PRIORITY_REDIRECT", "host829.example")), PROFILE, directory);
        assertTrue(api.writes.isEmpty());
    }

    @Test
    void spareSlotCreatesFirstAndLeavesOldRecordOnFailure() {
        api.remote.addAll(existing(1));
        ownership().start(api.remote);
        api.failNextPost = true;
        assertThrows(DnsApiException.class, () -> service.synchronize(
                List.of(new BypassRoute("192.0.2.2", "host0.example")), STRICT, PROFILE, directory));
        assertEquals(List.of("POST host0.example"), api.writes);
        assertEquals(existing(1), api.remote);
    }

    @Test
    void fullProfileRestoresOneFailedReplacementAndStops() {
        api.remote.addAll(existing(500));
        ownership().start(api.remote);
        api.failNextPost = true;
        var targets = routes(500);
        targets.getFirst().ip("192.0.2.2");
        targets.getLast().ip("192.0.2.3");
        assertThrows(DnsApiException.class, () -> service.synchronize(targets, STRICT, PROFILE, directory));
        assertEquals(List.of("DELETE id0", "POST host0.example", "POST host0.example"), api.writes);
        assertEquals(500, api.remote.size());
        assertEquals("192.0.2.1", api.remote.getLast().content());
        assertTrue(ownership().owns(api.remote.getLast()));
    }

    @Test
    void missingOrCorruptStateDoesNotPermitDeletion() throws IOException {
        api.remote.addAll(existing(2));
        service.synchronize(routes(1), STRICT, PROFILE, directory);
        assertTrue(api.writes.isEmpty());
        try (var paths = Files.list(directory)) {
            Files.writeString(paths.findFirst().orElseThrow(), "not a valid tag");
        }
        assertThrows(DnsApiException.class, this::ownership);
        assertTrue(api.writes.isEmpty());
    }

    @Test
    void resumesAfterInterruptionBetweenCreateAndDelete() {
        service.synchronize(routes(1), STRICT, PROFILE, directory);
        var changed = List.of(new BypassRoute("192.0.2.77", "host0.example"));
        api.failNextDelete = true;
        assertThrows(DnsApiException.class, () -> service.synchronize(changed, STRICT, PROFILE, directory));
        assertEquals(2, api.remote.size());
        assertTrue(api.remote.stream().allMatch(ownership()::owns));

        api.writes.clear();
        service.synchronize(changed, STRICT, PROFILE, directory);
        assertEquals(List.of("DELETE new1"), api.writes);
        assertEquals(1, api.remote.size());
        assertEquals("192.0.2.77", api.remote.getFirst().content());
    }

    @Test
    void missingOwnershipForOneOfTwoAddressesProtectsBoth() {
        service.synchronize(routes(1), STRICT, PROFILE, directory);
        api.remote.add(new RewriteDto("manual", "host0.example", "2001:db8::20"));
        api.writes.clear();
        service.synchronize(List.of(new BypassRoute("192.0.2.99", "host0.example")),
                RewriteOptions.from(Map.of("NEXTDNS_ADOPT", "*")), PROFILE, directory);
        assertTrue(api.writes.isEmpty());
        assertEquals(2, api.remote.size());
    }

    @Test
    void detectsConcurrentChangesAtVerification() {
        api.concurrentChange = true;
        assertThrows(DnsApiException.class, () -> service.synchronize(routes(1), STRICT, PROFILE, directory));
        assertTrue(ownership().owns(api.remote.getFirst()));
    }

    private static class MemoryApi extends NextDnsRewriteClient {
        final List<RewriteDto> remote = new ArrayList<>();
        final List<String> writes = new ArrayList<>();
        boolean failNextPost;
        boolean failNextDelete;
        boolean concurrentChange;

        @Override
        public List<RewriteDto> fetchRewrites() {
            if (concurrentChange && !writes.isEmpty()) remote.add(new RewriteDto("ext", "manual.example", "192.0.2.9"));
            return List.copyOf(remote);
        }

        @Override
        public RewriteDto createRewrite(CreateRewriteDto request) {
            writes.add("POST " + request.name());
            assertTrue(remote.size() < 500, "Attempted to create a 501st record");
            if (failNextPost) {
                failNextPost = false;
                throw new DnsApiException("rejected");
            }
            var created = new RewriteDto("new" + writes.size(), request.name(), request.content());
            remote.add(created);
            return created;
        }

        @Override
        public void deleteRewrite(String id) {
            writes.add("DELETE " + id);
            if (failNextDelete) {
                failNextDelete = false;
                throw new DnsApiException("delete failed");
            }
            assertTrue(remote.removeIf(row -> row.id().equals(id)));
        }
    }
}
