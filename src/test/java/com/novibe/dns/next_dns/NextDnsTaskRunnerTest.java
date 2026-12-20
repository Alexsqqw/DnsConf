package com.novibe.dns.next_dns;

import com.novibe.common.base_structures.BypassRoute;
import com.novibe.common.base_structures.DnsProfile;
import com.novibe.common.data_sources.HostsBlockListsLoader;
import com.novibe.common.data_sources.HostsOverrideListsLoader;
import com.novibe.common.exception.DnsApiException;
import com.novibe.common.service.ExcludeRedirectCheckService;
import com.novibe.dns.next_dns.http.NextDnsRewriteClient;
import com.novibe.dns.next_dns.service.NextDnsDenyService;
import com.novibe.dns.next_dns.service.NextDnsRewriteService;
import com.novibe.dns.next_dns.service.RewriteOptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.*;

class NextDnsTaskRunnerTest {

    @TempDir
    Path state;

    private final NextDnsRewriteClient client = mock();
    private final NextDnsDenyService deny = mock();
    private final HostsOverrideListsLoader redirects = mock();
    private final HostsBlockListsLoader blocks = mock();
    private final NextDnsTaskRunner runner = new NextDnsTaskRunner(
            new NextDnsRewriteService(client, mock(ExcludeRedirectCheckService.class)), deny);

    @BeforeEach
    void setUp() {
        runner.setDnsProfile(new DnsProfile("NEXTDNS", "profile", "dummy-key", 1, null));
        runner.setBlockListsLoader(blocks);
        runner.setOverrideListsLoader(redirects);
        when(redirects.fetchWebsites(List.of("first"))).thenReturn(List.of(
                new BypassRoute("192.0.2.1", "a.example"), new BypassRoute("192.0.2.2", "b.example")));
    }

    @Test
    void noSourcesCannotWipeProfile() {
        assertThrows(DnsApiException.class, () -> runner.process(List.of(), List.of(), RewriteOptions.from(Map.of()), state));
        verifyNoInteractions(client, deny, blocks);
    }

    @Test
    void oneEmptySourcePreventsStaleCleanup() {
        assertThrows(DnsApiException.class, () -> runner.process(
                List.of("first", "empty"), List.of("blocks"), RewriteOptions.from(Map.of()), state));
        verifyNoInteractions(client, deny, blocks);
    }

    @Test
    void overflowPrecedesDenylistAndRewriteWrites() {
        var options = RewriteOptions.from(Map.of("NEXTDNS_REWRITE_LIMIT", "1"));
        assertThrows(DnsApiException.class, () -> runner.process(List.of("first"), List.of("blocks"), options, state));
        verify(client).fetchRewrites();
        verifyNoMoreInteractions(client);
        verifyNoInteractions(deny, blocks);
    }

    @Test
    void previewSkipsBothWritePaths() {
        var options = RewriteOptions.from(Map.of("NEXTDNS_DRY_RUN", "true"));
        runner.process(List.of("first"), List.of("blocks"), options, state);
        verify(client).fetchRewrites();
        verifyNoMoreInteractions(client);
        verifyNoInteractions(deny, blocks);
    }
}
