package com.novibe.dns.next_dns;

import com.novibe.common.DnsTaskRunner;
import com.novibe.common.base_structures.BypassRoute;
import com.novibe.common.exception.DnsApiException;
import com.novibe.common.util.DonorDnsUtils;
import com.novibe.common.util.EnvParser;
import com.novibe.common.util.Log;
import com.novibe.dns.next_dns.service.NextDnsDenyService;
import com.novibe.dns.next_dns.service.NextDnsRewriteService;
import com.novibe.dns.next_dns.service.RewriteOptions;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.novibe.common.config.EnvironmentVariables.BLOCK;
import static com.novibe.common.config.EnvironmentVariables.REDIRECT;

@Service
@RequiredArgsConstructor
public class NextDnsTaskRunner extends DnsTaskRunner {

    private final NextDnsRewriteService nextDnsRewriteService;
    private final NextDnsDenyService nextDnsDenyService;

    @Override
    public void greetingMessage() {
        Log.global("Checking Profile " + dnsProfile.number() + " (NextDNS)");
    }

    @Override
    protected void process() {
        process(EnvParser.parse(REDIRECT), EnvParser.parse(BLOCK), RewriteOptions.from(System.getenv()),
                Path.of(".dnsconf", "nextdns"));
    }

    void process(List<String> redirectSources, List<String> blockSources, RewriteOptions options, Path stateDirectory) {
        if (redirectSources.isEmpty() && blockSources.isEmpty()) {
            throw new DnsApiException("No BLOCK or REDIRECT sources configured. No NextDNS settings changed.");
        }

        // Finish rewrite preflight before performing ANY writes to this profile, including the denylist.
        if (!redirectSources.isEmpty()) {
            Map<String, BypassRoute> unique = new LinkedHashMap<>();
            for (String source : redirectSources) {
                List<BypassRoute> loaded = overrideListsLoader.fetchWebsites(List.of(source));
                if (loaded.isEmpty()) {
                    throw new DnsApiException("One REDIRECT source returned no valid addresses. No NextDNS settings changed.");
                }
                loaded.forEach(route -> unique.putIfAbsent(route.website(), route));
            }
            List<BypassRoute> routes = new ArrayList<>(unique.values());
            if (dnsProfile.donorDns() != null) {
                DonorDnsUtils.replaceIPs(routes, dnsProfile);
            }
            nextDnsRewriteService.synchronize(routes, options, dnsProfile, stateDirectory);
        }
        if (options.dryRun()) {
            Log.common("NextDNS preview only. No rewrites or denylist entries modified.");
            return;
        }
        if (!blockSources.isEmpty()) {
            List<String> blocks = blockListsLoader.fetchWebsites(blockSources);
            List<String> filteredBlocklist = nextDnsDenyService.omitExistingDenys(blocks);
            Log.common("Prepared %s domains to block".formatted(filteredBlocklist.size()));
            nextDnsDenyService.saveDenyList(filteredBlocklist);
        }
    }

    @Override
    protected void finishMessage() {
        Log.global("Profile " + dnsProfile.number() + " (NextDNS) finished");
    }
}
