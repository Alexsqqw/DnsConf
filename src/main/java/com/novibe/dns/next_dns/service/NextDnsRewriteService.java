package com.novibe.dns.next_dns.service;

import com.novibe.common.base_structures.BypassRoute;
import com.novibe.common.base_structures.DnsProfile;
import com.novibe.common.exception.DnsApiException;
import com.novibe.common.service.ExcludeRedirectCheckService;
import com.novibe.common.util.Log;
import com.novibe.dns.next_dns.http.NextDnsRewriteClient;
import com.novibe.dns.next_dns.http.dto.request.CreateRewriteDto;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class NextDnsRewriteService {

    private final NextDnsRewriteClient client;
    private final ExcludeRedirectCheckService exclusions;

    public void synchronize(List<BypassRoute> routes, RewriteOptions options, DnsProfile profile, Path stateDirectory) {
        RewriteOwnership ownership = new RewriteOwnership(stateDirectory, profile);
        List<RewriteDto> existing = client.fetchRewrites();
        RewritePlan plan = RewritePlan.build(routes, existing, ownership::owns, exclusions::shouldExclude, options);
        Log.common(plan.summary());
        String summary = System.getenv("DNSCONF_SUMMARY");
        if (summary != null && !summary.isBlank()) {
            try {
                Files.writeString(Path.of(summary), plan.markdown(profile.number(), options),
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (IOException ignored) {
                warn("Could not write job summary. See the rewrite counts in the log.");
            }
        }
        if (plan.conflicts() > 0) {
            warn("Protected records take precedence over " + plan.conflicts() + " conflicting source answers.");
        }
        if (plan.blocked() && options.dryRun()) {
            warn("Preview: this plan would stop before making changes. Review capacity and ownership.");
        } else if (!plan.blocked() && plan.skipped() > 0) {
            warn("TRUNCATE: omitting " + plan.skipped() + " lower priority rewrites to respect the limit.");
        }
        if (options.dryRun()) return;

        plan.requireApplicable();
        ownership.start(plan.managed());
        if (plan.changes().isEmpty()) return;

        Set<RewriteDto> expected = new HashSet<>(existing);
        int completed = 0;
        for (RewritePlan.Change change : plan.changes()) {
            apply(change, expected, ownership);
            Log.progress("Applied rewrite changes: " + ++completed + "/" + plan.changes().size());
        }
        Log.common("");
        List<RewriteDto> actual = client.fetchRewrites();
        if (actual.size() != expected.size() || !expected.equals(new HashSet<>(actual))) {
            throw new DnsApiException("NextDNS rewrites changed during sync. Check the profile before retrying.");
        }
        Log.common("Verified " + actual.size() + " NextDNS rewrites");
    }

    private void apply(RewritePlan.Change change, Set<RewriteDto> expected, RewriteOwnership ownership) {
        RewriteDto old = change.before();
        CreateRewriteDto next = change.after();

        // Use a spare slot to create first. At the provider limit free one managed
        // slot and attempt to put the old answer back if its replacement fails.
        boolean deleteFirst = next != null && expected.size() >= RewriteOptions.MAX_REWRITES;
        if (deleteFirst) {
            if (old == null) throw new DnsApiException("No free NextDNS rewrite slot");
            client.deleteRewrite(old.id());
            expected.remove(old);
        }
        if (next != null) {
            RewriteDto created;
            try {
                created = client.createRewrite(next);
            } catch (RuntimeException failure) {
                if (deleteFirst) restoreIfPossible(old, next, ownership, failure);
                throw failure;
            }
            ownership.created(created);
            expected.add(created);
        }
        if (old != null) {
            if (!deleteFirst) {
                client.deleteRewrite(old.id());
                expected.remove(old);
            }
            ownership.deleted(old);
        }
    }

    private void restoreIfPossible(RewriteDto old, CreateRewriteDto next, RewriteOwnership ownership, RuntimeException failure) {
        // A timeout does not tell us whether the server applied the POST. Re-read before compensation.
        try {
            List<RewriteDto> current = client.fetchRewrites();
            if (current.size() < RewriteOptions.MAX_REWRITES && current.stream().noneMatch(r ->
                    r.name().equals(old.name()) || (r.name().equals(next.name()) && next.matchesAnswer(r.content())))) {
                RewriteDto restored = client.createRewrite(new CreateRewriteDto(old.name(), old.content()));
                ownership.created(restored);
                ownership.deleted(old);
                warn("Replacement failed. The previous answer was restored. Earlier changes may have been applied.");
                return;
            }
        } catch (RuntimeException restoreFailure) {
            failure.addSuppressed(restoreFailure);
        }
        warn("Could not confirm restoration after a failed replacement. Inspect NextDNS before retrying.");
    }

    private static void warn(String message) {
        Log.common((System.getenv("DNSCONF_SUMMARY") == null ? "Warning: " : "::warning::") + message);
    }
}
