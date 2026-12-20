package com.novibe.dns.next_dns.http;

import com.google.gson.JsonParseException;
import com.novibe.common.exception.DnsApiException;
import com.novibe.common.exception.DnsHttpError;
import com.novibe.dns.next_dns.http.dto.request.CreateRewriteDto;
import com.novibe.dns.next_dns.http.dto.response.NextDnsResponse;
import com.novibe.dns.next_dns.http.dto.response.rewrite.MultiRewriteResponse;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;
import com.novibe.dns.next_dns.http.dto.response.rewrite.SingleRewriteResponse;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class NextDnsRewriteClient extends AbstractNextDnsApiClient {

    public static final class RewriteLimitException extends DnsApiException {
        public RewriteLimitException() {
            super("NextDNS listLimitExceeded for rewrites. Stop syncing and check current profile capacity.");
        }
    }

    public List<RewriteDto> fetchRewrites() {
        return requireData(get(path(), MultiRewriteResponse.class));
    }

    public RewriteDto createRewrite(CreateRewriteDto request) {
        RewriteDto created = requireData(post(path(), request, SingleRewriteResponse.class));
        if (created.id() == null || !created.id().matches("[A-Za-z0-9_-]+")
                || !request.name().equals(created.name()) || created.content() == null || created.content().isBlank()) {
            throw new DnsApiException("NextDNS did not confirm the created rewrite. Inspect the profile before retrying.");
        }
        return created;
    }

    public void deleteRewrite(String id) {
        // Success is normally 204 No Content. Never treat a JSON error in a 2xx as success.
        checkErrors(delete(path() + "/" + id, SingleRewriteResponse.class));
    }

    private static <T> T requireData(NextDnsResponse<T> response) {
        checkErrors(response);
        if (response == null || response.getData() == null) {
            throw new DnsApiException("NextDNS rewrites response is missing data");
        }
        return response.getData();
    }

    private static void checkErrors(NextDnsResponse<?> response) {
        if (response == null || response.getErrors() == null || response.getErrors().isEmpty()) return;
        for (var error : response.getErrors()) {
            if (error != null && "listLimitExceeded".equals(error.code())) throw new RewriteLimitException();
        }
        throw new DnsApiException("NextDNS rejected a rewrite operation. Check for conflicting records or invalid input.");
    }

    @Override
    protected void reactOnError(DnsHttpError error) {
        if (error.getCode() == 401 || error.getCode() == 403) {
            super.reactOnError(error);
        }
        if (error.getCode() == 400) {
            try {
                checkErrors(jsonMapper.fromJson(error.getReason(), SingleRewriteResponse.class));
            } catch (JsonParseException ignored) {
                // Even a non-JSON response must not expose the profile URL or payload.
            }
        }
        throw new DnsApiException("NextDNS rewrites request failed with HTTP " + error.getCode());
    }

    @Override
    protected String path() {
        return "/rewrites";
    }
}
