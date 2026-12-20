package com.novibe.dns.next_dns.http;

import com.google.gson.Gson;
import com.novibe.common.base_structures.DnsProfile;
import com.novibe.common.exception.DnsApiException;
import com.novibe.dns.next_dns.http.dto.response.rewrite.RewriteDto;
import com.novibe.dns.next_dns.http.dto.request.CreateRewriteDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class NextDnsRewriteClientTest {

    @Mock
    private HttpClient httpClient;

    @Spy
    private Gson jsonMapper = new Gson();

    @Spy
    private DnsProfile dnsProfile = DnsProfile.builder().clientId("profile").authSecret("api-key").build();

    @Spy
    @InjectMocks
    private NextDnsRewriteClient nextDnsRewriteClient;

    @Test
    void retriesRateLimitedRequest() throws IOException, InterruptedException {
        doReturn(Duration.ZERO).when(nextDnsRewriteClient).retryDelay();
        doReturn(response(429, "Rate exceeded"), response(200, "{\"data\":[]}"))
                .when(httpClient).send(any(), any());

        assertEquals(List.of(), nextDnsRewriteClient.fetchRewrites());
        verify(httpClient, times(2)).send(any(), any());
    }

    private static final CreateRewriteDto REQUEST = new CreateRewriteDto("test.example", "192.0.2.1");

    @Test
    void returnsServerIdAndAcceptsEmptyDelete() throws Exception {
        doReturn(response(200, """
                {"data":{"id":"rw123","name":"test.example","type":"A","content":"192.0.2.1"}}
                """), response(204, "")).when(httpClient).send(any(), any());

        assertEquals(new RewriteDto("rw123", REQUEST.name(), REQUEST.content()), nextDnsRewriteClient.createRewrite(REQUEST));
        nextDnsRewriteClient.deleteRewrite("rw123");
        verify(httpClient, times(2)).send(any(), any());
    }

    @Test
    void treatsListLimitAsPermanentAndRedactsPayload() throws Exception {
        doReturn(response(400, """
                {"errors":[{"code":"listLimitExceeded","list":"rewrites","limit":500}]}
                """)).when(httpClient).send(any(), any());

        var failure = assertThrows(NextDnsRewriteClient.RewriteLimitException.class,
                () -> nextDnsRewriteClient.createRewrite(REQUEST));
        assertFalse(failure.getMessage().contains(REQUEST.name()));
        assertFalse(failure.getMessage().contains("api.nextdns.test"));
        verify(httpClient).send(any(), any());
    }

    @Test
    void jsonErrorsWithHttp200AreNotSuccessfulWrites() throws Exception {
        doReturn(response(200, """
                {"errors":[{"code":"conflict"}]}
                """)).when(httpClient).send(any(), any());

        assertThrows(DnsApiException.class, () -> nextDnsRewriteClient.createRewrite(REQUEST));
        assertThrows(DnsApiException.class, () -> nextDnsRewriteClient.deleteRewrite("rw1"));
    }

    @Test
    void mismatchedServerAnswerIsNotAcceptedAsOwned() throws Exception {
        doReturn(response(200, """
                {"data":{"id":"rw123","name":"test.example","content":"192.0.2.99"}}
                """)).when(httpClient).send(any(), any());
        assertThrows(DnsApiException.class, () -> nextDnsRewriteClient.createRewrite(REQUEST));
    }

    @Test
    void rejectsMissingDataOrMissingId() throws Exception {
        doReturn(response(200, "{}"), response(200, """
                {"data":{"name":"test.example","content":"192.0.2.1"}}
                """)).when(httpClient).send(any(), any());

        assertThrows(DnsApiException.class, () -> nextDnsRewriteClient.fetchRewrites());
        assertThrows(DnsApiException.class, () -> nextDnsRewriteClient.createRewrite(REQUEST));
    }

    private HttpResponse<String> response(int statusCode, String body) {
        HttpResponse<String> response = mock();
        lenient().when(response.statusCode()).thenReturn(statusCode);
        lenient().when(response.body()).thenReturn(body);
        lenient().when(response.request())
                .thenReturn(HttpRequest.newBuilder(URI.create("https://api.nextdns.test/rewrites")).build());
        return response;
    }
}
