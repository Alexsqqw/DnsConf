package com.novibe.dns.next_dns.http;

import com.google.gson.Gson;
import com.novibe.common.base_structures.DnsProfile;
import com.novibe.dns.next_dns.http.dto.request.CreateDenyDto;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class NextDnsDenyClientTest {

    @Mock
    private HttpClient httpClient;

    @Spy
    private Gson jsonMapper = new Gson();

    @Spy
    private DnsProfile dnsProfile = DnsProfile.builder().clientId("profile").authSecret("api-key").build();

    @Spy
    @InjectMocks
    private NextDnsDenyClient nextDnsDenyClient;

    @Test
    void sendsRequestPerDeny() throws IOException, InterruptedException {
        doReturn(response(200, "{}")).when(httpClient).send(any(), any());

        nextDnsDenyClient.saveDenys(List.of(
                new CreateDenyDto("chatgpt.com"),
                new CreateDenyDto("openai.com")));

        verify(httpClient, times(2)).send(any(), any());
    }

    @Test
    void keepsSendingWhenApiAnswersWithErrors() throws IOException, InterruptedException {
        doReturn(response(200, "{\"errors\":[{\"code\":\"invalidContent\"}]}")).when(httpClient).send(any(), any());

        nextDnsDenyClient.deleteDenysByIds(List.of("first", "second", "third"));

        verify(httpClient, times(3)).send(any(), any());
    }

    @Test
    void countsOnlySuccessfulRequestsInProgress() throws IOException, InterruptedException {
        doReturn(response(200, "{\"errors\":[{\"code\":\"conflict\"}]}"), response(200, "{}"))
                .when(httpClient).send(any(), any());

        String log = captureLog(() -> nextDnsDenyClient.saveDenys(List.of(
                new CreateDenyDto("chatgpt.com"),
                new CreateDenyDto("openai.com"))));

        assertTrue(log.contains("Current success progress: 1/2"));
        assertFalse(log.contains("2/2"));
        assertTrue(log.contains("Completed with 1 requests failed of 2"));
    }

    private String captureLog(Runnable action) {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new PrintStream(captured, true));
        try {
            action.run();
        } finally {
            System.setOut(original);
        }
        return captured.toString();
    }

    private HttpResponse<String> response(int statusCode, String body) {
        HttpResponse<String> response = mock();
        lenient().when(response.statusCode()).thenReturn(statusCode);
        lenient().when(response.body()).thenReturn(body);
        lenient().when(response.request())
                .thenReturn(HttpRequest.newBuilder(URI.create("https://api.nextdns.test/denylist")).build());
        return response;
    }
}
