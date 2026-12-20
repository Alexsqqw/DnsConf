package com.novibe.dns.next_dns.http.dto.request;

import com.novibe.common.util.Jsonable;

import java.net.InetAddress;

public record CreateRewriteDto(String name, String content) implements Jsonable {

    public boolean matchesAnswer(String answer) {
        if (answer == null) return false;
        if (content.equals(answer)) return true;
        try {
            return InetAddress.ofLiteral(content).equals(InetAddress.ofLiteral(answer));
        } catch (IllegalArgumentException e) {
            // Existing CNAMEs cannot match a hosts-file IP address.
            return false;
        }
    }
}
