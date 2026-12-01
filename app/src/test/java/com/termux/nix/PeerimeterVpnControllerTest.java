package com.termux.nix;

import com.wireguard.crypto.Key;

import org.junit.Test;

import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class PeerimeterVpnControllerTest {

    @Test
    public void acceptsBracketedNumericIpv6EndpointHosts() {
        assertTrue(PeerimeterVpnController.isNumericEndpointHost("[2001:db8::10]"));
        assertTrue(PeerimeterVpnController.isNumericEndpointHost("198.51.100.10"));
        assertFalse(PeerimeterVpnController.isNumericEndpointHost("peer.example"));
    }

    @Test
    public void parsesRuntimeEndpointsForIpv4AndIpv6Peers() throws Exception {
        String firstKey = "0101010101010101010101010101010101010101010101010101010101010101";
        String secondKey = "0202020202020202020202020202020202020202020202020202020202020202";
        String config = "private_key=0000000000000000000000000000000000000000000000000000000000000000\n"
                + "public_key=" + firstKey + "\n"
                + "endpoint=198.51.100.10:64024\n"
                + "public_key=" + secondKey + "\n"
                + "endpoint=[2001:db8::10]:51820\n";

        Map<String, String> endpoints = PeerimeterVpnController.parseLivePeerEndpoints(config);

        assertEquals("198.51.100.10:64024", endpoints.get(Key.fromHex(firstKey).toBase64()));
        assertEquals("[2001:db8::10]:51820", endpoints.get(Key.fromHex(secondKey).toBase64()));
    }

    @Test
    public void omitsUnsetAndMalformedPeerEndpoints() {
        String key = "0303030303030303030303030303030303030303030303030303030303030303";
        String config = "public_key=not-a-key\nendpoint=203.0.113.1:1234\n"
                + "public_key=" + key + "\nendpoint=0.0.0.0:0\n"
                + "public_key=0404040404040404040404040404040404040404040404040404040404040404\n"
                + "endpoint=[::]:0\n";

        assertTrue(PeerimeterVpnController.parseLivePeerEndpoints(config).isEmpty());
    }

    @Test
    public void emptyRuntimeConfigHasNoObservedEndpoints() {
        assertTrue(PeerimeterVpnController.parseLivePeerEndpoints(null).isEmpty());
        assertTrue(PeerimeterVpnController.parseLivePeerEndpoints("").isEmpty());
    }
}
