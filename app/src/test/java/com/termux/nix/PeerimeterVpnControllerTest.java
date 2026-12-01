package com.termux.nix;

import com.wireguard.crypto.Key;
import com.wireguard.config.Config;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.StringReader;
import java.util.Base64;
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
    public void rejectsReplacementWithoutInterfaceAddressBeforeStoppingCurrentTunnel() throws Exception {
        Config withoutAddress = parseConfig(0, false);
        Config withAddress = parseConfig(0, true);

        assertFalse(PeerimeterVpnController.hasInterfaceAddress(withoutAddress));
        assertTrue(PeerimeterVpnController.hasInterfaceAddress(withAddress));
    }

    @Test
    public void limitsConfigurationsToStatusResponsesThatFitTheIpcFrame() throws Exception {
        Config smallConfig = parseConfig(4, true);
        Config largeConfig = parseConfig(500, true);

        assertTrue(PeerimeterVpnController.statusResponseFits("network", "home", "wg0", smallConfig));
        assertFalse(PeerimeterVpnController.statusResponseFits("network", "home", "wg0", largeConfig));
    }

    @Test
    public void consentCancellationMatchesOnlyTheActiveOperationToken() {
        assertTrue(PeerimeterVpnConsentActivity.matchesOperation("active", "active"));
        assertFalse(PeerimeterVpnConsentActivity.matchesOperation("active", "later"));
        assertFalse(PeerimeterVpnConsentActivity.matchesOperation(null, "active"));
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

    private static Config parseConfig(int peerCount, boolean includeAddress) throws Exception {
        StringBuilder text = new StringBuilder("[Interface]\n");
        if (includeAddress) text.append("Address = 10.0.0.1/24\n");
        text.append("PrivateKey = ").append(keyBase64(0)).append("\n");
        for (int i = 0; i < peerCount; i++) {
            text.append("\n[Peer]\nPublicKey = ").append(keyBase64(i + 1))
                    .append("\nAllowedIPs = 10.").append(i / 256).append('.')
                    .append(i % 256).append(".0/24\n");
        }
        return Config.parse(new BufferedReader(new StringReader(text.toString())));
    }

    private static String keyBase64(int value) {
        byte[] key = new byte[32];
        key[0] = (byte) (value >>> 24);
        key[1] = (byte) (value >>> 16);
        key[2] = (byte) (value >>> 8);
        key[3] = (byte) value;
        key[31] = 1;
        return Base64.getEncoder().encodeToString(key);
    }
}
