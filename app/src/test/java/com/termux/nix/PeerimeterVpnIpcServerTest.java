package com.termux.nix;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class PeerimeterVpnIpcServerTest {

    @Test
    public void echoesOnlyValidRequestIds() {
        assertTrue(PeerimeterVpnIpcServer.isValidRequestId("request-1"));
        assertTrue(PeerimeterVpnIpcServer.isValidRequestId(repeat('x', 64)));
        assertFalse(PeerimeterVpnIpcServer.isValidRequestId(""));
        assertFalse(PeerimeterVpnIpcServer.isValidRequestId(repeat('x', 65)));
    }

    @Test
    public void retriesSocketBindingWithCappedBackoff() {
        assertEquals(2_000, PeerimeterVpnIpcServer.nextBindRetryDelay(1_000));
        assertEquals(30_000, PeerimeterVpnIpcServer.nextBindRetryDelay(30_000));
        assertEquals(30_000, PeerimeterVpnIpcServer.nextBindRetryDelay(60_000));
    }

    private static String repeat(char value, int count) {
        StringBuilder result = new StringBuilder(count);
        for (int i = 0; i < count; i++) result.append(value);
        return result.toString();
    }
}
