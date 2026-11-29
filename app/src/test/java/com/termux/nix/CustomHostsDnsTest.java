package com.termux.nix;

import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.Rule;

import java.io.File;
import java.nio.file.Files;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class CustomHostsDnsTest {

    @Rule public TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void answersCaseInsensitiveARecordAndAlias() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 peer.home alias.home # mesh\n"
            .getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);

        byte[] query = query("ALIAS.HOME.", 1);
        byte[] answer = resolver.answer(query);

        assertEquals(1, u16(answer, 6));
        assertEquals(0x84, answer[2] & 0x84);
        assertArrayEquals(Arrays.copyOfRange(query, 12, query.length),
            Arrays.copyOfRange(answer, 12, query.length));
        assertEquals(query[0], answer[0]);
        assertEquals(query[1], answer[1]);
        assertEquals(0xc0, answer[query.length] & 0xff);
        assertEquals(1, u16(answer, query.length + 2));
        assertEquals(4, u16(answer, query.length + 10));
        assertArrayEquals(new byte[]{(byte) 192, 0, 2, 10},
            Arrays.copyOfRange(answer, query.length + 12, answer.length));
    }

    @Test
    public void doesNotCaseFoldNonAsciiDnsLabelBytes() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 é.home\n".getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);

        assertNull(resolver.answer(query("É.home", 1)));
    }

    @Test
    public void answersAAAAAndKeepsBothAddressFamilies() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 peer.home\n2001:db8::10 peer.home\n"
            .getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);

        byte[] aQuery = query("peer.home", 1);
        byte[] aAnswer = resolver.answer(aQuery);
        assertArrayEquals(new byte[]{(byte) 192, 0, 2, 10},
            Arrays.copyOfRange(aAnswer, aAnswer.length - 4, aAnswer.length));

        byte[] answerQuery = query("peer.home", 28);
        byte[] answer = resolver.answer(answerQuery);

        assertEquals(28, u16(answer, answerQuery.length + 2));
        assertEquals(16, u16(answer, answerQuery.length + 10));
        assertArrayEquals(new byte[]{0x20, 0x01, 0x0d, (byte) 0xb8, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0x10},
            Arrays.copyOfRange(answer, answer.length - 16, answer.length));
    }

    @Test
    public void answersIpv4MappedIpv6AsAaaa() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), ("::ffff:192.0.2.10 compressed.home\n"
            + "0:0:0:0:0:ffff:192.0.2.10 expanded.home\n").getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);
        byte[] expected = new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff,
            (byte) 192, 0, 2, 10};
        for (String hostname : new String[]{"compressed.home", "expanded.home"}) {
            byte[] query = query(hostname, 28);
            byte[] answer = resolver.answer(query);
            assertEquals(16, u16(answer, query.length + 10));
            assertArrayEquals(expected, Arrays.copyOfRange(answer, answer.length - 16, answer.length));
        }
    }

    @Test
    public void forwardsUnsupportedOrUnmatchedQueries() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 peer.home\n".getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);

        assertNull(resolver.answer(query("missing.home", 1)));
        assertNull(resolver.answer(query("peer.home", 15)));
        assertNull(resolver.answer(query("peer.home", 1, 2)));
        Files.write(hosts.toPath(), ("192.0.2.10 peer.home\n"
            + "dead:beef malformed.home\n").getBytes(StandardCharsets.UTF_8));
        assertNull(resolver.answer(query("malformed.home", 28)));

        byte[] ednsQuery = queryWithEdnsOptions("peer.home");
        byte[] ednsAnswer = resolver.answer(ednsQuery);
        if (ednsAnswer == null) throw new AssertionError("matching EDNS query was not answered locally");
        assertEquals(1, u16(ednsAnswer, 10));
        int optOffset = ednsQuery.length - 17 + 16;
        assertEquals(0, ednsAnswer[optOffset] & 0xff);
        assertEquals(41, u16(ednsAnswer, optOffset + 1));
        assertEquals(1232, u16(ednsAnswer, optOffset + 3));
        assertEquals(4, u16(ednsAnswer, optOffset + 9));
        assertEquals(12, u16(ednsAnswer, optOffset + 11));
        assertEquals(0, u16(ednsAnswer, optOffset + 13));

        byte[] dnssecAnswer = resolver.answer(queryWithEdns("peer.home", 1, true));
        assertEquals(0x8000, u16(dnssecAnswer, optOffset + 7));
    }

    @Test
    public void preservesDnsLabelBoundaries() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 peer.home\n".getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);

        assertNull(resolver.answer(queryWithLabels(new String[]{"peer.home"}, 1, 1)));
    }

    @Test
    public void reloadsChangedHostsFile() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 peer.home\n".getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);
        assertEquals(0x12, resolver.answer(query("peer.home", 1))[0] & 0xff);

        long nextModified = hosts.lastModified() + 2000;
        Files.write(hosts.toPath(), "198.51.100.10 peer.home\n".getBytes(StandardCharsets.UTF_8));
        hosts.setLastModified(nextModified);
        byte[] answer = resolver.answer(query("peer.home", 1));

        assertArrayEquals(new byte[]{(byte) 198, 51, 100, 10},
            Arrays.copyOfRange(answer, answer.length - 4, answer.length));
    }

    @Test
    public void periodicallyReloadsSameSizeContentWithRestoredTimestamp() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 peer.home\n".getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);
        byte[] firstAnswer = resolver.answer(query("peer.home", 1));
        long originalModified = hosts.lastModified();
        long originalLength = hosts.length();

        Files.write(hosts.toPath(), "192.0.2.11 peer.home\n".getBytes(StandardCharsets.UTF_8));
        assertTrue(hosts.setLastModified(originalModified));
        assertEquals(originalLength, hosts.length());
        assertEquals(originalModified, hosts.lastModified());
        Thread.sleep(1100);

        byte[] refreshed = resolver.answer(query("peer.home", 1));

        assertArrayEquals(new byte[]{(byte) 192, 0, 2, 11},
            Arrays.copyOfRange(refreshed, refreshed.length - 4, refreshed.length));
        assertArrayEquals(new byte[]{(byte) 192, 0, 2, 10},
            Arrays.copyOfRange(firstAnswer, firstAnswer.length - 4, firstAnswer.length));
    }

    @Test
    public void ignoresSignedIpv4OctetsIncludingIpv6DottedTails() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), ("192.0.2.+10 signed-v4.home\n"
            + "::ffff:192.0.2.+10 signed-v6.home\n").getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);

        assertNull(resolver.answer(query("signed-v4.home", 1)));
        assertNull(resolver.answer(query("signed-v6.home", 28)));
    }

    @Test
    public void forwardsQueriesThatDeclareUnparsedAnswerOrAuthorityRecords() throws Exception {
        File hosts = temporaryFolder.newFile("custom_hosts");
        Files.write(hosts.toPath(), "192.0.2.10 peer.home\n".getBytes(StandardCharsets.UTF_8));
        CustomHostsDns resolver = new CustomHostsDns(hosts);
        byte[] queryWithAnswer = query("peer.home", 1);
        queryWithAnswer[7] = 1;
        byte[] queryWithAuthority = query("peer.home", 1);
        queryWithAuthority[9] = 1;

        assertNull(resolver.answer(queryWithAnswer));
        assertNull(resolver.answer(queryWithAuthority));
    }

    @Test
    public void truncatedEdnsResponsePreservesPaddingInEmptyOptRecord() {
        byte[] query = queryWithEdnsOptions("peer.home");
        int questionEnd = query.length - 17;

        byte[] response = LocalDnsForwarder.errorResponse(query, 2, true);

        assertEquals(questionEnd + 15, response.length);
        assertEquals(1, u16(response, 10));
        assertEquals(41, u16(response, questionEnd + 1));
        assertEquals(1232, u16(response, questionEnd + 3));
        assertEquals(0x8000, u16(response, questionEnd + 7));
        assertEquals(4, u16(response, questionEnd + 9));
        assertEquals(12, u16(response, questionEnd + 11));
        assertEquals(0, u16(response, questionEnd + 13));
    }

    @Test
    public void trimsOnlyPaddingFromOversizedAndroidRawQuery() {
        byte[] query = queryWithLargePadding("peer.home", 4096);
        byte[] fitted = LocalDnsForwarder.fitAndroidRawQuery(query);
        int optOffset = query("peer.home", 1).length;

        assertEquals(3000, fitted.length);
        assertArrayEquals(Arrays.copyOf(query, optOffset), Arrays.copyOf(fitted, optOffset));
        assertEquals(1, u16(fitted, 10));
        assertEquals(41, u16(fitted, optOffset + 1));
        int dataLength = u16(fitted, optOffset + 9);
        assertEquals(fitted.length - optOffset - 11, dataLength);
        assertEquals(12, u16(fitted, optOffset + 11));
        assertEquals(dataLength - 4, u16(fitted, optOffset + 13));
    }

    private static byte[] query(String hostname, int type) {
        return query(hostname, type, 1);
    }

    private static byte[] query(String hostname, int type, int dnsClass) {
        String[] labels = hostname.replaceFirst("\\.$", "").split("\\.");
        return queryWithLabels(labels, type, dnsClass);
    }

    private static byte[] queryWithLabels(String[] labels, int type, int dnsClass) {
        int nameSize = 1;
        for (String label : labels) nameSize += label.length() + 1;
        byte[] query = new byte[12 + nameSize + 4];
        query[0] = 0x12;
        query[1] = 0x34;
        query[2] = 1;
        query[5] = 1;
        int offset = 12;
        for (String label : labels) {
            query[offset++] = (byte) label.length();
            for (int i = 0; i < label.length(); i++) query[offset++] = (byte) label.charAt(i);
        }
        query[offset++] = 0;
        putU16(query, offset, type);
        putU16(query, offset + 2, dnsClass);
        return Arrays.copyOf(query, offset + 4);
    }

    private static byte[] queryWithEdns(String hostname, int type, boolean dnssecOk) {
        byte[] query = query(hostname, type);
        byte[] ednsQuery = Arrays.copyOf(query, query.length + 11);
        ednsQuery[11] = 1;
        int offset = query.length;
        ednsQuery[offset] = 0;
        putU16(ednsQuery, offset + 1, 41);
        putU16(ednsQuery, offset + 3, 1232);
        if (dnssecOk) putU16(ednsQuery, offset + 7, 0x8000);
        putU16(ednsQuery, offset + 9, 0);
        return ednsQuery;
    }

    private static byte[] queryWithEdnsOptions(String hostname) {
        byte[] query = query(hostname, 1);
        byte[] ednsQuery = Arrays.copyOf(query, query.length + 17);
        ednsQuery[11] = 1;
        int offset = query.length;
        ednsQuery[offset] = 0;
        putU16(ednsQuery, offset + 1, 41);
        putU16(ednsQuery, offset + 3, 4096);
        putU16(ednsQuery, offset + 7, 0x8000);
        putU16(ednsQuery, offset + 9, 6);
        putU16(ednsQuery, offset + 11, 12);
        putU16(ednsQuery, offset + 13, 2);
        ednsQuery[offset + 15] = 0;
        ednsQuery[offset + 16] = 0;
        return ednsQuery;
    }

    private static byte[] queryWithLargePadding(String hostname, int messageLength) {
        byte[] query = query(hostname, 1);
        int paddingLength = messageLength - query.length - 15;
        byte[] paddedQuery = Arrays.copyOf(query, messageLength);
        paddedQuery[11] = 1;
        int offset = query.length;
        paddedQuery[offset] = 0;
        putU16(paddedQuery, offset + 1, 41);
        putU16(paddedQuery, offset + 3, 4096);
        putU16(paddedQuery, offset + 9, paddingLength + 4);
        putU16(paddedQuery, offset + 11, 12);
        putU16(paddedQuery, offset + 13, paddingLength);
        return paddedQuery;
    }

    private static int u16(byte[] bytes, int offset) {
        return ((bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xff);
    }

    private static void putU16(byte[] bytes, int offset, int value) {
        bytes[offset] = (byte) (value >>> 8);
        bytes[offset + 1] = (byte) value;
    }
}
