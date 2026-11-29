package com.termux.nix;

import androidx.annotation.Nullable;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Answers A and AAAA queries from a hosts file without issuing another DNS query. */
final class CustomHostsDns {

    static final String DEFAULT_HOSTS_FILE =
        "/data/data/com.termux.nix/files/usr/etc/custom_hosts";

    private static final int HEADER_SIZE = 12;
    private static final int TYPE_A = 1;
    private static final int TYPE_AAAA = 28;
    private static final int CLASS_IN = 1;
    private static final int CACHE_TTL_SECONDS = 60;
    private static final long CACHE_REFRESH_NANOS = TimeUnit.SECONDS.toNanos(1);

    private final File hostsFile;
    private long cachedModified = Long.MIN_VALUE;
    private long cachedLength = Long.MIN_VALUE;
    private long cachedAtNanos;
    private Map<String, byte[]> addresses = new HashMap<>();

    CustomHostsDns() {
        this(new File(DEFAULT_HOSTS_FILE));
    }

    CustomHostsDns(File hostsFile) {
        this.hostsFile = hostsFile;
    }

    /** Returns a complete DNS response when the hosts file has a matching record. */
    @Nullable
    synchronized byte[] answer(byte[] query) throws IOException {
        Question question = Question.parse(query);
        if (question == null || (question.type != TYPE_A && question.type != TYPE_AAAA)
            || question.dnsClass != CLASS_IN) {
            return null;
        }

        reloadIfChanged();
        String key = normalizeName(question.name) + (question.type == TYPE_A ? "|4" : "|6");
        byte[] address = addresses.get(key);
        if (address == null || (question.type == TYPE_A && address.length != 4)
            || (question.type == TYPE_AAAA && address.length != 16)) {
            return null;
        }
        return response(query, question, address);
    }

    private void reloadIfChanged() throws IOException {
        long modified = hostsFile.lastModified();
        long length = hostsFile.length();
        long now = System.nanoTime();
        if (modified == cachedModified && length == cachedLength
            && now - cachedAtNanos < CACHE_REFRESH_NANOS) return;

        Map<String, byte[]> parsed = new HashMap<>();
        if (hostsFile.isFile()) {
            try (BufferedReader reader = new BufferedReader(new FileReader(hostsFile))) {
                String line;
                while ((line = reader.readLine()) != null) addLine(parsed, line);
            }
        }
        addresses = parsed;
        cachedModified = modified;
        cachedLength = length;
        cachedAtNanos = System.nanoTime();
    }

    private static void addLine(Map<String, byte[]> entries, String line) {
        int comment = line.indexOf('#');
        if (comment >= 0) line = line.substring(0, comment);
        String[] fields = line.trim().split("\\s+");
        if (fields.length < 2) return;

        byte[] address = parseAddress(fields[0]);
        if (address == null) return;
        for (int i = 1; i < fields.length; i++) {
            String hostname = normalizeName(fields[i]);
            if (!hostname.isEmpty()) entries.put(hostname + (address.length == 4 ? "|4" : "|6"), address);
        }
    }

    private static byte[] parseAddress(String value) {
        if (value.indexOf(':') >= 0) return parseIpv6Address(value);
        return parseIpv4Address(value);
    }

    private static byte[] parseIpv4Address(String value) {
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) return null;
        byte[] parsed = new byte[4];
        for (int i = 0; i < octets.length; i++) {
            if (!isAsciiDigits(octets[i])) return null;
            try {
                int octet = Integer.parseInt(octets[i]);
                if (octet > 255) return null;
                parsed[i] = (byte) octet;
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return parsed;
    }

    private static boolean isAsciiDigits(String value) {
        if (value.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) < '0' || value.charAt(i) > '9') return false;
        }
        return true;
    }

    private static byte[] parseIpv6Address(String value) {
        int compression = value.indexOf("::");
        if (compression >= 0 && value.indexOf("::", compression + 2) >= 0) return null;
        String left = compression >= 0 ? value.substring(0, compression) : value;
        String right = compression >= 0 ? value.substring(compression + 2) : "";
        String[] leftTokens = left.isEmpty() ? new String[0] : left.split(":", -1);
        String[] rightTokens = right.isEmpty() ? new String[0] : right.split(":", -1);
        boolean compressed = compression >= 0;

        List<Integer> leftGroups = parseIpv6Groups(leftTokens, !compressed);
        List<Integer> rightGroups = parseIpv6Groups(rightTokens, true);
        if (leftGroups == null || rightGroups == null) return null;
        int missingGroups = 8 - leftGroups.size() - rightGroups.size();
        if ((compressed && missingGroups < 1) || (!compressed && missingGroups != 0)) return null;

        byte[] address = new byte[16];
        int group = 0;
        for (int valueGroup : leftGroups) group = writeGroup(address, group, valueGroup);
        group += missingGroups;
        for (int valueGroup : rightGroups) group = writeGroup(address, group, valueGroup);
        return group == 8 ? address : null;
    }

    private static List<Integer> parseIpv6Groups(String[] tokens, boolean allowIpv4Tail) {
        List<Integer> groups = new ArrayList<>();
        for (int i = 0; i < tokens.length; i++) {
            String token = tokens[i];
            if (token.isEmpty()) return null;
            if (token.indexOf('.') >= 0) {
                if (!allowIpv4Tail || i != tokens.length - 1) return null;
                byte[] ipv4 = parseIpv4Address(token);
                if (ipv4 == null) return null;
                groups.add(((ipv4[0] & 0xff) << 8) | (ipv4[1] & 0xff));
                groups.add(((ipv4[2] & 0xff) << 8) | (ipv4[3] & 0xff));
                continue;
            }
            if (token.length() > 4) return null;
            int value = 0;
            for (int digit = 0; digit < token.length(); digit++) {
                int hex = Character.digit(token.charAt(digit), 16);
                if (hex < 0 || token.charAt(digit) > 0x7f) return null;
                value = (value << 4) | hex;
            }
            groups.add(value);
        }
        return groups;
    }

    private static int writeGroup(byte[] address, int group, int value) {
        address[group * 2] = (byte) (value >>> 8);
        address[group * 2 + 1] = (byte) value;
        return group + 1;
    }

    private static String normalizeName(String name) {
        StringBuilder normalizedName = new StringBuilder(name.length());
        for (int i = 0; i < name.length(); i++) {
            char value = name.charAt(i);
            normalizedName.append(value >= 'A' && value <= 'Z' ? (char) (value + ('a' - 'A')) : value);
        }
        String normalized = normalizedName.toString();
        while (normalized.endsWith(".")) normalized = normalized.substring(0, normalized.length() - 1);
        return normalized;
    }

    private static byte[] response(byte[] query, Question question, byte[] address) {
        int baseSize = question.end + 12 + address.length + (question.edns ? 11 : 0);
        int maxUdpSize = Math.min(LocalDnsForwarder.MAX_UDP_PAYLOAD_SIZE,
            Math.max(512, question.requestedUdpPayloadSize));
        boolean includePadding = question.edns && question.paddingRequested
            && baseSize + 4 <= maxUdpSize;
        int optSize = question.edns ? 11 + (includePadding ? 4 : 0) : 0;
        byte[] result = new byte[question.end + 12 + address.length + optSize];
        System.arraycopy(query, 0, result, 0, question.end);

        // QR, authoritative answer, opcode, RD, and RA. Return one answer and no extra records.
        result[2] = (byte) ((query[2] & 0x79) | 0x84);
        result[3] = (byte) 0x80;
        result[6] = 0;
        result[7] = 1;
        result[8] = result[9] = result[10] = result[11] = 0;
        if (question.edns) result[11] = 1;

        int offset = question.end;
        result[offset++] = (byte) 0xc0;
        result[offset++] = 0x0c;
        writeU16(result, offset, question.type);
        offset += 2;
        writeU16(result, offset, CLASS_IN);
        offset += 2;
        writeU32(result, offset, CACHE_TTL_SECONDS);
        offset += 4;
        writeU16(result, offset, address.length);
        offset += 2;
        System.arraycopy(address, 0, result, offset, address.length);
        offset += address.length;
        if (question.edns) {
            result[offset++] = 0;
            writeU16(result, offset, 41);
            offset += 2;
            writeU16(result, offset, LocalDnsForwarder.MAX_UDP_PAYLOAD_SIZE);
            offset += 2;
            offset += 2; // Zero extended rcode and version.
            writeU16(result, offset, question.dnssecOk ? 0x8000 : 0);
            offset += 2;
            writeU16(result, offset, includePadding ? 4 : 0);
            offset += 2;
            if (includePadding) {
                writeU16(result, offset, 12);
                writeU16(result, offset + 2, 0);
            }
        }
        return result;
    }

    private static void writeU16(byte[] target, int offset, int value) {
        target[offset] = (byte) (value >>> 8);
        target[offset + 1] = (byte) value;
    }

    private static void writeU32(byte[] target, int offset, int value) {
        target[offset] = (byte) (value >>> 24);
        target[offset + 1] = (byte) (value >>> 16);
        target[offset + 2] = (byte) (value >>> 8);
        target[offset + 3] = (byte) value;
    }

    private static final class Question {
        final String name;
        final int type;
        final int dnsClass;
        final int end;
        final boolean edns;
        final int requestedUdpPayloadSize;
        final boolean dnssecOk;
        final boolean paddingRequested;

        Question(String name, int type, int dnsClass, int end, boolean edns,
            int requestedUdpPayloadSize, boolean dnssecOk, boolean paddingRequested) {
            this.name = name;
            this.type = type;
            this.dnsClass = dnsClass;
            this.end = end;
            this.edns = edns;
            this.requestedUdpPayloadSize = requestedUdpPayloadSize;
            this.dnssecOk = dnssecOk;
            this.paddingRequested = paddingRequested;
        }

        @Nullable
        static Question parse(byte[] query) {
            if (query.length < HEADER_SIZE || (query[2] & 0x80) != 0
                || (query[2] & 0x78) != 0 || readU16(query, 4) != 1
                || readU16(query, 6) != 0 || readU16(query, 8) != 0) return null;
            StringBuilder name = new StringBuilder();
            int offset = HEADER_SIZE;
            while (offset < query.length) {
                int length = query[offset++] & 0xff;
                if (length == 0) {
                    if (offset + 4 > query.length) return null;
                    int end = offset + 4;
                    int additionalCount = readU16(query, 10);
                    if (additionalCount == 0) {
                        if (end != query.length) return null;
                        return new Question(name.toString(), readU16(query, offset),
                            readU16(query, offset + 2), end, false, 0, false, false);
                    }
                    if (additionalCount != 1) return null;
                    int record = end;
                    if (record + 11 > query.length || query[record] != 0
                        || readU16(query, record + 1) != 41 || query[record + 6] != 0) return null;
                    int dataLength = readU16(query, record + 9);
                    if (record + 11 + dataLength != query.length || !validOptData(query, record + 11, dataLength)) return null;
                    return new Question(name.toString(), readU16(query, offset),
                        readU16(query, offset + 2), end, true, readU16(query, record + 3),
                        (readU16(query, record + 7) & 0x8000) != 0,
                        hasPaddingOption(query, record + 11, dataLength));
                }
                if ((length & 0xc0) != 0 || length > 63 || offset + length > query.length) return null;
                if (name.length() > 0) name.append('.');
                for (int i = 0; i < length; i++) {
                    int labelByte = query[offset + i] & 0xff;
                    if (labelByte == '.') return null;
                    name.append((char) labelByte);
                }
                offset += length;
                if (name.length() > 253) return null;
            }
            return null;
        }

        private static int readU16(byte[] bytes, int offset) {
            return ((bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xff);
        }

        private static boolean hasPaddingOption(byte[] query, int offset, int length) {
            int end = offset + length;
            while (offset < end) {
                int optionCode = readU16(query, offset);
                int optionLength = readU16(query, offset + 2);
                if (optionCode == 12) return true;
                offset += 4 + optionLength;
            }
            return false;
        }

        private static boolean validOptData(byte[] query, int offset, int length) {
            int end = offset + length;
            while (offset < end) {
                if (offset + 4 > end) return false;
                int optionLength = readU16(query, offset + 2);
                offset += 4 + optionLength;
                if (offset > end) return false;
            }
            return offset == end;
        }
    }
}
