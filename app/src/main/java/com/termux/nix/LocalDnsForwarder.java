package com.termux.nix;

import android.net.DnsResolver;
import android.os.CancellationSignal;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.annotation.RequiresApi;

import com.termux.shared.logger.Logger;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * NIX-ON-DROID: A DNS forwarder on 127.0.0.1:{@link #PORT} (UDP and TCP) that resolves through
 * Android's own resolver.
 *
 * <p>Termux programs link against Bionic, whose getaddrinfo() asks netd, so they follow the
 * network the app is on: VPN DNS (e.g. Twingate split DNS), Private DNS, the system cache. The
 * glibc in Nix-on-Droid instead sends queries straight to the servers in /etc/resolv.conf and
 * cannot see any of that. With {@code nameserver 127.0.0.1} in resolv.conf and proot started with
 * {@code -p}, which rewrites ports below 1024 by +2000 for binds and for connects to localhost,
 * glibc's queries to port 53 land here. A and AAAA names in
 * {@code /data/data/com.termux.nix/files/usr/etc/custom_hosts} are answered locally; other queries
 * are passed unchanged to {@link DnsResolver#rawQuery} on the app's default network.
 *
 * <p>Requires Android 10 (API 29) for {@link DnsResolver}; on older versions it does not start
 * and resolv.conf's next nameserver takes over immediately, since nothing listens on the port.
 */
public final class LocalDnsForwarder {

    private static final String LOG_TAG = "LocalDnsForwarder";

    /** proot -p maps port 53 to 53 + 2000. */
    public static final int PORT = 2053;
    /**
     * resolv.conf points at 127.0.0.1. Not InetAddress.getLoopbackAddress(), which is ::1 on
     * Android, and proot -p doesn't rewrite UDP sendto() to ::1 anyway.
     */
    private static final String HOST = "127.0.0.1";

    private static final int HEADER_SIZE = 12;
    /** Largest UDP answer a client without EDNS accepts (RFC 1035). */
    private static final int MAX_PLAIN_UDP_SIZE = 512;
    /** Advertised server receive limit, chosen to avoid fragmentation on common IPv6 paths. */
    static final int MAX_UDP_PAYLOAD_SIZE = 1232;
    /** Leave room for netd's command framing and base64 expansion around raw DNS requests. */
    private static final int MAX_ANDROID_RAW_QUERY_SIZE = 3_000;
    private static final int LISTENER_RETRY_INITIAL_MS = 1_000;
    private static final int LISTENER_RETRY_MAX_MS = 30_000;
    private static final int MAX_TCP_CLIENTS = 32;
    private static final int MAX_IN_FLIGHT_QUERIES = 128;
    private static final int RCODE_SERVFAIL = 2;
    /** Close idle TCP clients, and give up on an answer, after this long. */
    private static final int TCP_TIMEOUT_MS = 30_000;

    private static final CustomHostsDns CUSTOM_HOSTS_DNS = new CustomHostsDns();
    private static final ExecutorService RESOLVER_EXECUTOR = new ThreadPoolExecutor(
        4, 8, 60L, TimeUnit.SECONDS, new ArrayBlockingQueue<>(MAX_IN_FLIGHT_QUERIES));
    private static final ExecutorService RESOLVER_CALLBACK_EXECUTOR = Executors.newCachedThreadPool();
    private static final ExecutorService TCP_CLIENT_EXECUTOR = Executors.newCachedThreadPool();
    private static final ScheduledThreadPoolExecutor TIMEOUT_EXECUTOR = createTimeoutExecutor();
    private static final Semaphore TCP_CLIENT_CAPACITY = new Semaphore(MAX_TCP_CLIENTS);
    private static final Semaphore QUERY_CAPACITY = new Semaphore(MAX_IN_FLIGHT_QUERIES);

    private static boolean sUdpStarting;
    private static boolean sUdpReady;
    private static boolean sUdpRetryScheduled;
    private static int sUdpRetryDelayMs = LISTENER_RETRY_INITIAL_MS;
    private static boolean sTcpStarting;
    private static boolean sTcpReady;
    private static boolean sTcpRetryScheduled;
    private static int sTcpRetryDelayMs = LISTENER_RETRY_INITIAL_MS;

    private LocalDnsForwarder() {}

    private static ScheduledThreadPoolExecutor createTimeoutExecutor() {
        ScheduledThreadPoolExecutor executor = new ScheduledThreadPoolExecutor(1);
        executor.setRemoveOnCancelPolicy(true);
        executor.setKeepAliveTime(60, TimeUnit.SECONDS);
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }

    public static synchronized void start() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            Logger.logInfo(LOG_TAG, "Not started: DnsResolver needs Android 10 or newer");
            return;
        }
        startUdpIfNeeded();
        startTcpIfNeeded();
    }

    private static synchronized void startUdpIfNeeded() {
        if (sUdpStarting || sUdpReady) return;
        sUdpStarting = true;
        new Thread(LocalDnsForwarder::serveUdp, "dns-forwarder-udp").start();
    }

    private static synchronized void startTcpIfNeeded() {
        if (sTcpStarting || sTcpReady) return;
        sTcpStarting = true;
        new Thread(LocalDnsForwarder::serveTcp, "dns-forwarder-tcp").start();
    }

    private static synchronized void scheduleUdpRetry() {
        if (sUdpRetryScheduled) return;
        sUdpRetryScheduled = true;
        int delayMs = sUdpRetryDelayMs;
        sUdpRetryDelayMs = Math.min(LISTENER_RETRY_MAX_MS, delayMs * 2);
        TIMEOUT_EXECUTOR.schedule(() -> {
            synchronized (LocalDnsForwarder.class) {
                sUdpRetryScheduled = false;
            }
            startUdpIfNeeded();
        }, delayMs, TimeUnit.MILLISECONDS);
    }

    private static synchronized void scheduleTcpRetry() {
        if (sTcpRetryScheduled) return;
        sTcpRetryScheduled = true;
        int delayMs = sTcpRetryDelayMs;
        sTcpRetryDelayMs = Math.min(LISTENER_RETRY_MAX_MS, delayMs * 2);
        TIMEOUT_EXECUTOR.schedule(() -> {
            synchronized (LocalDnsForwarder.class) {
                sTcpRetryScheduled = false;
            }
            startTcpIfNeeded();
        }, delayMs, TimeUnit.MILLISECONDS);
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    private static void serveUdp() {
        try (DatagramSocket socket = new DatagramSocket(new InetSocketAddress(HOST, PORT))) {
            synchronized (LocalDnsForwarder.class) {
                sUdpReady = true;
                sUdpStarting = false;
                sUdpRetryDelayMs = LISTENER_RETRY_INITIAL_MS;
            }
            Logger.logInfo(LOG_TAG, "Listening on udp 127.0.0.1:" + PORT);
            byte[] buffer = new byte[65535];
            while (true) {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                socket.receive(packet);
                byte[] query = Arrays.copyOfRange(packet.getData(), packet.getOffset(), packet.getOffset() + packet.getLength());
                InetSocketAddress client = (InetSocketAddress) packet.getSocketAddress();
                if (query.length < HEADER_SIZE) continue;

                resolve(query, answer -> {
                    // Respect the UDP payload size advertised in EDNS OPT, or the 512-byte
                    // limit for clients without EDNS. Larger answers retry over TCP.
                    if (answer.length > advertisedUdpPayloadSize(query))
                        answer = truncated(query);
                    try {
                        socket.send(new DatagramPacket(answer, answer.length, client));
                    } catch (IOException e) {
                        Logger.logDebug(LOG_TAG, "UDP reply failed: " + e.getMessage());
                    }
                });
            }
        } catch (IOException e) {
            Logger.logStackTraceWithMessage(LOG_TAG, "UDP listener stopped", e);
        } finally {
            synchronized (LocalDnsForwarder.class) {
                sUdpReady = false;
                sUdpStarting = false;
            }
            scheduleUdpRetry();
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    private static void serveTcp() {
        try (ServerSocket server = new ServerSocket()) {
            server.bind(new InetSocketAddress(HOST, PORT));
            synchronized (LocalDnsForwarder.class) {
                sTcpReady = true;
                sTcpStarting = false;
                sTcpRetryDelayMs = LISTENER_RETRY_INITIAL_MS;
            }
            Logger.logInfo(LOG_TAG, "Listening on tcp 127.0.0.1:" + PORT);
            while (true) {
                Socket client = server.accept();
                if (!TCP_CLIENT_CAPACITY.tryAcquire()) {
                    closeTcpClient(client);
                    continue;
                }
                try {
                    TCP_CLIENT_EXECUTOR.execute(() -> {
                        try {
                            serveTcpClient(client);
                        } finally {
                            TCP_CLIENT_CAPACITY.release();
                        }
                    });
                } catch (RuntimeException e) {
                    TCP_CLIENT_CAPACITY.release();
                    closeTcpClient(client);
                    Logger.logDebug(LOG_TAG, "TCP client rejected: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            Logger.logStackTraceWithMessage(LOG_TAG, "TCP listener stopped", e);
        } finally {
            synchronized (LocalDnsForwarder.class) {
                sTcpReady = false;
                sTcpStarting = false;
            }
            scheduleTcpRetry();
        }
    }

    /** DNS over TCP: each message is prefixed with its 16-bit length; a client may send several. */
    @RequiresApi(api = Build.VERSION_CODES.Q)
    private static void serveTcpClient(@NonNull Socket client) {
        try (Socket socket = client) {
            DataInputStream in = new DataInputStream(socket.getInputStream());
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            while (true) {
                byte[] query = readTcpQuery(socket, in);
                if (query.length < HEADER_SIZE) return;

                BlockingQueue<byte[]> result = new ArrayBlockingQueue<>(1);
                resolve(query, result::offer);
                byte[] answer = result.poll(TCP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                if (answer == null) return;
                if (answer.length >= HEADER_SIZE && (answer[2] & 0x02) != 0) {
                    // Android's raw resolver may return a truncated response even after its
                    // upstream TCP retry. We cannot safely retry on the same network here.
                    answer = errorResponse(query, RCODE_SERVFAIL, false);
                }
                AtomicBoolean writeCompleted = new AtomicBoolean();
                ScheduledFuture<?> writeTimeout = TIMEOUT_EXECUTOR.schedule(() -> {
                    if (writeCompleted.compareAndSet(false, true)) closeTcpClient(socket);
                }, TCP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                try {
                    out.writeShort(answer.length);
                    out.write(answer);
                    out.flush();
                } finally {
                    writeCompleted.set(true);
                    writeTimeout.cancel(false);
                }
            }
        } catch (EOFException | SocketTimeoutException ignored) {
            // Client closed the connection or went idle.
        } catch (IOException | InterruptedException e) {
            Logger.logDebug(LOG_TAG, "TCP client failed: " + e.getMessage());
        }
    }

    private static byte[] readTcpQuery(@NonNull Socket socket, @NonNull DataInputStream input)
        throws IOException {
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(TCP_TIMEOUT_MS);
        byte[] length = new byte[2];
        readFullyBeforeDeadline(socket, input, length, deadlineNanos);
        int queryLength = ((length[0] & 0xff) << 8) | (length[1] & 0xff);
        byte[] query = new byte[queryLength];
        readFullyBeforeDeadline(socket, input, query, deadlineNanos);
        return query;
    }

    private static void readFullyBeforeDeadline(
        @NonNull Socket socket, @NonNull InputStream input, @NonNull byte[] buffer, long deadlineNanos)
        throws IOException {
        int offset = 0;
        while (offset < buffer.length) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0) throw new SocketTimeoutException("DNS frame read timed out");
            long remainingMillis = Math.max(1L,
                TimeUnit.NANOSECONDS.toMillis(remainingNanos));
            socket.setSoTimeout((int) Math.min(Integer.MAX_VALUE, remainingMillis));
            int count = input.read(buffer, offset, buffer.length - offset);
            if (count < 0) throw new EOFException();
            offset += count;
        }
    }

    private static void closeTcpClient(@NonNull Socket client) {
        try {
            client.close();
        } catch (IOException e) {
            Logger.logDebug(LOG_TAG, "TCP client close failed: " + e.getMessage());
        }
    }

    private interface AnswerCallback {
        void onAnswer(@NonNull byte[] answer);
    }

    /** Resolve on the app's default network (the VPN when one is up); reply SERVFAIL on errors. */
    @RequiresApi(api = Build.VERSION_CODES.Q)
    private static void resolve(@NonNull byte[] query, @NonNull AnswerCallback callback) {
        if (!QUERY_CAPACITY.tryAcquire()) {
            callback.onAnswer(errorResponse(query, RCODE_SERVFAIL, false));
            return;
        }

        AtomicBoolean completed = new AtomicBoolean();
        CancellationSignal cancellationSignal = new CancellationSignal();
        AtomicReference<ScheduledFuture<?>> deadlineReference = new AtomicReference<>();
        AnswerCallback boundedCallback = answer -> {
            if (!completed.compareAndSet(false, true)) return;
            try {
                callback.onAnswer(answer);
            } finally {
                QUERY_CAPACITY.release();
                ScheduledFuture<?> deadline = deadlineReference.get();
                if (deadline != null) deadline.cancel(false);
            }
        };
        ScheduledFuture<?> deadline = TIMEOUT_EXECUTOR.schedule(() -> {
            try {
                boundedCallback.onAnswer(errorResponse(query, RCODE_SERVFAIL, false));
            } finally {
                cancellationSignal.cancel();
            }
        }, TCP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        deadlineReference.set(deadline);
        if (completed.get()) deadline.cancel(false);
        try {
            RESOLVER_EXECUTOR.execute(() -> resolveOnExecutor(query, RESOLVER_CALLBACK_EXECUTOR,
                cancellationSignal, boundedCallback));
        } catch (RejectedExecutionException e) {
            boundedCallback.onAnswer(errorResponse(query, RCODE_SERVFAIL, false));
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    private static void resolveOnExecutor(@NonNull byte[] query, @NonNull Executor executor,
        @NonNull CancellationSignal cancellationSignal, @NonNull AnswerCallback callback) {
        try {
            byte[] localAnswer = CUSTOM_HOSTS_DNS.answer(query);
            if (localAnswer != null) {
                callback.onAnswer(localAnswer);
                return;
            }
        } catch (IOException e) {
            // Keep DNS forwarding available if the optional custom hosts file is unreadable.
            Logger.logDebug(LOG_TAG, "Custom hosts file could not be read: " + e.getMessage());
        }

        try {
            byte[] resolverQuery = fitAndroidRawQuery(query);
            if (resolverQuery == null) {
                callback.onAnswer(errorResponse(query, RCODE_SERVFAIL, false));
                return;
            }
            DnsResolver.getInstance().rawQuery(null, resolverQuery, DnsResolver.FLAG_EMPTY, executor,
                cancellationSignal,
                new DnsResolver.Callback<byte[]>() {
                    @Override
                    public void onAnswer(@NonNull byte[] answer, int rcode) {
                        callback.onAnswer(answer);
                    }

                    @Override
                    public void onError(@NonNull DnsResolver.DnsException error) {
                        Logger.logDebug(LOG_TAG, "Query failed: " + error.getMessage());
                        callback.onAnswer(errorResponse(query, RCODE_SERVFAIL, false));
                    }
                });
        } catch (RuntimeException e) {
            // rawQuery rejects malformed queries synchronously.
            Logger.logDebug(LOG_TAG, "Query rejected: " + e.getMessage());
            callback.onAnswer(errorResponse(query, RCODE_SERVFAIL, false));
        }
    }

    private static int advertisedUdpPayloadSize(@NonNull byte[] message) {
        OptRecord opt = findOptRecord(message);
        return opt == null ? MAX_PLAIN_UDP_SIZE
            : Math.min(MAX_UDP_PAYLOAD_SIZE, Math.max(MAX_PLAIN_UDP_SIZE, opt.udpPayloadSize));
    }

    @Nullable
    private static OptRecord findOptRecord(@NonNull byte[] message) {
        if (message.length < HEADER_SIZE) return null;
        int questions = readUnsignedShort(message, 4);
        int answers = readUnsignedShort(message, 6);
        int authorities = readUnsignedShort(message, 8);
        int additionals = readUnsignedShort(message, 10);
        int offset = HEADER_SIZE;

        for (int i = 0; i < questions; i++) {
            offset = skipDnsName(message, offset);
            if (offset < 0 || offset + 4 > message.length) return null;
            offset += 4;
        }
        int recordsBeforeAdditional = answers + authorities;
        for (int i = 0; i < recordsBeforeAdditional; i++) {
            offset = skipDnsRecord(message, offset);
            if (offset < 0) return null;
        }
        for (int i = 0; i < additionals; i++) {
            int nameEnd = skipDnsName(message, offset);
            if (nameEnd < 0 || nameEnd + 10 > message.length) return null;
            int type = readUnsignedShort(message, nameEnd);
            int payloadSize = readUnsignedShort(message, nameEnd + 2);
            int dataLength = readUnsignedShort(message, nameEnd + 8);
            int recordEnd = nameEnd + 10 + dataLength;
            if (recordEnd > message.length) return null;
            if (type == 41) {
                boolean dnssecOk = (readUnsignedShort(message, nameEnd + 6) & 0x8000) != 0;
                int dataOffset = nameEnd + 10;
                int dataEnd = dataOffset + dataLength;
                int optionOffset = dataOffset;
                int paddingOptionOffset = -1;
                int paddingLength = 0;
                while (optionOffset < dataEnd) {
                    if (optionOffset + 4 > dataEnd) return null;
                    int optionCode = readUnsignedShort(message, optionOffset);
                    int optionLength = readUnsignedShort(message, optionOffset + 2);
                    if (optionOffset + 4 + optionLength > dataEnd) return null;
                    if (optionCode == 12) {
                        if (paddingOptionOffset >= 0) return null;
                        paddingOptionOffset = optionOffset;
                        paddingLength = optionLength;
                    }
                    optionOffset += 4 + optionLength;
                }
                return new OptRecord(payloadSize, dnssecOk, paddingOptionOffset,
                    paddingLength, nameEnd + 8, dataLength);
            }
            offset = recordEnd;
        }
        return null;
    }

    private static final class OptRecord {
        final int udpPayloadSize;
        final boolean dnssecOk;
        final int paddingOptionOffset;
        final int paddingLength;
        final int rdLengthOffset;
        final int rdLength;

        OptRecord(int udpPayloadSize, boolean dnssecOk, int paddingOptionOffset,
            int paddingLength, int rdLengthOffset, int rdLength) {
            this.udpPayloadSize = udpPayloadSize;
            this.dnssecOk = dnssecOk;
            this.paddingOptionOffset = paddingOptionOffset;
            this.paddingLength = paddingLength;
            this.rdLengthOffset = rdLengthOffset;
            this.rdLength = rdLength;
        }
    }

    private static int skipDnsRecord(@NonNull byte[] message, int offset) {
        int nameEnd = skipDnsName(message, offset);
        if (nameEnd < 0 || nameEnd + 10 > message.length) return -1;
        int dataLength = readUnsignedShort(message, nameEnd + 8);
        int recordEnd = nameEnd + 10 + dataLength;
        return recordEnd <= message.length ? recordEnd : -1;
    }

    private static int skipDnsName(@NonNull byte[] message, int offset) {
        while (offset < message.length) {
            int length = message[offset] & 0xff;
            if (length == 0) return offset + 1;
            if ((length & 0xc0) == 0xc0) return offset + 2 <= message.length ? offset + 2 : -1;
            if ((length & 0xc0) != 0 || offset + 1 + length > message.length) return -1;
            offset += 1 + length;
        }
        return -1;
    }

    private static int readUnsignedShort(@NonNull byte[] message, int offset) {
        return ((message[offset] & 0xff) << 8) | (message[offset + 1] & 0xff);
    }

    @NonNull
    private static byte[] truncated(@NonNull byte[] query) {
        return errorResponse(query, 0, true);
    }

    /**
     * A response carrying only the query's header and question, as resolvers (glibc included)
     * drop answers whose question does not match the query.
     */
    @NonNull
    static byte[] errorResponse(@NonNull byte[] query, int rcode, boolean truncated) {
        Integer questionEnd = questionEnd(query);
        int responseEnd = questionEnd != null ? questionEnd : HEADER_SIZE;
        OptRecord opt = findOptRecord(query);
        boolean includePadding = opt != null && opt.paddingOptionOffset >= 0
            && responseEnd + 15 <= Math.min(MAX_UDP_PAYLOAD_SIZE,
                Math.max(MAX_PLAIN_UDP_SIZE, opt.udpPayloadSize));
        byte[] response = new byte[responseEnd + (opt == null ? 0 : 11 + (includePadding ? 4 : 0))];
        System.arraycopy(query, 0, response, 0, responseEnd);
        // QR, keep opcode and RD, set TC if asked; RA plus the rcode.
        response[2] = (byte) (0x80 | (query[2] & 0x79) | (truncated ? 0x02 : 0));
        response[3] = (byte) (0x80 | (rcode & 0x0f));
        if (questionEnd == null) {
            response[4] = 0;
            response[5] = 0;
        }
        // No answer, authority or additional records.
        Arrays.fill(response, 6, HEADER_SIZE, (byte) 0);
        if (opt != null) {
            response[11] = 1;
            int offset = responseEnd;
            response[offset] = 0;
            response[offset + 1] = 0;
            response[offset + 2] = 41;
            response[offset + 3] = (byte) (MAX_UDP_PAYLOAD_SIZE >>> 8);
            response[offset + 4] = (byte) MAX_UDP_PAYLOAD_SIZE;
            response[offset + 7] = (byte) (opt.dnssecOk ? 0x80 : 0);
            if (includePadding) {
                response[offset + 10] = 4;
                response[offset + 11] = 0;
                response[offset + 12] = 12;
                response[offset + 13] = 0;
                response[offset + 14] = 0;
            }
        }
        return response;
    }

    @Nullable
    static byte[] fitAndroidRawQuery(@NonNull byte[] query) {
        if (query.length <= MAX_ANDROID_RAW_QUERY_SIZE) return query;
        if (readUnsignedShort(query, 4) != 1 || readUnsignedShort(query, 6) != 0
            || readUnsignedShort(query, 8) != 0 || readUnsignedShort(query, 10) != 1) return null;
        OptRecord opt = findOptRecord(query);
        if (opt == null || opt.paddingOptionOffset < 0) return null;
        int excess = query.length - MAX_ANDROID_RAW_QUERY_SIZE;
        int optionSize = opt.paddingLength + 4;
        if (excess > optionSize) return null;

        boolean removePaddingOption = excess > opt.paddingLength;
        int bytesRemoved = removePaddingOption ? optionSize : excess;
        int dataOffset = opt.paddingOptionOffset + 4;
        int removedFromData = removePaddingOption ? opt.paddingLength : bytesRemoved;
        int newPaddingLength = removePaddingOption ? -1 : opt.paddingLength - removedFromData;
        byte[] fitted = new byte[query.length - bytesRemoved];
        if (removePaddingOption) {
            System.arraycopy(query, 0, fitted, 0, opt.paddingOptionOffset);
            int suffixOffset = opt.paddingOptionOffset + optionSize;
            System.arraycopy(query, suffixOffset, fitted, opt.paddingOptionOffset,
                query.length - suffixOffset);
        } else {
            System.arraycopy(query, 0, fitted, 0, dataOffset + newPaddingLength);
            int suffixOffset = dataOffset + opt.paddingLength;
            System.arraycopy(query, suffixOffset, fitted, dataOffset + newPaddingLength,
                query.length - suffixOffset);
            writeUnsignedShort(fitted, opt.paddingOptionOffset + 2, newPaddingLength);
        }
        writeUnsignedShort(fitted, opt.rdLengthOffset, opt.rdLength - bytesRemoved);
        return fitted;
    }

    private static void writeUnsignedShort(@NonNull byte[] message, int offset, int value) {
        message[offset] = (byte) (value >>> 8);
        message[offset + 1] = (byte) value;
    }

    /** End offset of the single question (QNAME, QTYPE, QCLASS), or null if malformed. */
    @Nullable
    private static Integer questionEnd(@NonNull byte[] query) {
        if (((query[4] & 0xff) << 8 | (query[5] & 0xff)) != 1) return null;
        int offset = HEADER_SIZE;
        while (offset < query.length) {
            int length = query[offset] & 0xff;
            if (length == 0) {
                int end = offset + 1 + 4;
                return end <= query.length ? end : null;
            }
            // Queries never use compression pointers in the question.
            if ((length & 0xc0) != 0) return null;
            offset += 1 + length;
        }
        return null;
    }

}
