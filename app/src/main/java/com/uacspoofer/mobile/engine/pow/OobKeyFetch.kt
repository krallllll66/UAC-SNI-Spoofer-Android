package com.uacspoofer.mobile.engine.pow

import android.net.VpnService
import com.uacspoofer.mobile.vpn.SocketProtectGate
import android.util.Base64
import android.util.Log
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.BufferedInputStream
import java.io.Closeable
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import android.system.Os
import android.system.OsConstants
import java.lang.reflect.Field
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509ExtendedTrustManager

internal object OobKeyFetch {
    private const val TAG = "UAC-POW"
    private const val HOST = "api.cloudflareclient.com"
    private const val API = "/v0a4471/reg"
    private val DEFAULT_IPS = listOf("104.16.24.84", "104.16.192.82")

    private data class Method(val name: String, val mode: String, val sniRel: Int)

    private val METHODS = listOf(
        Method("oob-byte0-nottl", "oob", -1),
        Method("disoob-byte0-ttl1-plain", "disoobplain", -1),
        Method("disoob-byte0-ttl1-andr", "disoobandr", -1),
        Method("disoob-byte0-ttl1-split", "disoobsplit", -1),
        Method("disoob-byte0-ttl1", "disoob", -1),
        Method("oob-insni+5-ttl1", "oobttl", 5),
    )

    private val fetchLock = ReentrantLock()

    @Volatile private var open: Socket? = null

    fun abort() {
        runCatching { open?.close() }
    }

    @Volatile
    private var vpnService: VpnService? = null

    fun bindVpn(service: VpnService?) {
        vpnService = service
    }


    init {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
    }

    fun tryFetch(identityFile: File, directService: VpnService? = null, forMasque: Boolean = true): Boolean {
        fetchLock.lockInterruptibly()
        try {
            return fetch(identityFile, directService, forMasque)
        } finally {
            open = null
            fetchLock.unlock()
        }
    }

    private fun fetch(identityFile: File, directService: VpnService?, forMasque: Boolean): Boolean {
        note("Key: java-oob lane starting (SslSocket + MSG_OOB, desktop keyfetch-net parity)")
        val ips = resolveIps()
        note("Key: java-oob target IPs ${ips.joinToString(", ")}")
        val masque = if (!forMasque) null else try {
            MasqueCred.generate()
        } catch (e: Exception) {
            note("Key: java-oob MASQUE cred generate failed: ${e.javaClass.simpleName}: ${e.message}")
            throw e
        }
        if (masque != null) note("Key: java-oob MASQUE cred ready")
        val misses = OobKeyFile.Misses()
        val incomplete = OobKeyFile.Misses()
        for (method in METHODS) {
            if (Thread.currentThread().isInterrupted) return false
            var ip = ips.first()
            note("Key: java-oob ${method.name} registering via $ip (no separate probe)")
            val wg = makeWgKey()
            val wgPublic = Base64.encodeToString(wgPublicKey(wg), Base64.NO_WRAP)
            val tos = utcNow()
            val serial = UUID.randomUUID().toString().replace("-", "").take(16)
            val regBody =
                """{"key":"$wgPublic","install_id":"","fcm_token":"","tos":"$tos","model":"PC","serial_number":"$serial","os_version":"","key_type":"curve25519","tunnel_type":"wireguard","locale":"en_US"}"""
            val r1 = http(ip, method, "POST", API, regBody, null, directService)
            val c1 = r1.code
            if (c1 == 429) {
                note("Key: java-oob ${method.name} register=429 (rate limited); stopping")
                return false
            }
            if (c1 != 200) {
                note("Key: java-oob ${method.name} register=$c1 KEY=NO detail=${r1.body.take(160)}")
                if (misses.endsFetch(pauseMs = 400)) {
                    note("Key: java-oob stopping after ${misses.count} KEY=NO; handing off to native OOB")
                    return false
                }
                continue
            }
            val account = OobKeyFile.account(r1.body)
            if (account == null) {
                note("Key: java-oob ${method.name} register ok but no id/token")
                Thread.sleep(900)
                continue
            }
            val (id, token) = account
            val fault = OobKeyFile.fault(r1.body)
            if (fault != null) {
                note("Key: java-oob ${method.name} register=200 KEY=NO: $fault; no key file written")
                runCatching { http(ip, method, "DELETE", "$API/$id", null, token, directService) }
                if (incomplete.endsFetch(pauseMs = 900)) {
                    note("Key: java-oob stopping after ${incomplete.count} KEY=NO: the server gives no complete key now")
                    return false
                }
                continue
            }
            val r2 = masque?.let {
                val patchBody = """{"key":"${it.spkiB64}","key_type":"secp256r1","tunnel_type":"masque"}"""
                http(ip, method, "PATCH", "$API/$id", patchBody, token, directService)
            }
            if (r2 != null && r2.code != 200) {
                note("Key: java-oob ${method.name} register=200 MASQUE=${r2.code} KEY=NO; cleaning up")
                runCatching { http(ip, method, "DELETE", "$API/$id", null, token, directService) }
                Thread.sleep(900)
                continue
            }
            val unwritten = OobKeyFile.write(
                identityFile,
                registered = r1.body,
                enrolled = r2?.body,
                wgPrivate = Base64.encodeToString(wg, Base64.NO_WRAP),
                certPem = masque?.certPem.orEmpty(),
                keyPem = masque?.keyPem.orEmpty(),
            )
            if (unwritten != null) {
                note("Key: java-oob ${method.name} register=200 KEY=NO: $unwritten; no key file written")
                runCatching { http(ip, method, "DELETE", "$API/$id", null, token, directService) }
                if (incomplete.endsFetch(pauseMs = 900)) {
                    note("Key: java-oob stopping after ${incomplete.count} KEY=NO: the server gives no complete key now")
                    return false
                }
                continue
            }
            note("Key: java-oob ${method.name} register=200 MASQUE=${r2?.code ?: "no"} KEY=YES via $ip; wrote ${identityFile.name}")
            return true
        }
        note("Key: java-oob: no method produced a key")
        return false
    }

    private fun resolveIps(): List<String> {
        return DEFAULT_IPS
    }

    private fun probeHello(ip: String, method: Method): Boolean = try {
        openSsl(ip, method).use { session ->
            session.ssl.startHandshake()
            true
        }
    } catch (e: Exception) {
        note("Key: java-oob ${method.name} hello via $ip failed: ${e.javaClass.simpleName}: ${e.message}")
        false
    }

    private data class HttpResult(val code: Int, val body: String)

    private fun http(
        ip: String,
        method: Method,
        verb: String,
        path: String,
        body: String?,
        token: String?,
        directService: VpnService?,
    ): HttpResult {
        fun once(): HttpResult = openSsl(ip, method, directService).use { session ->
            val ssl = session.ssl
            ssl.startHandshake()
            val bodyBytes = body?.toByteArray(StandardCharsets.UTF_8) ?: ByteArray(0)
            val head = StringBuilder()
            head.append(verb).append(' ').append(path).append(" HTTP/1.1\r\n")
            head.append("Host: ").append(HOST).append("\r\n")
            head.append("CF-Client-Version: a-6.35-4471\r\n")
            head.append("User-Agent: WARP for Android\r\n")
            head.append("Content-Type: application/json; charset=UTF-8\r\n")
            head.append("Connection: close\r\n")
            if (!token.isNullOrBlank()) head.append("Authorization: Bearer ").append(token).append("\r\n")
            head.append("Content-Length: ").append(bodyBytes.size).append("\r\n\r\n")
            val out = ssl.outputStream
            out.write(head.toString().toByteArray(StandardCharsets.US_ASCII))
            if (bodyBytes.isNotEmpty()) out.write(bodyBytes)
            out.flush()
            val raw = readHttp(ssl.inputStream)
            if (raw.isEmpty()) return HttpResult(0, "READ empty")
            val sp = raw.indexOf(' ')
            val sp2 = if (sp < 0) -1 else raw.indexOf(' ', sp + 1)
            val code = if (sp >= 0 && sp2 > sp) raw.substring(sp + 1, sp2).toIntOrNull() ?: 0 else 0
            val hdrEnd = raw.indexOf("\r\n\r\n")
            val rbody = if (hdrEnd >= 0) raw.substring(hdrEnd + 4) else raw
            HttpResult(code, rbody)
        }
        return runCatching { once() }.getOrElse { HttpResult(0, it.javaClass.simpleName + ":" + it.message) }
    }

    private fun readHttp(input: InputStream): String {
        val bis = BufferedInputStream(input)
        val ms = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var hdrEnd = -1
        var clen = -1
        val deadline = System.currentTimeMillis() + 8_000
        while (System.currentTimeMillis() < deadline) {
            if (bis.available() == 0) {
            }
            val n = try {
                bis.read(buf)
            } catch (_: Exception) {
                break
            }
            if (n <= 0) break
            ms.write(buf, 0, n)
            val cur = ms.toString(StandardCharsets.UTF_8.name())
            if (hdrEnd < 0) {
                hdrEnd = cur.indexOf("\r\n\r\n")
                if (hdrEnd >= 0) {
                    val hl = cur.substring(0, hdrEnd).lowercase(Locale.US)
                    val ci = hl.indexOf("content-length:")
                    if (ci >= 0) {
                        var ce = hl.indexOf("\r\n", ci)
                        if (ce < 0) ce = hl.length
                        clen = hl.substring(ci + 15, ce).trim().toIntOrNull() ?: -1
                    }
                }
            }
            if (hdrEnd >= 0 && clen >= 0 && ms.size() >= hdrEnd + 4 + clen) break
        }
        return ms.toString(StandardCharsets.UTF_8.name())
    }

    private fun openSsl(ip: String, method: Method, directService: VpnService? = null): OobSession {
        if (Thread.currentThread().isInterrupted) throw InterruptedException("key fetch was stopped")
        val remote = Socket()
        open = remote
        remote.tcpNoDelay = true
        remote.soTimeout = 8_000
        val vpn = directService ?: vpnService
        if (vpn != null) {
            if (!SocketProtectGate.isEnabled(vpn)) {
                note("Key: java-oob protect skipped (socket_protect_enabled=false)")
            } else {
                val ok = runCatching { vpn.protect(remote) }.getOrDefault(false)
                note("Key: java-oob protect(socket)=$ok (pre-connect)")
            }
        } else {
            note("Key: java-oob protect skipped (no VpnService yet)")
        }
        remote.connect(InetSocketAddress(ip, 443), 6_000)
        val bridge = OobBridge(remote, method.mode, method.sniRel, HOST)
        bridge.start()
        val local = bridge.connectLocal()
        local.tcpNoDelay = true
        local.soTimeout = 8_000
        val ctx = SSLContext.getInstance("TLSv1.2")
        ctx.init(null, if (directService != null) null else arrayOf(TrustAll), SecureRandom())
        val factory: SSLSocketFactory = ctx.socketFactory
        val ssl = factory.createSocket(local, HOST, 443, true) as SSLSocket
        ssl.enabledProtocols = arrayOf("TLSv1.2")
        val params = ssl.sslParameters
        if (directService != null) params.endpointIdentificationAlgorithm = "HTTPS"
        params.serverNames = listOf(SNIHostName(HOST))
        ssl.sslParameters = params
        ssl.soTimeout = 8_000
        return OobSession(ssl, bridge)
    }

    private class OobSession(
        val ssl: SSLSocket,
        private val bridge: OobBridge,
    ) : Closeable {
        override fun close() {
            try { ssl.close() } catch (_: Exception) {}
            try { bridge.close() } catch (_: Exception) {}
        }
    }

    private object TrustAll : X509ExtendedTrustManager() {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, socket: Socket) {}
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, engine: SSLEngine) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private class OobBridge(
        private val remote: Socket,
        private val mode: String,
        private val sniRel: Int,
        private val sniHost: String,
    ) : Closeable {
        private val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        private val first = AtomicBoolean(true)
        @Volatile private var local: Socket? = null
        @Volatile private var alive = true

        fun start() {
            Thread({
                try {
                    val peer = server.accept()
                    local = peer
                    try { server.close() } catch (_: Exception) {}
                    val up = Thread({ pumpUp(peer) }, "java-oob-up")
                    val down = Thread({ pumpDown(peer) }, "java-oob-down")
                    up.isDaemon = true
                    down.isDaemon = true
                    up.start()
                    down.start()
                } catch (e: Exception) {
                    note("Key: java-oob bridge accept failed: ${e.javaClass.simpleName}: ${e.message}")
                }
            }, "java-oob-accept").also { it.isDaemon = true; it.start() }
        }

        fun connectLocal(): Socket {
            val s = Socket()
            s.tcpNoDelay = true
            var last: Exception? = null
            for (i in 0 until 50) {
                try {
                    s.connect(InetSocketAddress("127.0.0.1", server.localPort), 500)
                    return s
                } catch (e: Exception) {
                    last = e
                    Thread.sleep(20)
                }
            }
            throw last ?: IllegalStateException("bridge connect failed")
        }

        private fun pumpUp(peer: Socket) {
            try {
                val inp = peer.getInputStream()
                val out = remote.getOutputStream()
                val buf = ByteArray(16_384)
                val pending = ByteArrayOutputStream()
                while (alive) {
                    val n = try { inp.read(buf) } catch (_: Exception) { -1 }
                    if (n <= 0) break
                    if (!first.get()) {
                        out.write(buf, 0, n)
                        out.flush()
                        continue
                    }
                    pending.write(buf, 0, n)
                    val all = pending.toByteArray()
                    if (all.size < 5) continue
                    val recLen = ((all[3].toInt() and 0xff) shl 8) or (all[4].toInt() and 0xff)
                    val need = 5 + recLen
                    if (all.size < need) continue
                    val record = all.copyOf(need)
                    val rest = if (all.size > need) all.copyOfRange(need, all.size) else ByteArray(0)
                    first.set(false)
                    note("Key: java-oob bridge first TLS record ${record.size} bytes (type=${record[0].toInt() and 0xff}) mode=$mode")
                    desyncFirstWrite(record, out)
                    if (rest.isNotEmpty()) {
                        out.write(rest)
                    }
                    out.flush()
                }
            } catch (e: Exception) {
                note("Key: java-oob bridge up ended: ${e.javaClass.simpleName}: ${e.message}")
            } finally {
                try { remote.shutdownOutput() } catch (_: Exception) {}
            }
        }

        private fun pumpDown(peer: Socket) {
            try {
                val inp = remote.getInputStream()
                val out = peer.getOutputStream()
                val buf = ByteArray(16_384)
                while (alive) {
                    val n = try {
                        inp.read(buf)
                    } catch (e: java.net.SocketTimeoutException) {
                        continue
                    } catch (_: Exception) {
                        -1
                    }
                    if (n < 0) break
                    if (n == 0) continue
                    out.write(buf, 0, n)
                    out.flush()
                }
            } catch (_: Exception) {
            } finally {
                try { peer.shutdownOutput() } catch (_: Exception) {}
            }
        }

        private fun desyncFirstWrite(ch: ByteArray, out: OutputStream) {
            var off = 0
            if (sniRel >= 0) {
                val so = indexOf(ch, sniHost.toByteArray(StandardCharsets.US_ASCII))
                off = (if (so < 0) 0 else so) + sniRel
                if (off < 0 || off >= ch.size) off = 0
            }
            when (mode) {
                "plain" -> out.write(ch)
                "disoob", "disoobandr" -> {
                    setTtl(remote, 1)
                    remote.sendUrgentData(ch[0].toInt() and 0xff)
                    setTtl(remote, 64)
                    Thread.sleep(50)
                    out.write(ch)
                }
                "disoobplain" -> {
                    setTtl(remote, 1)
                    out.write(ch, 0, 1)
                    out.flush()
                    setTtl(remote, 64)
                    Thread.sleep(50)
                    out.write(ch)
                }
                "disoobsplit" -> {
                    setTtl(remote, 1)
                    remote.sendUrgentData(ch[0].toInt() and 0xff)
                    setTtl(remote, 64)
                    Thread.sleep(50)
                    out.write(ch, 0, 1)
                    out.flush()
                    out.write(ch, 1, ch.size - 1)
                }
                "oob" -> {
                    if (off > 0) out.write(ch, 0, off)
                    remote.sendUrgentData(ch[off].toInt() and 0xff)
                    Thread.sleep(50)
                    out.write(ch, off, ch.size - off)
                }
                "oobttl" -> {
                    setTtl(remote, 1)
                    if (off > 0) out.write(ch, 0, off)
                    remote.sendUrgentData(ch[off].toInt() and 0xff)
                    setTtl(remote, 64)
                    Thread.sleep(50)
                    out.write(ch, off, ch.size - off)
                }
                else -> out.write(ch)
            }
        }

        private fun setTtl(sock: Socket, ttl: Int) {
            runCatching {
                val implField: Field = Socket::class.java.getDeclaredField("impl").also { it.isAccessible = true }
                val impl = implField.get(sock) ?: return
                val getFd = impl.javaClass.getDeclaredMethod("getFileDescriptor").also { it.isAccessible = true }
                val fd = getFd.invoke(impl) as java.io.FileDescriptor
                Os.setsockoptInt(fd, OsConstants.IPPROTO_IP, OsConstants.IP_TTL, ttl)
            }
        }

        private fun indexOf(hay: ByteArray, needle: ByteArray): Int {
            outer@ for (i in 0..hay.size - needle.size) {
                for (j in needle.indices) {
                    if (hay[i + j] != needle[j]) continue@outer
                }
                return i
            }
            return -1
        }

        override fun close() {
            alive = false
            try { local?.close() } catch (_: Exception) {}
            try { remote.close() } catch (_: Exception) {}
            try { server.close() } catch (_: Exception) {}
        }
    }

    private data class MasqueCred(val spkiB64: String, val certPem: String, val keyPem: String) {
        companion object {
            fun generate(): MasqueCred {
                val kpg = KeyPairGenerator.getInstance("EC")
                kpg.initialize(ECGenParameterSpec("secp256r1"))
                val kp = kpg.generateKeyPair()
                val spki = Base64.encodeToString(kp.public.encoded, Base64.NO_WRAP)
                val now = System.currentTimeMillis()
                val notBefore = Date(now - 86_400_000L)
                val notAfter = Date(now + 365L * 86_400_000L)
                val dn = X500Name("CN=Cloudflare")
                val builder = JcaX509v3CertificateBuilder(
                    dn,
                    BigInteger.valueOf(SecureRandom().nextLong().and(Long.MAX_VALUE)),
                    notBefore,
                    notAfter,
                    dn,
                    kp.public,
                )
                val signer = JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)
                val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))
                return MasqueCred(
                    spkiB64 = spki,
                    certPem = PemUtil.fromDer("CERTIFICATE", cert.encoded),
                    keyPem = PemUtil.fromDer("PRIVATE KEY", kp.private.encoded),
                )
            }
        }
    }

    private fun makeWgKey(): ByteArray =
        ByteArray(X25519.SCALAR_SIZE).also { X25519.generatePrivateKey(SecureRandom(), it) }

    internal fun wgPublicKey(private: ByteArray): ByteArray =
        ByteArray(X25519.POINT_SIZE).also { X25519.scalarMultBase(private, 0, it, 0) }

    private fun utcNow(): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date())
    }

    private fun note(msg: String) {
        Log.i(TAG, msg)
        AppLogRepository.info(LogSource.POW, msg.take(500))
    }
}
