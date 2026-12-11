package com.glassremote

import android.content.Context
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import java.util.concurrent.Executors
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

// ---- tiny protobuf helpers ----
private fun varint(v: Long): ByteArray {
    val o = ByteArrayOutputStream(); var x = v
    while ((x and 0x7FL.inv()) != 0L) { o.write(((x and 0x7FL) or 0x80L).toInt()); x = x ushr 7 }
    o.write(x.toInt()); return o.toByteArray()
}
private fun pInt(f: Int, v: Int) = varint((f shl 3).toLong()) + varint(v.toLong())
private fun pBytes(f: Int, b: ByteArray) = varint(((f shl 3) or 2).toLong()) + varint(b.size.toLong()) + b
private fun pStr(f: Int, s: String) = pBytes(f, s.toByteArray())

private class Msg(val f: Map<Int, List<Any>>) {
    fun has(n: Int) = f.containsKey(n)
    fun num(n: Int): Long = (f[n]?.firstOrNull() as? Long) ?: 0L
    fun sub(n: Int): Msg? = (f[n]?.firstOrNull() as? ByteArray)?.let { parse(it) }
    companion object {
        fun parse(b: ByteArray): Msg {
            val m = HashMap<Int, MutableList<Any>>(); var p = 0
            fun rv(): Long {
                var r = 0L; var s = 0
                while (true) { val c = b[p++].toInt(); r = r or ((c and 0x7F).toLong() shl s); if ((c and 0x80) == 0) return r; s += 7 }
            }
            while (p < b.size) {
                val tag = rv(); val fn = (tag ushr 3).toInt()
                when ((tag and 7L).toInt()) {
                    0 -> m.getOrPut(fn) { mutableListOf() }.add(rv())
                    2 -> { val n = rv().toInt(); m.getOrPut(fn) { mutableListOf() }.add(b.copyOfRange(p, p + n)); p += n }
                    1 -> p += 8
                    5 -> p += 4
                    else -> return Msg(m)
                }
            }
            return Msg(m)
        }
    }
}

private fun readFrame(i: InputStream): Msg {
    var len = 0; var s = 0
    while (true) {
        val c = i.read(); if (c < 0) throw EOFException()
        len = len or ((c and 0x7F) shl s); if ((c and 0x80) == 0) break; s += 7
    }
    val b = ByteArray(len); var r = 0
    while (r < len) { val n = i.read(b, r, len - r); if (n < 0) throw EOFException(); r += n }
    return Msg.parse(b)
}
private fun writeFrame(o: OutputStream, body: ByteArray) { o.write(varint(body.size.toLong()) + body); o.flush() }
private fun bytesOf(n: BigInteger): ByteArray {
    val b = n.toByteArray()
    return if (b.size > 1 && b[0] == 0.toByte()) b.copyOfRange(1, b.size) else b
}

// ---- Google TV client: pairing (port 6467) and remote (port 6466) ----
class TvClient(ctx: Context) {
    @Volatile var state = "connecting"
    @Volatile private var noteText = ""
    private val prefs = ctx.getSharedPreferences("tv", Context.MODE_PRIVATE)
    private var ip: String = prefs.getString("ip", "") ?: ""
    private val io = Executors.newSingleThreadExecutor()
    private val lock = Any()
    private val sslCtx: SSLContext
    private val myCert: X509Certificate
    @Volatile private var out: OutputStream? = null
    private var pairSock: SSLSocket? = null
    private var serverCert: X509Certificate? = null
    private var failures = 0

    companion object {
        val KEYS = mapOf(
            "DPAD_UP" to 19, "DPAD_DOWN" to 20, "DPAD_LEFT" to 21, "DPAD_RIGHT" to 22, "DPAD_CENTER" to 23,
            "BACK" to 4, "HOME" to 3, "MENU" to 82, "POWER" to 26,
            "VOLUME_UP" to 24, "VOLUME_DOWN" to 25, "MUTE" to 164,
            "CHANNEL_UP" to 166, "CHANNEL_DOWN" to 167, "TV_INPUT" to 178
        )
    }

    init {
        val kf = File(ctx.filesDir, "key.der"); val cf = File(ctx.filesDir, "cert.der")
        val priv: PrivateKey
        if (kf.exists() && cf.exists()) {
            priv = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(kf.readBytes()))
            myCert = CertificateFactory.getInstance("X.509").generateCertificate(cf.inputStream()) as X509Certificate
        } else {
            val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            val name = X500Name("CN=glass-remote"); val now = System.currentTimeMillis()
            val builder = JcaX509v3CertificateBuilder(name, BigInteger.valueOf(now), Date(now - 86400000L), Date(now + 3650L * 86400000L), name, kp.public)
            myCert = JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withRSA").build(kp.private)))
            priv = kp.private
            kf.writeBytes(kp.private.encoded); cf.writeBytes(myCert.encoded)
        }
        val ks = KeyStore.getInstance("PKCS12").apply { load(null, null); setKeyEntry("c", priv, CharArray(0), arrayOf(myCert)) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, CharArray(0)) }
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        sslCtx = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, arrayOf<TrustManager>(trustAll), SecureRandom()) }
        state = if (ip.isEmpty()) "needip" else if (!paired()) "unpaired" else "connecting"
        loop()
    }

    private fun paired() = prefs.getBoolean("paired", false)
    fun note(): String { val n = noteText; noteText = ""; return n }

    private fun open(port: Int): SSLSocket {
        val s = sslCtx.socketFactory.createSocket() as SSLSocket
        s.connect(InetSocketAddress(ip, port), 5000); s.startHandshake(); return s
    }

    fun setIp(v: String) {
        ip = v; prefs.edit().putString("ip", v).apply()
        if (paired()) state = "connecting" else pairStart()
    }
    fun resetIp() { state = "needip" }

    // ---- pairing ----
    private fun pairSend(o: OutputStream, field: Int, inner: ByteArray) = writeFrame(o, pInt(1, 2) + pInt(2, 200) + pBytes(field, inner))
    private fun pairExpect(i: InputStream) { if (readFrame(i).num(2) != 200L) throw Exception("pairing status") }
    private fun closePair() { try { pairSock?.close() } catch (e: Exception) {}; pairSock = null }

    fun pairStart() {
        state = "connecting"
        thread {
            try {
                closePair()
                val s = open(6467); pairSock = s
                serverCert = s.session.peerCertificates[0] as X509Certificate
                val o = s.outputStream; val i = s.inputStream
                val enc = pInt(1, 3) + pInt(2, 6)
                pairSend(o, 10, pStr(1, "androidtvremote2") + pStr(2, "Glass Remote")); pairExpect(i)
                pairSend(o, 20, pBytes(1, enc) + pBytes(2, enc) + pInt(3, 1)); pairExpect(i)
                pairSend(o, 30, pBytes(1, enc) + pInt(2, 1)); pairExpect(i)
                state = "pairing"
            } catch (e: Exception) {
                noteText = "Couldn’t reach the TV · check the IP"; state = "needip"
            }
        }
    }

    fun pairCode(code: String) {
        thread {
            try {
                val s = pairSock ?: throw Exception("no session")
                val cb = ByteArray(3) { code.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
                val mine = myCert.publicKey as RSAPublicKey; val theirs = serverCert!!.publicKey as RSAPublicKey
                val md = MessageDigest.getInstance("SHA-256")
                md.update(bytesOf(mine.modulus)); md.update(bytesOf(mine.publicExponent))
                md.update(bytesOf(theirs.modulus)); md.update(bytesOf(theirs.publicExponent))
                md.update(cb, 1, 2)
                val h = md.digest()
                if (h[0] != cb[0]) { noteText = "Wrong code · try again"; return@thread }
                pairSend(s.outputStream, 40, pBytes(1, h)); pairExpect(s.inputStream)
                closePair()
                prefs.edit().putBoolean("paired", true).apply()
                noteText = "Paired · TV connected ✓"; state = "connecting"
            } catch (e: Exception) {
                closePair(); noteText = "Pairing failed · tap to retry"; state = "unpaired"
            }
        }
    }

    // ---- remote connection ----
    private fun send(body: ByteArray) { synchronized(lock) { out?.let { writeFrame(it, body) } } }

    private fun loop() = thread(isDaemon = true) {
        while (true) {
            if ((state == "connecting" || state == "offline") && ip.isNotEmpty() && paired()) {
                var active = false
                try { active = runRemote() } catch (e: Exception) {}
                out = null
                if (state == "ready" || state == "connecting") state = "offline"
                if (active) failures = 0 else if (++failures >= 3) {
                    failures = 0; prefs.edit().putBoolean("paired", false).apply(); state = "unpaired"
                }
            }
            Thread.sleep(2500)
        }
    }

    private fun runRemote(): Boolean {
        val s = open(6466); val i = s.inputStream
        out = s.outputStream; state = "ready"
        var active = false
        try {
            while (true) {
                val m = readFrame(i)
                when {
                    m.has(1) -> send(pBytes(1, pInt(1, 622) + pBytes(2,
                        pStr(1, "Glass Remote") + pStr(2, "Glass") + pInt(3, 1) + pStr(4, "1") + pStr(5, "com.glassremote") + pStr(6, "1.0"))))
                    m.has(2) -> { send(pBytes(2, pInt(1, 622))); active = true }
                    m.has(8) -> send(pBytes(9, pInt(1, m.sub(8)?.num(1)?.toInt() ?: 0)))
                    m.has(3) -> throw Exception("remote error")
                }
            }
        } catch (e: Exception) { return active }
    }

    fun key(name: String) {
        val code = KEYS[name] ?: return
        io.execute { try { send(pBytes(10, pInt(1, code) + pInt(2, 3))) } catch (e: Exception) { state = "offline" } }
    }
}
