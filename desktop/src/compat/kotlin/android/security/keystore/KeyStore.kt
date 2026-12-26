package android.security.keystore

import android.util.Log
import com.sun.jna.platform.win32.Crypt32Util
import com.uacspoofer.desktop.runtime.SafeFiles
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.math.BigInteger
import java.security.InvalidAlgorithmParameterException
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyPairGeneratorSpi
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.PrivateKey
import java.security.Provider
import java.security.SecureRandom
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

object KeyProperties {
    const val PURPOSE_SIGN = 4
    const val DIGEST_SHA256 = "SHA-256"
}

class KeyGenParameterSpec private constructor(
    val alias: String,
    val algorithmParameterSpec: AlgorithmParameterSpec?,
) : AlgorithmParameterSpec {
    class Builder(private val alias: String, purposes: Int) {
        private var spec: AlgorithmParameterSpec? = null

        fun setAlgorithmParameterSpec(spec: AlgorithmParameterSpec): Builder = apply { this.spec = spec }
        fun setDigests(vararg digests: String): Builder = this
        fun build(): KeyGenParameterSpec = KeyGenParameterSpec(alias, spec)
    }
}

object DesktopKeyStoreProvider {
    private const val NAME = "AndroidKeyStore"
    private val password = "uac".toCharArray()
    private lateinit var file: File

    fun install(directory: File) {
        file = File(directory, "keys.bin")
        if (Security.getProvider(NAME) == null) Security.addProvider(Registration())
    }

    private class Registration : Provider(NAME, "1.0", "Keys of this app") {
        init {
            putService(service("KeyStore", NAME) { Store() })
            putService(service("KeyPairGenerator", "EC") { Generator() })
        }

        private fun service(type: String, algorithm: String, create: () -> Any) =
            object : Service(this, type, algorithm, create.javaClass.name, null, null) {
                override fun newInstance(constructorParameter: Any?): Any = create()
            }
    }

    @Synchronized
    private fun load(): KeyStore {
        val store = KeyStore.getInstance("PKCS12")
        if (file.exists()) {
            val stored = SafeFiles.read(file)
            try {
                store.load(ByteArrayInputStream(Crypt32Util.cryptUnprotectData(stored)), password)
                return store
            } catch (error: Exception) {
                Log.e(NAME, "Stored keys cannot be read, starting without them (${error.message})")
            }
        }
        store.load(null, password)
        return store
    }

    @Synchronized
    private fun change(block: (KeyStore) -> Unit) {
        val store = load()
        block(store)
        val bytes = ByteArrayOutputStream().also { store.store(it, password) }.toByteArray()
        val temporary = File(file.path + ".tmp")
        SafeFiles.write(temporary, Crypt32Util.cryptProtectData(bytes))
        SafeFiles.move(temporary, file)
    }

    private class Generator : KeyPairGeneratorSpi() {
        private var spec: KeyGenParameterSpec? = null

        override fun initialize(keysize: Int, random: SecureRandom?): Unit =
            throw UnsupportedOperationException("KeyGenParameterSpec required")

        override fun initialize(params: AlgorithmParameterSpec?, random: SecureRandom?) {
            spec = params as? KeyGenParameterSpec
                ?: throw InvalidAlgorithmParameterException("KeyGenParameterSpec required")
        }

        override fun generateKeyPair(): KeyPair {
            val wanted = checkNotNull(spec) { "Not initialized" }
            val pair = KeyPairGenerator.getInstance("EC", "SunEC").apply {
                initialize(wanted.algorithmParameterSpec)
            }.generateKeyPair()
            val subject = X500Name("CN=fake")
            val certificate = JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(
                    subject, BigInteger.ONE, Date(0L), Date(2_461_449_600_000L), subject, pair.public,
                ).build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private)),
            )
            change { it.setKeyEntry(wanted.alias, pair.private, password, arrayOf(certificate)) }
            return pair
        }
    }

    private class Store : KeyStoreSpi() {
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
        override fun engineLoad(parameter: KeyStore.LoadStoreParameter?) = Unit

        override fun engineGetEntry(alias: String, protection: KeyStore.ProtectionParameter?): KeyStore.Entry? {
            val store = load()
            val key = store.getKey(alias, password) as? PrivateKey ?: return null
            return KeyStore.PrivateKeyEntry(key, store.getCertificateChain(alias))
        }

        override fun engineGetKey(alias: String, password: CharArray?): Key? =
            load().getKey(alias, DesktopKeyStoreProvider.password)

        override fun engineGetCertificate(alias: String): Certificate? = load().getCertificate(alias)
        override fun engineGetCertificateChain(alias: String): Array<Certificate>? = load().getCertificateChain(alias)
        override fun engineGetCreationDate(alias: String): Date? = load().getCreationDate(alias)
        override fun engineContainsAlias(alias: String): Boolean = load().containsAlias(alias)
        override fun engineIsKeyEntry(alias: String): Boolean = load().isKeyEntry(alias)
        override fun engineIsCertificateEntry(alias: String): Boolean = load().isCertificateEntry(alias)
        override fun engineGetCertificateAlias(cert: Certificate?): String? = load().getCertificateAlias(cert)
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(Collections.list(load().aliases()))
        override fun engineSize(): Int = load().size()
        override fun engineDeleteEntry(alias: String) = change { it.deleteEntry(alias) }

        override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<Certificate>?) =
            change { it.setKeyEntry(alias, key, DesktopKeyStoreProvider.password, chain) }

        override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<Certificate>?): Unit =
            throw UnsupportedOperationException()

        override fun engineSetCertificateEntry(alias: String, cert: Certificate?): Unit =
            throw UnsupportedOperationException()

        override fun engineStore(stream: OutputStream?, password: CharArray?): Unit =
            throw UnsupportedOperationException()
    }
}
