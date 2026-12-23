package org.lsposed.lsprivilege.data

import android.content.Context
import android.net.IpSecAlgorithm
import android.net.IpSecManager
import android.net.IpSecTransform
import java.io.Closeable
import java.io.File
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom

/**
 * Creates the per-run XFRM ESP-in-UDP transform for Dirty Frag and writes its
 * runtime parameters to workDir/dirty_frag/xfrm.bin for the native backend.
 * The transform must stay alive while the native process runs.
 */
class DirtyFragXfrmSession private constructor(
    private val encapSock: IpSecManager.UdpEncapsulationSocket,
    private val spi: IpSecManager.SecurityParameterIndex,
    private val transform: IpSecTransform,
) : Closeable {
    override fun close() {
        runCatching { transform.close() }
        runCatching { spi.close() }
        runCatching { encapSock.close() }
    }

    companion object {
        fun start(context: Context, workDir: File): DirtyFragXfrmSession {
            val ipsec = context.getSystemService(Context.IPSEC_SERVICE) as? IpSecManager
                ?: throw IllegalStateException("IpSecManager unavailable")
            val encapSock = ipsec.openUdpEncapsulationSocket()
            val spi = ipsec.allocateSecurityParameterIndex(InetAddress.getByName("127.0.0.1"))
            val aesKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
            val senderSock = DatagramSocket()
            val senderPort = senderSock.localPort
            senderSock.close()
            val transform = try {
                IpSecTransform.Builder(context)
                    .setEncryption(IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, aesKey))
                    .setIpv4Encapsulation(encapSock, senderPort)
                    .buildTransportModeTransform(InetAddress.getByName("127.0.0.1"), spi)
            } catch (error: Throwable) {
                runCatching { spi.close() }
                runCatching { encapSock.close() }
                throw error
            }
            val dir = File(workDir, "dirty_frag").apply {
                if (!isDirectory && !mkdirs()) {
                    throw IllegalStateException("cannot create $absolutePath")
                }
            }
            val runtime = File(dir, "xfrm.bin")
            val buffer = ByteBuffer.allocate(3 * 4 + 32).order(ByteOrder.LITTLE_ENDIAN)
            buffer.putInt(encapSock.port)
            buffer.putInt(senderPort)
            buffer.putInt(spi.spi)
            buffer.put(aesKey)
            FileOutputStream(runtime).use { it.write(buffer.array()) }
            return DirtyFragXfrmSession(encapSock, spi, transform)
        }
    }
}
