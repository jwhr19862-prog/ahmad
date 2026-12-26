package sa.ahmed.avalon

import android.bluetooth.BluetoothSocket
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

internal class Elm327Client(private val socket: BluetoothSocket) {
    data class Exchange(
        val response: String,
        val elapsedMs: Long,
        val promptReceived: Boolean
    )

    private val commandLock = ReentrantLock(true)
    private val input: InputStream = socket.inputStream
    private val output: OutputStream = socket.outputStream

    @Throws(IOException::class, InterruptedException::class)
    fun send(command: String, timeoutMs: Int = 3000): Exchange = commandLock.withLock {
        if (!socket.isConnected) throw IOException("اتصال Bluetooth بالمحول غير نشط.")
        require(timeoutMs > 0) { "مهلة الأمر يجب أن تكون أكبر من صفر." }

        val normalizedCommand = command.trim().uppercase(Locale.US)
        if (normalizedCommand.isEmpty()) throw IllegalArgumentException("أمر ELM فارغ.")

        val response = StringBuilder()
        val startedAt = System.nanoTime()
        output.write((normalizedCommand + "\r").toByteArray(Charsets.US_ASCII))
        output.flush()

        val deadline = startedAt + timeoutMs * 1_000_000L
        while (System.nanoTime() < deadline) {
            while (input.available() > 0) {
                val value = input.read()
                if (value < 0) throw IOException("انقطع اتصال المحول أثناء قراءة الرد.")
                val character = value.toChar()
                if (character == '>') {
                    val elapsedMs = (System.nanoTime() - startedAt) / 1_000_000L
                    return@withLock Exchange(response.toString(), elapsedMs, true)
                }
                response.append(character)
            }
            Thread.sleep(10)
        }

        val partialResponse = response.toString().trim().ifBlank { "بدون رد" }
        throw SocketTimeoutException(
            "انتهت مهلة الأمر $normalizedCommand. الرد الجزئي: $partialResponse"
        )
    }

    @Throws(IOException::class)
    fun close() = socket.close()
}
