package org.openseal.app

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.nfc.NfcAdapter
import android.nfc.TagLostException
import android.nfc.tech.IsoDep
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.job
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.coroutineContext
import kotlin.coroutines.resume
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.openseal.app.core.CardAccess
import org.openseal.app.core.CardHandle
import org.openseal.core.seal.APDUChannel
import org.openseal.core.seal.Seal
import org.openseal.app.core.SealException

/**
 * Smart cards over USB (CCID readers and tokens, interface class 0x0B) or
 * NFC (IsoDep). The Go core talks to a USB card through the file
 * descriptor of a UsbDeviceConnection, and to an NFC card through an
 * APDU channel; either stays open only for one call.
 */
class AndroidCards(private val activity: ComponentActivity, private val onChange: (attached: Boolean) -> Unit) : CardAccess {
    private val usb = activity.getSystemService(UsbManager::class.java)
    private val nfc: NfcAdapter? = NfcAdapter.getDefaultAdapter(activity)

    /** Reports the NFC prompt: waiting for a card, talking to it, or idle; with a way to cancel the wait. */
    var onNfc: (NfcState, (() -> Unit)?) -> Unit = { _, _ -> }

    /** Whether the device can read cards over NFC at all, and whether NFC is on. */
    val nfcPresent: Boolean get() = nfc != null
    val nfcEnabled: Boolean get() = nfc?.isEnabled == true
    private val permissionAction = "${activity.packageName}.USB_PERMISSION"
    private var pending: CompletableDeferred<Boolean>? = null

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                permissionAction -> {
                    pending?.complete(intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false))
                    pending = null
                }
                UsbManager.ACTION_USB_DEVICE_ATTACHED, UsbManager.ACTION_USB_DEVICE_DETACHED -> refresh()
            }
        }
    }

    init {
        val filter = IntentFilter().apply {
            addAction(permissionAction)
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        ContextCompat.registerReceiver(activity, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        activity.lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onResume(owner: LifecycleOwner) = refresh()
            override fun onDestroy(owner: LifecycleOwner) {
                activity.unregisterReceiver(receiver)
                pending?.complete(false)
            }
        })
    }

    private fun devices(): List<UsbDevice> = usb.deviceList.values.filter { d ->
        d.deviceClass == UsbConstants.USB_CLASS_CSCID ||
            (0 until d.interfaceCount).any { d.getInterface(it).interfaceClass == UsbConstants.USB_CLASS_CSCID }
    }

    fun refresh() = onChange(devices().isNotEmpty())

    private suspend fun permission(dev: UsbDevice): Boolean {
        if (usb.hasPermission(dev)) return true
        // A request already on screen: wait for its answer instead of asking twice.
        pending?.let { return it.await() }
        val d = CompletableDeferred<Boolean>()
        pending = d
        // Mutable: the system adds the device and the answer to the intent.
        val flags = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
        val pi = PendingIntent.getBroadcast(activity, 0, Intent(permissionAction).setPackage(activity.packageName), flags)
        usb.requestPermission(dev, pi)
        return d.await()
    }

    /** One card conversation at a time: concurrent callers queue here. */
    private val lock = Mutex()

    override suspend fun <T> withCard(block: suspend (CardHandle) -> T): T = lock.withLock {
        val dev = devices().firstOrNull()
        when {
            dev != null -> withUsb(dev, block)
            nfc == null -> throw SealException("no_card", "no smart card attached")
            !nfc.isEnabled -> throw SealException("nfc_disabled", "NFC is off")
            else -> withNfc(nfc, block)
        }
    }

    private suspend fun <T> withUsb(dev: UsbDevice, block: suspend (CardHandle) -> T): T {
        if (!permission(dev)) throw SealException("usb_denied", "USB permission denied")
        val conn = withContext(Dispatchers.IO) { usb.openDevice(dev) }
            ?: throw SealException("card_error", "cannot open the USB device")
        try {
            return block(CardHandle.Usb(conn.fileDescriptor))
        } finally {
            conn.close()
        }
    }

    /** Waits for a card held to the phone, then runs [block] with it. */
    private suspend fun <T> withNfc(adapter: NfcAdapter, block: suspend (CardHandle) -> T): T {
        var iso: IsoDep? = null
        try {
            iso = coroutineScope {
                val waiting = coroutineContext.job
                onNfc(NfcState.WAITING) { waiting.cancel() }
                awaitTag(adapter)
            }
            onNfc(NfcState.ACTIVE, null)
            withContext(Dispatchers.IO) {
                iso.connect()
                // Long enough for a touch confirmation or on-card key generation.
                iso.timeout = 60_000
            }
            val ch = object : APDUChannel {
                override fun transmit(apdu: ByteArray?): ByteArray = try {
                    iso.transceive(apdu)
                } catch (e: TagLostException) {
                    throw IOException("nfc: tag lost")
                }
            }
            val id = Seal.registerChannel(ch)
            try {
                return block(CardHandle.Channel(id))
            } finally {
                Seal.releaseChannel(id)
            }
        } catch (e: IOException) {
            throw SealException("nfc_lost", e.message ?: "NFC connection lost")
        } catch (e: CancellationException) {
            // The user cancelled the wait; the caller itself goes on.
            if (currentCoroutineContext().isActive) throw SealException("nfc_cancelled", "cancelled") else throw e
        } finally {
            withContext(NonCancellable) {
                runCatching { withContext(Dispatchers.IO) { iso?.close() } }
                withContext(Dispatchers.Main) { runCatching { adapter.disableReaderMode(activity) } }
                onNfc(NfcState.IDLE, null)
            }
        }
    }

    private suspend fun awaitTag(adapter: NfcAdapter): IsoDep = withContext(Dispatchers.Main) {
        suspendCancellableCoroutine { cont ->
            val done = AtomicBoolean(false)
            val callback = NfcAdapter.ReaderCallback { tag ->
                val iso = IsoDep.get(tag)
                if (iso != null && done.compareAndSet(false, true)) cont.resume(iso)
            }
            val flags = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK
            adapter.enableReaderMode(activity, callback, flags, Bundle().apply {
                putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 1000)
            })
        }
    }
}
