package org.openseal.app

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.openseal.app.core.CardAccess
import org.openseal.app.core.SealException

/**
 * USB smart card readers and tokens (CCID, interface class 0x0B). The Go
 * core talks to them through the file descriptor of a UsbDeviceConnection,
 * which stays open only for one call.
 */
class AndroidCards(private val activity: ComponentActivity, private val onChange: (attached: Boolean) -> Unit) : CardAccess {
    private val usb = activity.getSystemService(UsbManager::class.java)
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

    override suspend fun <T> withCard(block: suspend (fd: Int) -> T): T = lock.withLock {
        val dev = devices().firstOrNull() ?: throw SealException("no_card", "no smart card attached")
        if (!permission(dev)) throw SealException("usb_denied", "USB permission denied")
        val conn = withContext(Dispatchers.IO) { usb.openDevice(dev) }
            ?: throw SealException("card_error", "cannot open the USB device")
        try {
            block(conn.fileDescriptor)
        } finally {
            conn.close()
        }
    }
}
