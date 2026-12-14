package ar.com.exalink.netloom.vpn

import android.app.Activity
import android.net.VpnService
import android.util.Log
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import java.io.BufferedReader
import java.io.StringReader
import java.util.concurrent.Executors

@InvokeArg
class UpArgs {
    /** Config estilo wg-quick que arma netloom-core (`TunnelConfig::to_conf()`). */
    lateinit var config: String
}

/** El único túnel de la app. Mismo nombre que la interfaz en escritorio. */
private object NetloomTunnel : Tunnel {
    override fun getName(): String = "netloom0"
    override fun onStateChange(newState: Tunnel.State) {
        Log.i(TAG, "estado del túnel: $newState")
    }
}

private const val TAG = "NetLoomVpn"

/** Prefijo que el lado Rust reconoce como "el usuario no dio permiso". */
private const val PERMISSION_DENIED = "VPN_PERMISSION_DENIED"

/**
 * Levanta el túnel WireGuard con el GoBackend de wireguard-android (VpnService +
 * wireguard-go). Lo llama solo Rust (`run_mobile_plugin`), no la UI.
 *
 * Comandos: `up { config }`, `down`, `stats`.
 */
@TauriPlugin
class VpnPlugin(private val activity: Activity) : Plugin(activity) {
    private val backend: GoBackend by lazy { GoBackend(activity.applicationContext) }

    // GoBackend.setState bloquea (espera que arranque el VpnService, que corre en el hilo
    // principal): todo el trabajo va a un hilo propio, en orden.
    private val worker = Executors.newSingleThreadExecutor()

    @Command
    fun up(invoke: Invoke) {
        val consent = VpnService.prepare(activity)
        if (consent == null) {
            bringUp(invoke)
        } else {
            // Primera vez (o si otra app de VPN tomó el control): Android muestra su aviso.
            startActivityForResult(invoke, consent, "vpnPermissionResult")
        }
    }

    @ActivityCallback
    private fun vpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        if (result.resultCode == Activity.RESULT_OK) {
            bringUp(invoke)
        } else {
            invoke.reject("$PERMISSION_DENIED: el usuario no aceptó la conexión VPN", PERMISSION_DENIED)
        }
    }

    private fun bringUp(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(UpArgs::class.java)
        } catch (e: Exception) {
            invoke.reject("argumentos inválidos: ${e.message}")
            return
        }
        worker.execute {
            try {
                val config = Config.parse(BufferedReader(StringReader(args.config)))
                // Si ya estaba arriba con otra config, GoBackend la reemplaza.
                backend.setState(NetloomTunnel, Tunnel.State.UP, config)
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                Log.e(TAG, "no se pudo levantar el túnel", e)
                invoke.reject(describe(e))
            }
        }
    }

    @Command
    fun down(invoke: Invoke) {
        worker.execute {
            try {
                if (backend.getState(NetloomTunnel) != Tunnel.State.DOWN) {
                    backend.setState(NetloomTunnel, Tunnel.State.DOWN, null)
                }
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                Log.e(TAG, "no se pudo bajar el túnel", e)
                invoke.reject(describe(e))
            }
        }
    }

    @Command
    fun stats(invoke: Invoke) {
        worker.execute {
            try {
                val ret = JSObject()
                if (backend.getState(NetloomTunnel) != Tunnel.State.UP) {
                    ret.put("up", false)
                } else {
                    val s = backend.getStatistics(NetloomTunnel)
                    var handshake = 0L
                    for (key in s.peers()) {
                        val p = s.peer(key) ?: continue
                        handshake = maxOf(handshake, p.latestHandshakeEpochMillis())
                    }
                    ret.put("up", true)
                    ret.put("rxBytes", s.totalRx())
                    ret.put("txBytes", s.totalTx())
                    ret.put("lastHandshakeEpochMs", handshake)
                }
                invoke.resolve(ret)
            } catch (e: Exception) {
                invoke.reject(describe(e))
            }
        }
    }

    private fun describe(e: Exception): String {
        val reason = (e as? com.wireguard.android.backend.BackendException)?.reason
        return when (reason) {
            com.wireguard.android.backend.BackendException.Reason.VPN_NOT_AUTHORIZED ->
                "$PERMISSION_DENIED: Android no autorizó la VPN"
            null -> e.message ?: e.javaClass.simpleName
            else -> "$reason ${e.message ?: ""}".trim()
        }
    }
}
